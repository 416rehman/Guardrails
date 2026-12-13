// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::fs::{self, File};
use std::path::Path;
use std::time::Duration;

use grdr_wire::hook_spool::{
    HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_SPOOL_FILE, HOOK_OFFLINE_SPOOL_LOCK_FILE,
    lock_spool_within,
};

use crate::PeerError;
#[cfg(any(windows, test))]
use crate::fs_open::OpenNofollowAccess;
#[cfg(any(not(unix), test))]
use crate::fs_open::open_nofollow_file;
#[cfg(not(unix))]
use crate::fs_open::sync_parent_dir;
use crate::fs_open::{check_no_ancestor_symlinks, is_reparse_or_symlink, open_nofollow_dir};
#[cfg(windows)]
use crate::hook_spool_claim_win::{
    unlink_windows_lock_file_posix, windows_lock_file_id_and_pending,
};

/// Claims `hook-offline-spool.jsonl` (and optional `hook-offline-drops.count`) from `source_dir`
/// into `state_dir` under the spool lock without following symlinks or reparse points.
/// On Unix, file operations are pinned to open `O_NOFOLLOW` directory file descriptors via
/// `openat`, `fstatat`, and `renameat`.
pub fn claim_spool_dir_entries(
    source_dir: &Path,
    state_dir: &Path,
    lock_wait: Duration,
    pending_spool_name: &str,
    pending_drops_name: &str,
) -> Result<bool, PeerError> {
    claim_spool_dir_entries_for_bucket(
        source_dir,
        state_dir,
        lock_wait,
        pending_spool_name,
        pending_drops_name,
        false,
    )
}

/// Claims offline spool entries from `source_dir` into `state_dir`, optionally removing the
/// bucket's lock file and empty directory after draining a temporary fallback bucket.
pub fn claim_spool_dir_entries_for_bucket(
    source_dir: &Path,
    state_dir: &Path,
    lock_wait: Duration,
    pending_spool_name: &str,
    pending_drops_name: &str,
    remove_empty_after_claim: bool,
) -> Result<bool, PeerError> {
    check_no_ancestor_symlinks(source_dir)?;
    check_no_ancestor_symlinks(state_dir)?;
    match fs::symlink_metadata(source_dir) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                return Err(PeerError::PathUnsafe(format!(
                    "spool source {} is a symlink, reparse point, or non-directory",
                    source_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(PeerError::PathUnsafe(format!(
                "stat spool source {} failed: {err}",
                source_dir.display()
            )));
        }
    }
    match claim_spool_pinned(
        source_dir,
        state_dir,
        lock_wait,
        pending_spool_name,
        pending_drops_name,
        remove_empty_after_claim,
    ) {
        Err(PeerError::PathNotFound(_)) => Ok(false),
        other => other,
    }
}

/// Verifies under the caller's held lock that `lock` is still linked at `lock_path` (not
/// unlinked, pending deletion, or replaced by a new inode).
pub fn verify_open_lock_file_linked(lock: &File, lock_path: &Path) -> Result<bool, PeerError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let meta = lock
            .metadata()
            .map_err(|e| crate::fs_open::io_open_error("stat open lock", lock_path, e))?;
        if !meta.is_file() || meta.nlink() == 0 {
            return Ok(false);
        }
        let path_meta = match fs::symlink_metadata(lock_path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(crate::fs_open::io_open_error(
                    "stat lock path",
                    lock_path,
                    err,
                ));
            }
        };
        if is_reparse_or_symlink(&path_meta) || !path_meta.is_file() {
            return Err(PeerError::PathUnsafe(format!(
                "spool lock path {} became unsafe",
                lock_path.display()
            )));
        }
        Ok(meta.dev() == path_meta.dev() && meta.ino() == path_meta.ino())
    }
    #[cfg(windows)]
    {
        let Some(open_id) = windows_lock_file_id_and_pending(lock, lock_path)? else {
            return Ok(false);
        };
        let path_file = match open_nofollow_file(lock_path, OpenNofollowAccess::ReadOnly, 0o600) {
            Ok(f) => f,
            Err(PeerError::PathNotFound(_)) => return Ok(false),
            Err(err) => return Err(err),
        };
        let Some(path_id) = windows_lock_file_id_and_pending(&path_file, lock_path)? else {
            return Ok(false);
        };
        Ok(open_id == path_id)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (lock, lock_path);
        Ok(fs::symlink_metadata(lock_path).is_ok())
    }
}

fn bucket_has_only_lock_or_empty(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        if entry.file_name().to_string_lossy() != HOOK_OFFLINE_SPOOL_LOCK_FILE {
            return false;
        }
    }
    true
}

#[cfg(unix)]
fn c_entry_name(name: &str) -> Result<std::ffi::CString, PeerError> {
    std::ffi::CString::new(name)
        .map_err(|_| PeerError::PathUnsafe("spool entry name contains NUL".to_string()))
}

#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "Unix directory-fd pinned unlinkat reaps an empty locked fallback bucket without following symlinks"
)]
fn reap_empty_unix_bucket(
    src_fd: std::os::unix::io::RawFd,
    lock_c: &std::ffi::CStr,
    lock: File,
    src_dir: File,
    source_dir: &Path,
) {
    // SAFETY: `src_fd` is an open directory fd and `lock_c` is NUL-terminated.
    let _ = unsafe { libc::unlinkat(src_fd, lock_c.as_ptr(), 0) };
    drop(lock);
    drop(src_dir);
    let _ = fs::remove_dir(source_dir);
}

#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "Unix directory-fd pinned openat/fstatat/renameat prevent directory swap races on shared spool buckets"
)]
fn claim_spool_pinned(
    source_dir: &Path,
    state_dir: &Path,
    lock_wait: Duration,
    pending_spool_name: &str,
    pending_drops_name: &str,
    remove_empty_after_claim: bool,
) -> Result<bool, PeerError> {
    use std::os::unix::io::{AsRawFd as _, FromRawFd as _};

    let src_dir = open_nofollow_dir(source_dir)?;
    let dst_dir = open_nofollow_dir(state_dir)?;
    let (src_fd, dst_fd) = (src_dir.as_raw_fd(), dst_dir.as_raw_fd());

    let spool_c = c_entry_name(HOOK_OFFLINE_SPOOL_FILE)?;
    let lock_c = c_entry_name(HOOK_OFFLINE_SPOOL_LOCK_FILE)?;
    let drops_c = c_entry_name(HOOK_OFFLINE_DROPS_FILE)?;
    let p_spool_c = c_entry_name(pending_spool_name)?;
    let p_drops_c = c_entry_name(pending_drops_name)?;

    let can_reap = remove_empty_after_claim && source_dir != state_dir;
    let mut st: libc::stat = {
        // SAFETY: `libc::stat` is plain C POD data safe to zero-initialize before `fstatat`.
        unsafe { std::mem::zeroed() }
    };
    let pre_rc = {
        // SAFETY: `src_fd` is an open directory fd and `spool_c` is NUL-terminated.
        unsafe { libc::fstatat(src_fd, spool_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
    };
    if pre_rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            if !can_reap || !bucket_has_only_lock_or_empty(source_dir) {
                return Ok(false);
            }
        } else {
            return Err(PeerError::PathUnsafe(format!(
                "inspect spool entry failed: {err}"
            )));
        }
    }

    let lock_mode: libc::c_uint = 0o600;
    // SAFETY: `src_fd` is an open directory fd and `lock_c` is NUL-terminated.
    let lock_fd = unsafe {
        libc::openat(
            src_fd,
            lock_c.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            lock_mode,
        )
    };
    if lock_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(false);
        }
        return Err(PeerError::PathUnsafe(format!(
            "open offline hook spool lock: {err}"
        )));
    }
    // SAFETY: `lock_fd` was just returned by `openat` and is uniquely owned here.
    let lock = unsafe { File::from_raw_fd(lock_fd) };
    let lock_meta = lock
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(format!("stat offline hook spool lock: {e}")))?;
    if is_reparse_or_symlink(&lock_meta) || !lock_meta.is_file() {
        return Err(PeerError::PathUnsafe(
            "offline hook spool lock is not a regular file".to_string(),
        ));
    }
    if !lock_spool_within(&lock, lock_wait)
        .map_err(|e| PeerError::PathUnsafe(format!("lock offline hook spool: {e}")))?
    {
        return Ok(false);
    }

    let post_rc = {
        // SAFETY: `src_fd` and `spool_c` remain valid while `src_dir` is open.
        unsafe { libc::fstatat(src_fd, spool_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
    };
    if post_rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            if can_reap && bucket_has_only_lock_or_empty(source_dir) {
                reap_empty_unix_bucket(src_fd, &lock_c, lock, src_dir, source_dir);
            }
            return Ok(false);
        }
        return Err(PeerError::PathUnsafe(format!(
            "re-stat spool entry failed: {err}"
        )));
    }

    // Clear any stale drop counter left without a spool so a drop-less claim cannot inherit it.
    // SAFETY: `dst_fd` is open and `p_drops_c` is NUL-terminated.
    let _ = unsafe { libc::unlinkat(dst_fd, p_drops_c.as_ptr(), 0) };

    // SAFETY: both fds and C strings are valid and remain open across `renameat`.
    if unsafe { libc::renameat(src_fd, spool_c.as_ptr(), dst_fd, p_spool_c.as_ptr()) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(PeerError::PathUnsafe(format!(
            "claim offline hook spool: {err}"
        )));
    }
    // SAFETY: `src_fd` and `drops_c` are valid.
    if unsafe { libc::fstatat(src_fd, drops_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
        // SAFETY: both fds and C strings are valid.
        if unsafe { libc::renameat(src_fd, drops_c.as_ptr(), dst_fd, p_drops_c.as_ptr()) } != 0 {
            let err = std::io::Error::last_os_error();
            return Err(PeerError::PathUnsafe(format!(
                "claim offline hook drop count: {err}"
            )));
        }
    }
    if source_dir != state_dir {
        src_dir.sync_all().map_err(|e| {
            PeerError::PathUnsafe(format!("fsync dir {} failed: {e}", source_dir.display()))
        })?;
    }
    dst_dir.sync_all().map_err(|e| {
        PeerError::PathUnsafe(format!("fsync dir {} failed: {e}", state_dir.display()))
    })?;
    if can_reap && bucket_has_only_lock_or_empty(source_dir) {
        reap_empty_unix_bucket(src_fd, &lock_c, lock, src_dir, source_dir);
    }
    Ok(true)
}

#[cfg(not(unix))]
fn reap_empty_non_unix_bucket(lock_path: &Path, lock: File, src_handle: File, source_dir: &Path) {
    #[cfg(windows)]
    unlink_windows_lock_file_posix(lock_path, &lock);
    #[cfg(not(windows))]
    let _ = fs::remove_file(lock_path);
    drop(lock);
    drop(src_handle);
    let _ = fs::remove_dir(source_dir);
}

#[cfg(not(unix))]
fn claim_spool_pinned(
    source_dir: &Path,
    state_dir: &Path,
    lock_wait: Duration,
    pending_spool_name: &str,
    pending_drops_name: &str,
    remove_empty_after_claim: bool,
) -> Result<bool, PeerError> {
    let src_handle = open_nofollow_dir(source_dir)?;
    let spool = source_dir.join(HOOK_OFFLINE_SPOOL_FILE);
    let lock_path = source_dir.join(HOOK_OFFLINE_SPOOL_LOCK_FILE);
    let can_reap = remove_empty_after_claim && source_dir != state_dir;
    match fs::symlink_metadata(&spool) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if !can_reap || !bucket_has_only_lock_or_empty(source_dir) {
                return Ok(false);
            }
        }
        Err(err) => {
            return Err(PeerError::PathUnsafe(format!(
                "stat offline hook spool: {err}"
            )));
        }
    }
    let lock = open_nofollow_file(&lock_path, OpenNofollowAccess::ReadWriteCreate, 0o600)?;
    if !lock_spool_within(&lock, lock_wait)
        .map_err(|e| PeerError::PathUnsafe(format!("lock offline hook spool: {e}")))?
    {
        return Ok(false);
    }
    check_no_ancestor_symlinks(source_dir)?;
    let post_meta = src_handle
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(format!("stat spool source failed: {e}")))?;
    if is_reparse_or_symlink(&post_meta) || !post_meta.is_dir() {
        return Err(PeerError::PathUnsafe(
            "spool source became a symlink or reparse point".to_string(),
        ));
    }
    match fs::symlink_metadata(&spool) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if can_reap && bucket_has_only_lock_or_empty(source_dir) {
                reap_empty_non_unix_bucket(&lock_path, lock, src_handle, source_dir);
            }
            return Ok(false);
        }
        Err(err) => {
            return Err(PeerError::PathUnsafe(format!(
                "re-stat offline hook spool: {err}"
            )));
        }
    }
    let pending_drops = state_dir.join(pending_drops_name);
    if let Err(err) = fs::remove_file(&pending_drops)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        return Err(PeerError::PathUnsafe(format!(
            "clear stale pending drop count: {err}"
        )));
    }
    let pending_spool = state_dir.join(pending_spool_name);
    fs::rename(&spool, &pending_spool)
        .map_err(|e| PeerError::PathUnsafe(format!("claim offline hook spool: {e}")))?;
    let drops = source_dir.join(HOOK_OFFLINE_DROPS_FILE);
    if fs::symlink_metadata(&drops).is_ok() {
        fs::rename(&drops, &pending_drops)
            .map_err(|e| PeerError::PathUnsafe(format!("claim offline hook drop count: {e}")))?;
    }
    if source_dir != state_dir {
        sync_parent_dir(source_dir)?;
    }
    sync_parent_dir(state_dir)?;
    if can_reap && bucket_has_only_lock_or_empty(source_dir) {
        reap_empty_non_unix_bucket(&lock_path, lock, src_handle, source_dir);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_dir(label: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir();
        #[cfg(unix)]
        let base = fs::canonicalize(&base).unwrap_or(base);
        let dir = base.join(format!(
            "grdr-hook-claim-{label}-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        fs::create_dir_all(&dir).expect("create scratch");
        dir
    }

    #[test]
    fn reaps_empty_unlocked_fallback_and_preserves_locked_or_nonempty_fallbacks() {
        let root = scratch_dir("reap-empty");
        let state_dir = root.join("state");
        let empty_fb = root.join("empty-fb");
        let locked_fb = root.join("locked-fb");
        let unknown_fb = root.join("unknown-fb");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&empty_fb).unwrap();
        fs::create_dir_all(&locked_fb).unwrap();
        fs::create_dir_all(&unknown_fb).unwrap();
        fs::write(unknown_fb.join("extra.txt"), b"keep").unwrap();

        let locked_handle = open_nofollow_file(
            &locked_fb.join(HOOK_OFFLINE_SPOOL_LOCK_FILE),
            OpenNofollowAccess::ReadWriteCreate,
            0o600,
        )
        .unwrap();
        assert!(lock_spool_within(&locked_handle, Duration::from_secs(1)).unwrap());

        assert!(
            !claim_spool_dir_entries_for_bucket(
                &empty_fb,
                &state_dir,
                Duration::ZERO,
                "pending.jsonl",
                "pending.count",
                true,
            )
            .unwrap()
        );
        assert!(!empty_fb.exists(), "empty fallback bucket should be reaped");

        assert!(
            !claim_spool_dir_entries_for_bucket(
                &locked_fb,
                &state_dir,
                Duration::ZERO,
                "pending.jsonl",
                "pending.count",
                true,
            )
            .unwrap()
        );
        assert!(locked_fb.exists(), "locked fallback bucket must remain");

        assert!(
            !claim_spool_dir_entries_for_bucket(
                &unknown_fb,
                &state_dir,
                Duration::ZERO,
                "pending.jsonl",
                "pending.count",
                true,
            )
            .unwrap()
        );
        assert!(unknown_fb.exists(), "non-empty fallback bucket must remain");

        drop(locked_handle);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_open_lock_file_linked_detects_missing_or_replaced_lock() {
        let root = scratch_dir("lock-linked");
        let lock_path = root.join(HOOK_OFFLINE_SPOOL_LOCK_FILE);
        let lock_a = open_nofollow_file(&lock_path, OpenNofollowAccess::ReadWriteCreate, 0o600)
            .expect("open lock_a");
        assert!(verify_open_lock_file_linked(&lock_a, &lock_path).expect("linked initially"));

        #[cfg(unix)]
        {
            fs::remove_file(&lock_path).expect("unlink lock_a");
            assert!(!verify_open_lock_file_linked(&lock_a, &lock_path).expect("unlinked"));
            let _lock_b =
                open_nofollow_file(&lock_path, OpenNofollowAccess::ReadWriteCreate, 0o600)
                    .expect("recreate lock_b");
            assert!(!verify_open_lock_file_linked(&lock_a, &lock_path).expect("replaced inode"));
        }
        #[cfg(windows)]
        {
            unlink_windows_lock_file_posix(&lock_path, &lock_a);
            assert!(!verify_open_lock_file_linked(&lock_a, &lock_path).expect("posix unlinked"));
            let _lock_b =
                open_nofollow_file(&lock_path, OpenNofollowAccess::ReadWriteCreate, 0o600)
                    .expect("recreate lock_b while lock_a open");
            assert!(
                !verify_open_lock_file_linked(&lock_a, &lock_path)
                    .expect("replaced file id while lock_a open")
            );
        }

        drop(lock_a);
        let _ = fs::remove_dir_all(&root);
    }
}
