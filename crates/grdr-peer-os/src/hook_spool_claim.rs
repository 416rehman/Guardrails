// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::fs::{self, File};
use std::path::Path;
use std::time::Duration;

#[cfg(not(unix))]
use grdr_wire::hook_spool::HOOK_OFFLINE_SPOOL_LOCK_FILE;
#[cfg(unix)]
use grdr_wire::hook_spool::{
    HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_SPOOL_FILE, HOOK_OFFLINE_SPOOL_LOCK_FILE,
    lock_spool_within,
};

use crate::PeerError;
#[cfg(unix)]
use crate::fs_open::open_nofollow_dir;
#[cfg(windows)]
use crate::fs_open::{OpenNofollowAccess, open_nofollow_file};
use crate::fs_open::{check_no_ancestor_symlinks, is_reparse_or_symlink};
#[cfg(windows)]
use crate::hook_spool_claim_win::{claim_spool_pinned, windows_lock_file_id_and_pending};

#[cfg(unix)]
#[derive(Clone, Copy)]
enum UnixMissingLockPolicy {
    DoNotCreate,
    CreateShared,
    CreateExclusive,
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum UnixLockOrigin {
    Existing,
    Created,
}

#[cfg(unix)]
enum UnixClaimExit {
    Keep(bool),
    ReapBucket(bool),
}

/// Claims `hook-offline-spool.jsonl` (and optional `hook-offline-drops.count`) from `source_dir`
/// into `state_dir` under the spool lock without following symlinks or reparse points.
/// On Unix, file operations are pinned to open `O_NOFOLLOW` directory file descriptors via
/// `openat`, `fstatat`, and `renameat`. On Windows, source and destination directories are
/// pinned without `FILE_SHARE_DELETE`, candidate files are opened exclusively with
/// `FILE_FLAG_OPEN_REPARSE_POINT` and verified before copying into daemon-owned `.ingest` files
/// (Protected mode) or relocating via `FileRenameInfo` (User mode).
pub fn claim_spool_dir_entries(
    source_dir: &Path,
    state_dir: &Path,
    lock_wait: Duration,
    pending_spool_name: &str,
    pending_drops_name: &str,
    protected: bool,
) -> Result<bool, PeerError> {
    claim_spool_dir_entries_for_bucket(
        source_dir,
        state_dir,
        lock_wait,
        pending_spool_name,
        pending_drops_name,
        protected,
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
    protected: bool,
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
    claim_spool_pinned(
        source_dir,
        state_dir,
        lock_wait,
        pending_spool_name,
        pending_drops_name,
        protected,
        remove_empty_after_claim,
    )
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
            Err(err) => {
                if windows_lock_file_id_and_pending(lock, lock_path)?.is_none() {
                    return Ok(false);
                }
                return Err(err);
            }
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

#[cfg(any(unix, windows))]
pub(crate) fn bucket_has_only_lock_or_empty(dir: &Path) -> bool {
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
fn open_unix_claim_lock(
    src_dir: &File,
    lock_c: &std::ffi::CStr,
    missing: UnixMissingLockPolicy,
) -> Result<Option<(File, UnixLockOrigin)>, PeerError> {
    use std::os::unix::io::AsFd as _;

    let no_create_flags = libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let open_existing = || -> Result<Option<File>, PeerError> {
        match crate::unix_at_sys::openat_file(src_dir.as_fd(), lock_c, no_create_flags) {
            Ok(file) => Ok(Some(file)),
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(err) => Err(PeerError::PathUnsafe(format!(
                "open offline hook spool lock: {err}"
            ))),
        }
    };

    if let Some(file) = open_existing()? {
        return Ok(Some((file, UnixLockOrigin::Existing)));
    }
    match missing {
        UnixMissingLockPolicy::DoNotCreate => Ok(None),
        UnixMissingLockPolicy::CreateShared => {
            let flags = no_create_flags | libc::O_CREAT;
            match crate::unix_at_sys::openat_file_create(src_dir.as_fd(), lock_c, flags, 0o600) {
                Ok(file) => Ok(Some((file, UnixLockOrigin::Existing))),
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(None),
                Err(err) => Err(PeerError::PathUnsafe(format!(
                    "open offline hook spool lock: {err}"
                ))),
            }
        }
        UnixMissingLockPolicy::CreateExclusive => {
            let flags = no_create_flags | libc::O_CREAT | libc::O_EXCL;
            match crate::unix_at_sys::openat_file_create(src_dir.as_fd(), lock_c, flags, 0o600) {
                Ok(file) => Ok(Some((file, UnixLockOrigin::Created))),
                Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {
                    Ok(open_existing()?.map(|file| (file, UnixLockOrigin::Existing)))
                }
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(None),
                Err(err) => Err(PeerError::PathUnsafe(format!(
                    "create offline hook spool lock: {err}"
                ))),
            }
        }
    }
}

#[cfg(unix)]
fn unlink_unix_lock_if_same_inode(src_dir: &File, lock_c: &std::ffi::CStr, lock: &File) {
    use std::os::unix::io::AsFd as _;

    let Ok(lock_st) = crate::unix_at_sys::fstat_fd(lock.as_fd()) else {
        return;
    };
    let Ok(st) = crate::unix_at_sys::fstatat_nofollow(src_dir.as_fd(), lock_c) else {
        return;
    };
    if st.st_dev == lock_st.st_dev && st.st_ino == lock_st.st_ino {
        let _ = crate::unix_at_sys::unlinkat_entry(src_dir.as_fd(), lock_c, 0);
    }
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
    protected: bool,
    remove_empty_after_claim: bool,
) -> Result<bool, PeerError> {
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::io::{AsFd as _, AsRawFd as _};

    let src_dir = match open_nofollow_dir(source_dir) {
        Ok(dir) => dir,
        Err(PeerError::PathNotFound(_)) => return Ok(false),
        Err(err) => return Err(err),
    };
    let dst_dir = open_nofollow_dir(state_dir)?;
    let (src_fd, dst_fd) = (src_dir.as_raw_fd(), dst_dir.as_raw_fd());

    let spool_c = c_entry_name(HOOK_OFFLINE_SPOOL_FILE)?;
    let lock_c = c_entry_name(HOOK_OFFLINE_SPOOL_LOCK_FILE)?;
    let drops_c = c_entry_name(HOOK_OFFLINE_DROPS_FILE)?;
    let p_spool_c = c_entry_name(pending_spool_name)?;
    let p_drops_c = c_entry_name(pending_drops_name)?;

    let src_meta = src_dir
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(format!("stat spool source failed: {e}")))?;
    let dst_meta = dst_dir
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(format!("stat spool destination failed: {e}")))?;
    let same_dir = source_dir == state_dir
        || (src_meta.dev() == dst_meta.dev() && src_meta.ino() == dst_meta.ino());
    let can_reap = remove_empty_after_claim && !same_dir;
    let mut st: libc::stat = {
        // SAFETY: `libc::stat` is plain C POD data safe to zero-initialize before `fstatat`.
        unsafe { std::mem::zeroed() }
    };
    let pre_rc = {
        // SAFETY: `src_fd` is an open directory fd and `spool_c` is NUL-terminated.
        unsafe { libc::fstatat(src_fd, spool_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
    };
    let spool_preexists = if pre_rc == 0 {
        true
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            let can_reap_empty = can_reap && bucket_has_only_lock_or_empty(source_dir);
            let has_protected_lock =
                protected && crate::unix_at_sys::fstatat_nofollow(src_dir.as_fd(), &lock_c).is_ok();
            if !can_reap_empty && !has_protected_lock {
                return Ok(false);
            }
            false
        } else {
            return Err(PeerError::PathUnsafe(format!(
                "inspect spool entry failed: {err}"
            )));
        }
    };

    let missing_policy = if !spool_preexists {
        UnixMissingLockPolicy::DoNotCreate
    } else if protected {
        UnixMissingLockPolicy::CreateExclusive
    } else {
        UnixMissingLockPolicy::CreateShared
    };
    let Some((lock, lock_origin)) = open_unix_claim_lock(&src_dir, &lock_c, missing_policy)? else {
        if !spool_preexists && can_reap && bucket_has_only_lock_or_empty(source_dir) {
            drop(dst_dir);
            drop(src_dir);
            let _ = fs::remove_dir(source_dir);
        }
        return Ok(false);
    };

    let my_uid = crate::unix_path::current_effective_ids().map(|(uid, _)| uid);
    let mut lock_acquired = false;
    let mut foreign_daemon_lock = false;

    let outcome = (|| -> Result<UnixClaimExit, PeerError> {
        let lock_meta = lock
            .metadata()
            .map_err(|e| PeerError::PathUnsafe(format!("stat offline hook spool lock: {e}")))?;
        if is_reparse_or_symlink(&lock_meta) || !lock_meta.is_file() {
            return Err(PeerError::PathUnsafe(
                "offline hook spool lock is not a regular file".to_string(),
            ));
        }
        foreign_daemon_lock =
            protected && my_uid.is_some_and(|uid| lock_meta.uid() == uid && src_meta.uid() != uid);
        if !spool_preexists && !can_reap && !foreign_daemon_lock {
            return Ok(UnixClaimExit::Keep(false));
        }
        if !lock_spool_within(&lock, lock_wait)
            .map_err(|e| PeerError::PathUnsafe(format!("lock offline hook spool: {e}")))?
        {
            return Ok(UnixClaimExit::Keep(false));
        }
        lock_acquired = true;

        let post_rc = {
            // SAFETY: `src_fd` and `spool_c` remain valid while `src_dir` is open.
            unsafe { libc::fstatat(src_fd, spool_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
        };
        if post_rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                if can_reap && bucket_has_only_lock_or_empty(source_dir) {
                    return Ok(UnixClaimExit::ReapBucket(false));
                }
                return Ok(UnixClaimExit::Keep(false));
            }
            return Err(PeerError::PathUnsafe(format!(
                "re-stat spool entry failed: {err}"
            )));
        }

        if protected && !crate::unix_at_sys::is_regular_non_symlink(&st) {
            return Err(PeerError::PathUnsafe(
                "spool entry is a symlink or non-regular file".to_string(),
            ));
        }

        let drops_rc = {
            // SAFETY: `src_fd` and `drops_c` remain valid while `src_dir` is open.
            unsafe { libc::fstatat(src_fd, drops_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
        };
        let has_drops = if drops_rc == 0 {
            if protected && !crate::unix_at_sys::is_regular_non_symlink(&st) {
                return Err(PeerError::PathUnsafe(
                    "spool drops entry is a symlink or non-regular file".to_string(),
                ));
            }
            true
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                false
            } else {
                return Err(PeerError::PathUnsafe(format!(
                    "inspect spool drop count failed: {err}"
                )));
            }
        };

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
        if has_drops {
            // SAFETY: both fds and C strings are valid.
            if unsafe { libc::renameat(src_fd, drops_c.as_ptr(), dst_fd, p_drops_c.as_ptr()) } != 0
            {
                let err = std::io::Error::last_os_error();
                return Err(PeerError::PathUnsafe(format!(
                    "claim offline hook drop count: {err}"
                )));
            }
        }
        if !same_dir {
            src_dir.sync_all().map_err(|e| {
                PeerError::PathUnsafe(format!("fsync dir {} failed: {e}", source_dir.display()))
            })?;
        }
        dst_dir.sync_all().map_err(|e| {
            PeerError::PathUnsafe(format!("fsync dir {} failed: {e}", state_dir.display()))
        })?;
        if can_reap && bucket_has_only_lock_or_empty(source_dir) {
            return Ok(UnixClaimExit::ReapBucket(true));
        }
        Ok(UnixClaimExit::Keep(true))
    })();

    let should_unlink = protected
        && (lock_origin == UnixLockOrigin::Created || (lock_acquired && foreign_daemon_lock));
    if !matches!(outcome, Ok(UnixClaimExit::ReapBucket(_))) && should_unlink {
        unlink_unix_lock_if_same_inode(&src_dir, &lock_c, &lock);
    }
    match outcome {
        Ok(UnixClaimExit::ReapBucket(claimed)) => {
            reap_empty_unix_bucket(src_fd, &lock_c, lock, src_dir, source_dir);
            Ok(claimed)
        }
        Ok(UnixClaimExit::Keep(claimed)) => Ok(claimed),
        Err(err) => Err(err),
    }
}

#[cfg(not(any(unix, windows)))]
fn claim_spool_pinned(
    _source_dir: &Path,
    _state_dir: &Path,
    _lock_wait: Duration,
    _pending_spool_name: &str,
    _pending_drops_name: &str,
    _protected: bool,
    _remove_empty_after_claim: bool,
) -> Result<bool, PeerError> {
    Err(PeerError::Unverifiable(
        "pinned spool claim unsupported on this platform".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_open::{OpenNofollowAccess, open_nofollow_file};
    #[cfg(windows)]
    use crate::hook_spool_claim_win::tests::unlink_windows_lock_file_posix;
    use crate::hook_spool_fs::set_offline_spool_file_mode;
    #[cfg(not(unix))]
    use grdr_wire::hook_spool::{HOOK_OFFLINE_SPOOL_FILE, lock_spool_within};
    use std::io::Write as _;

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
                false,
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
                false,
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
                false,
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

    #[test]
    fn protected_claim_does_not_create_lock_when_reaping_and_unlinks_daemon_created_lock() {
        let root = scratch_dir("prot-lock-lifecycle");
        let state_dir = root.join("state");
        fs::create_dir_all(&state_dir).expect("create state dir");

        let empty_fb = root.join("empty-fb");
        fs::create_dir_all(&empty_fb).expect("create empty fb");
        assert!(
            !claim_spool_dir_entries_for_bucket(
                &empty_fb,
                &state_dir,
                Duration::ZERO,
                "pending.jsonl",
                "pending.count",
                true,
                true,
            )
            .expect("reap empty protected fallback without lock")
        );
        assert!(!empty_fb.exists(), "empty fallback bucket must be reaped");

        let write_protected = |path: &Path, body: &str| {
            let mut file = open_nofollow_file(path, OpenNofollowAccess::AppendCreate, 0o600)
                .expect("create test spool entry");
            set_offline_spool_file_mode(&file, true, None).expect("set protected file mode");
            file.write_all(body.as_bytes()).expect("write body");
        };

        let canon = root.join("canonical");
        fs::create_dir_all(&canon).expect("create canonical");
        write_protected(&canon.join(HOOK_OFFLINE_SPOOL_FILE), "{\"ts_ms\":1}\n");
        assert!(
            claim_spool_dir_entries_for_bucket(
                &canon,
                &state_dir,
                Duration::ZERO,
                "pending-canon.jsonl",
                "pending-canon.count",
                true,
                false,
            )
            .expect("claim canonical without pre-existing lock")
        );
        assert!(
            !canon.join(HOOK_OFFLINE_SPOOL_LOCK_FILE).exists(),
            "daemon-created lock must be unlinked after claiming canonical bucket"
        );

        let blocked_fb = root.join("blocked-fb");
        fs::create_dir_all(&blocked_fb).expect("create blocked fb");
        write_protected(&blocked_fb.join(HOOK_OFFLINE_SPOOL_FILE), "{\"ts_ms\":2}\n");
        write_protected(&blocked_fb.join("hook-offline-spool.jsonl.tmp.1"), "tmp");
        assert!(
            claim_spool_dir_entries_for_bucket(
                &blocked_fb,
                &state_dir,
                Duration::ZERO,
                "pending-blocked.jsonl",
                "pending-blocked.count",
                true,
                true,
            )
            .expect("claim fallback prevented from reaping")
        );
        assert!(
            blocked_fb.exists(),
            "fallback with .tmp file must not be removed"
        );
        assert!(
            !blocked_fb.join(HOOK_OFFLINE_SPOOL_LOCK_FILE).exists(),
            "daemon-created lock must not remain in non-reaped fallback bucket"
        );

        let user_locked_canon = root.join("user-locked-canon");
        fs::create_dir_all(&user_locked_canon).expect("create user-locked canon");
        write_protected(&user_locked_canon.join(HOOK_OFFLINE_SPOOL_LOCK_FILE), "");
        write_protected(
            &user_locked_canon.join(HOOK_OFFLINE_SPOOL_FILE),
            "{\"ts_ms\":3}\n",
        );
        assert!(
            claim_spool_dir_entries_for_bucket(
                &user_locked_canon,
                &state_dir,
                Duration::ZERO,
                "pending-ul.jsonl",
                "pending-ul.count",
                true,
                false,
            )
            .expect("claim canonical with pre-existing lock")
        );
        assert!(
            user_locked_canon
                .join(HOOK_OFFLINE_SPOOL_LOCK_FILE)
                .exists(),
            "pre-existing lock on canonical bucket must be preserved"
        );
        assert!(
            !claim_spool_dir_entries_for_bucket(
                &user_locked_canon,
                &state_dir,
                Duration::ZERO,
                "pending-ul.jsonl",
                "pending-ul.count",
                true,
                false,
            )
            .expect("empty canonical with user lock returns false")
        );
        assert!(
            user_locked_canon
                .join(HOOK_OFFLINE_SPOOL_LOCK_FILE)
                .exists(),
            "pre-existing lock on canonical bucket must remain preserved when spool is absent"
        );

        let err_fb = root.join("error-fb");
        fs::create_dir_all(err_fb.join(HOOK_OFFLINE_SPOOL_FILE)).expect("plant dir at spool");
        assert!(
            claim_spool_dir_entries_for_bucket(
                &err_fb,
                &state_dir,
                Duration::ZERO,
                "pending-err.jsonl",
                "pending-err.count",
                true,
                true,
            )
            .is_err(),
            "directory spool claim should fail"
        );
        assert!(
            !err_fb.join(HOOK_OFFLINE_SPOOL_LOCK_FILE).exists(),
            "daemon-created lock must be unlinked even on claim error"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
