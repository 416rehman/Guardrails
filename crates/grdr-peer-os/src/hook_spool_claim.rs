// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::path::Path;
use std::time::Duration;

use grdr_wire::hook_spool::{
    HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_SPOOL_FILE, HOOK_OFFLINE_SPOOL_LOCK_FILE,
    lock_spool_within,
};

use crate::PeerError;
#[cfg(not(unix))]
use crate::fs_open::sync_parent_dir;
use crate::fs_open::{check_no_ancestor_symlinks, is_reparse_or_symlink, open_nofollow_dir};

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
    claim_spool_pinned(
        source_dir,
        state_dir,
        lock_wait,
        pending_spool_name,
        pending_drops_name,
        remove_empty_after_claim,
    )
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
            return Ok(false);
        }
        return Err(PeerError::PathUnsafe(format!(
            "inspect spool entry failed: {err}"
        )));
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
    if remove_empty_after_claim
        && source_dir != state_dir
        && bucket_has_only_lock_or_empty(source_dir)
    {
        // SAFETY: `src_fd` is an open dir fd and `lock_c` is NUL-terminated.
        let _ = unsafe { libc::unlinkat(src_fd, lock_c.as_ptr(), 0) };
        drop(lock);
        drop(src_dir);
        let _ = fs::remove_dir(source_dir);
    }
    Ok(true)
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
    match fs::symlink_metadata(&spool) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(PeerError::PathUnsafe(format!(
                "stat offline hook spool: {err}"
            )));
        }
    }
    let lock = crate::fs_open::open_nofollow_file(
        &source_dir.join(HOOK_OFFLINE_SPOOL_LOCK_FILE),
        crate::fs_open::OpenNofollowAccess::ReadWriteCreate,
        0o600,
    )?;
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
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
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
    if remove_empty_after_claim
        && source_dir != state_dir
        && bucket_has_only_lock_or_empty(source_dir)
    {
        let _ = fs::remove_file(source_dir.join(HOOK_OFFLINE_SPOOL_LOCK_FILE));
        drop(lock);
        drop(src_handle);
        let _ = fs::remove_dir(source_dir);
    }
    Ok(true)
}
