// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::path::Path;
use std::time::Duration;

#[cfg(unix)]
use grdr_wire::hook_spool::{
    HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_SPOOL_FILE, HOOK_OFFLINE_SPOOL_LOCK_FILE,
    lock_spool_within,
};

use crate::PeerError;
#[cfg(unix)]
use crate::fs_open::open_nofollow_dir;
use crate::fs_open::{check_no_ancestor_symlinks, is_reparse_or_symlink};
#[cfg(windows)]
use crate::hook_spool_claim_win::claim_spool_pinned;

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
    )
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
    protected: bool,
) -> Result<bool, PeerError> {
    use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
    let _ = protected;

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
    Ok(true)
}

#[cfg(not(any(unix, windows)))]
fn claim_spool_pinned(
    _source_dir: &Path,
    _state_dir: &Path,
    _lock_wait: Duration,
    _pending_spool_name: &str,
    _pending_drops_name: &str,
    _protected: bool,
) -> Result<bool, PeerError> {
    Err(PeerError::Unverifiable(
        "pinned spool claim unsupported on this platform".to_string(),
    ))
}
