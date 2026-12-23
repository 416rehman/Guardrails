// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Symlink-safe verification, file identity checks, and cross-process advisory locking for the
//! workspace snapshot store (zero `unsafe`).

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Component, Path};

use super::blobs::io_error;
use super::error::BaselineError;
use super::paths::strip_root_prefix;
use crate::fs_hardening::{
    FsCheckError, ensure_ancestors_safe_checked, is_symlink_or_reparse, redact_path_label,
};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const STORE_LOCK_FILE: &str = ".store.lock";
pub(crate) const STAGING_LOCK_FILE: &str = ".staging.lock";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    len: u64,
    #[cfg(unix)]
    mtime_sec: i64,
    #[cfg(unix)]
    mtime_nsec: i64,
    #[cfg(unix)]
    ctime_sec: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
    #[cfg(windows)]
    creation_time: u64,
    #[cfg(windows)]
    last_write_time: u64,
    #[cfg(windows)]
    file_size: u64,
    #[cfg(not(any(unix, windows)))]
    len: u64,
}

#[must_use]
pub(crate) fn file_identity(meta: &fs::Metadata) -> FileIdentity {
    #[cfg(unix)]
    {
        FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
    #[cfg(windows)]
    {
        FileIdentity {
            creation_time: meta.creation_time(),
            last_write_time: meta.last_write_time(),
            file_size: meta.file_size(),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        FileIdentity { len: meta.len() }
    }
}

/// Checks that `root` and every ancestor above it are real directories (allowing macOS OS root
/// aliases such as `/var` and `/tmp` only as strict ancestors above `root`).
pub(crate) fn verify_root_dir(root: &Path) -> Result<fs::Metadata, BaselineError> {
    ensure_ancestors_safe_checked(root).map_err(|err| match err {
        FsCheckError::UnsafePath(detail) => BaselineError::UnsafePath(detail),
        FsCheckError::Io(detail) => BaselineError::Root(detail),
    })?;
    let meta = fs::symlink_metadata(root).map_err(|err| io_error("inspect root", root, &err))?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(BaselineError::UnsafePath(redact_path_label(root)));
    }
    Ok(meta)
}

/// Checks that `path` is a real non-symlink directory (allowing OS root aliases above it).
pub(crate) fn verify_dir_nofollow(path: &Path) -> Result<fs::Metadata, BaselineError> {
    ensure_ancestors_safe_checked(path).map_err(|err| match err {
        FsCheckError::UnsafePath(detail) => BaselineError::UnsafePath(detail),
        FsCheckError::Io(detail) => BaselineError::Io(detail),
    })?;
    let meta = fs::symlink_metadata(path).map_err(|err| io_error("inspect dir", path, &err))?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(BaselineError::UnsafePath(format!(
            "not a regular directory: {}",
            redact_path_label(path)
        )));
    }
    Ok(meta)
}

/// Strictly verifies `root` and every directory component strictly inside `root` up to
/// `abs.parent()` are real non-symlink directories (no OS alias exceptions inside `root`).
pub(crate) fn verify_under_root_nofollow(root: &Path, abs: &Path) -> Result<(), BaselineError> {
    verify_root_dir(root)?;
    let rel = strip_root_prefix(root, abs)
        .ok_or_else(|| BaselineError::BadPath(redact_path_label(abs)))?;
    let Some(parent_rel) = rel.parent() else {
        return Ok(());
    };
    let mut probe = root.to_path_buf();
    for component in parent_rel.components() {
        match component {
            Component::Normal(part) => probe.push(part),
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(BaselineError::BadPath(redact_path_label(abs)));
            }
        }
        match fs::symlink_metadata(&probe) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return Err(BaselineError::BadPath(redact_path_label(&probe)));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(io_error("inspect", &probe, &err)),
        }
    }
    Ok(())
}

/// Creates missing parent directories strictly inside `root`, refusing any symlink along the way.
pub(crate) fn ensure_parent_under_root_nofollow(
    root: &Path,
    abs: &Path,
) -> Result<(), BaselineError> {
    verify_root_dir(root)?;
    let rel = strip_root_prefix(root, abs)
        .ok_or_else(|| BaselineError::BadPath(redact_path_label(abs)))?;
    let Some(parent_rel) = rel.parent() else {
        return Ok(());
    };
    let mut probe = root.to_path_buf();
    for component in parent_rel.components() {
        match component {
            Component::Normal(part) => probe.push(part),
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(BaselineError::BadPath(redact_path_label(abs)));
            }
        }
        match fs::symlink_metadata(&probe) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return Err(BaselineError::BadPath(redact_path_label(&probe)));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&probe).map_err(|err| io_error("create", &probe, &err))?;
                let meta = fs::symlink_metadata(&probe)
                    .map_err(|err| io_error("inspect", &probe, &err))?;
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return Err(BaselineError::BadPath(redact_path_label(&probe)));
                }
            }
            Err(err) => return Err(io_error("inspect", &probe, &err)),
        }
    }
    Ok(())
}

/// Opens and exclusively locks `<dir>/.store.lock` without following symlinks or reparse points.
pub(crate) fn open_store_lock(dir: &Path) -> Result<File, BaselineError> {
    verify_dir_nofollow(dir)?;
    let lock_path = dir.join(STORE_LOCK_FILE);
    let file = open_regular_lock_file(&lock_path, true)?.ok_or_else(|| {
        BaselineError::Io(format!("missing lock {}", redact_path_label(&lock_path)))
    })?;
    file.lock()
        .map_err(|err| io_error("lock store", &lock_path, &err))?;
    Ok(file)
}

/// Opens and exclusively locks `<staging_dir>/.staging.lock` so pruning skips live staging dirs.
pub(crate) fn open_staging_lock(staging_dir: &Path) -> Result<File, BaselineError> {
    verify_dir_nofollow(staging_dir)?;
    let lock_path = staging_dir.join(STAGING_LOCK_FILE);
    let file = open_regular_lock_file(&lock_path, true)?.ok_or_else(|| {
        BaselineError::Io(format!("missing lock {}", redact_path_label(&lock_path)))
    })?;
    file.lock()
        .map_err(|err| io_error("lock staging", &lock_path, &err))?;
    Ok(file)
}

/// Checks whether `<staging_dir>/.staging.lock` is held by another process/thread without blocking.
/// Returns `Ok(true)` if actively locked, `Ok(false)` if unlocked or absent.
pub(crate) fn is_staging_dir_locked(staging_dir: &Path) -> Result<bool, BaselineError> {
    let lock_path = staging_dir.join(STAGING_LOCK_FILE);
    let Some(file) = open_regular_lock_file(&lock_path, false)? else {
        return Ok(false);
    };
    match file.try_lock() {
        Ok(()) => Ok(false),
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(err)) => Err(io_error("lock staging", &lock_path, &err)),
    }
}

fn open_regular_lock_file(lock_path: &Path, create: bool) -> Result<Option<File>, BaselineError> {
    let pre_meta = match fs::symlink_metadata(lock_path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err(BaselineError::UnsafePath(format!(
                    "refusing non-regular lock file {}",
                    redact_path_label(lock_path)
                )));
            }
            Some(file_identity(&meta))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            None
        }
        Err(err) => return Err(io_error("inspect lock", lock_path, &err)),
    };
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(create);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = match opts.open(lock_path) {
        Ok(file) => file,
        Err(err) if !create && err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(io_error("open lock", lock_path, &err)),
    };
    let fd_meta = file
        .metadata()
        .map_err(|err| io_error("stat lock", lock_path, &err))?;
    if is_symlink_or_reparse(&fd_meta) || !fd_meta.is_file() {
        return Err(BaselineError::UnsafePath(format!(
            "opened non-regular lock file {}",
            redact_path_label(lock_path)
        )));
    }
    if let Some(pre) = pre_meta
        && pre != file_identity(&fd_meta)
    {
        return Err(BaselineError::UnsafePath(format!(
            "lock file swapped during open at {}",
            redact_path_label(lock_path)
        )));
    }
    Ok(Some(file))
}
