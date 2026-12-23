// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! No-follow bounded reads, appends, directory fsync, and atomic private writes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use grdr_crypto::fill_random;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;

#[cfg(windows)]
use super::FILE_FLAG_OPEN_REPARSE_POINT;
#[cfg(unix)]
use super::enforce_intermediate_dir_safety;
use super::{
    FsCheckError, ensure_ancestors_safe, ensure_ancestors_safe_checked, ensure_private_dir_all,
    ensure_regular_non_symlink_if_exists, is_symlink_or_reparse, redact_path_label,
    reject_traversal, set_private_file_perms,
};

pub(crate) enum OpenReadError {
    UnsafePath(String),
    Io(io::Error),
}

impl OpenReadError {
    fn into_io_error(self) -> io::Error {
        match self {
            Self::UnsafePath(msg) => io::Error::new(io::ErrorKind::PermissionDenied, msg),
            Self::Io(err) => err,
        }
    }
}

pub fn open_nofollow_read(path: &Path) -> Result<File, io::Error> {
    open_nofollow_read_checked(path).map_err(OpenReadError::into_io_error)
}

pub(crate) fn open_nofollow_read_checked(path: &Path) -> Result<File, OpenReadError> {
    match ensure_ancestors_safe_checked(path) {
        Ok(()) => {}
        Err(FsCheckError::UnsafePath(reason)) => return Err(OpenReadError::UnsafePath(reason)),
        Err(FsCheckError::Io(reason)) => {
            return Err(OpenReadError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                reason,
            )));
        }
    }
    let lstat = fs::symlink_metadata(path).map_err(OpenReadError::Io)?;
    if is_symlink_or_reparse(&lstat) || !lstat.file_type().is_file() {
        return Err(OpenReadError::UnsafePath(format!(
            "refusing symlink at {}",
            redact_path_label(path)
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    #[cfg(windows)]
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = opts.open(path).map_err(|err| {
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return OpenReadError::UnsafePath(format!(
                "refusing symlink at {}",
                redact_path_label(path)
            ));
        }
        OpenReadError::Io(err)
    })?;
    let fd_meta = file.metadata().map_err(OpenReadError::Io)?;
    if !fd_meta.file_type().is_file() || is_symlink_or_reparse(&fd_meta) {
        return Err(OpenReadError::UnsafePath(format!(
            "opened descriptor mismatch at {}",
            redact_path_label(path)
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lstat.dev() != fd_meta.dev() || lstat.ino() != fd_meta.ino() {
            return Err(OpenReadError::UnsafePath(format!(
                "file swapped during open at {}",
                redact_path_label(path)
            )));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if lstat.creation_time() != fd_meta.creation_time()
            || lstat.file_size() != fd_meta.file_size()
        {
            return Err(OpenReadError::UnsafePath(format!(
                "file swapped during open at {}",
                redact_path_label(path)
            )));
        }
    }
    Ok(file)
}

pub fn read_bounded_nofollow(path: &Path, max_bytes: usize) -> Result<Vec<u8>, io::Error> {
    read_bounded_nofollow_checked(path, max_bytes).map_err(OpenReadError::into_io_error)
}

pub(crate) fn read_bounded_nofollow_checked(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, OpenReadError> {
    let file = open_nofollow_read_checked(path)?;
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(OpenReadError::Io)?;
    if buf.len() > max_bytes {
        return Err(OpenReadError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file {} exceeds maximum {max_bytes} bytes",
                redact_path_label(path)
            ),
        )));
    }
    Ok(buf)
}

pub fn open_nofollow_append_create(path: &Path) -> Result<File, io::Error> {
    if let Err(reason) = ensure_regular_non_symlink_if_exists(path) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason));
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = opts.open(path)?;
    let fd_meta = file.metadata()?;
    if !fd_meta.file_type().is_file() || is_symlink_or_reparse(&fd_meta) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("non-regular file opened at {}", redact_path_label(path)),
        ));
    }
    if let Err(reason) = set_private_file_perms(path) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason));
    }
    Ok(file)
}

pub fn sync_parent_dir(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let dir = File::open(parent)
                .map_err(|e| format!("open parent dir {}: {e}", redact_path_label(parent)))?;
            dir.sync_all()
                .map_err(|e| format!("fsync parent dir {}: {e}", redact_path_label(parent)))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    atomic_write_private_inner(path, bytes, true, true)
}

pub fn atomic_write_private_in_verified_dir(path: &Path, bytes: &[u8]) -> Result<(), String> {
    atomic_write_private_inner(path, bytes, false, true)
}

pub fn atomic_write_private_in_verified_dir_with_sync(
    path: &Path,
    bytes: &[u8],
    fsync: bool,
) -> Result<(), String> {
    atomic_write_private_inner(path, bytes, false, fsync)
}

fn atomic_write_private_inner(
    path: &Path,
    bytes: &[u8],
    force_private_parent: bool,
    fsync: bool,
) -> Result<(), String> {
    reject_traversal(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if force_private_parent || !parent.exists() {
        ensure_private_dir_all(parent)?;
    } else {
        ensure_ancestors_safe(path)?;
        #[cfg(unix)]
        {
            let meta = fs::symlink_metadata(parent)
                .map_err(|e| format!("inspect directory {}: {e}", redact_path_label(parent)))?;
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err(format!(
                    "refusing symlink or non-directory at {}",
                    redact_path_label(parent)
                ));
            }
            enforce_intermediate_dir_safety(parent, &meta)?;
        }
    }
    ensure_regular_non_symlink_if_exists(path)?;

    let leaf = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "invalid UTF-8 target filename".to_string())?;
    let mut nonce = [0u8; 8];
    fill_random(&mut nonce).map_err(|e| format!("temp nonce entropy failed: {e}"))?;
    let tmp_path = parent.join(format!(
        ".{leaf}.{}.{}.tmp",
        std::process::id(),
        u64::from_le_bytes(nonce)
    ));

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut tmp = opts
        .open(&tmp_path)
        .map_err(|e| format!("create tmp {}: {e}", redact_path_label(&tmp_path)))?;

    let write_res = (|| -> Result<(), String> {
        tmp.write_all(bytes)
            .map_err(|e| format!("write tmp {}: {e}", redact_path_label(&tmp_path)))?;
        if fsync {
            tmp.sync_all()
                .map_err(|e| format!("fsync tmp {}: {e}", redact_path_label(&tmp_path)))?;
        }
        Ok(())
    })();
    drop(tmp);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("rename to {}: {err}", redact_path_label(path)));
    }
    set_private_file_perms(path)?;
    if fsync {
        sync_parent_dir(path)?;
    }
    Ok(())
}
