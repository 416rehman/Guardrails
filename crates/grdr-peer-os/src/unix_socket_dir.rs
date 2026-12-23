// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Descriptor-pinned Unix socket cleanup and single-tenant IPC directory checks.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::unix_at_sys::{fstat_fd, fstatat_nofollow, read_dir_names_at, unlinkat_entry};
use crate::unix_dir_walk::to_c_string;
use crate::unix_local_fs::UnixFsError;

/// Verifies `dir_fd` is owned by `expected_uid`, mode `0700` (no group/other bits), and holds at
/// most `allowed_leaf` (never sibling sockets or unrelated files).
pub fn verify_private_plugin_ipc_dir(
    dir_fd: BorrowedFd<'_>,
    dir_path: &Path,
    expected_uid: u32,
    allowed_leaf: &OsStr,
) -> Result<(), UnixFsError> {
    let st = fstat_fd(dir_fd).map_err(|err| UnixFsError::Io {
        path: dir_path.display().to_string(),
        kind: err.kind(),
        detail: err.to_string(),
    })?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(UnixFsError::SymlinkOrUnsafe(format!(
            "plugin IPC directory {} is not a directory",
            dir_path.display()
        )));
    }
    if st.st_uid != expected_uid {
        return Err(UnixFsError::SymlinkOrUnsafe(format!(
            "plugin IPC directory {} owner uid {} != expected {}",
            dir_path.display(),
            st.st_uid,
            expected_uid
        )));
    }
    if (st.st_mode & 0o077) != 0 {
        return Err(UnixFsError::SymlinkOrUnsafe(format!(
            "plugin IPC directory {} must have private 0700 permissions",
            dir_path.display()
        )));
    }
    let names = read_dir_names_at(dir_fd).map_err(|e| UnixFsError::Io {
        path: dir_path.display().to_string(),
        kind: e.kind(),
        detail: e.to_string(),
    })?;
    let allowed = allowed_leaf.as_bytes();
    for name in names {
        if name.as_bytes() != allowed {
            return Err(UnixFsError::SymlinkOrUnsafe(format!(
                "plugin IPC directory {} must contain only `{}`",
                dir_path.display(),
                allowed_leaf.to_string_lossy()
            )));
        }
    }
    Ok(())
}

/// Removes `leaf` relative to `dir_fd` only when `fstatat(AT_SYMLINK_NOFOLLOW)` confirms a socket.
pub fn unlink_socket_in_dir(
    dir_fd: BorrowedFd<'_>,
    dir_path: &Path,
    leaf: &OsStr,
) -> Result<(), UnixFsError> {
    let leaf_cstr =
        to_c_string(leaf.as_bytes(), &dir_path.join(leaf)).map_err(UnixFsError::SymlinkOrUnsafe)?;
    let st = match fstatat_nofollow(dir_fd, &leaf_cstr) {
        Ok(st) => st,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(UnixFsError::Io {
                path: dir_path.join(leaf).display().to_string(),
                kind: err.kind(),
                detail: err.to_string(),
            });
        }
    };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err(UnixFsError::SymlinkOrUnsafe(format!(
            "refusing non-socket path at {}",
            dir_path.join(leaf).display()
        )));
    }
    unlinkat_entry(dir_fd, &leaf_cstr, 0).or_else(|err| {
        if err.kind() == ErrorKind::NotFound {
            Ok(())
        } else {
            Err(UnixFsError::Io {
                path: dir_path.join(leaf).display().to_string(),
                kind: err.kind(),
                detail: err.to_string(),
            })
        }
    })
}
