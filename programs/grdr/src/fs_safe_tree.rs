// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Symlink-safe directory tree and regular file removal helpers for `grdr`.

#[cfg(not(unix))]
use std::fs::{self, OpenOptions};
#[cfg(not(unix))]
use std::io::Write;
use std::path::Path;

#[cfg(unix)]
use grdr_peer_os::unix_dir_tree::{
    DirTreeError, WipePolicy, remove_dir_tree_nofollow as unix_remove_dir_tree_nofollow,
    secure_delete_file_nofollow as unix_secure_delete_file_nofollow,
};
#[cfg(unix)]
use grdr_peer_os::unix_local_fs::remove_regular_file_nofollow_checked as unix_remove_regular_file_nofollow;

use super::FsSafeError;
#[cfg(not(unix))]
use super::io_err;
#[cfg(unix)]
use super::map_unix_fs_err;
#[cfg(not(unix))]
use super::os::{
    apply_nofollow_flags, clear_readonly_for_wipe, is_nofollow_open_error, is_symlink_or_reparse,
    verify_same_file_identity,
};
#[cfg(not(unix))]
use super::reject_symlinks_on_existing_prefixes;

const SECURE_WIPE_CAP_BYTES: u64 = 1024 * 1024;

pub fn remove_dir_tree_nofollow(root: &Path) -> Result<(), FsSafeError> {
    remove_dir_tree_with_wipe(root, false).map(|_| ())
}

pub fn remove_dir_tree_nofollow_status(root: &Path) -> Result<bool, FsSafeError> {
    remove_dir_tree_with_wipe(root, false)
}

pub fn secure_remove_dir_tree_nofollow(root: &Path) -> Result<(), FsSafeError> {
    remove_dir_tree_with_wipe(root, true).map(|_| ())
}

pub fn remove_regular_file_nofollow_status(path: &Path) -> Result<bool, FsSafeError> {
    #[cfg(unix)]
    {
        unix_remove_regular_file_nofollow(path).map_err(map_unix_fs_err)
    }
    #[cfg(not(unix))]
    {
        reject_symlinks_on_existing_prefixes(path)?;
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(io_err(path, &err.to_string())),
        };
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
        }
        match fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(io_err(path, &err.to_string())),
        }
    }
}

pub fn secure_delete_file(path: &Path) -> Result<(), FsSafeError> {
    #[cfg(unix)]
    {
        unix_secure_delete_file_nofollow(path, SECURE_WIPE_CAP_BYTES).map_err(map_dir_tree_err)
    }
    #[cfg(not(unix))]
    {
        reject_symlinks_on_existing_prefixes(path)?;
        let meta = fs::symlink_metadata(path).map_err(|e| io_err(path, &e.to_string()))?;
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
        }
        let len = usize::try_from(meta.len().min(SECURE_WIPE_CAP_BYTES)).unwrap_or(1024);
        if len > 0 {
            let pre_write_meta = clear_readonly_for_wipe(path, &meta)?;
            let mut del_opts = OpenOptions::new();
            del_opts.write(true);
            apply_nofollow_flags(&mut del_opts);
            let mut file = match del_opts.open(path) {
                Ok(f) => f,
                Err(err) => {
                    if is_nofollow_open_error(&err)
                        || fs::symlink_metadata(path)
                            .is_ok_and(|m| is_symlink_or_reparse(&m) || !m.is_file())
                    {
                        return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
                    }
                    return Err(io_err(path, &err.to_string()));
                }
            };
            let handle_meta = file.metadata().map_err(|e| io_err(path, &e.to_string()))?;
            if is_symlink_or_reparse(&handle_meta) || !handle_meta.is_file() {
                return Err(FsSafeError::SymlinkForbidden(path.display().to_string()));
            }
            verify_same_file_identity(path, &pre_write_meta, &handle_meta)?;
            let zeros = zeroize::Zeroizing::new(vec![0_u8; len]);
            file.write_all(&zeros)
                .map_err(|e| io_err(path, &e.to_string()))?;
            file.sync_all().map_err(|e| io_err(path, &e.to_string()))?;
        }
        fs::remove_file(path).map_err(|e| io_err(path, &e.to_string()))
    }
}

fn remove_dir_tree_with_wipe(root: &Path, wipe_files: bool) -> Result<bool, FsSafeError> {
    #[cfg(unix)]
    {
        let wipe = if wipe_files {
            WipePolicy::ZeroThenUnlink {
                max_bytes: SECURE_WIPE_CAP_BYTES,
            }
        } else {
            WipePolicy::UnlinkOnly
        };
        unix_remove_dir_tree_nofollow(root, wipe).map_err(map_dir_tree_err)
    }
    #[cfg(not(unix))]
    {
        reject_symlinks_on_existing_prefixes(root)?;
        let meta = match fs::symlink_metadata(root) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(io_err(root, &err.to_string())),
        };
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            return Err(FsSafeError::SymlinkForbidden(root.display().to_string()));
        }
        remove_dir_children_nofollow(root, wipe_files)?;
        fs::remove_dir(root).map_err(|e| io_err(root, &e.to_string()))?;
        Ok(true)
    }
}

#[cfg(unix)]
fn map_dir_tree_err(err: DirTreeError) -> FsSafeError {
    match err {
        DirTreeError::SymlinkForbidden(path) => FsSafeError::SymlinkForbidden(path),
        DirTreeError::Io { path, detail } => FsSafeError::Io { path, detail },
    }
}

#[cfg(not(unix))]
fn remove_dir_children_nofollow(dir: &Path, wipe_files: bool) -> Result<(), FsSafeError> {
    for entry in fs::read_dir(dir).map_err(|e| io_err(dir, &e.to_string()))? {
        let entry = entry.map_err(|e| io_err(dir, &e.to_string()))?;
        let child = entry.path();
        let meta = fs::symlink_metadata(&child).map_err(|e| io_err(&child, &e.to_string()))?;
        if is_symlink_or_reparse(&meta) {
            return Err(FsSafeError::SymlinkForbidden(child.display().to_string()));
        }
        if meta.is_dir() {
            remove_dir_children_nofollow(&child, wipe_files)?;
            fs::remove_dir(&child).map_err(|e| io_err(&child, &e.to_string()))?;
        } else if wipe_files {
            secure_delete_file(&child)?;
        } else {
            fs::remove_file(&child).map_err(|e| io_err(&child, &e.to_string()))?;
        }
    }
    Ok(())
}
