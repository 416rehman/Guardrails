// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Exclusive no-follow file creation and parent-directory sync helpers for `fs_open`.

use std::fs::{File, OpenOptions};
use std::path::Path;

use crate::PeerError;
use crate::fs_open::{
    apply_platform_open_flags, io_open_error, is_reparse_or_symlink, set_private_file_mode,
};

/// Creates a new regular file without following symlinks or reparse points, optionally restricting
/// its mode (`0600`) or Windows DACL to the owner.
pub fn create_new_nofollow_file(path: &Path, private: bool) -> Result<File, PeerError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const READ_CONTROL: u32 = 0x0002_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        if private {
            opts.access_mode(GENERIC_WRITE | READ_CONTROL | WRITE_DAC);
        }
    }
    let unix_mode = if private { 0o600 } else { 0o644 };
    apply_platform_open_flags(&mut opts, false, false, unix_mode);
    let file = opts
        .open(path)
        .map_err(|e| io_open_error("create", path, e))?;
    let post = file
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(format!("metadata {} failed: {e}", path.display())))?;
    if is_reparse_or_symlink(&post) || !post.is_file() {
        return Err(PeerError::PathUnsafe(format!(
            "created handle {} is not a regular file",
            path.display()
        )));
    }
    if private {
        set_private_file_mode(&file)?;
    }
    Ok(file)
}

#[cfg(unix)]
pub fn sync_parent_dir(dir: &Path) -> Result<(), PeerError> {
    let handle = crate::fs_open::open_nofollow_dir(dir)?;
    handle
        .sync_all()
        .map_err(|e| PeerError::PathUnsafe(format!("fsync dir {} failed: {e}", dir.display())))
}

#[cfg(not(unix))]
pub fn sync_parent_dir(_dir: &Path) -> Result<(), PeerError> {
    Ok(())
}
