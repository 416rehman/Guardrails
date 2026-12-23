// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Managed-settings staging and executable-trust helpers built on [`crate::fs_open`].

use std::fs::{File, OpenOptions};
use std::path::Path;

use crate::PeerError;
#[cfg(windows)]
use crate::fs_open::FILE_FLAG_OPEN_REPARSE_POINT;
#[cfg(unix)]
use crate::fs_open::apply_platform_open_flags;
use crate::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
    open_regular_file, verify_open_dir_trust, verify_open_file_trust,
};
#[cfg(windows)]
pub use crate::win_acl_managed::WindowsManagedDirAccess;

#[cfg(windows)]
const MANAGED_STAGE_ACCESS_USER: u32 = 0x0016_019F;
#[cfg(windows)]
const MANAGED_STAGE_ACCESS_PROTECTED: u32 = 0x001E_019F;

pub fn verify_executable_path(path: &Path, protected: bool) -> Result<(), PeerError> {
    if !path.is_absolute() {
        return Err(PeerError::PathUnsafe(
            "executable path must be absolute".into(),
        ));
    }
    check_no_ancestor_symlinks(path)?;
    for ancestor in path
        .ancestors()
        .skip(1)
        .filter(|dir| dir.parent().is_some())
    {
        let directory = open_nofollow_dir(ancestor)?;
        verify_open_dir_trust(&directory, ancestor, protected)?;
    }
    let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600)?;
    verify_open_file_trust(&file, protected)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = file
            .metadata()
            .map_err(|e| PeerError::Unverifiable(e.to_string()))?
            .permissions()
            .mode();
        if mode & 0o111 == 0 {
            return Err(PeerError::PathUnsafe("file is not executable".into()));
        }
    }
    Ok(())
}

#[cfg(windows)]
pub fn verify_windows_program_data_dir(file: &File) -> Result<(), PeerError> {
    use std::os::windows::io::AsHandle as _;
    crate::win_acl_managed::verify_program_data_security(file.as_handle())
}

#[cfg(windows)]
pub fn create_windows_managed_directory(
    path: &Path,
    access: WindowsManagedDirAccess,
    protected: bool,
) -> std::io::Result<()> {
    crate::win_acl_managed::create_managed_directory(path, access, protected)
}

#[cfg(windows)]
pub fn apply_windows_managed_file_dacl(file: &File, protected: bool) -> Result<(), PeerError> {
    use std::os::windows::io::AsHandle as _;
    crate::win_acl_managed::apply_managed_file_dacl(file.as_handle(), protected)
}

#[cfg(windows)]
pub fn verify_windows_managed_file_readable(file: &File) -> Result<bool, PeerError> {
    use std::os::windows::io::AsHandle as _;
    crate::win_acl_managed::verify_managed_file_readable_by_users(file.as_handle())
}

pub fn open_nofollow_file_for_managed_stage(
    path: &Path,
    unix_mode: u32,
    protected: bool,
) -> Result<File, PeerError> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        let _ = protected;
        apply_platform_open_flags(&mut opts, false, false, unix_mode);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        let _ = unix_mode;
        opts.access_mode(if protected {
            MANAGED_STAGE_ACCESS_PROTECTED
        } else {
            MANAGED_STAGE_ACCESS_USER
        });
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (unix_mode, protected);
    }
    open_regular_file(path, &opts)
}
