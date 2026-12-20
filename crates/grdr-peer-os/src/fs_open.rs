// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Symlink-resistant, reparse-safe file and directory opening and trust verification helpers.

use std::fs::{self, File, OpenOptions};
use std::path::{Component, Path};

use crate::PeerError;
pub use crate::fs_open_trust::{
    open_private_key_file, verify_open_boot_file_trust, verify_open_dir_trust,
    verify_open_file_trust, verify_open_private_file, verify_open_private_file_for_profile,
};

#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[cfg(windows)]
const MANAGED_STAGE_ACCESS_USER: u32 = 0x0016_019F;
#[cfg(windows)]
const MANAGED_STAGE_ACCESS_PROTECTED: u32 = 0x001E_019F;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenNofollowAccess {
    ReadOnly,
    /// A read-only handle to a program about to be started. On Windows it shares read access
    /// only, so nobody can write, rename or delete the file while the handle stays open.
    ExecuteImage,
    ReadWriteCreate,
    TruncateCreate,
    AppendCreate,
}

#[derive(Clone, Copy)]
enum DirOpenAccess {
    Read,
    Inspect,
    #[cfg(windows)]
    ReadNoDeleteShare,
}

pub(crate) fn io_open_error(op: &str, path: &Path, err: std::io::Error) -> PeerError {
    let msg = format!("{op} {} failed: {err}", path.display());
    if err.kind() == std::io::ErrorKind::NotFound {
        PeerError::PathNotFound(msg)
    } else {
        PeerError::PathUnsafe(msg)
    }
}

pub fn open_nofollow_file(
    path: &Path,
    access: OpenNofollowAccess,
    unix_mode: u32,
) -> Result<File, PeerError> {
    match fs::symlink_metadata(path) {
        Ok(pre) => {
            if is_reparse_or_symlink(&pre) || !pre.is_file() {
                return Err(PeerError::PathUnsafe(format!(
                    "refusing symlink, reparse point, or non-regular file at {}",
                    path.display()
                )));
            }
        }
        Err(err)
            if matches!(
                access,
                OpenNofollowAccess::ReadOnly | OpenNofollowAccess::ExecuteImage
            ) =>
        {
            return Err(io_open_error("stat file", path, err));
        }
        Err(_) => {}
    }

    let mut opts = OpenOptions::new();
    match access {
        OpenNofollowAccess::ReadOnly | OpenNofollowAccess::ExecuteImage => {
            opts.read(true);
        }
        OpenNofollowAccess::ReadWriteCreate => {
            opts.create(true).read(true).write(true);
        }
        OpenNofollowAccess::TruncateCreate => {
            opts.create(true).truncate(true).write(true);
        }
        OpenNofollowAccess::AppendCreate => {
            opts.create(true).append(true);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const READ_CONTROL: u32 = 0x0002_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const GENERIC_READ: u32 = 0x8000_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const FILE_APPEND_DATA: u32 = 0x0004;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const FILE_SHARE_READ: u32 = 0x0001;
        match access {
            OpenNofollowAccess::ReadOnly => {}
            OpenNofollowAccess::ExecuteImage => {
                opts.share_mode(FILE_SHARE_READ);
            }
            OpenNofollowAccess::ReadWriteCreate => {
                opts.access_mode(GENERIC_READ | GENERIC_WRITE | READ_CONTROL | WRITE_DAC);
            }
            OpenNofollowAccess::TruncateCreate => {
                opts.access_mode(GENERIC_WRITE | READ_CONTROL | WRITE_DAC);
            }
            OpenNofollowAccess::AppendCreate => {
                opts.access_mode(
                    FILE_APPEND_DATA
                        | FILE_WRITE_ATTRIBUTES
                        | SYNCHRONIZE
                        | READ_CONTROL
                        | WRITE_DAC,
                );
            }
        }
    }
    apply_platform_open_flags(&mut opts, false, unix_mode);
    open_regular_file(path, &opts)
}

fn open_regular_file(path: &Path, opts: &OpenOptions) -> Result<File, PeerError> {
    let file = opts
        .open(path)
        .map_err(|e| io_open_error("open", path, e))?;
    let post = file
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(format!("metadata {} failed: {e}", path.display())))?;
    if is_reparse_or_symlink(&post) || !post.is_file() {
        return Err(PeerError::PathUnsafe(format!(
            "opened handle {} is not a regular file",
            path.display()
        )));
    }
    Ok(file)
}

pub fn open_nofollow_dir(dir: &Path) -> Result<File, PeerError> {
    open_dir_handle(dir, DirOpenAccess::Read)
}

/// Opens `dir` like [`open_nofollow_dir`] for checks of its identity, owner and mode only. On
/// Linux the handle is `O_PATH`, which needs no read access to the folder, so a process under a
/// Landlock ruleset can still check the ancestors of a file it may run.
pub fn open_nofollow_dir_for_inspection(dir: &Path) -> Result<File, PeerError> {
    open_dir_handle(dir, DirOpenAccess::Inspect)
}

/// Opens `dir` without following reparse points and without `FILE_SHARE_DELETE` so it cannot
/// be renamed or junction-swapped while pinned.
#[cfg(windows)]
pub(crate) fn open_nofollow_dir_pinned(dir: &Path) -> Result<File, PeerError> {
    open_dir_handle(dir, DirOpenAccess::ReadNoDeleteShare)
}

fn open_dir_handle(dir: &Path, access: DirOpenAccess) -> Result<File, PeerError> {
    let pre = fs::symlink_metadata(dir).map_err(|e| io_open_error("stat dir", dir, e))?;
    if is_reparse_or_symlink(&pre) || !pre.is_dir() {
        return Err(PeerError::PathUnsafe(format!(
            "directory {} is a symlink, reparse point, or non-directory",
            dir.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_platform_open_flags(&mut opts, true, 0o700);
    #[cfg(target_os = "linux")]
    if matches!(access, DirOpenAccess::Inspect) {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_DIRECTORY);
    }
    #[cfg(windows)]
    match access {
        DirOpenAccess::Inspect => {
            use std::os::windows::fs::OpenOptionsExt as _;
            // `FILE_READ_ATTRIBUTES | READ_CONTROL`: lets unprivileged callers inspect a dropbox
            // directory handle without requiring `FILE_LIST_DIRECTORY`.
            const INSPECT_ACCESS_MASK: u32 = 0x0002_0080;
            opts.access_mode(INSPECT_ACCESS_MASK);
        }
        DirOpenAccess::ReadNoDeleteShare => {
            use std::os::windows::fs::OpenOptionsExt as _;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
            opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        }
        DirOpenAccess::Read => {}
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    let _ = access;
    let file = opts
        .open(dir)
        .map_err(|e| io_open_error("open dir", dir, e))?;
    let post = file.metadata().map_err(|e| {
        PeerError::PathUnsafe(format!("metadata dir {} failed: {e}", dir.display()))
    })?;
    if is_reparse_or_symlink(&post) || !post.is_dir() {
        return Err(PeerError::PathUnsafe(format!(
            "opened dir handle {} is not a regular directory",
            dir.display()
        )));
    }
    Ok(file)
}

pub(crate) fn reject_dot_segments(path: &Path) -> Result<(), PeerError> {
    if path
        .components()
        .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
        || path
            .to_string_lossy()
            .split(['/', '\\'])
            .any(|seg| seg == "." || seg == "..")
    {
        return Err(PeerError::PathUnsafe(
            "path cannot contain `.` or `..` traversal components".to_string(),
        ));
    }
    Ok(())
}

pub fn check_no_ancestor_symlinks(path: &Path) -> Result<(), PeerError> {
    reject_dot_segments(path)?;
    for (depth, anc) in path.ancestors().enumerate() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(anc)
            && is_reparse_or_symlink(&meta)
        {
            if depth > 0 && is_macos_root_alias(anc, &meta) {
                continue;
            }
            return Err(PeerError::PathUnsafe(format!(
                "refusing symlink or reparse point in path ancestry: {}",
                anc.display()
            )));
        }
    }
    Ok(())
}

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
pub use crate::win_acl_managed::WindowsManagedDirAccess;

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
        apply_platform_open_flags(&mut opts, false, unix_mode);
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

pub fn create_private_dir_all(dir: &Path) -> Result<File, PeerError> {
    check_no_ancestor_symlinks(dir)?;
    create_dir_all_with_mode(dir)?;
    #[cfg(windows)]
    {
        let dac_handle = open_nofollow_dir_write_dac(dir)?;
        crate::win_peer::restrict_windows_dir_handle_dacl(
            std::os::windows::io::AsHandle::as_handle(&dac_handle),
        )?;
    }
    let handle = open_nofollow_dir(dir)?;
    verify_open_dir_trust(&handle, dir, false)?;
    restrict_dir_mode(&handle)?;
    Ok(handle)
}

#[cfg(windows)]
pub(crate) fn open_nofollow_dir_write_dac(dir: &Path) -> Result<File, PeerError> {
    use std::os::windows::fs::OpenOptionsExt as _;
    const WRITE_DAC_AND_QUERY: u32 = 0x0016_0081;
    let pre = fs::symlink_metadata(dir).map_err(|e| io_open_error("stat dir", dir, e))?;
    if is_reparse_or_symlink(&pre) || !pre.is_dir() {
        return Err(PeerError::PathUnsafe(format!(
            "directory {} is a symlink, reparse point, or non-directory",
            dir.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.access_mode(WRITE_DAC_AND_QUERY);
    opts.custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    let file = opts
        .open(dir)
        .map_err(|e| io_open_error("open dir", dir, e))?;
    let post = file.metadata().map_err(|e| {
        PeerError::PathUnsafe(format!("metadata dir {} failed: {e}", dir.display()))
    })?;
    if is_reparse_or_symlink(&post) || !post.is_dir() {
        return Err(PeerError::PathUnsafe(format!(
            "opened dir handle {} is not a regular directory",
            dir.display()
        )));
    }
    Ok(file)
}

#[cfg(windows)]
pub fn restrict_windows_private_dir(dir: &Path) -> Result<(), PeerError> {
    use std::os::windows::io::AsHandle as _;
    let dac_handle = open_nofollow_dir_write_dac(dir)?;
    crate::win_peer::restrict_windows_dir_handle_dacl(dac_handle.as_handle())?;
    let handle = open_nofollow_dir(dir)?;
    crate::win_peer::verify_windows_path_security(handle.as_handle(), false)
}

#[cfg(unix)]
pub fn set_private_file_mode(file: &File) -> Result<(), PeerError> {
    use std::os::unix::fs::PermissionsExt as _;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| PeerError::PathUnsafe(format!("chmod 0600 failed: {e}")))
}

#[cfg(windows)]
pub fn set_private_file_mode(file: &File) -> Result<(), PeerError> {
    use std::os::windows::io::AsHandle as _;
    crate::win_acl::restrict_windows_file_handle_dacl(file.as_handle())
}

#[cfg(not(any(unix, windows)))]
pub fn set_private_file_mode(_file: &File) -> Result<(), PeerError> {
    Ok(())
}

#[cfg(unix)]
pub fn restrict_dir_mode(dir: &File) -> Result<(), PeerError> {
    restrict_dir_mode_value(dir, 0o700)
}

#[cfg(not(unix))]
pub fn restrict_dir_mode(_dir: &File) -> Result<(), PeerError> {
    Ok(())
}

#[cfg(unix)]
pub fn restrict_dir_mode_value(dir: &File, unix_mode: u32) -> Result<(), PeerError> {
    use std::os::unix::fs::PermissionsExt as _;
    dir.set_permissions(fs::Permissions::from_mode(unix_mode))
        .map_err(|e| PeerError::PathUnsafe(format!("chmod {unix_mode:o} failed: {e}")))
}

#[cfg(not(unix))]
pub fn restrict_dir_mode_value(_dir: &File, _unix_mode: u32) -> Result<(), PeerError> {
    Ok(())
}

#[cfg(unix)]
pub fn sync_parent_dir(dir: &Path) -> Result<(), PeerError> {
    let handle = open_nofollow_dir(dir)?;
    handle
        .sync_all()
        .map_err(|e| PeerError::PathUnsafe(format!("fsync dir {} failed: {e}", dir.display())))
}

#[cfg(not(unix))]
pub fn sync_parent_dir(_dir: &Path) -> Result<(), PeerError> {
    Ok(())
}

#[cfg(unix)]
pub(crate) fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(windows)]
pub(crate) fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(unix)]
fn create_dir_all_with_mode(dir: &Path) -> Result<(), PeerError> {
    use std::os::unix::fs::DirBuilderExt as _;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| PeerError::PathUnsafe(format!("create_dir_all {} failed: {e}", dir.display())))
}

#[cfg(windows)]
fn create_dir_all_with_mode(dir: &Path) -> Result<(), PeerError> {
    use std::os::windows::io::AsHandle as _;
    let mut acc = std::path::PathBuf::new();
    for comp in dir.components() {
        acc.push(comp.as_os_str());
        if matches!(
            comp,
            Component::Prefix(_) | Component::RootDir | Component::CurDir
        ) {
            continue;
        }
        match fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                    return Err(PeerError::PathUnsafe(format!(
                        "directory {} is a symlink, reparse point, or non-directory",
                        acc.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => match fs::create_dir(&acc) {
                Ok(()) => {
                    let dac_handle = open_nofollow_dir_write_dac(&acc)?;
                    crate::win_peer::restrict_windows_dir_handle_dacl(dac_handle.as_handle())?;
                }
                Err(create_err) if create_err.kind() == std::io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&acc).map_err(|e| {
                        PeerError::PathUnsafe(format!("stat dir {} failed: {e}", acc.display()))
                    })?;
                    if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                        return Err(PeerError::PathUnsafe(format!(
                            "directory {} is a symlink, reparse point, or non-directory",
                            acc.display()
                        )));
                    }
                }
                Err(create_err) => {
                    return Err(PeerError::PathUnsafe(format!(
                        "create_dir {} failed: {create_err}",
                        acc.display()
                    )));
                }
            },
            Err(err) => {
                return Err(PeerError::PathUnsafe(format!(
                    "stat dir {} failed: {err}",
                    acc.display()
                )));
            }
        }
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn create_dir_all_with_mode(dir: &Path) -> Result<(), PeerError> {
    fs::create_dir_all(dir)
        .map_err(|e| PeerError::PathUnsafe(format!("create_dir_all {} failed: {e}", dir.display())))
}

#[cfg(unix)]
fn apply_platform_open_flags(opts: &mut OpenOptions, is_dir: bool, unix_mode: u32) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if is_dir {
        flags |= libc::O_DIRECTORY;
    }
    opts.custom_flags(flags);
    if !is_dir {
        opts.mode(unix_mode);
    }
}

#[cfg(windows)]
fn apply_platform_open_flags(opts: &mut OpenOptions, is_dir: bool, _unix_mode: u32) {
    use std::os::windows::fs::OpenOptionsExt as _;
    const FILE_FLAG_OPEN_NOFOLLOW: u32 = FILE_FLAG_OPEN_REPARSE_POINT;
    let flags = if is_dir {
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_NOFOLLOW
    } else {
        FILE_FLAG_OPEN_NOFOLLOW
    };
    opts.custom_flags(flags);
}

#[cfg(not(any(unix, windows)))]
fn apply_platform_open_flags(_opts: &mut OpenOptions, _is_dir: bool, _unix_mode: u32) {}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn is_expected_macos_root_alias_target(path: &Path, target: &Path) -> bool {
    matches!(
        (path.to_str(), target.to_str()),
        (Some("/var"), Some("private/var" | "/private/var"))
            | (Some("/tmp"), Some("private/tmp" | "/private/tmp"))
            | (Some("/etc"), Some("private/etc" | "/private/etc"))
    )
}

fn is_macos_root_alias(path: &Path, meta: &fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt as _;
        meta.uid() == 0
            && fs::read_link(path)
                .is_ok_and(|target| is_expected_macos_root_alias_target(path, &target))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, meta);
        false
    }
}

/// The first of `candidates` that opens without following links and passes the trust check for a
/// system binary, so a helper such as `osascript` is never found through the search path.
#[cfg(unix)]
pub fn resolve_pinned_posix_binary(candidates: &[&str]) -> Option<std::path::PathBuf> {
    candidates.iter().find_map(|candidate| {
        let path = Path::new(candidate);
        let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600).ok()?;
        verify_open_file_trust(&file, true).ok()?;
        Some(path.to_path_buf())
    })
}

#[cfg(all(test, unix))]
mod pinned_tests {
    use super::*;

    #[test]
    fn a_missing_binary_is_not_resolved() {
        assert!(resolve_pinned_posix_binary(&["/nonexistent/grdr-helper"]).is_none());
    }
}

#[cfg(test)]
mod dir_trust_tests {
    use super::*;

    fn private_base_dir() -> std::path::PathBuf {
        #[cfg(unix)]
        let keys = ["XDG_RUNTIME_DIR", "HOME"];
        #[cfg(windows)]
        let keys = ["LOCALAPPDATA", "USERPROFILE"];
        #[cfg(any(unix, windows))]
        for key in keys {
            if let Some(val) = std::env::var_os(key) {
                let candidate = std::path::PathBuf::from(val);
                if candidate.is_absolute()
                    && check_no_ancestor_symlinks(&candidate).is_ok()
                    && open_nofollow_dir(&candidate)
                        .and_then(|dir| verify_open_dir_trust(&dir, &candidate, false))
                        .is_ok()
                {
                    return candidate;
                }
            }
        }
        std::env::temp_dir()
    }

    #[test]
    fn create_private_dir_all_secures_nested_intermediate_dirs() {
        let root = private_base_dir().join(format!("grdr-fs-open-test-{}", std::process::id()));
        let nested = root.join("intermediate").join("leaf");
        let leaf_handle = create_private_dir_all(&nested).expect("create nested private dir");
        verify_open_dir_trust(&leaf_handle, &nested, false).expect("leaf trusted");

        let intermediate = root.join("intermediate");
        let mid_handle = open_nofollow_dir(&intermediate).expect("open intermediate");
        verify_open_dir_trust(&mid_handle, &intermediate, false).expect("intermediate trusted");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = mid_handle.metadata().expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
            std::fs::set_permissions(&intermediate, std::fs::Permissions::from_mode(0o777))
                .unwrap();
            assert!(verify_open_dir_trust(&leaf_handle, &nested, false).is_err());
            let _ = std::fs::set_permissions(&intermediate, std::fs::Permissions::from_mode(0o700));
        }

        drop(mid_handle);
        drop(leaf_handle);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_open_dir_trust_rejects_traversal_relative_and_handle_mismatch() {
        let root = private_base_dir().join(format!("grdr-fs-trust-test-{}", std::process::id()));
        let dir_a = root.join("dir_a");
        let dir_b = root.join("dir_b");
        let handle_a = create_private_dir_all(&dir_a).expect("create dir_a");
        let _handle_b = create_private_dir_all(&dir_b).expect("create dir_b");

        let dot_mid = std::path::PathBuf::from(format!("{}/./dir_a", root.display()));
        let dot_end = std::path::PathBuf::from(format!("{}/.", dir_a.display()));
        assert!(verify_open_dir_trust(&handle_a, &dot_mid, false).is_err());
        assert!(verify_open_dir_trust(&handle_a, &dot_end, false).is_err());
        assert!(verify_open_dir_trust(&handle_a, &dir_a.join("..").join("dir_a"), false).is_err());
        assert!(verify_open_dir_trust(&handle_a, std::path::Path::new("dir_a"), false).is_err());
        assert!(verify_open_dir_trust(&handle_a, &dir_b, false).is_err());

        drop(handle_a);
        drop(_handle_b);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn macos_root_alias_matcher_permits_only_system_root_aliases() {
        assert!(is_expected_macos_root_alias_target(
            Path::new("/var"),
            Path::new("private/var")
        ));
        assert!(is_expected_macos_root_alias_target(
            Path::new("/var"),
            Path::new("/private/var")
        ));
        assert!(is_expected_macos_root_alias_target(
            Path::new("/tmp"),
            Path::new("private/tmp")
        ));
        assert!(is_expected_macos_root_alias_target(
            Path::new("/etc"),
            Path::new("/private/etc")
        ));
        assert!(!is_expected_macos_root_alias_target(
            Path::new("/opt"),
            Path::new("private/opt")
        ));
        assert!(!is_expected_macos_root_alias_target(
            Path::new("/var"),
            Path::new("../private/var")
        ));
        assert!(!is_expected_macos_root_alias_target(
            Path::new("/var/folders"),
            Path::new("private/var")
        ));

        #[cfg(target_os = "macos")]
        {
            assert!(check_no_ancestor_symlinks(Path::new("/var")).is_err());
            let probe = std::env::temp_dir().join(format!(
                "grdr-macos-root-alias-check-{}",
                std::process::id()
            ));
            check_no_ancestor_symlinks(&probe).expect("macos temp_dir /var ancestor allowed");
        }
    }
}
