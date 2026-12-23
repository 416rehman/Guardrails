// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Descriptor-pinned Unix file operations and ownership hand-back for `OsLocalFs` and `grdr`.

use std::ffi::{CStr, OsStr};
use std::fs::{File, Permissions};
use std::io::{self, ErrorKind, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use grdr_ports::RegularEntryKind;

use crate::unix_at_sys::{
    DirOpenMode, classify_stat_kind, fchown_fd, fchownat_nofollow, fstat_fd, fstatat_nofollow,
    is_nofollow_errno, is_regular_non_symlink, openat_file, openat_file_create, read_dir_names_at,
    renameat_entry, unlinkat_entry,
};
use crate::unix_dir_walk::{
    AncestorPolicy, WalkFailure, ensure_dir_pinned, path_segments, reject_path_traversal,
    resolve_file_parent_pinned, split_parent_leaf, to_c_string, walk_dir_pinned,
    walk_error_message,
};

pub use crate::unix_dir_walk::DirPrivacy;

const PERM_BITS_MASK: u32 = 0o777;
const PRIVATE_FILE_MODE: u32 = 0o600;
const DEFAULT_FILE_MODE: u32 = 0o644;
const EXECUTABLE_FILE_MODE: u32 = 0o755;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilePrivacy {
    Shared,
    Private,
    Executable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteParentPolicy {
    VerifiedOnly,
    Harden,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnixFsError {
    SymlinkOrUnsafe(String),
    Io {
        path: String,
        kind: ErrorKind,
        detail: String,
    },
}

impl std::fmt::Display for UnixFsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SymlinkOrUnsafe(detail) => f.write_str(detail),
            Self::Io { path, detail, .. } => write!(f, "I/O error on {path}: {detail}"),
        }
    }
}

struct StagedTempGuard<'a> {
    parent: BorrowedFd<'a>,
    name: &'a CStr,
    armed: bool,
}

impl Drop for StagedTempGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = unlinkat_entry(self.parent, self.name, 0);
        }
    }
}

impl<'a> StagedTempGuard<'a> {
    fn new(parent: BorrowedFd<'a>, name: &'a CStr) -> Self {
        Self {
            parent,
            name,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

pub fn check_no_ancestor_symlinks(path: &Path) -> Result<(), String> {
    reject_path_traversal(path)?;
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    match walk_dir_pinned(parent, DirOpenMode::Traverse, AncestorPolicy::ParentOfChild) {
        Ok(_) | Err(WalkFailure::Missing) => Ok(()),
        Err(err) => Err(walk_error_message(err)),
    }
}

pub fn inspect_nofollow_checked(path: &Path) -> Result<RegularEntryKind, UnixFsError> {
    reject_path_traversal(path).map_err(UnixFsError::SymlinkOrUnsafe)?;
    if path_segments(path)
        .map_err(UnixFsError::SymlinkOrUnsafe)?
        .is_empty()
    {
        match walk_dir_pinned(path, DirOpenMode::Traverse, AncestorPolicy::StrictTarget) {
            Ok(_) => return Ok(RegularEntryKind::Dir),
            Err(WalkFailure::Missing) => return Ok(RegularEntryKind::Missing),
            Err(err) => return Err(map_walk_err(path, err)),
        }
    }
    let (parent, leaf_cstr, _) = split_parent_leaf(path).map_err(UnixFsError::SymlinkOrUnsafe)?;
    let parent_fd =
        match walk_dir_pinned(parent, DirOpenMode::Traverse, AncestorPolicy::ParentOfChild) {
            Ok(fd) => fd,
            Err(WalkFailure::Missing) => return Ok(RegularEntryKind::Missing),
            Err(err) => return Err(map_walk_err(parent, err)),
        };
    match fstatat_nofollow(parent_fd.as_fd(), &leaf_cstr) {
        Ok(st) => Ok(classify_stat_kind(&st)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(RegularEntryKind::Missing),
        Err(err) => Err(io_fs_err(path, err)),
    }
}

pub fn inspect_nofollow(path: &Path) -> Result<RegularEntryKind, String> {
    inspect_nofollow_checked(path).map_err(|e| e.to_string())
}

pub fn open_nofollow_read_checked(path: &Path) -> Result<File, UnixFsError> {
    reject_path_traversal(path).map_err(UnixFsError::SymlinkOrUnsafe)?;
    if path_segments(path)
        .map_err(UnixFsError::SymlinkOrUnsafe)?
        .is_empty()
    {
        return Err(UnixFsError::SymlinkOrUnsafe(format!(
            "refusing directory target at {}",
            path.display()
        )));
    }
    let (parent, leaf_cstr, _) = split_parent_leaf(path).map_err(UnixFsError::SymlinkOrUnsafe)?;
    let parent_fd = walk_dir_pinned(parent, DirOpenMode::Traverse, AncestorPolicy::ParentOfChild)
        .map_err(|err| map_walk_err(path, err))?;
    let lstat = match fstatat_nofollow(parent_fd.as_fd(), &leaf_cstr) {
        Ok(st) => st,
        Err(err) => return Err(io_fs_err(path, err)),
    };
    if !is_regular_non_symlink(&lstat) {
        return Err(UnixFsError::SymlinkOrUnsafe(format!(
            "refusing symlink or non-regular file at {}",
            path.display()
        )));
    }
    let file = openat_file(
        parent_fd.as_fd(),
        &leaf_cstr,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
    )
    .map_err(|err| {
        if is_nofollow_errno(&err) {
            UnixFsError::SymlinkOrUnsafe(format!("refusing symlink at {}", path.display()))
        } else {
            io_fs_err(path, err)
        }
    })?;
    let fd_meta = fstat_fd(file.as_fd()).map_err(|e| io_fs_err(path, e))?;
    if !is_regular_non_symlink(&fd_meta) {
        return Err(UnixFsError::SymlinkOrUnsafe(format!(
            "opened descriptor mismatch at {}",
            path.display()
        )));
    }
    if lstat.st_dev != fd_meta.st_dev || lstat.st_ino != fd_meta.st_ino {
        return Err(UnixFsError::SymlinkOrUnsafe(format!(
            "file swapped during open at {}",
            path.display()
        )));
    }
    Ok(file)
}

pub fn open_nofollow_read(path: &Path) -> io::Result<File> {
    open_nofollow_read_checked(path).map_err(|err| match err {
        UnixFsError::SymlinkOrUnsafe(reason) => io::Error::new(ErrorKind::PermissionDenied, reason),
        UnixFsError::Io { kind, detail, .. } => io::Error::new(kind, detail),
    })
}

pub fn read_dir_entries(dir: &Path) -> Result<Vec<PathBuf>, String> {
    reject_path_traversal(dir)?;
    let dir_fd =
        walk_dir_pinned(dir, DirOpenMode::Read, AncestorPolicy::StrictTarget).map_err(|err| {
            match err {
                WalkFailure::Missing | WalkFailure::Symlink(_) | WalkFailure::NotDir(_) => {
                    format!("refusing symlink or non-directory at {}", dir.display())
                }
                WalkFailure::UnsafePath(msg) => msg,
                WalkFailure::Io(at, e) => format!("{}: {e}", at.display()),
            }
        })?;
    let names = read_dir_names_at(dir_fd.as_fd()).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut out: Vec<PathBuf> = names
        .into_iter()
        .map(|name| dir.join(OsStr::from_bytes(name.as_bytes())))
        .collect();
    out.sort();
    Ok(out)
}

pub fn ensure_dir_nofollow_checked(dir: &Path, privacy: DirPrivacy) -> Result<(), UnixFsError> {
    ensure_dir_pinned(
        dir,
        privacy,
        DirOpenMode::Traverse,
        AncestorPolicy::StrictTarget,
    )
    .map(|_| ())
    .map_err(|err| map_walk_err(dir, err))
}

pub fn ensure_dir_nofollow(dir: &Path, privacy: DirPrivacy) -> Result<(), String> {
    ensure_dir_nofollow_checked(dir, privacy).map_err(|e| e.to_string())
}

pub fn atomic_write_nofollow_checked(
    path: &Path,
    bytes: &[u8],
    privacy: FilePrivacy,
    parent_policy: WriteParentPolicy,
) -> Result<(), UnixFsError> {
    reject_path_traversal(path).map_err(UnixFsError::SymlinkOrUnsafe)?;
    if path_segments(path)
        .map_err(UnixFsError::SymlinkOrUnsafe)?
        .is_empty()
    {
        return Err(UnixFsError::SymlinkOrUnsafe(format!(
            "refusing directory target at {}",
            path.display()
        )));
    }
    let (parent, leaf_cstr, leaf_name) =
        split_parent_leaf(path).map_err(UnixFsError::SymlinkOrUnsafe)?;
    let parent_privacy = match (parent_policy, privacy) {
        (WriteParentPolicy::Harden, FilePrivacy::Private) => DirPrivacy::Private,
        _ => DirPrivacy::Shared,
    };
    let parent_fd = ensure_dir_pinned(
        parent,
        parent_privacy,
        DirOpenMode::Read,
        AncestorPolicy::ParentOfChild,
    )
    .map_err(|err| map_walk_err(parent, err))?;

    ensure_leaf_target_safe(parent_fd.as_fd(), &leaf_cstr, path)?;

    let tmp_name = format!(
        ".{leaf_name}.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::now_v7().simple()
    );
    let tmp_cstr = to_c_string(tmp_name.as_bytes(), path).map_err(UnixFsError::SymlinkOrUnsafe)?;
    let mode = match privacy {
        FilePrivacy::Private => PRIVATE_FILE_MODE,
        FilePrivacy::Shared => DEFAULT_FILE_MODE,
        FilePrivacy::Executable => EXECUTABLE_FILE_MODE,
    };
    {
        let mut tmp_file = openat_file_create(
            parent_fd.as_fd(),
            &tmp_cstr,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
        .map_err(|e| io_fs_err(path, e))?;
        let mut guard = StagedTempGuard::new(parent_fd.as_fd(), &tmp_cstr);

        tmp_file.write_all(bytes).map_err(|e| io_fs_err(path, e))?;
        if matches!(privacy, FilePrivacy::Private | FilePrivacy::Executable) {
            let meta = fstat_fd(tmp_file.as_fd()).map_err(|e| io_fs_err(path, e))?;
            #[allow(
                clippy::useless_conversion,
                reason = "st_mode is u16 on Darwin/BSD and u32 on Linux"
            )]
            let current_mode = u32::from(meta.st_mode) & PERM_BITS_MASK;
            if current_mode != mode {
                tmp_file
                    .set_permissions(Permissions::from_mode(mode))
                    .map_err(|e| io_fs_err(path, e))?;
            }
        }
        tmp_file.sync_all().map_err(|e| io_fs_err(path, e))?;
        drop(tmp_file);

        ensure_leaf_target_safe(parent_fd.as_fd(), &leaf_cstr, path)?;
        renameat_entry(parent_fd.as_fd(), &tmp_cstr, parent_fd.as_fd(), &leaf_cstr)
            .map_err(|e| io_fs_err(path, e))?;
        guard.disarm();
    }
    File::from(parent_fd)
        .sync_all()
        .map_err(|e| io_fs_err(parent, e))
}

pub fn atomic_write_nofollow(
    path: &Path,
    bytes: &[u8],
    privacy: FilePrivacy,
    parent_policy: WriteParentPolicy,
) -> Result<(), String> {
    atomic_write_nofollow_checked(path, bytes, privacy, parent_policy).map_err(|e| e.to_string())
}

pub fn remove_regular_file_nofollow_checked(path: &Path) -> Result<bool, UnixFsError> {
    reject_path_traversal(path).map_err(UnixFsError::SymlinkOrUnsafe)?;
    if path_segments(path)
        .map_err(UnixFsError::SymlinkOrUnsafe)?
        .is_empty()
    {
        return Err(UnixFsError::SymlinkOrUnsafe(format!(
            "refusing directory target at {}",
            path.display()
        )));
    }
    let (parent, leaf_cstr, _) = split_parent_leaf(path).map_err(UnixFsError::SymlinkOrUnsafe)?;
    let parent_fd =
        match walk_dir_pinned(parent, DirOpenMode::Traverse, AncestorPolicy::ParentOfChild) {
            Ok(fd) => fd,
            Err(WalkFailure::Missing) => return Ok(false),
            Err(err) => return Err(map_walk_err(parent, err)),
        };
    match fstatat_nofollow(parent_fd.as_fd(), &leaf_cstr) {
        Ok(st) if !is_regular_non_symlink(&st) => {
            return Err(UnixFsError::SymlinkOrUnsafe(format!(
                "refusing to delete symlink or non-regular file at {}",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(io_fs_err(path, err)),
    }
    match unlinkat_entry(parent_fd.as_fd(), &leaf_cstr, 0) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(io_fs_err(path, err)),
    }
}

pub fn remove_regular_file_nofollow(path: &Path) -> Result<bool, String> {
    remove_regular_file_nofollow_checked(path).map_err(|e| e.to_string())
}

pub fn hand_back_to_owner(home: &Path, file: &Path) -> Result<(), String> {
    reject_path_traversal(home)?;
    reject_path_traversal(file)?;
    let home_fd = walk_dir_pinned(home, DirOpenMode::Traverse, AncestorPolicy::StrictTarget)
        .map_err(walk_error_message)?;
    let home_stat =
        fstat_fd(home_fd.as_fd()).map_err(|e| format!("failed stating {}: {e}", home.display()))?;
    let (uid, gid) = (home_stat.st_uid, home_stat.st_gid);

    let (parent_fd, leaf_cstr) = resolve_file_parent_pinned(&home_fd, home, file)?;
    let Some(parent_fd) = parent_fd else {
        return Ok(());
    };
    let lstat = match fstatat_nofollow(parent_fd.as_fd(), &leaf_cstr) {
        Ok(st) => st,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("failed inspecting {}: {err}", file.display())),
    };
    if !is_regular_non_symlink(&lstat) {
        return Err(format!(
            "refusing symlink or non-regular file at {}",
            file.display()
        ));
    }

    match openat_file(
        parent_fd.as_fd(),
        &leaf_cstr,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
    ) {
        Ok(file_handle) => {
            let fd_stat = fstat_fd(file_handle.as_fd())
                .map_err(|e| format!("failed stating {}: {e}", file.display()))?;
            if !is_regular_non_symlink(&fd_stat)
                || fd_stat.st_dev != lstat.st_dev
                || fd_stat.st_ino != lstat.st_ino
            {
                return Err(format!(
                    "file changed during ownership update at {}",
                    file.display()
                ));
            }
            if fd_stat.st_uid != uid || fd_stat.st_gid != gid {
                fchown_fd(file_handle.as_fd(), uid, gid)
                    .map_err(|e| format!("fchown failed on {}: {e}", file.display()))?;
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) if is_nofollow_errno(&err) => {
            Err(format!("refusing symlink at {}", file.display()))
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            let current = match fstatat_nofollow(parent_fd.as_fd(), &leaf_cstr) {
                Ok(st) => st,
                Err(stat_err) if stat_err.kind() == ErrorKind::NotFound => return Ok(()),
                Err(stat_err) => {
                    return Err(format!("failed inspecting {}: {stat_err}", file.display()));
                }
            };
            if !is_regular_non_symlink(&current)
                || current.st_dev != lstat.st_dev
                || current.st_ino != lstat.st_ino
            {
                return Err(format!(
                    "file changed during ownership update at {}",
                    file.display()
                ));
            }
            if current.st_uid != uid || current.st_gid != gid {
                fchownat_nofollow(parent_fd.as_fd(), &leaf_cstr, uid, gid)
                    .map_err(|e| format!("fchownat failed on {}: {e}", file.display()))?;
            }
            Ok(())
        }
        Err(err) => Err(format!(
            "failed opening {} for fchown: {err}",
            file.display()
        )),
    }
}

pub(crate) fn ensure_leaf_target_safe(
    parent_fd: BorrowedFd<'_>,
    leaf_cstr: &CStr,
    path: &Path,
) -> Result<(), UnixFsError> {
    match fstatat_nofollow(parent_fd, leaf_cstr) {
        Ok(st) if !is_regular_non_symlink(&st) => Err(UnixFsError::SymlinkOrUnsafe(format!(
            "refusing symlink or non-regular target at {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_fs_err(path, err)),
    }
}

pub(crate) fn map_walk_err(path: &Path, err: WalkFailure) -> UnixFsError {
    match err {
        WalkFailure::Symlink(at) => {
            UnixFsError::SymlinkOrUnsafe(format!("refusing symlink ancestor at {}", at.display()))
        }
        WalkFailure::NotDir(at) => {
            UnixFsError::SymlinkOrUnsafe(format!("non-directory ancestor at {}", at.display()))
        }
        WalkFailure::UnsafePath(msg) => UnixFsError::SymlinkOrUnsafe(msg),
        WalkFailure::Missing => UnixFsError::Io {
            path: path.display().to_string(),
            kind: ErrorKind::NotFound,
            detail: "path component not found".to_string(),
        },
        WalkFailure::Io(at, io_err) => io_fs_err(&at, io_err),
    }
}

pub(crate) fn io_fs_err(path: &Path, err: io::Error) -> UnixFsError {
    UnixFsError::Io {
        path: path.display().to_string(),
        kind: err.kind(),
        detail: err.to_string(),
    }
}
