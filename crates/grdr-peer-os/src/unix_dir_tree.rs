// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Descriptor-pinned Unix directory tree removal and file wipe via `openat` and `unlinkat`.

use std::ffi::{CStr, OsStr};
use std::fs::{File, Permissions};
use std::io::{ErrorKind, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::unix_at_sys::{
    DirOpenMode, fstat_fd, fstatat_nofollow, is_dir_non_symlink, is_nofollow_errno,
    is_regular_non_symlink, is_symlink, openat_dir, openat_file, read_dir_names_at, unlinkat_entry,
};
use crate::unix_dir_walk::{
    AncestorPolicy, WalkFailure, is_symlink_or_not_dir_open_err, reject_path_traversal,
    split_parent_leaf, walk_dir_pinned,
};

const PERM_BITS_MASK: u32 = 0o777;
const OWNER_WRITE_BIT: u32 = 0o200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirTreeError {
    SymlinkForbidden(String),
    Io { path: String, detail: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WipePolicy {
    UnlinkOnly,
    ZeroThenUnlink { max_bytes: u64 },
}

pub fn secure_delete_file_nofollow(path: &Path, max_wipe_bytes: u64) -> Result<(), DirTreeError> {
    if reject_path_traversal(path).is_err() {
        return Err(DirTreeError::SymlinkForbidden(path.display().to_string()));
    }
    let (parent, leaf_cstr, _) = split_parent_leaf(path)
        .map_err(|_| DirTreeError::SymlinkForbidden(path.display().to_string()))?;
    let parent_fd = walk_dir_pinned(parent, DirOpenMode::Traverse, AncestorPolicy::ParentOfChild)
        .map_err(walk_error_to_tree)?;
    let st = fstatat_nofollow(parent_fd.as_fd(), &leaf_cstr)
        .map_err(|e| io_tree_err(path, &e.to_string()))?;
    if !is_regular_non_symlink(&st) {
        return Err(DirTreeError::SymlinkForbidden(path.display().to_string()));
    }
    secure_delete_file_at(parent_fd.as_fd(), &leaf_cstr, path, &st, max_wipe_bytes)
}

pub fn remove_dir_tree_nofollow(root: &Path, wipe: WipePolicy) -> Result<bool, DirTreeError> {
    if reject_path_traversal(root).is_err() {
        return Err(DirTreeError::SymlinkForbidden(root.display().to_string()));
    }
    let (parent, root_cstr, _) = split_parent_leaf(root)
        .map_err(|_| DirTreeError::SymlinkForbidden(root.display().to_string()))?;
    let parent_fd =
        match walk_dir_pinned(parent, DirOpenMode::Traverse, AncestorPolicy::ParentOfChild) {
            Ok(fd) => fd,
            Err(WalkFailure::Missing) => return Ok(false),
            Err(err) => return Err(walk_error_to_tree(err)),
        };
    let lstat = match fstatat_nofollow(parent_fd.as_fd(), &root_cstr) {
        Ok(st) => st,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(io_tree_err(root, &err.to_string())),
    };
    if !is_dir_non_symlink(&lstat) {
        return Err(DirTreeError::SymlinkForbidden(root.display().to_string()));
    }
    let root_fd = match openat_dir(parent_fd.as_fd(), &root_cstr, DirOpenMode::Read) {
        Ok(fd) => fd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) if is_symlink_or_not_dir_open_err(parent_fd.as_fd(), &root_cstr, &err) => {
            return Err(DirTreeError::SymlinkForbidden(root.display().to_string()));
        }
        Err(err) => return Err(io_tree_err(root, &err.to_string())),
    };
    let fd_stat = fstat_fd(root_fd.as_fd()).map_err(|e| io_tree_err(root, &e.to_string()))?;
    if !is_dir_non_symlink(&fd_stat)
        || fd_stat.st_dev != lstat.st_dev
        || fd_stat.st_ino != lstat.st_ino
    {
        return Err(DirTreeError::SymlinkForbidden(root.display().to_string()));
    }
    remove_dir_children_at(root_fd.as_fd(), root, wipe)?;
    drop(root_fd);
    match unlinkat_entry(parent_fd.as_fd(), &root_cstr, libc::AT_REMOVEDIR) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(io_tree_err(root, &err.to_string())),
    }
}

fn remove_dir_children_at(
    dir_fd: BorrowedFd<'_>,
    dir_path: &Path,
    wipe: WipePolicy,
) -> Result<(), DirTreeError> {
    let entries = read_dir_names_at(dir_fd).map_err(|e| io_tree_err(dir_path, &e.to_string()))?;
    for name_cstr in entries {
        let child_path = dir_path.join(OsStr::from_bytes(name_cstr.as_bytes()));
        let st = match fstatat_nofollow(dir_fd, &name_cstr) {
            Ok(st) => st,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(io_tree_err(&child_path, &err.to_string())),
        };
        if is_symlink(&st) {
            return Err(DirTreeError::SymlinkForbidden(
                child_path.display().to_string(),
            ));
        }
        if is_dir_non_symlink(&st) {
            remove_child_dir_at(dir_fd, &name_cstr, &child_path, &st, wipe)?;
        } else if let WipePolicy::ZeroThenUnlink { max_bytes } = wipe {
            secure_delete_file_at(dir_fd, &name_cstr, &child_path, &st, max_bytes)?;
        } else if let Err(err) = unlinkat_entry(dir_fd, &name_cstr, 0)
            && err.kind() != ErrorKind::NotFound
        {
            return Err(io_tree_err(&child_path, &err.to_string()));
        }
    }
    Ok(())
}

fn remove_child_dir_at(
    dir_fd: BorrowedFd<'_>,
    name_cstr: &CStr,
    child_path: &Path,
    st: &libc::stat,
    wipe: WipePolicy,
) -> Result<(), DirTreeError> {
    let child_fd = match openat_dir(dir_fd, name_cstr, DirOpenMode::Read) {
        Ok(fd) => fd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) if is_symlink_or_not_dir_open_err(dir_fd, name_cstr, &err) => {
            return Err(DirTreeError::SymlinkForbidden(
                child_path.display().to_string(),
            ));
        }
        Err(err) => return Err(io_tree_err(child_path, &err.to_string())),
    };
    let child_stat =
        fstat_fd(child_fd.as_fd()).map_err(|e| io_tree_err(child_path, &e.to_string()))?;
    if !is_dir_non_symlink(&child_stat)
        || child_stat.st_dev != st.st_dev
        || child_stat.st_ino != st.st_ino
    {
        return Err(DirTreeError::SymlinkForbidden(
            child_path.display().to_string(),
        ));
    }
    remove_dir_children_at(child_fd.as_fd(), child_path, wipe)?;
    drop(child_fd);
    match unlinkat_entry(dir_fd, name_cstr, libc::AT_REMOVEDIR) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_tree_err(child_path, &err.to_string())),
    }
}

fn secure_delete_file_at(
    dir_fd: BorrowedFd<'_>,
    name: &CStr,
    display_path: &Path,
    pre_stat: &libc::stat,
    max_wipe_bytes: u64,
) -> Result<(), DirTreeError> {
    if !is_regular_non_symlink(pre_stat) {
        return Err(DirTreeError::SymlinkForbidden(
            display_path.display().to_string(),
        ));
    }
    let file_len = u64::try_from(pre_stat.st_size)
        .map_err(|_| io_tree_err(display_path, "negative file size in fstatat"))?;
    let wipe_len = usize::try_from(file_len.min(max_wipe_bytes))
        .map_err(|_| io_tree_err(display_path, "wipe length exceeds address space"))?;
    if wipe_len > 0 {
        let mut expected_dev = pre_stat.st_dev;
        let mut expected_ino = pre_stat.st_ino;
        #[allow(
            clippy::useless_conversion,
            reason = "st_mode is u16 on Darwin/BSD and u32 on Linux"
        )]
        let mode = u32::from(pre_stat.st_mode);
        if (mode & OWNER_WRITE_BIT) == 0 {
            let ro_file = open_verified_file_at(
                dir_fd,
                name,
                display_path,
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                expected_dev,
                expected_ino,
            )?;
            let writable_mode = (mode & PERM_BITS_MASK) | OWNER_WRITE_BIT;
            ro_file
                .set_permissions(Permissions::from_mode(writable_mode))
                .map_err(|e| io_tree_err(display_path, &e.to_string()))?;
            let updated =
                fstat_fd(ro_file.as_fd()).map_err(|e| io_tree_err(display_path, &e.to_string()))?;
            expected_dev = updated.st_dev;
            expected_ino = updated.st_ino;
        }
        let mut rw_file = open_verified_file_at(
            dir_fd,
            name,
            display_path,
            libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            expected_dev,
            expected_ino,
        )?;
        let mut zeros = vec![0_u8; wipe_len];
        let write_res = rw_file.write_all(&zeros).and_then(|()| rw_file.sync_all());
        wipe_bytes(&mut zeros);
        write_res.map_err(|e| io_tree_err(display_path, &e.to_string()))?;
    }
    unlinkat_entry(dir_fd, name, 0).map_err(|e| io_tree_err(display_path, &e.to_string()))
}

fn open_verified_file_at(
    dir_fd: BorrowedFd<'_>,
    name: &CStr,
    display_path: &Path,
    flags: libc::c_int,
    expected_dev: libc::dev_t,
    expected_ino: libc::ino_t,
) -> Result<File, DirTreeError> {
    let file = match openat_file(dir_fd, name, flags) {
        Ok(f) => f,
        Err(err) if is_nofollow_errno(&err) => {
            return Err(DirTreeError::SymlinkForbidden(
                display_path.display().to_string(),
            ));
        }
        Err(err) => {
            if fstatat_nofollow(dir_fd, name).is_ok_and(|st| !is_regular_non_symlink(&st)) {
                return Err(DirTreeError::SymlinkForbidden(
                    display_path.display().to_string(),
                ));
            }
            return Err(io_tree_err(display_path, &err.to_string()));
        }
    };
    let handle_stat =
        fstat_fd(file.as_fd()).map_err(|e| io_tree_err(display_path, &e.to_string()))?;
    if !is_regular_non_symlink(&handle_stat)
        || handle_stat.st_dev != expected_dev
        || handle_stat.st_ino != expected_ino
    {
        return Err(DirTreeError::SymlinkForbidden(
            display_path.display().to_string(),
        ));
    }
    Ok(file)
}

fn walk_error_to_tree(err: WalkFailure) -> DirTreeError {
    match err {
        WalkFailure::Missing => DirTreeError::Io {
            path: String::new(),
            detail: "not found".to_string(),
        },
        WalkFailure::Symlink(at) | WalkFailure::NotDir(at) => {
            DirTreeError::SymlinkForbidden(at.display().to_string())
        }
        WalkFailure::UnsafePath(msg) => DirTreeError::SymlinkForbidden(msg),
        WalkFailure::Io(at, e) => io_tree_err(&at, &e.to_string()),
    }
}

fn io_tree_err(path: &Path, detail: &str) -> DirTreeError {
    DirTreeError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}

fn wipe_bytes(buf: &mut Vec<u8>) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    std::hint::black_box(buf.as_ptr());
    buf.clear();
}
