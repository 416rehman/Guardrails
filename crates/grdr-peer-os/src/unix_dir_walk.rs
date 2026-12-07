// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Root-down `openat(O_NOFOLLOW | O_DIRECTORY)` directory traversal and creation on Unix.

use std::ffi::{CStr, CString, OsStr};
use std::fs::{File, Permissions};
use std::io::{self, ErrorKind};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use crate::unix_at_sys::{
    DirOpenMode, clone_dir_fd, fstat_fd, fstatat_nofollow, is_dir_non_symlink, is_nofollow_errno,
    is_symlink, mkdirat_dir, open_anchor_dir, openat_dir,
};

const PERM_BITS_MASK: u32 = 0o777;
pub(crate) const PRIVATE_DIR_MODE: u32 = 0o700;
const DEFAULT_DIR_MODE: u32 = 0o755;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirPrivacy {
    Shared,
    Private,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AncestorPolicy {
    StrictTarget,
    ParentOfChild,
}

pub(crate) enum WalkFailure {
    Missing,
    Symlink(PathBuf),
    NotDir(PathBuf),
    UnsafePath(String),
    Io(PathBuf, io::Error),
}

pub fn reject_path_traversal(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("empty filesystem path".to_string());
    }
    let text = path.to_string_lossy();
    if text.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("path contains NUL or control character".to_string());
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("path traversal disallowed at {}", path.display()));
    }
    Ok(())
}

pub(crate) fn path_segments(path: &Path) -> Result<Vec<&OsStr>, String> {
    let mut segs = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!("path traversal disallowed at {}", path.display()));
            }
            Component::Normal(s) => segs.push(s),
        }
    }
    Ok(segs)
}

pub(crate) fn split_parent_leaf(path: &Path) -> Result<(&Path, CString, String), String> {
    let leaf_os = path
        .file_name()
        .ok_or_else(|| format!("missing file name at {}", path.display()))?;
    let leaf_str = leaf_os
        .to_str()
        .ok_or_else(|| format!("invalid UTF-8 target filename at {}", path.display()))?
        .to_owned();
    let leaf_cstr = to_c_string(leaf_os.as_bytes(), path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok((parent, leaf_cstr, leaf_str))
}

pub(crate) fn to_c_string(bytes: &[u8], path: &Path) -> Result<CString, String> {
    CString::new(bytes).map_err(|_| format!("path contains NUL byte at {}", path.display()))
}

pub(crate) fn walk_dir_pinned(
    dir: &Path,
    final_mode: DirOpenMode,
    policy: AncestorPolicy,
) -> Result<OwnedFd, WalkFailure> {
    let segments = path_segments(dir).map_err(WalkFailure::UnsafePath)?;
    let root_based = dir.is_absolute();
    let anchor_mode = if segments.is_empty() {
        final_mode
    } else {
        DirOpenMode::Traverse
    };
    let mut cur_fd = open_anchor_dir(root_based, anchor_mode)
        .map_err(|e| WalkFailure::Io(dir.to_path_buf(), e))?;
    let mut cur_path = if root_based {
        PathBuf::from("/")
    } else {
        PathBuf::new()
    };

    let total = segments.len();
    for (idx, seg) in segments.into_iter().enumerate() {
        cur_path.push(seg);
        let is_last = idx.saturating_add(1) == total;
        let is_strict_ancestor = !is_last || policy == AncestorPolicy::ParentOfChild;
        let step_mode = if is_last {
            final_mode
        } else {
            DirOpenMode::Traverse
        };
        let seg_cstr = to_c_string(seg.as_bytes(), &cur_path).map_err(|msg| {
            WalkFailure::Io(
                cur_path.clone(),
                io::Error::new(ErrorKind::InvalidInput, msg),
            )
        })?;

        cur_fd = step_into_dir(
            cur_fd.as_fd(),
            &seg_cstr,
            &cur_path,
            step_mode,
            root_based && idx == 0 && is_strict_ancestor,
        )?;
    }
    Ok(cur_fd)
}

pub(crate) fn ensure_dir_pinned(
    dir: &Path,
    privacy: DirPrivacy,
    final_mode: DirOpenMode,
    policy: AncestorPolicy,
) -> Result<OwnedFd, WalkFailure> {
    reject_path_traversal(dir).map_err(WalkFailure::UnsafePath)?;
    let segments = path_segments(dir).map_err(WalkFailure::UnsafePath)?;
    let root_based = dir.is_absolute();
    let anchor_mode = if segments.is_empty() {
        final_mode
    } else {
        DirOpenMode::Traverse
    };
    let mut cur_fd = open_anchor_dir(root_based, anchor_mode)
        .map_err(|e| WalkFailure::Io(dir.to_path_buf(), e))?;
    let mut cur_path = if root_based {
        PathBuf::from("/")
    } else {
        PathBuf::new()
    };

    let total = segments.len();
    for (idx, seg) in segments.into_iter().enumerate() {
        cur_path.push(seg);
        let is_last = idx.saturating_add(1) == total;
        let is_strict_ancestor = !is_last || policy == AncestorPolicy::ParentOfChild;
        let step_mode = if is_last {
            final_mode
        } else {
            DirOpenMode::Traverse
        };
        let seg_cstr = to_c_string(seg.as_bytes(), &cur_path).map_err(WalkFailure::UnsafePath)?;
        let allow_alias = root_based && idx == 0 && is_strict_ancestor;
        match step_into_dir(cur_fd.as_fd(), &seg_cstr, &cur_path, step_mode, allow_alias) {
            Ok(next) => cur_fd = next,
            Err(WalkFailure::Missing) => {
                let target_private = privacy == DirPrivacy::Private && is_last;
                cur_fd = create_dir_segment(
                    cur_fd.as_fd(),
                    &seg_cstr,
                    &cur_path,
                    step_mode,
                    target_private,
                    allow_alias,
                )?;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(cur_fd)
}

fn create_dir_segment(
    parent_fd: BorrowedFd<'_>,
    seg_cstr: &CStr,
    cur_path: &Path,
    step_mode: DirOpenMode,
    target_private: bool,
    allow_alias: bool,
) -> Result<OwnedFd, WalkFailure> {
    let dir_mode = if target_private {
        PRIVATE_DIR_MODE
    } else {
        DEFAULT_DIR_MODE
    };
    match mkdirat_dir(parent_fd, seg_cstr, dir_mode) {
        Ok(()) => {
            let open_mode = if target_private {
                DirOpenMode::Read
            } else {
                step_mode
            };
            let next_fd = openat_dir(parent_fd, seg_cstr, open_mode)
                .map_err(|e| WalkFailure::Io(cur_path.to_path_buf(), e))?;
            if !target_private {
                return Ok(next_fd);
            }
            let dir_file = File::from(next_fd);
            #[allow(
                clippy::useless_conversion,
                reason = "st_mode is u16 on Darwin/BSD and u32 on Linux"
            )]
            let actual = u32::from(
                fstat_fd(dir_file.as_fd())
                    .map_err(|e| WalkFailure::Io(cur_path.to_path_buf(), e))?
                    .st_mode,
            ) & PERM_BITS_MASK;
            if actual != PRIVATE_DIR_MODE {
                dir_file
                    .set_permissions(Permissions::from_mode(PRIVATE_DIR_MODE))
                    .map_err(|e| WalkFailure::Io(cur_path.to_path_buf(), e))?;
            }
            Ok(OwnedFd::from(dir_file))
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            step_into_dir(parent_fd, seg_cstr, cur_path, step_mode, allow_alias)
        }
        Err(err) => Err(WalkFailure::Io(cur_path.to_path_buf(), err)),
    }
}

pub(crate) fn step_into_dir(
    cur_fd: BorrowedFd<'_>,
    seg_cstr: &CStr,
    cur_path: &Path,
    mode: DirOpenMode,
    allow_root_alias: bool,
) -> Result<OwnedFd, WalkFailure> {
    match openat_dir(cur_fd, seg_cstr, mode) {
        Ok(next) => {
            let st =
                fstat_fd(next.as_fd()).map_err(|e| WalkFailure::Io(cur_path.to_path_buf(), e))?;
            if !is_dir_non_symlink(&st) {
                return Err(WalkFailure::NotDir(cur_path.to_path_buf()));
            }
            Ok(next)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Err(WalkFailure::Missing),
        Err(err) => {
            if allow_root_alias
                && let Some(alias_fd) = try_macos_root_alias(cur_fd, seg_cstr, cur_path, mode)
            {
                return Ok(alias_fd);
            }
            match fstatat_nofollow(cur_fd, seg_cstr) {
                Ok(st) if is_symlink(&st) => Err(WalkFailure::Symlink(cur_path.to_path_buf())),
                Ok(st) if !is_dir_non_symlink(&st) => {
                    Err(WalkFailure::NotDir(cur_path.to_path_buf()))
                }
                Err(stat_err) if stat_err.kind() == ErrorKind::NotFound => {
                    Err(WalkFailure::Missing)
                }
                _ if is_nofollow_errno(&err) => Err(WalkFailure::Symlink(cur_path.to_path_buf())),
                _ if err.raw_os_error() == Some(libc::ENOTDIR) => {
                    Err(WalkFailure::NotDir(cur_path.to_path_buf()))
                }
                _ => Err(WalkFailure::Io(cur_path.to_path_buf(), err)),
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn try_macos_root_alias(
    root_fd: BorrowedFd<'_>,
    seg_cstr: &CStr,
    cur_path: &Path,
    mode: DirOpenMode,
) -> Option<OwnedFd> {
    let st = fstatat_nofollow(root_fd, seg_cstr).ok()?;
    if !is_symlink(&st) || st.st_uid != 0 {
        return None;
    }
    let target = crate::unix_at_sys::readlinkat_entry(root_fd, seg_cstr).ok()?;
    let matches_alias = matches!(
        (cur_path.to_str(), target.to_str()),
        (Some("/var"), Some("private/var" | "/private/var"))
            | (Some("/tmp"), Some("private/tmp" | "/private/tmp"))
            | (Some("/etc"), Some("private/etc" | "/private/etc"))
    );
    if !matches_alias {
        return None;
    }
    let private_fd = openat_dir(root_fd, c"private", DirOpenMode::Traverse).ok()?;
    openat_dir(private_fd.as_fd(), seg_cstr, mode).ok()
}

#[cfg(not(target_os = "macos"))]
fn try_macos_root_alias(
    _root_fd: BorrowedFd<'_>,
    _seg_cstr: &CStr,
    _cur_path: &Path,
    _mode: DirOpenMode,
) -> Option<OwnedFd> {
    None
}

pub(crate) fn is_symlink_or_not_dir_open_err(
    dir_fd: BorrowedFd<'_>,
    name: &CStr,
    err: &io::Error,
) -> bool {
    is_nofollow_errno(err)
        || err.raw_os_error() == Some(libc::ENOTDIR)
        || fstatat_nofollow(dir_fd, name).is_ok_and(|st| !is_dir_non_symlink(&st))
}

pub(crate) fn classify_dir_open_err(
    dir_fd: BorrowedFd<'_>,
    name: &CStr,
    path: &Path,
    err: io::Error,
) -> String {
    match fstatat_nofollow(dir_fd, name) {
        Ok(st) if is_symlink(&st) => format!("refusing symlink directory at {}", path.display()),
        Ok(st) if !is_dir_non_symlink(&st) => format!("non-directory path at {}", path.display()),
        _ if is_nofollow_errno(&err) => format!("refusing symlink directory at {}", path.display()),
        _ if err.raw_os_error() == Some(libc::ENOTDIR) => {
            format!("non-directory path at {}", path.display())
        }
        _ => format!("failed opening {}: {err}", path.display()),
    }
}

pub(crate) fn walk_error_message(err: WalkFailure) -> String {
    match err {
        WalkFailure::Missing => "path component not found".to_string(),
        WalkFailure::Symlink(at) => format!("refusing symlink ancestor at {}", at.display()),
        WalkFailure::NotDir(at) => format!("non-directory ancestor at {}", at.display()),
        WalkFailure::UnsafePath(msg) => msg,
        WalkFailure::Io(at, e) => format!("failed inspecting {}: {e}", at.display()),
    }
}

pub(crate) fn resolve_file_parent_pinned(
    home_fd: &OwnedFd,
    home: &Path,
    file: &Path,
) -> Result<(Option<OwnedFd>, CString), String> {
    if let Ok(rel) = file.strip_prefix(home) {
        let segs = path_segments(rel)?;
        let Some((leaf_os, dir_segs)) = segs.split_last() else {
            return Err(format!(
                "refusing directory target for file ownership at {}",
                file.display()
            ));
        };
        let leaf_cstr = to_c_string(leaf_os.as_bytes(), file)?;
        let mut cur = clone_dir_fd(home_fd.as_fd())
            .map_err(|e| format!("failed duplicating dir fd for {}: {e}", home.display()))?;
        let mut cur_path = home.to_path_buf();
        for seg in dir_segs {
            cur_path.push(seg);
            let seg_cstr = to_c_string(seg.as_bytes(), &cur_path)?;
            match openat_dir(cur.as_fd(), &seg_cstr, DirOpenMode::Traverse) {
                Ok(next) => cur = next,
                Err(err) if err.kind() == ErrorKind::NotFound => return Ok((None, leaf_cstr)),
                Err(err) => {
                    return Err(classify_dir_open_err(
                        cur.as_fd(),
                        &seg_cstr,
                        &cur_path,
                        err,
                    ));
                }
            }
        }
        return Ok((Some(cur), leaf_cstr));
    }

    let (parent, leaf_cstr, _) = split_parent_leaf(file)?;
    match walk_dir_pinned(parent, DirOpenMode::Traverse, AncestorPolicy::ParentOfChild) {
        Ok(fd) => Ok((Some(fd), leaf_cstr)),
        Err(WalkFailure::Missing) => Ok((None, leaf_cstr)),
        Err(err) => Err(walk_error_message(err)),
    }
}
