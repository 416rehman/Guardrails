// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Symlink-safe filesystem helpers, `0o700`/`0o600` permissions, atomic temp writes,
//! directory fsync, and P8 path redaction shared across `grdr-store-local`.

#[path = "fs_hardening_io.rs"]
mod io_ops;

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

pub(crate) use io_ops::{OpenReadError, open_nofollow_read_checked, read_bounded_nofollow_checked};
pub use io_ops::{
    atomic_write_private, atomic_write_private_in_verified_dir,
    atomic_write_private_in_verified_dir_with_sync, open_nofollow_append_create,
    open_nofollow_read, read_bounded_nofollow, sync_parent_dir,
};

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

pub(crate) enum FsCheckError {
    UnsafePath(String),
    Io(String),
}

impl FsCheckError {
    fn into_message(self) -> String {
        match self {
            Self::UnsafePath(msg) | Self::Io(msg) => msg,
        }
    }
}

/// Redact ancestor user-profile directories from errors (P8).
#[must_use]
pub fn redact_path_label(path: &Path) -> String {
    let mut parts = Vec::new();
    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            parts.push(seg.to_string_lossy().into_owned());
        }
    }
    match parts.as_slice() {
        [] => "<empty>".to_string(),
        [only] => only.clone(),
        [.., prev, leaf] if prev != "Users" && prev != "home" => format!("{prev}/{leaf}"),
        [.., leaf] => leaf.clone(),
    }
}

pub fn reject_traversal(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("empty storage path".to_string());
    }
    let text = path.to_string_lossy();
    if text.contains('\0') {
        return Err("storage path contains NUL byte".to_string());
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "storage path traversal disallowed at {}",
            redact_path_label(path)
        ));
    }
    Ok(())
}

pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

#[cfg(unix)]
fn is_os_root_alias(acc: &Path, meta: &fs::Metadata) -> bool {
    let _ = meta;
    acc == Path::new("/var") || acc == Path::new("/tmp")
}

#[cfg(unix)]
fn is_shared_parent_root(acc: &Path, meta: &fs::Metadata) -> bool {
    if (meta.mode() & 0o1000) != 0 {
        return true;
    }
    matches!(
        acc.to_str(),
        Some(
            "/" | "/var"
                | "/tmp"
                | "/var/tmp"
                | "/private"
                | "/private/tmp"
                | "/private/var"
                | "/run"
                | "/home"
                | "/Users"
                | "/Library"
                | "/System"
                | "/Volumes"
                | "/opt"
                | "/etc"
        )
    )
}

#[cfg(not(unix))]
fn is_os_root_alias(_acc: &Path, _meta: &fs::Metadata) -> bool {
    false
}

pub fn ensure_ancestors_safe(path: &Path) -> Result<(), String> {
    ensure_ancestors_safe_checked(path).map_err(FsCheckError::into_message)
}

pub(crate) fn ensure_ancestors_safe_checked(path: &Path) -> Result<(), FsCheckError> {
    reject_traversal(path).map_err(FsCheckError::UnsafePath)?;
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    let mut acc = PathBuf::new();
    let mut comps = parent.components().peekable();
    while let Some(comp) = comps.next() {
        acc.push(comp.as_os_str());
        if matches!(
            comp,
            Component::Prefix(_) | Component::RootDir | Component::CurDir
        ) {
            continue;
        }
        match fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    if comps.peek().is_some() && is_os_root_alias(&acc, &meta) {
                        continue;
                    }
                    return Err(FsCheckError::UnsafePath(format!(
                        "refusing symlink ancestor near {}",
                        redact_path_label(&acc)
                    )));
                }
                if !meta.is_dir() {
                    return Err(FsCheckError::UnsafePath(format!(
                        "non-directory ancestor at {}",
                        redact_path_label(&acc)
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(FsCheckError::Io(format!(
                    "failed to stat ancestor {}: {err}",
                    redact_path_label(&acc)
                )));
            }
        }
    }
    Ok(())
}

pub fn ensure_private_dir_all(dir: &Path) -> Result<(), String> {
    ensure_dir_all_with_policy_checked(dir, true).map_err(FsCheckError::into_message)
}

pub(crate) fn ensure_private_dir_all_checked(dir: &Path) -> Result<(), FsCheckError> {
    ensure_dir_all_with_policy_checked(dir, true)
}

/// Ensures `dir` exists as a safe, non-symlink directory whose existing permissions do not expose
/// group/world read or write bits. Unlike [`ensure_private_dir_all`], this preserves owner-private
/// traverse-only modes such as `0o711` when `dir` holds a shared-traversal subdirectory.
pub fn ensure_verified_parent_dir(dir: &Path) -> Result<(), String> {
    ensure_dir_all_with_policy_checked(dir, false).map_err(FsCheckError::into_message)
}

fn ensure_dir_all_with_policy_checked(
    dir: &Path,
    tighten_to_0700: bool,
) -> Result<(), FsCheckError> {
    reject_traversal(dir).map_err(FsCheckError::UnsafePath)?;
    let mut acc = PathBuf::new();
    let mut comps = dir.components().peekable();
    while let Some(comp) = comps.next() {
        acc.push(comp.as_os_str());
        if matches!(
            comp,
            Component::Prefix(_) | Component::RootDir | Component::CurDir
        ) {
            continue;
        }
        let is_target = comps.peek().is_none();
        match fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    if !is_target && is_os_root_alias(&acc, &meta) {
                        continue;
                    }
                    return Err(FsCheckError::UnsafePath(format!(
                        "refusing symlink directory at {}",
                        redact_path_label(&acc)
                    )));
                }
                if !meta.is_dir() {
                    return Err(FsCheckError::UnsafePath(format!(
                        "expected directory at {}",
                        redact_path_label(&acc)
                    )));
                }
                if is_target {
                    enforce_private_dir_perms(&acc, &meta, tighten_to_0700)
                        .map_err(FsCheckError::Io)?;
                } else {
                    enforce_intermediate_dir_safety(&acc, &meta).map_err(FsCheckError::Io)?;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                create_private_dir(&acc).map_err(FsCheckError::Io)?;
                let meta = fs::symlink_metadata(&acc)
                    .map_err(|e| format!("stat created dir {}: {e}", redact_path_label(&acc)))
                    .map_err(FsCheckError::Io)?;
                enforce_private_dir_perms(&acc, &meta, true).map_err(FsCheckError::Io)?;
            }
            Err(err) => {
                return Err(FsCheckError::Io(format!(
                    "inspect directory {}: {err}",
                    redact_path_label(&acc)
                )));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> Result<(), String> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder
        .create(dir)
        .map_err(|e| format!("create directory {}: {e}", redact_path_label(dir)))
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir(dir).map_err(|e| format!("create directory {}: {e}", redact_path_label(dir)))
}

#[cfg(unix)]
fn enforce_intermediate_dir_safety(dir: &Path, meta: &fs::Metadata) -> Result<(), String> {
    if is_shared_parent_root(dir, meta) {
        return Ok(());
    }
    let mode = meta.mode();
    if (mode & 0o022) != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(mode & !0o022))
            .map_err(|e| format!("strip write bits on {}: {e}", redact_path_label(dir)))?;
        let recheck = fs::symlink_metadata(dir)
            .map_err(|e| format!("re-stat {}: {e}", redact_path_label(dir)))?;
        if (recheck.mode() & 0o022) != 0 {
            return Err(format!(
                "directory {} remains group/world-writable",
                redact_path_label(dir)
            ));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn enforce_intermediate_dir_safety(_dir: &Path, _meta: &fs::Metadata) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn enforce_private_dir_perms(
    dir: &Path,
    meta: &fs::Metadata,
    tighten_to_0700: bool,
) -> Result<(), String> {
    let mode = meta.mode();
    let must_tighten = if tighten_to_0700 {
        (mode & 0o022) != 0 || (mode & 0o777) != 0o700
    } else {
        (mode & 0o066) != 0 || (mode & 0o700) != 0o700
    };
    if must_tighten {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {}: {e}", redact_path_label(dir)))?;
        let recheck = fs::symlink_metadata(dir)
            .map_err(|e| format!("re-stat {}: {e}", redact_path_label(dir)))?;
        if (recheck.mode() & 0o022) != 0 {
            return Err(format!(
                "directory {} remains group/world-writable",
                redact_path_label(dir)
            ));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn enforce_private_dir_perms(
    _dir: &Path,
    _meta: &fs::Metadata,
    _tighten_to_0700: bool,
) -> Result<(), String> {
    Ok(())
}

pub fn set_private_file_perms(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("stat file {}: {e}", redact_path_label(path)))?;
        if is_symlink_or_reparse(&meta) {
            return Err(format!("refusing symlink file {}", redact_path_label(path)));
        }
        if (meta.mode() & 0o777) != 0o600 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod 0600 {}: {e}", redact_path_label(path)))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn ensure_regular_non_symlink_if_exists(path: &Path) -> Result<(), String> {
    ensure_ancestors_safe(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err(format!(
                    "refusing symlink or non-regular file at {}",
                    redact_path_label(path)
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("inspect path {}: {err}", redact_path_label(path))),
    }
}
