// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Turns a path a control point names into a path relative to the workspace root.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use grdr_ports::validate_safe_rel_path;

use super::blobs::io_error;
use super::error::BaselineError;
use crate::fs_hardening::{is_symlink_or_reparse, redact_path_label};

const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Clone, Copy)]
enum TargetSymlinks {
    Reject,
    DeferToRestore,
}

#[must_use]
pub(crate) fn path_key(raw: &str) -> String {
    if cfg!(any(windows, target_os = "macos")) {
        raw.to_lowercase()
    } else {
        raw.to_owned()
    }
}

#[must_use]
pub(crate) fn path_eq(a: &str, b: &str) -> bool {
    path_key(a) == path_key(b)
}

#[must_use]
pub(crate) fn strip_root_prefix(root: &Path, abs: &Path) -> Option<PathBuf> {
    if let Ok(rel) = abs.strip_prefix(root) {
        return Some(rel.to_path_buf());
    }
    if !cfg!(any(windows, target_os = "macos")) {
        return None;
    }
    let mut root_comps = root.components();
    let mut abs_comps = abs.components();
    for root_comp in &mut root_comps {
        let abs_comp = abs_comps.next()?;
        let r = root_comp.as_os_str().to_str()?;
        let a = abs_comp.as_os_str().to_str()?;
        if !path_eq(r, a) {
            return None;
        }
    }
    Some(abs_comps.as_path().to_path_buf())
}

/// Validates a workspace-relative path against traversal, control chars, trailing dots/spaces,
/// and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
pub(crate) fn validate_baseline_rel_path(rel: &str) -> Result<(), String> {
    validate_safe_rel_path(rel, false, false, false)?;
    for seg in rel.split('/') {
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err("segment ends with dot or space".to_owned());
        }
        let stem = seg.split('.').next().unwrap_or(seg);
        if WINDOWS_RESERVED_DEVICES
            .iter()
            .any(|dev| stem.eq_ignore_ascii_case(dev))
        {
            return Err("reserved Windows device name".to_owned());
        }
    }
    Ok(())
}

/// Strips `root` from `target` without canonicalizing inside `root` (so symlinks inside `root`
/// are rejected rather than followed). Only ancestors strictly above `root` may be canonicalized.
fn relative_components(
    root: &Path,
    target: &Path,
    symlinks: TargetSymlinks,
) -> Result<PathBuf, BaselineError> {
    let bad = || BaselineError::BadPath(redact_path_label(target));
    if !target.is_absolute() {
        return Ok(target.to_path_buf());
    }
    if let Some(rel) = strip_root_prefix(root, target) {
        return Ok(rel);
    }
    // Walk prefixes strictly above `target` leaf to find an alias that resolves to `root`
    // (such as `/var` -> `/private/var` on macOS). Reject any symlink found inside `root`.
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = target.to_path_buf();
    loop {
        match fs::canonicalize(&probe) {
            Ok(real) => {
                if path_eq(&real.to_string_lossy(), &root.to_string_lossy()) {
                    let rel: PathBuf = rest.iter().rev().collect();
                    if matches!(symlinks, TargetSymlinks::Reject) {
                        reject_symlink_components_under(root, &rel)?;
                    }
                    return Ok(rel);
                }
                let Some(name) = probe.file_name().map(std::ffi::OsString::from) else {
                    return Err(bad());
                };
                rest.push(name);
                if !probe.pop() {
                    return Err(bad());
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let Some(name) = probe.file_name().map(std::ffi::OsString::from) else {
                    return Err(bad());
                };
                rest.push(name);
                if !probe.pop() {
                    return Err(bad());
                }
            }
            Err(err) => return Err(io_error("resolve", &probe, &err)),
        }
    }
}

fn reject_symlink_components_under(root: &Path, rel: &Path) -> Result<(), BaselineError> {
    let mut probe = root.to_path_buf();
    let mut comps = rel.components().peekable();
    while let Some(comp) = comps.next() {
        match comp {
            Component::Normal(part) => probe.push(part),
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(BaselineError::BadPath(redact_path_label(rel)));
            }
        }
        match fs::symlink_metadata(&probe) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(BaselineError::BadPath(redact_path_label(&probe)));
                }
                if comps.peek().is_some() && !meta.is_dir() {
                    return Err(BaselineError::BadPath(redact_path_label(&probe)));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => return Err(io_error("inspect", &probe, &err)),
        }
    }
    Ok(())
}

/// `Ok(None)` means the target lies under an excluded name and is outside the snapshot.
pub(crate) fn resolve_target(
    root: &Path,
    excluded_keys: &BTreeSet<String>,
    target: &str,
) -> Result<Option<String>, BaselineError> {
    resolve_target_with_mode(root, excluded_keys, target, TargetSymlinks::Reject)
}

/// Normalizes a restore target while deferring in-root symlink checks to `restore_path` so a
/// post-freeze symlink marks only that path as `changed_after_freeze`.
pub(crate) fn resolve_restore_target(
    root: &Path,
    excluded_keys: &BTreeSet<String>,
    target: &str,
) -> Result<Option<String>, BaselineError> {
    resolve_target_with_mode(root, excluded_keys, target, TargetSymlinks::DeferToRestore)
}

fn resolve_target_with_mode(
    root: &Path,
    excluded_keys: &BTreeSet<String>,
    target: &str,
    symlinks: TargetSymlinks,
) -> Result<Option<String>, BaselineError> {
    let bad = || BaselineError::BadPath(redact_path_label(Path::new(target)));
    let relative = relative_components(root, Path::new(target), symlinks)?;
    let mut parts: Vec<&str> = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_str().ok_or_else(bad)?),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return Err(bad()),
        }
    }
    if parts.is_empty() {
        return Err(bad());
    }
    if parts
        .iter()
        .any(|part| excluded_keys.contains(&path_key(part)))
    {
        return Ok(None);
    }
    let rel = parts.join("/");
    validate_baseline_rel_path(&rel).map_err(|_| bad())?;
    if matches!(symlinks, TargetSymlinks::Reject) {
        reject_symlink_components_under(root, Path::new(&rel))?;
    }
    Ok(Some(rel))
}

pub(crate) fn absolute_of(root: &Path, rel: &str) -> PathBuf {
    rel.split('/')
        .fold(root.to_path_buf(), |acc, part| acc.join(part))
}
