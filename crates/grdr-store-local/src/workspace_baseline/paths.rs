// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Turns a path a control point names into a path relative to the workspace root.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use grdr_ports::validate_safe_rel_path;

use super::error::BaselineError;
use crate::fs_hardening::redact_path_label;

/// The absolute path with its deepest existing ancestor resolved, so a path spelled through a
/// link above the root still compares equal to the root.
fn resolve_existing_prefix(path: &Path) -> PathBuf {
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = path.to_path_buf();
    loop {
        if let Ok(real) = fs::canonicalize(&probe) {
            return rest.iter().rev().fold(real, |acc, part| acc.join(part));
        }
        let Some(name) = probe.file_name().map(std::ffi::OsString::from) else {
            return path.to_path_buf();
        };
        rest.push(name);
        if !probe.pop() {
            return path.to_path_buf();
        }
    }
}

fn relative_components(root: &Path, target: &Path) -> Result<PathBuf, BaselineError> {
    let bad = || BaselineError::BadPath(redact_path_label(target));
    if target.is_absolute() {
        let resolved = resolve_existing_prefix(target);
        let relative = resolved.strip_prefix(root).map_err(|_| bad())?;
        return Ok(relative.to_path_buf());
    }
    Ok(target.to_path_buf())
}

/// `Ok(None)` means the target lies under an excluded name and is outside the snapshot.
pub(crate) fn resolve_target(
    root: &Path,
    excluded: &BTreeSet<String>,
    target: &str,
) -> Result<Option<String>, BaselineError> {
    let bad = || BaselineError::BadPath(redact_path_label(Path::new(target)));
    let relative = relative_components(root, Path::new(target))?;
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
    if parts.iter().any(|part| excluded.contains(*part)) {
        return Ok(None);
    }
    let rel = parts.join("/");
    validate_safe_rel_path(&rel, false, false, false).map_err(|_| bad())?;
    Ok(Some(rel))
}

pub(crate) fn absolute_of(root: &Path, rel: &str) -> PathBuf {
    rel.split('/')
        .fold(root.to_path_buf(), |acc, part| acc.join(part))
}
