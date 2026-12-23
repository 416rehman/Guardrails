// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! One spelling of the state folder path, so every start and the uninstall name the same install.

use std::path::{Component, Path, PathBuf, Prefix};

/// Resolve the deepest folder that exists and keep the rest as spelled, so an uninstall
/// after the state folder is gone resolves symlinked parents, case and short names the way the
/// worker did.
pub(crate) fn resolved_path(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut missing = Vec::new();
    let mut existing = absolute.as_path();
    loop {
        if let Ok(canonical) = std::fs::canonicalize(existing) {
            let mut spelled = plain_path(&canonical);
            spelled.extend(missing.iter().rev());
            return spelled;
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                missing.push(name);
                existing = parent;
            }
            _ => return plain_path(&absolute),
        }
    }
}

/// `\\?\C:\x` names the same file as `C:\x`, but key files refuse verbatim paths.
pub(crate) fn plain_path(path: &Path) -> PathBuf {
    let mut components = path.components();
    if let Some(Component::Prefix(prefix)) = components.next()
        && let Prefix::VerbatimDisk(letter) = prefix.kind()
    {
        let mut plain = PathBuf::from(format!("{}:", char::from(letter)));
        plain.extend(components);
        return plain;
    }
    path.to_path_buf()
}
