// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Confinement of privileged paths under a canonical state root.

use std::path::{Component, Path, PathBuf};

use crate::error::UpdaterError;
use crate::fs_safe::{
    ensure_not_symlink, reject_network_or_device_prefix, reject_parent_traversal,
};

/// Verify `candidate_path` stays inside `canonical_root` and return its canonical form.
///
/// Both sides are resolved through the filesystem before the prefix check, so aliases of the same
/// directory (Windows 8.3 short names, macOS `/var` vs `/private/var`) compare equal while symlink,
/// junction and `..` escapes are refused.
pub fn confine_path_under_root(
    canonical_root: &Path,
    candidate_path: &Path,
) -> Result<PathBuf, UpdaterError> {
    reject_parent_traversal(candidate_path)?;
    reject_network_or_device_prefix(candidate_path)?;
    if !candidate_path.is_absolute() {
        return Err(UpdaterError::PathUnsafe {
            detail: format!("relative path disallowed in {}", candidate_path.display()),
        });
    }
    let resolved_root = resolve_existing_prefix(canonical_root);
    let norm_root = normalize_lexical_components(&resolved_root);
    let norm_cand = normalize_lexical_components(&resolve_existing_prefix(candidate_path));
    if norm_root.is_empty() || !norm_cand.starts_with(&norm_root) {
        return Err(UpdaterError::PathUnsafe {
            detail: format!(
                "path {} falls outside confined root {}",
                candidate_path.display(),
                canonical_root.display()
            ),
        });
    }
    ensure_not_symlink(candidate_path)?;
    let canonical_target =
        std::fs::canonicalize(candidate_path).map_err(|e| UpdaterError::PathUnsafe {
            detail: format!(
                "failed to canonicalize target path {}: {e}",
                candidate_path.display()
            ),
        })?;
    if !canonical_target.starts_with(&resolved_root) {
        return Err(UpdaterError::PathUnsafe {
            detail: format!(
                "path {} escapes confined state root {}",
                canonical_target.display(),
                canonical_root.display()
            ),
        });
    }
    Ok(canonical_target)
}

/// Canonicalize the deepest existing ancestor of `path` and re-append the missing tail.
fn resolve_existing_prefix(path: &Path) -> PathBuf {
    let mut missing_tail = Vec::new();
    let mut current = path;
    loop {
        if let Ok(resolved) = std::fs::canonicalize(current) {
            return missing_tail
                .into_iter()
                .rev()
                .fold(resolved, |acc, name| acc.join(name));
        }
        match (current.parent(), current.file_name()) {
            (Some(parent), Some(name)) => {
                missing_tail.push(name);
                current = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

fn normalize_lexical_components(path: &Path) -> Vec<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(pfx) => {
                let raw = pfx.as_os_str().to_string_lossy();
                let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
                parts.push(clean.to_ascii_lowercase());
            }
            Component::RootDir => parts.push("/".to_string()),
            Component::CurDir => {}
            Component::ParentDir => parts.push("..".to_string()),
            Component::Normal(seg) => {
                let text = seg.to_string_lossy();
                if cfg!(windows) {
                    parts.push(text.to_ascii_lowercase());
                } else {
                    parts.push(text.into_owned());
                }
            }
        }
    }
    if parts.len() >= 3
        && parts.first().map(String::as_str) == Some("/")
        && parts.get(1).map(String::as_str) == Some("private")
        && matches!(
            parts.get(2).map(String::as_str),
            Some("var" | "tmp" | "etc")
        )
    {
        parts.remove(1);
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_root() -> PathBuf {
        let base =
            std::env::temp_dir().join(format!("grdr-confine-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::canonicalize(&base).unwrap()
    }

    fn link_dir(target: &Path, link: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        {
            let output = std::process::Command::new("cmd")
                .arg("/C")
                .arg("mklink")
                .arg("/J")
                .arg(link)
                .arg(target)
                .output()
                .unwrap();
            assert!(output.status.success(), "mklink /J failed");
        }
    }

    #[test]
    fn accepts_existing_file_under_root() {
        let root = scratch_root();
        let file = root.join("slot_a.bin");
        std::fs::write(&file, b"bin").unwrap();
        let confined = confine_path_under_root(&root, &file).unwrap();
        assert!(confined.starts_with(&root));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refuses_sibling_outside_root() {
        let root = scratch_root();
        let inside = root.join("state");
        let outside = root.join("other");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let file = outside.join("slot_b.bin");
        std::fs::write(&file, b"bin").unwrap();
        assert!(matches!(
            confine_path_under_root(&inside, &file),
            Err(UpdaterError::PathUnsafe { .. })
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refuses_parent_traversal() {
        let root = scratch_root();
        let inside = root.join("state");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::write(root.join("secret.bin"), b"bin").unwrap();
        let escape = inside.join("..").join("secret.bin");
        assert!(matches!(
            confine_path_under_root(&inside, &escape),
            Err(UpdaterError::PathUnsafe { .. })
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refuses_link_escaping_root() {
        let root = scratch_root();
        let inside = root.join("state");
        let outside = root.join("other");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("slot_b.bin"), b"bin").unwrap();
        let link = inside.join("escape");
        link_dir(&outside, &link);
        assert!(matches!(
            confine_path_under_root(&inside, &link.join("slot_b.bin")),
            Err(UpdaterError::PathUnsafe { .. })
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
