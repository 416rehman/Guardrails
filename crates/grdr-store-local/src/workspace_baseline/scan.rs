// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Walks a workspace into a digest manifest.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use grdr_crypto::Sha256Hasher;

use super::blobs::{hash_file, io_error};
use super::error::BaselineError;
use super::fs_safety::{FileIdentity, verify_root_dir};
use super::paths::{path_eq, path_key, validate_baseline_rel_path};
use super::records::FileRecord;
use crate::fs_hardening::{is_symlink_or_reparse, redact_path_label};

pub(super) const MAX_SCAN_DEPTH: usize = 64;
const ENTRY_SCAN_MULTIPLIER: u64 = 4;

pub(crate) struct ScanScope<'a> {
    pub root: &'a Path,
    pub excluded_keys: &'a BTreeSet<String>,
    pub store_dir: &'a Path,
    pub files_max: u32,
    pub max_hash_bytes: u64,
}

pub(crate) struct ScannedWorkspace {
    pub files: BTreeMap<String, FileRecord>,
    pub identities: BTreeMap<String, FileIdentity>,
}

#[cfg(unix)]
pub(crate) fn mode_of(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
pub(crate) fn mode_of(_meta: &fs::Metadata) -> Option<u32> {
    None
}

/// Records every regular file under the root, skipping symlinks, excluded names and the store,
/// bounded by recursion depth, total directory entries visited, and per-file hash size.
pub(crate) fn scan_workspace(scope: &ScanScope<'_>) -> Result<ScannedWorkspace, BaselineError> {
    verify_root_dir(scope.root)?;
    let max_entries = u64::from(scope.files_max)
        .saturating_mul(ENTRY_SCAN_MULTIPLIER)
        .max(u64::from(scope.files_max));
    let mut visited_entries: u64 = 0;
    let store_dir_str = scope.store_dir.to_string_lossy();
    let mut files = BTreeMap::new();
    let mut identities = BTreeMap::new();
    let mut pending: Vec<(PathBuf, String, usize)> =
        vec![(scope.root.to_path_buf(), String::new(), 0)];
    while let Some((dir, rel_dir, depth)) = pending.pop() {
        let entries = fs::read_dir(&dir).map_err(|err| io_error("list", &dir, &err))?;
        for entry in entries {
            visited_entries = visited_entries.saturating_add(1);
            if visited_entries > max_entries {
                return Err(BaselineError::TooManyFiles {
                    max: scope.files_max,
                });
            }
            let entry = entry.map_err(|err| io_error("list", &dir, &err))?;
            let abs = entry.path();
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| BaselineError::BadPath(redact_path_label(&abs)))?;
            if scope.excluded_keys.contains(&path_key(&name))
                || path_eq(&abs.to_string_lossy(), &store_dir_str)
            {
                continue;
            }
            let meta = fs::symlink_metadata(&abs).map_err(|err| io_error("inspect", &abs, &err))?;
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            let rel = if rel_dir.is_empty() {
                name
            } else {
                format!("{rel_dir}/{name}")
            };
            if meta.is_dir() {
                let next_depth = depth.saturating_add(1);
                if next_depth > MAX_SCAN_DEPTH {
                    return Err(BaselineError::BadPath(redact_path_label(&abs)));
                }
                pending.push((abs, rel, next_depth));
            } else if meta.is_file() {
                validate_baseline_rel_path(&rel)
                    .map_err(|_| BaselineError::BadPath(redact_path_label(&abs)))?;
                if u32::try_from(files.len()).unwrap_or(u32::MAX) >= scope.files_max {
                    return Err(BaselineError::TooManyFiles {
                        max: scope.files_max,
                    });
                }
                let (sha256, size, id) = hash_file(&abs, scope.max_hash_bytes)?;
                identities.insert(rel.clone(), id);
                files.insert(
                    rel,
                    FileRecord {
                        size,
                        sha256,
                        mode: mode_of(&meta),
                        baseline_copy: None,
                    },
                );
            }
        }
    }
    Ok(ScannedWorkspace { files, identities })
}

/// One digest over every path and content digest of the manifest, in path order.
pub(crate) fn root_digest(files: &BTreeMap<String, FileRecord>) -> String {
    let mut hasher = Sha256Hasher::new();
    for (path, record) in files {
        hasher.update(path.as_bytes());
        hasher.update(&[0]);
        hasher.update(record.sha256.as_bytes());
        hasher.update(b"\n");
    }
    hasher.finalize_hex()
}
