// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Walks a workspace into a digest manifest.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use grdr_crypto::Sha256Hasher;
use grdr_ports::validate_safe_rel_path;

use super::blobs::{hash_file, io_error};
use super::error::BaselineError;
use super::records::FileRecord;
use crate::fs_hardening::{is_symlink_or_reparse, redact_path_label};

pub(crate) struct ScanScope<'a> {
    pub root: &'a Path,
    pub excluded: &'a BTreeSet<String>,
    pub store_dir: &'a Path,
    pub files_max: u32,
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

/// Records every regular file under the root, skipping symlinks, excluded names and the store.
pub(crate) fn scan_workspace(
    scope: &ScanScope<'_>,
) -> Result<BTreeMap<String, FileRecord>, BaselineError> {
    let mut files = BTreeMap::new();
    let mut pending: Vec<(PathBuf, String)> = vec![(scope.root.to_path_buf(), String::new())];
    while let Some((dir, rel_dir)) = pending.pop() {
        let entries = fs::read_dir(&dir).map_err(|err| io_error("list", &dir, &err))?;
        for entry in entries {
            let entry = entry.map_err(|err| io_error("list", &dir, &err))?;
            let abs = entry.path();
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| BaselineError::BadPath(redact_path_label(&abs)))?;
            if scope.excluded.contains(&name) || abs == scope.store_dir {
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
                pending.push((abs, rel));
            } else if meta.is_file() {
                validate_safe_rel_path(&rel, false, false, false)
                    .map_err(|_| BaselineError::BadPath(redact_path_label(&abs)))?;
                if u32::try_from(files.len()).unwrap_or(u32::MAX) >= scope.files_max {
                    return Err(BaselineError::TooManyFiles {
                        max: scope.files_max,
                    });
                }
                let (sha256, size) = hash_file(&abs)?;
                files.insert(
                    rel,
                    FileRecord {
                        size,
                        sha256,
                        mode: mode_of(&meta),
                    },
                );
            }
        }
    }
    Ok(files)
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
