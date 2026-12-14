// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Bounded directory-backed [`TufOriginReader`] and repository sync for `DualRootVerifier`.

use std::path::Path;

use grdr_update::mirror::is_safe_relative_path;
use grdr_update::tuf_client::{
    SyncedTufTarget, TufOriginReader, TufSyncRequest, sync_and_verify_tuf_repository,
};
use grdr_update::{RootMetadata, SignedMetadata, TufRootKind, UpdateError, canonical_sha256};
use jiff::Timestamp;

use super::DualRootVerifier;
use crate::confine::confine_path_under_root;
use crate::error::UpdaterError;
use crate::fs_safe::{ensure_safe_dir, read_bounded_bytes, reject_parent_traversal};

const MAX_STAGED_TARGET_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ROTATION_CHAIN: u64 = 64;
const MAX_META_BYTES: usize = 4 * 1024 * 1024;

/// Bounded, symlink-checked read-only [`TufOriginReader`] rooted at a staged origin snapshot directory.
pub struct ConfinedOriginDirReader {
    canonical_root: std::path::PathBuf,
}

impl ConfinedOriginDirReader {
    pub fn open(dir: &Path) -> Result<Self, UpdaterError> {
        ensure_safe_dir(dir)?;
        let canonical_root = std::fs::canonicalize(dir).map_err(|e| UpdaterError::Io {
            detail: format!(
                "canonicalize staged TUF repository `{}`: {e}",
                dir.display()
            ),
        })?;
        Ok(Self { canonical_root })
    }
}

impl TufOriginReader for ConfinedOriginDirReader {
    fn read_metadata(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, UpdateError> {
        if !is_safe_relative_path(rel_path) {
            return Err(UpdateError::MalformedMetadata(format!(
                "unsafe TUF metadata path `{rel_path}`"
            )));
        }
        let candidate = self.canonical_root.join(rel_path);
        reject_parent_traversal(&candidate)
            .map_err(|e| UpdateError::MalformedMetadata(e.to_string()))?;
        match std::fs::symlink_metadata(&candidate) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(UpdateError::MalformedMetadata(format!(
                    "inspect `{rel_path}`: {err}"
                )));
            }
            Ok(_) => {}
        }
        let confined = confine_path_under_root(&self.canonical_root, &candidate)
            .map_err(|e| UpdateError::MalformedMetadata(e.to_string()))?;
        let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        let bytes = read_bounded_bytes(&confined, cap)
            .map_err(|e| UpdateError::MalformedMetadata(e.to_string()))?;
        Ok(Some(bytes))
    }

    fn read_target(
        &self,
        rel_path: &str,
        expected_sha256: &str,
        expected_len: u64,
    ) -> Result<Vec<u8>, UpdateError> {
        if !is_safe_relative_path(rel_path) {
            return Err(UpdateError::MalformedMetadata(format!(
                "unsafe TUF target path `{rel_path}`"
            )));
        }
        if expected_len > MAX_STAGED_TARGET_BYTES {
            return Err(UpdateError::ArtifactIntegrity {
                target: rel_path.to_owned(),
                detail: format!("target exceeds {MAX_STAGED_TARGET_BYTES} byte limit"),
            });
        }
        let candidate = self.canonical_root.join(rel_path);
        let confined = confine_path_under_root(&self.canonical_root, &candidate)
            .map_err(|e| UpdateError::MalformedMetadata(e.to_string()))?;
        let bytes = read_bounded_bytes(&confined, MAX_STAGED_TARGET_BYTES).map_err(|e| {
            UpdateError::ArtifactIntegrity {
                target: rel_path.to_owned(),
                detail: e.to_string(),
            }
        })?;
        let actual_sha = canonical_sha256(&bytes);
        if actual_sha != expected_sha256 {
            return Err(UpdateError::ArtifactIntegrity {
                target: rel_path.to_owned(),
                detail: format!("sha256 {actual_sha} != expected {expected_sha256}"),
            });
        }
        Ok(bytes)
    }
}

impl DualRootVerifier {
    /// Execute TUF Detailed Client Workflow verification against a local staged repository folder.
    pub fn sync_staged_repository(
        &mut self,
        repo_dir: &Path,
        device_id: &str,
        target_path: &str,
        pinned_version: Option<&str>,
        consistent_snapshots: bool,
        now: Timestamp,
    ) -> Result<SyncedTufTarget, UpdaterError> {
        let reader = ConfinedOriginDirReader::open(repo_dir)?;
        let base_ver = self.trust.project_root_version();
        let mut pending_roots: Vec<SignedMetadata<RootMetadata>> = Vec::new();
        for step in 1..=MAX_ROTATION_CHAIN {
            let Some(next_ver) = base_ver.checked_add(step) else {
                break;
            };
            let rel = format!("{next_ver}.root.json");
            let Some(raw) = reader.read_metadata(&rel, MAX_META_BYTES).map_err(|e| {
                UpdaterError::TufVerification {
                    detail: e.to_string(),
                }
            })?
            else {
                break;
            };
            let parsed: SignedMetadata<RootMetadata> =
                serde_json::from_slice(&raw).map_err(|e| UpdaterError::TufVerification {
                    detail: format!("invalid `{rel}`: {e}"),
                })?;
            pending_roots.push(parsed);
        }
        if !pending_roots.is_empty() {
            self.rotate_root_chain(TufRootKind::Project, &pending_roots, now)?;
        }

        let req = TufSyncRequest {
            device_id,
            deployment_id: self.deployment_id.as_deref().unwrap_or("default"),
            is_self_hosted: self.deployment_root.is_none(),
            target_path,
            pinned_version,
            dsse: None,
            now,
            consistent_snapshots,
        };
        let mut staged_trust = self.trust.clone();
        let synced =
            sync_and_verify_tuf_repository(&mut staged_trust, &reader, &req).map_err(|e| {
                UpdaterError::TufVerification {
                    detail: e.to_string(),
                }
            })?;
        if let Some(pers) = &self.persistence {
            crate::tuf_journal::check_persisted_versions(
                &pers.state,
                TufRootKind::Project,
                synced.verification.timestamp_version,
                synced.verification.snapshot_version,
                synced.verification.targets_version,
                synced.verification.binaries_version,
            )?;
        }
        self.trust = staged_trust;
        self.project_root = self.trust.project_root().clone();
        if let Some(pers) = &mut self.persistence {
            crate::tuf_journal::persist_bundle_versions(
                &pers.state_root,
                &pers.signer,
                &mut pers.state,
                TufRootKind::Project,
                (
                    synced.verification.timestamp_version,
                    synced.verification.snapshot_version,
                    synced.verification.targets_version,
                    synced.verification.binaries_version,
                ),
            )?;
        }
        Ok(synced)
    }
}

#[cfg(test)]
#[path = "verify_sync_tests.rs"]
mod tests;
