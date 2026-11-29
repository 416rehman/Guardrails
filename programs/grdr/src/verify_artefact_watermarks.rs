// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Anti-rollback watermarks of `grdr verify-artefact`, kept per TUF state directory.

use super::*;

pub(super) const WATERMARK_FILE: &str = "verify-artefact-watermarks.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct ArtefactTufWatermarks {
    pub(super) root_version: u64,
    pub(super) root_fingerprint: String,
    #[serde(default)]
    pub(super) roles: BTreeMap<TufRole, RootKeyRole>,
    pub(super) timestamp_version: u64,
    pub(super) snapshot_version: u64,
    pub(super) targets_version: u64,
}

pub(super) fn load_watermarks(state_dir: &Path) -> Result<ArtefactTufWatermarks, AirgapCliError> {
    let p = state_dir.join(WATERMARK_FILE);
    if std::fs::symlink_metadata(&p).is_err() {
        return Ok(ArtefactTufWatermarks::default());
    }
    read_json_meta(&p, "TUF artefact watermarks")
}

pub(super) fn check_watermarks(
    wm: &ArtefactTufWatermarks,
    root: &PinnedTufRoot,
    ts: &SignedMetadata<TimestampMetadata>,
    snap: &SignedMetadata<SnapshotMetadata>,
    targets: &SignedMetadata<TargetsMetadata>,
) -> Result<(), UpdateError> {
    let root_version = root.metadata.signed.version;
    if root_version == wm.root_version
        && !wm.root_fingerprint.is_empty()
        && wm.root_fingerprint != root.fingerprint
    {
        return Err(UpdateError::MixAndMatchDetected(format!(
            "TUF root version {root_version} differs from the root recorded in the state directory"
        )));
    }
    let reset = if root_version > wm.root_version {
        roles_to_reset(&wm.roles, &root.metadata.signed.roles)
    } else {
        BTreeSet::new()
    };
    let checks = [
        (TufRole::Root, "root", root_version, wm.root_version),
        (
            TufRole::Timestamp,
            "timestamp",
            ts.signed.version,
            wm.timestamp_version,
        ),
        (
            TufRole::Snapshot,
            "snapshot",
            snap.signed.version,
            wm.snapshot_version,
        ),
        (
            TufRole::Targets,
            "targets",
            targets.signed.version,
            wm.targets_version,
        ),
    ];
    for (role, label, found, trusted) in checks {
        if found < trusted && !reset.contains(&role) {
            return Err(UpdateError::RollbackDetected {
                role: label.to_owned(),
                found,
                trusted,
            });
        }
    }
    Ok(())
}

pub(super) fn persist_watermarks(
    state_dir: &Path,
    root: &PinnedTufRoot,
    ts: &SignedMetadata<TimestampMetadata>,
    snap: &SignedMetadata<SnapshotMetadata>,
    targets: &SignedMetadata<TargetsMetadata>,
) -> Result<(), AirgapCliError> {
    ensure_safe_dir_all(state_dir, false).map_err(|e| AirgapCliError::Io {
        path: state_dir.display().to_string(),
        detail: e.to_string(),
    })?;
    let wm = ArtefactTufWatermarks {
        root_version: root.metadata.signed.version,
        root_fingerprint: root.fingerprint.clone(),
        roles: root.metadata.signed.roles.clone(),
        timestamp_version: ts.signed.version,
        snapshot_version: snap.signed.version,
        targets_version: targets.signed.version,
    };
    let bytes =
        serde_json::to_vec_pretty(&wm).map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    atomic_write_bytes(&state_dir.join(WATERMARK_FILE), &bytes, false).map_err(|e| {
        AirgapCliError::Io {
            path: state_dir.display().to_string(),
            detail: e.to_string(),
        }
    })
}
