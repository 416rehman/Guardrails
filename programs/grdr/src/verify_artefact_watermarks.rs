// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Anti-rollback watermarks of `grdr verify-artefact`, kept per TUF state directory.

use super::*;

pub(super) const WATERMARK_FILE: &str = "verify-artefact-watermarks.json";
const DESIGNATED_TRUSTED_ROOT_PATHS: &[&str] = &[
    "trusted_root.json",
    "sigstore/trusted_root.json",
    "meta/trusted_root.json",
    "meta/sigstore-trusted-root.json",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct ArtefactTufWatermarks {
    pub(super) root_version: u64,
    pub(super) root_fingerprint: String,
    #[serde(default)]
    pub(super) roles: BTreeMap<TufRole, RootKeyRole>,
    pub(super) timestamp_version: u64,
    pub(super) snapshot_version: u64,
    #[serde(default)]
    pub(crate) role_versions: BTreeMap<TufRole, u64>,
}

pub fn trusted_root_is_pinned_by_targets(
    targets: &SignedMetadata<TargetsMetadata>,
    trusted_root_sha256: &str,
    trusted_root_len: u64,
) -> bool {
    if targets.signed.role != TufRole::Targets {
        return false;
    }
    DESIGNATED_TRUSTED_ROOT_PATHS.iter().any(|path| {
        targets.signed.targets.get(*path).is_some_and(|d| {
            d.role == TufRole::Targets
                && d.signer_class == grdr_update::SignerClass::ProjectContent
                && grdr_update::enforce_root_separation(TufRootKind::Project, TufRole::Targets, d)
                    .is_ok()
                && d.length == trusted_root_len
                && constant_time_eq(d.sha256.as_bytes(), trusted_root_sha256.as_bytes())
        })
    })
}

fn role_label(role: TufRole) -> &'static str {
    match role {
        TufRole::Root => "root",
        TufRole::Timestamp => "timestamp",
        TufRole::Snapshot => "snapshot",
        TufRole::Targets => "targets",
        TufRole::Binaries => "binaries",
        TufRole::Content => "content",
        TufRole::ContentDetection => "content_detection",
        TufRole::ContentPolicy => "content_policy",
        TufRole::ContentAdapters => "content_adapters",
        TufRole::ContentDictionary => "content_dictionary",
        TufRole::IntelBase => "intel_base",
        TufRole::IntelRapid => "intel_rapid",
        TufRole::Rollout => "rollout",
        TufRole::Fleet => "fleet",
        TufRole::PostQuantum => "post_quantum",
        TufRole::Mirror => "mirror",
    }
}

pub(crate) fn load_watermarks(state_dir: &Path) -> Result<ArtefactTufWatermarks, AirgapCliError> {
    let p = state_dir.join(WATERMARK_FILE);
    if !path_exists_nofollow(&p).map_err(|e| AirgapCliError::Io {
        path: p.display().to_string(),
        detail: e.to_string(),
        denied: crate::fs_safe::IoCause::is_permission_denied(&e),
    })? {
        return Ok(ArtefactTufWatermarks::default());
    }
    read_json_meta(&p, "TUF artefact watermarks")
}

pub(crate) fn check_watermarks(
    wm: &ArtefactTufWatermarks,
    root: &PinnedTufRoot,
    ts: &SignedMetadata<TimestampMetadata>,
    snap: &SignedMetadata<SnapshotMetadata>,
    targets: &SignedMetadata<TargetsMetadata>,
) -> Result<(), UpdateError> {
    let root_version = root.metadata.signed.version;
    if root_version == wm.root_version
        && !constant_time_eq(wm.root_fingerprint.as_bytes(), root.fingerprint.as_bytes())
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
    let target_role = targets.signed.role;
    let trusted_target_version = wm.role_versions.get(&target_role).copied().unwrap_or(0);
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
            target_role,
            role_label(target_role),
            targets.signed.version,
            trusted_target_version,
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

#[cfg(test)]
pub(super) fn persist_watermarks(
    state_dir: &Path,
    root: &PinnedTufRoot,
    ts: &SignedMetadata<TimestampMetadata>,
    snap: &SignedMetadata<SnapshotMetadata>,
    targets: &SignedMetadata<TargetsMetadata>,
) -> Result<(), AirgapCliError> {
    persist_watermarks_with_binaries(state_dir, root, ts, snap, targets, None)
}

pub(super) fn persist_watermarks_with_binaries(
    state_dir: &Path,
    root: &PinnedTufRoot,
    ts: &SignedMetadata<TimestampMetadata>,
    snap: &SignedMetadata<SnapshotMetadata>,
    targets: &SignedMetadata<TargetsMetadata>,
    binaries: Option<&SignedMetadata<TargetsMetadata>>,
) -> Result<(), AirgapCliError> {
    ensure_safe_dir_all(state_dir, true).map_err(|e| AirgapCliError::Io {
        path: state_dir.display().to_string(),
        detail: e.to_string(),
        denied: crate::fs_safe::IoCause::is_permission_denied(&e),
    })?;
    let _lock = acquire_state_dir_lock(state_dir).map_err(|e| AirgapCliError::Io {
        path: state_dir.display().to_string(),
        detail: e.to_string(),
        denied: crate::fs_safe::IoCause::is_permission_denied(&e),
    })?;
    let mut wm = load_watermarks(state_dir)?;
    check_watermarks(&wm, root, ts, snap, targets)?;
    if let Some(bin) = binaries {
        check_watermarks(&wm, root, ts, snap, bin)?;
    }
    if root.metadata.signed.version > wm.root_version {
        let reset = roles_to_reset(&wm.roles, &root.metadata.signed.roles);
        for role in reset {
            wm.role_versions.remove(&role);
        }
    }
    wm.root_version = root.metadata.signed.version;
    wm.root_fingerprint = root.fingerprint.clone();
    wm.roles = root.metadata.signed.roles.clone();
    wm.timestamp_version = ts.signed.version;
    wm.snapshot_version = snap.signed.version;
    wm.role_versions
        .insert(targets.signed.role, targets.signed.version);
    if let Some(bin) = binaries {
        wm.role_versions.insert(bin.signed.role, bin.signed.version);
    }
    let bytes =
        serde_json::to_vec_pretty(&wm).map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    atomic_write_bytes(&state_dir.join(WATERMARK_FILE), &bytes, true).map_err(|e| {
        AirgapCliError::Io {
            path: state_dir.display().to_string(),
            detail: e.to_string(),
            denied: crate::fs_safe::IoCause::is_permission_denied(&e),
        }
    })
}
