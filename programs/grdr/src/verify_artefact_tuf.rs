// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Pinned TUF root, target chain, anti-rollback watermarks, signed release manifest and platform
//! attestation checks for `grdr verify-artefact`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use grdr_crypto::constant_time_eq;
use grdr_update::{
    DsseEnvelope, DsseLimits, FreshnessStatement, RootKeyRole, RootMetadata, SignedMetadata,
    SnapshotMetadata, TargetSubject, TargetsMetadata, TimestampMetadata, TufRole, TufRootKind,
    UpdateError, UpdateTrust, canonical_sha256, roles_to_reset, verify_dsse_envelope_with_limits,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::airgap::AirgapCliError;
use crate::airgap::verify_artefact_sigstore::ReleaseIdentity;
use crate::airgap::verify_artefact_types::{
    PLATFORM_SIG_PAYLOAD_TYPE, PlatformSignaturePayload, PlatformSignatureStatus,
    RELEASE_MANIFEST_PAYLOAD_TYPE, SignedPlatformSignatureAttestation,
};
use crate::airgap_bundle::root_fingerprint;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{
    acquire_state_dir_lock, atomic_write_bytes, ensure_safe_dir_all, path_exists_nofollow,
    read_bounded_regular,
};

#[path = "verify_artefact_watermarks.rs"]
mod watermarks;
#[cfg(test)]
use watermarks::persist_watermarks;
use watermarks::persist_watermarks_with_binaries;
pub use watermarks::trusted_root_is_pinned_by_targets;
pub(crate) use watermarks::{check_watermarks, load_watermarks};

#[derive(Debug, Clone, Default)]
pub struct VerifyArtefactTufInputs<'a> {
    pub tuf_root: Option<&'a Path>,
    pub expected_root_fingerprint: Option<&'a str>,
    pub tuf_timestamp: Option<&'a Path>,
    pub tuf_snapshot: Option<&'a Path>,
    pub tuf_targets: Option<&'a Path>,
    pub deployment_root: Option<&'a Path>,
    pub expected_deployment_root_fingerprint: Option<&'a str>,
    pub tuf_freshness: Option<&'a Path>,
    pub deployment_id: Option<&'a str>,
    pub tuf_state_dir: Option<&'a Path>,
    pub release_manifest_dsse: Option<&'a Path>,
}

#[derive(Debug, Clone)]
pub struct PinnedTufRoot {
    pub metadata: SignedMetadata<RootMetadata>,
    pub file_sha256: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone)]
pub struct PendingTufWatermarks {
    state_dir: PathBuf,
    root: PinnedTufRoot,
    timestamp: SignedMetadata<TimestampMetadata>,
    snapshot: SignedMetadata<SnapshotMetadata>,
    targets: SignedMetadata<TargetsMetadata>,
    binaries: Option<SignedMetadata<TargetsMetadata>>,
}

#[derive(Debug, Clone)]
pub struct VerifiedTufChain {
    pub targets: SignedMetadata<TargetsMetadata>,
    pub pending_watermarks: Option<PendingTufWatermarks>,
}

pub struct ManifestBinding<'a> {
    pub manifest_path: &'a Path,
    pub manifest_dsse_path: Option<&'a Path>,
    pub root: Option<&'a PinnedTufRoot>,
    pub verified_targets: Option<&'a SignedMetadata<TargetsMetadata>>,
    pub trusted_root_sha256: &'a str,
    pub identity: &'a ReleaseIdentity,
    pub artefact_sha256: &'a str,
    pub now: Timestamp,
}

impl PendingTufWatermarks {
    pub(crate) fn new(
        state_dir: PathBuf,
        root: PinnedTufRoot,
        timestamp: SignedMetadata<TimestampMetadata>,
        snapshot: SignedMetadata<SnapshotMetadata>,
        targets: SignedMetadata<TargetsMetadata>,
        binaries: Option<SignedMetadata<TargetsMetadata>>,
    ) -> Self {
        Self {
            state_dir,
            root,
            timestamp,
            snapshot,
            targets,
            binaries,
        }
    }

    pub fn commit(self) -> Result<(), AirgapCliError> {
        persist_watermarks_with_binaries(
            &self.state_dir,
            &self.root,
            &self.timestamp,
            &self.snapshot,
            &self.targets,
            self.binaries.as_ref(),
        )
    }
}

pub fn load_pinned_tuf_root(
    root_path: &Path,
    expected_fingerprint: Option<&str>,
    now: Timestamp,
) -> Result<PinnedTufRoot, AirgapCliError> {
    let Some(expected) = expected_fingerprint else {
        return Err(UpdateError::UnauthorizedRoot(
            "--tuf-root requires --expected-root-fingerprint: print it from the ceremony transcript and confirm it out of band"
                .into(),
        )
        .into());
    };
    let raw = read_file_bounded(root_path, airgap_limits()?.max_meta_json_bytes)?;
    let metadata: SignedMetadata<RootMetadata> = serde_json::from_slice(&raw)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid TUF root: {e}")))?;
    let fingerprint = root_fingerprint(&metadata.signed)?;
    if !constant_time_eq(fingerprint.as_bytes(), expected.as_bytes()) {
        return Err(UpdateError::UnauthorizedRoot(format!(
            "TUF root fingerprint {fingerprint} does not match --expected-root-fingerprint"
        ))
        .into());
    }
    UpdateTrust::new(metadata.clone(), now)?;
    Ok(PinnedTufRoot {
        metadata,
        file_sha256: canonical_sha256(&raw),
        fingerprint,
    })
}

fn load_pinned_deployment_root(
    root_path: &Path,
    expected_fingerprint: Option<&str>,
) -> Result<SignedMetadata<RootMetadata>, AirgapCliError> {
    let Some(expected) = expected_fingerprint else {
        return Err(UpdateError::UnauthorizedRoot(
            "--deployment-root requires --expected-deployment-root-fingerprint: confirm it out of band"
                .into(),
        )
        .into());
    };
    let metadata: SignedMetadata<RootMetadata> = read_json_meta(root_path, "deployment root")?;
    if metadata.signed.root_kind != TufRootKind::Deployment {
        return Err(UpdateError::UnauthorizedRoot(
            "--deployment-root must contain a deployment TUF root".into(),
        )
        .into());
    }
    let fingerprint = root_fingerprint(&metadata.signed)?;
    if !constant_time_eq(fingerprint.as_bytes(), expected.as_bytes()) {
        return Err(UpdateError::UnauthorizedRoot(format!(
            "deployment root fingerprint {fingerprint} does not match --expected-deployment-root-fingerprint"
        ))
        .into());
    }
    Ok(metadata)
}

pub fn verify_tuf_targets_chain(
    targets_path: &Path,
    root: &PinnedTufRoot,
    tuf: &VerifyArtefactTufInputs<'_>,
    artefact_bytes: &[u8],
    artefact_sha256: &str,
    now: Timestamp,
) -> Result<VerifiedTufChain, AirgapCliError> {
    let (Some(ts_path), Some(snap_path)) = (tuf.tuf_timestamp, tuf.tuf_snapshot) else {
        return Err(UpdateError::UnauthorizedRoot(
            "--tuf-targets requires --tuf-root, --tuf-timestamp, and --tuf-snapshot".into(),
        )
        .into());
    };
    if let Some(dep_id) = tuf.deployment_id {
        grdr_update::validate_deployment_id(dep_id)?;
    }
    if tuf.deployment_root.is_none() && tuf.expected_deployment_root_fingerprint.is_some() {
        return Err(UpdateError::UnauthorizedRoot(
            "--expected-deployment-root-fingerprint requires --deployment-root".into(),
        )
        .into());
    }
    let ts_meta: SignedMetadata<TimestampMetadata> = read_json_meta(ts_path, "TUF timestamp")?;
    let snap_meta: SignedMetadata<SnapshotMetadata> = read_json_meta(snap_path, "TUF snapshot")?;
    let targets_meta: SignedMetadata<TargetsMetadata> =
        read_json_meta(targets_path, "TUF targets")?;
    let dep_root = tuf
        .deployment_root
        .map(|p| load_pinned_deployment_root(p, tuf.expected_deployment_root_fingerprint))
        .transpose()?;
    let freshness = tuf
        .tuf_freshness
        .map(|p| read_json_meta::<SignedMetadata<FreshnessStatement>>(p, "freshness statement"))
        .transpose()?;

    if let Some(state_dir) = tuf.tuf_state_dir {
        let wm = load_watermarks(state_dir)?;
        check_watermarks(&wm, root, &ts_meta, &snap_meta, &targets_meta)?;
    }

    let mut trust = UpdateTrust::new(root.metadata.clone(), now)?;
    if let Some(dep) = dep_root {
        trust = trust.with_deployment_root(dep, now)?;
    }
    if let Some(dep_id) = tuf.deployment_id {
        trust = trust.with_deployment_id(dep_id)?;
    }
    if targets_meta.signed.role == TufRole::Targets {
        trust.verify_project_chain(
            &ts_meta,
            &snap_meta,
            &targets_meta,
            None,
            freshness.as_ref(),
            now,
        )?;
    } else {
        trust.verify_project_timestamp_snapshot(&ts_meta, &snap_meta, freshness.as_ref(), now)?;
    }
    let matched_path = targets_meta
        .signed
        .targets
        .iter()
        .find(|(_, d)| d.sha256 == artefact_sha256)
        .map(|(p, _)| p.clone())
        .ok_or_else(|| {
            UpdateError::TargetNotFound(format!(
                "sha256:{artefact_sha256} not found in TUF targets"
            ))
        })?;
    trust.verify_targets_digest_attestation(
        TufRootKind::Project,
        &snap_meta,
        &targets_meta,
        freshness.as_ref(),
        &TargetSubject {
            path: &matched_path,
            bytes: artefact_bytes,
        },
        now,
    )?;
    let pending_watermarks = tuf.tuf_state_dir.map(|state_dir| PendingTufWatermarks {
        state_dir: state_dir.to_path_buf(),
        root: root.clone(),
        timestamp: ts_meta,
        snapshot: snap_meta,
        targets: targets_meta.clone(),
        binaries: None,
    });
    Ok(VerifiedTufChain {
        targets: targets_meta,
        pending_watermarks,
    })
}

pub fn verify_release_manifest_binding(
    binding: &ManifestBinding<'_>,
) -> Result<(), AirgapCliError> {
    let ManifestBinding {
        manifest_path,
        manifest_dsse_path,
        root,
        verified_targets,
        trusted_root_sha256,
        identity,
        artefact_sha256,
        now,
    } = *binding;
    let raw = read_file_bounded(manifest_path, airgap_limits()?.max_meta_json_bytes)?;
    let manifest_sha = canonical_sha256(&raw);
    let verified_payload = if let Some(dsse_path) = manifest_dsse_path {
        let Some(root) = root else {
            return Err(UpdateError::UnauthorizedRoot(
                "--release-manifest-dsse requires --tuf-root".into(),
            )
            .into());
        };
        let env: DsseEnvelope = read_json_meta(dsse_path, "release-manifest DSSE")?;
        if env.payload_type != RELEASE_MANIFEST_PAYLOAD_TYPE {
            return Err(UpdateError::MalformedMetadata(format!(
                "unexpected release-manifest DSSE payloadType `{}`",
                env.payload_type
            ))
            .into());
        }
        let payload = verify_binaries_quorum(&env, root, now)?;
        if payload != raw {
            return Err(UpdateError::ArtifactIntegrity {
                target: manifest_path.display().to_string(),
                detail: "release-manifest bytes diverge from signed DSSE payload".into(),
            }
            .into());
        }
        payload
    } else if let Some(targets_meta) = verified_targets {
        let len_u64 = u64::try_from(raw.len()).unwrap_or(u64::MAX);
        if !targets_meta
            .signed
            .targets
            .values()
            .any(|d| d.sha256 == manifest_sha && d.length == len_u64)
        {
            return Err(UpdateError::UnauthorizedRoot(
                "unsigned release-manifest not attested in verified --tuf-targets".into(),
            )
            .into());
        }
        raw
    } else {
        return Err(UpdateError::UnauthorizedRoot(
            "--release-manifest requires --release-manifest-dsse + --tuf-root or verified --tuf-targets attestation"
                .into(),
        )
        .into());
    };
    check_manifest_content(
        &verified_payload,
        manifest_path,
        root,
        trusted_root_sha256,
        identity,
        artefact_sha256,
    )
}

fn check_manifest_content(
    verified_payload: &[u8],
    manifest_path: &Path,
    root: Option<&PinnedTufRoot>,
    trusted_root_sha256: &str,
    identity: &ReleaseIdentity,
    artefact_sha256: &str,
) -> Result<(), AirgapCliError> {
    let val: serde_json::Value = serde_json::from_slice(verified_payload)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid release-manifest: {e}")))?;
    let anchor = val.get("trusted_root").ok_or_else(|| {
        UpdateError::UnauthorizedRoot(
            "verified release-manifest missing required trusted_root anchor".into(),
        )
    })?;
    let manifest_hash = anchor
        .get("sigstore_trusted_root_sha256")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            UpdateError::MalformedMetadata(
                "manifest trusted_root missing sigstore_trusted_root_sha256".into(),
            )
        })?;
    if !constant_time_eq(manifest_hash.as_bytes(), trusted_root_sha256.as_bytes()) {
        return Err(UpdateError::MixAndMatchDetected(
            "release-manifest sigstore_trusted_root_sha256 mismatches pinned trusted root".into(),
        )
        .into());
    }
    if let Some(root) = root {
        let version = anchor.get("tuf_root_version").and_then(|v| v.as_u64());
        let file_sha = anchor.get("tuf_root_sha256").and_then(|v| v.as_str());
        let bound = version == Some(root.metadata.signed.version)
            && file_sha
                .is_some_and(|s| constant_time_eq(s.as_bytes(), root.file_sha256.as_bytes()));
        if !bound {
            return Err(UpdateError::MixAndMatchDetected(
                "release-manifest TUF root digest or version mismatches pinned --tuf-root".into(),
            )
            .into());
        }
    }
    let oidc = val.get("oidc").and_then(|v| v.as_object()).ok_or_else(|| {
        UpdateError::UnauthorizedRoot(
            "verified release-manifest missing required oidc provenance constraints".into(),
        )
    })?;
    let field = |key: &str| oidc.get(key).and_then(|v| v.as_str());
    let identity_matches = field("issuer") == Some(identity.issuer.as_str())
        && field("repository") == Some(identity.repository.as_str())
        && field("workflow_path") == Some(identity.workflow_path.as_str())
        && field("source_ref") == Some(identity.source_ref.as_str());
    if !identity_matches {
        return Err(UpdateError::UnauthorizedRoot(
            "release-manifest provenance constraints mismatch the pinned release identity".into(),
        )
        .into());
    }
    let hex_prefixed = format!("sha256:{artefact_sha256}");
    let listed = val
        .get("artefacts")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                let sha = item.get("sha256").and_then(|s| s.as_str()).unwrap_or("");
                let digest = item.get("digest").and_then(|s| s.as_str()).unwrap_or("");
                sha == artefact_sha256 || digest == hex_prefixed || digest == artefact_sha256
            })
        });
    if !listed {
        return Err(UpdateError::ArtifactIntegrity {
            target: manifest_path.display().to_string(),
            detail: format!("artefact sha256 {artefact_sha256} not present in release-manifest"),
        }
        .into());
    }
    Ok(())
}

pub fn resolve_platform_sig_status(
    platform_sig_path: Option<&Path>,
    artefact_sha256: &str,
    root: Option<&PinnedTufRoot>,
    identity: &ReleaseIdentity,
    now: Timestamp,
) -> Result<PlatformSignatureStatus, AirgapCliError> {
    let Some(path) = platform_sig_path else {
        return Ok(PlatformSignatureStatus::NotPlatformSigned);
    };
    let signed: SignedPlatformSignatureAttestation =
        read_json_meta(path, "platform signature attestation")?;
    if signed.dsse_envelope.payload_type != PLATFORM_SIG_PAYLOAD_TYPE {
        return Err(UpdateError::MalformedMetadata(format!(
            "unexpected platform attestation payloadType `{}`",
            signed.dsse_envelope.payload_type
        ))
        .into());
    }
    let Some(root) = root else {
        return Err(UpdateError::UnauthorizedRoot(
            "platform signature attestation requires --tuf-root for the Binaries quorum".into(),
        )
        .into());
    };
    let payload_bytes = verify_binaries_quorum(&signed.dsse_envelope, root, now)?;
    let payload: PlatformSignaturePayload =
        serde_json::from_slice(&payload_bytes).map_err(|e| {
            UpdateError::MalformedMetadata(format!("invalid platform signature payload JSON: {e}"))
        })?;
    if !constant_time_eq(
        payload.artefact_sha256.as_bytes(),
        artefact_sha256.as_bytes(),
    ) {
        return Err(UpdateError::ArtifactIntegrity {
            target: path.display().to_string(),
            detail: "platform signature attestation bound to different artefact sha256".into(),
        }
        .into());
    }
    if payload.issuer != identity.issuer || payload.signer_subject != identity.repository {
        return Err(UpdateError::UnauthorizedRoot(
            "platform signature attestation publisher identity fails policy".into(),
        )
        .into());
    }
    if payload.verified_at > root.metadata.signed.expires {
        return Err(UpdateError::MetadataExpired {
            role: "platform-signature-authority".into(),
            expired_at: root.metadata.signed.expires.to_string(),
        }
        .into());
    }
    Ok(payload.status)
}

fn verify_binaries_quorum(
    env: &DsseEnvelope,
    root: &PinnedTufRoot,
    now: Timestamp,
) -> Result<Vec<u8>, AirgapCliError> {
    let trust = UpdateTrust::new(root.metadata.clone(), now)?;
    let (keys, threshold) = trust.project_binaries_role_keys()?;
    Ok(verify_dsse_envelope_with_limits(
        env,
        &keys,
        threshold,
        &DsseLimits::from_limits()?,
    )?)
}

pub fn read_file_bounded(path: &Path, max: u64) -> Result<Vec<u8>, AirgapCliError> {
    read_bounded_regular(path, max).map_err(|e| AirgapCliError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
        denied: crate::fs_safe::IoCause::is_permission_denied(&e),
    })
}

pub fn read_json_meta<T: for<'de> Deserialize<'de>>(
    path: &Path,
    label: &str,
) -> Result<T, AirgapCliError> {
    let raw = read_file_bounded(path, airgap_limits()?.max_meta_json_bytes)?;
    serde_json::from_slice(&raw)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid {label}: {e}")).into())
}

#[cfg(test)]
#[path = "verify_artefact_tuf_tests.rs"]
mod tests;
