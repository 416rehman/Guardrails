// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::airgap_journal::{AirgapStateJournal, AirgapTufChain, root_fingerprint};
use crate::dsse::{DsseEnvelope, airgap_manifest_payload_type, verify_dsse_envelope};
use crate::mirror::is_safe_relative_path;
use crate::tuf::UpdateTrust;
use crate::tuf_types::canonical_sha256;

const PATH_MANIFEST_JSON: &str = "meta/airgap-manifest.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutHaltEntry {
    pub pack_id: String,
    pub version: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapBundleEntry {
    pub path: String,
    pub pack_id: String,
    pub version: String,
    pub sha256: String,
    pub length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapBundleManifest {
    pub bundle_id: String,
    pub bundle_version: String,
    pub created_at: Timestamp,
    pub entries: Vec<AirgapBundleEntry>,
    pub halted_releases: Vec<RolloutHaltEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapArtifact {
    pub path: String,
    pub bytes: Vec<u8>,
}

/// What the verifier needs of one archive member: its path, SHA-256 and length, hashed while the
/// member streamed past, so a multi-gigabyte member is never held in memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapArtifactDigest {
    pub path: String,
    pub sha256: String,
    pub length: u64,
}

impl AirgapArtifact {
    #[must_use]
    pub fn digest(&self) -> AirgapArtifactDigest {
        AirgapArtifactDigest {
            path: self.path.clone(),
            sha256: canonical_sha256(&self.bytes),
            length: u64::try_from(self.bytes.len()).unwrap_or(u64::MAX),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "approval", rename_all = "snake_case")]
pub enum BundleApprovalState {
    AwaitingTermsAcceptance,
    TermsAccepted {
        operator_id: String,
        accepted_at: Timestamp,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapVerificationOutcome {
    pub bundle_id: String,
    pub bundle_version: String,
    pub verified_entries: usize,
    pub operator_id: String,
}

#[derive(Debug, Clone, Copy)]
pub struct AirgapBundlePayload<'a> {
    pub envelope: &'a DsseEnvelope,
    pub artifacts: &'a [AirgapArtifact],
}

#[derive(Debug, Clone, Copy)]
pub struct AirgapDigestPayload<'a> {
    pub envelope: &'a DsseEnvelope,
    pub artifacts: &'a [AirgapArtifactDigest],
}

pub fn verify_airgap_bundle(
    trust: &mut UpdateTrust,
    chain: &AirgapTufChain<'_>,
    bundle: &AirgapBundlePayload<'_>,
    approval: &BundleApprovalState,
    external_halts: &[RolloutHaltEntry],
    journal: &mut AirgapStateJournal,
    now: Timestamp,
) -> Result<AirgapVerificationOutcome, UpdateError> {
    let digests: Vec<AirgapArtifactDigest> = bundle
        .artifacts
        .iter()
        .map(AirgapArtifact::digest)
        .collect();
    verify_airgap_digests(
        trust,
        chain,
        &AirgapDigestPayload {
            envelope: bundle.envelope,
            artifacts: &digests,
        },
        approval,
        external_halts,
        journal,
        now,
    )
}

pub fn verify_airgap_digests(
    trust: &mut UpdateTrust,
    chain: &AirgapTufChain<'_>,
    bundle: &AirgapDigestPayload<'_>,
    approval: &BundleApprovalState,
    external_halts: &[RolloutHaltEntry],
    journal: &mut AirgapStateJournal,
    now: Timestamp,
) -> Result<AirgapVerificationOutcome, UpdateError> {
    let BundleApprovalState::TermsAccepted { operator_id, .. } = approval else {
        return Err(UpdateError::TermsNotAccepted);
    };

    if trust.project_root_expires() <= now {
        return Err(UpdateError::MetadataExpired {
            role: "project_root".into(),
            expired_at: trust.project_root_expires().to_string(),
        });
    }

    let mut artifact_map: BTreeMap<&str, &AirgapArtifactDigest> = BTreeMap::new();
    for item in bundle.artifacts {
        validate_relative_bundle_path(&item.path)?;
        if artifact_map.insert(item.path.as_str(), item).is_some() {
            return Err(UpdateError::MalformedMetadata(format!(
                "duplicate artifact path `{}` in air-gap bundle",
                item.path
            )));
        }
    }

    let expected_payload_type = airgap_manifest_payload_type()?;
    if bundle.envelope.payload_type != expected_payload_type {
        return Err(UpdateError::MalformedMetadata(format!(
            "unexpected airgap bundle DSSE payloadType `{}` (expected `{expected_payload_type}`)",
            bundle.envelope.payload_type
        )));
    }

    let payload_bytes = verify_airgap_envelope_role(trust, bundle.envelope)?;
    let manifest_sha256 = canonical_sha256(&payload_bytes);
    let manifest_len = u64::try_from(payload_bytes.len()).unwrap_or(u64::MAX);

    let manifest: AirgapBundleManifest = serde_json::from_slice(&payload_bytes).map_err(|e| {
        UpdateError::MalformedMetadata(format!("invalid airgap bundle manifest JSON: {e}"))
    })?;

    if manifest.entries.is_empty() {
        return Err(UpdateError::MalformedMetadata(
            "airgap bundle manifest has no entries".into(),
        ));
    }

    if let Some(halt) = manifest
        .halted_releases
        .iter()
        .chain(external_halts.iter())
        .find(|h| {
            (h.pack_id == manifest.bundle_id || h.pack_id == "*")
                && h.version == manifest.bundle_version
        })
    {
        return Err(UpdateError::HaltedRelease(format!(
            "{}@{} ({})",
            halt.pack_id, halt.version, halt.reason
        )));
    }

    let mut seen_manifest_paths = BTreeSet::new();
    for entry in &manifest.entries {
        validate_relative_bundle_path(&entry.path)?;
        if !seen_manifest_paths.insert(entry.path.as_str()) {
            return Err(UpdateError::MalformedMetadata(format!(
                "duplicate manifest entry path `{}`",
                entry.path
            )));
        }

        if let Some(halt) = manifest
            .halted_releases
            .iter()
            .chain(external_halts.iter())
            .find(|h| h.pack_id == entry.pack_id && h.version == entry.version)
        {
            return Err(UpdateError::HaltedRelease(format!(
                "{}@{} ({})",
                halt.pack_id, halt.version, halt.reason
            )));
        }

        let Some(actual) = artifact_map.get(entry.path.as_str()) else {
            return Err(UpdateError::ArtifactIntegrity {
                target: entry.path.clone(),
                detail: "artifact missing from air-gap bundle".into(),
            });
        };

        if actual.length != entry.length {
            return Err(UpdateError::ArtifactIntegrity {
                target: entry.path.clone(),
                detail: format!("length {} != expected {}", actual.length, entry.length),
            });
        }

        if actual.sha256 != entry.sha256 {
            return Err(UpdateError::ArtifactIntegrity {
                target: entry.path.clone(),
                detail: format!("sha256 {} != expected {}", actual.sha256, entry.sha256),
            });
        }
    }

    if artifact_map.len() != seen_manifest_paths.len() {
        return Err(UpdateError::ArtifactIntegrity {
            target: manifest.bundle_id,
            detail: "air-gap bundle contains unmanifested artifacts".into(),
        });
    }

    let mut next_trust = trust.clone();
    let mut next_journal = journal.clone();
    let root_fp = root_fingerprint(next_trust.project_root())?;
    let reset = next_journal.check_transition(
        next_trust.project_root(),
        &root_fp,
        chain,
        &manifest,
        &manifest_sha256,
    )?;

    next_trust.verify_project_chain(
        chain.timestamp,
        chain.snapshot,
        chain.targets,
        chain.binaries,
        chain.freshness,
        now,
    )?;
    verify_manifest_target_binding(chain, &manifest_sha256, manifest_len)?;

    next_journal.record_transition(
        next_trust.project_root(),
        root_fp,
        chain,
        &manifest,
        manifest_sha256,
        &reset,
    );
    *trust = next_trust;
    *journal = next_journal;

    Ok(AirgapVerificationOutcome {
        bundle_id: manifest.bundle_id,
        bundle_version: manifest.bundle_version,
        verified_entries: manifest.entries.len(),
        operator_id: operator_id.clone(),
    })
}

fn verify_airgap_envelope_role(
    trust: &UpdateTrust,
    bundle_envelope: &DsseEnvelope,
) -> Result<Vec<u8>, UpdateError> {
    let (bin_keys, bin_threshold) = trust.project_binaries_role_keys()?;
    if bin_threshold < 2 {
        return Err(UpdateError::UnauthorizedRoot(
            "project root TufRole::Binaries must enforce threshold >= 2".into(),
        ));
    }
    verify_dsse_envelope(bundle_envelope, &bin_keys, bin_threshold)
}

fn verify_manifest_target_binding(
    chain: &AirgapTufChain<'_>,
    manifest_sha256: &str,
    manifest_len: u64,
) -> Result<(), UpdateError> {
    let bin_desc = chain
        .binaries
        .and_then(|b| b.signed.targets.get(PATH_MANIFEST_JSON));
    let tgt_desc = chain.targets.signed.targets.get(PATH_MANIFEST_JSON);
    if bin_desc.is_none() && tgt_desc.is_none() {
        return Err(UpdateError::TargetNotFound(format!(
            "TUF targets chain missing `{PATH_MANIFEST_JSON}` descriptor"
        )));
    }
    for desc in [bin_desc, tgt_desc].into_iter().flatten() {
        if desc.sha256 != manifest_sha256 || desc.length != manifest_len {
            return Err(UpdateError::ArtifactIntegrity {
                target: PATH_MANIFEST_JSON.into(),
                detail: "TUF targets descriptor diverges from signed airgap manifest".into(),
            });
        }
    }
    Ok(())
}

fn validate_relative_bundle_path(path: &str) -> Result<(), UpdateError> {
    if !is_safe_relative_path(path) {
        return Err(UpdateError::MalformedMetadata(format!(
            "invalid air-gap bundle path `{path}`"
        )));
    }
    Ok(())
}
