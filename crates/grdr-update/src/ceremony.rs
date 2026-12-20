// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::SigningKeypair;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::ceremony_custody::KeyCustody;
pub use crate::mirror::{
    MirrorConvergenceReport, MirrorExportKind, MirrorExportPlan, evaluate_mirror_convergence,
    evaluate_mirror_convergence_scoped, plan_mirror_export,
};
use crate::tuf_types::{
    FreshnessStatement, RootMetadata, SignatureAlgorithm, SignedMetadata, SnapshotMetadata,
    TufRole, TufRootKind, canonical_json, canonical_sha256, sign_metadata, validate_deployment_id,
    verify_role_signatures,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeremonyParticipant {
    pub participant_id: String,
    pub role: String,
    pub environment: String,
    /// How the private key is held; hardware and KMS keys are named by their Keys back end.
    pub custody: KeyCustody,
    pub key_id: String,
    pub public_key_b64: String,
    pub algorithm: SignatureAlgorithm,
    pub signed_root: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeremonyTranscript {
    pub ceremony_id: String,
    pub root_kind: TufRootKind,
    pub root_version: u64,
    pub created_at: Timestamp,
    pub root_sha256: String,
    pub root_fingerprint: String,
    pub participants: Vec<CeremonyParticipant>,
    pub signature_key_ids: Vec<String>,
    pub redaction_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCeremonyBundle {
    pub signed_root: SignedMetadata<RootMetadata>,
    pub transcript: CeremonyTranscript,
}

pub struct FreshnessVouchRequest<'a> {
    pub deployment_root: &'a RootMetadata,
    pub fleet_signers: &'a [&'a SigningKeypair],
    pub deployment_id: &'a str,
    pub project_root_version: u64,
    pub project_snapshot: &'a SnapshotMetadata,
    pub imported_at: Timestamp,
    pub issued_at: Timestamp,
    pub expires: Timestamp,
}

pub fn issue_freshness_vouch(
    req: &FreshnessVouchRequest<'_>,
) -> Result<SignedMetadata<FreshnessStatement>, UpdateError> {
    validate_deployment_id(req.deployment_id)?;
    if req.deployment_root.root_kind != TufRootKind::Deployment {
        return Err(UpdateError::UnauthorizedRoot(
            "freshness vouch requires TufRootKind::Deployment root".into(),
        ));
    }
    if req.deployment_root.expires <= req.issued_at {
        return Err(UpdateError::MetadataExpired {
            role: "deployment::root".into(),
            expired_at: req.deployment_root.expires.to_string(),
        });
    }
    if req.expires <= req.issued_at {
        return Err(UpdateError::MetadataExpired {
            role: "freshness_statement".into(),
            expired_at: req.expires.to_string(),
        });
    }
    let snapshot_bytes = canonical_json(req.project_snapshot)?;
    let stmt = FreshnessStatement {
        deployment_id: req.deployment_id.to_owned(),
        project_root_version: req.project_root_version,
        project_snapshot_version: req.project_snapshot.version,
        project_snapshot_sha256: canonical_sha256(&snapshot_bytes),
        imported_at: req.imported_at,
        issued_at: req.issued_at,
        expires: req.expires,
    };
    let signed = sign_metadata(stmt, req.fleet_signers)?;
    verify_role_signatures(req.deployment_root, TufRole::Fleet, &signed)?;
    Ok(signed)
}

pub(crate) fn build_transcript(
    ceremony_id: &str,
    created_at: Timestamp,
    participants: Vec<CeremonyParticipant>,
    signed_root: &SignedMetadata<RootMetadata>,
) -> Result<CeremonyTranscript, UpdateError> {
    let root_sha256 = canonical_sha256(&canonical_json(&signed_root.signed)?);
    let transcript = CeremonyTranscript {
        ceremony_id: ceremony_id.to_owned(),
        root_kind: signed_root.signed.root_kind,
        root_version: signed_root.signed.version,
        created_at,
        root_fingerprint: format!("fp_{root_sha256}"),
        root_sha256,
        participants,
        signature_key_ids: signed_root
            .signatures
            .iter()
            .map(|s| s.keyid.clone())
            .collect(),
        redaction_verified: true,
    };
    let serialized = serde_json::to_string(&transcript).map_err(|e| {
        UpdateError::MalformedMetadata(format!("transcript serialization failed: {e}"))
    })?;
    if serialized.contains("PRIVATE KEY") || serialized.contains("seed_b64") {
        return Err(UpdateError::MalformedMetadata(
            "secret key material detected in ceremony transcript".into(),
        ));
    }
    Ok(transcript)
}
