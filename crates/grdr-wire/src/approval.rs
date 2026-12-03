// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Shared signed approval statements and enrolled-key verification.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::Sha256Hasher;
use grdr_crypto::approver::{ApproverKeyAlgorithm, verify_approver_signature};
use grdr_model::{ActionClass, ApprovalGrade, Grant, GrantScope};
use serde::{Deserialize, Serialize};

pub use grdr_schema::special_actions::{
    FREEZE_TARGET, RESUME_TARGET, SpecialActionClass, rule_id_for_class, special_action_class,
};

pub const RELOAD_TARGET: &str = "local-policy";
const STATEMENT_DOMAIN: &[u8] = b"grdr.stepup.v1\0";

#[derive(Debug, thiserror::Error)]
#[error("{code}: {0}", code = crate::CODE_WIRE_CRYPTO)]
pub struct ApprovalProofError(String);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMethod {
    UserClick,
    WindowsHello,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofAlgorithm {
    RsaPkcs1Sha256,
    EcdsaP256Sha256,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementPurpose {
    Grant,
    KillSwitch,
    JoinTeam,
    RevokeGrant,
    Reload,
}

/// Field order is part of the signed payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalStatement {
    pub purpose: StatementPurpose,
    pub device_id: String,
    pub request_id: String,
    pub receipt_id: String,
    pub daemon_challenge: String,
    pub rule_id: String,
    pub session_id: String,
    pub action_class: ActionClass,
    pub target_pattern: String,
    pub scope: GrantScope,
    pub grade: ApprovalGrade,
    pub issued_at_unix_ms: u64,
    pub action_digest: String,
    pub summary: String,
    pub expires_at: Option<jiff::Timestamp>,
    pub remaining_uses: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpProof {
    pub method: VerificationMethod,
    pub algorithm: ProofAlgorithm,
    pub credential_id: String,
    pub signature_b64: String,
}

/// Device commands carry the prepared statement. A grant supplies its own fields to the verifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpNote {
    pub summary: String,
    pub action_digest: String,
    pub receipt_id: String,
    pub daemon_challenge: String,
    pub statement: Option<ApprovalStatement>,
    pub proof: Option<StepUpProof>,
}

/// Public credential exported for enrollment by a device administrator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverEnrolment {
    pub credential_id: String,
    pub algorithm: ProofAlgorithm,
    pub public_key_b64: String,
    /// Platform attestation for enrollments that require hardware-backed keys.
    pub attestation_b64: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledApprover {
    pub credential_id: String,
    pub algorithm: ProofAlgorithm,
    pub public_key: Vec<u8>,
    pub max_grade: ApprovalGrade,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedProof {
    pub credential_id: String,
    pub grade: ApprovalGrade,
}

impl ApproverEnrolment {
    pub fn into_platform_key(self) -> Result<EnrolledApprover, ApprovalProofError> {
        let public_key = B64
            .decode(&self.public_key_b64)
            .map_err(|_| ApprovalProofError("invalid enrolment public key encoding".to_owned()))?;
        if self.credential_id.is_empty() || public_key.is_empty() {
            return Err(ApprovalProofError(
                "incomplete approver enrolment".to_owned(),
            ));
        }
        Ok(EnrolledApprover {
            credential_id: self.credential_id,
            algorithm: self.algorithm,
            public_key,
            max_grade: ApprovalGrade::G1,
        })
    }
}

impl ApprovalStatement {
    #[must_use]
    pub fn for_grant(grant: &Grant, note: &StepUpNote) -> Self {
        let issued_at_unix_ms = u64::try_from(grant.granted_at.as_millisecond()).unwrap_or(0);
        Self {
            purpose: StatementPurpose::Grant,
            device_id: grant.device_id.clone(),
            request_id: grant.grant_id.clone(),
            receipt_id: note.receipt_id.clone(),
            daemon_challenge: note.daemon_challenge.clone(),
            rule_id: grant.rule_id.clone(),
            session_id: grant.session_id.clone(),
            action_class: grant.action_class,
            target_pattern: grant.target_pattern.clone(),
            scope: grant.scope,
            grade: grant.grade,
            issued_at_unix_ms,
            action_digest: note.action_digest.clone(),
            summary: note.summary.clone(),
            expires_at: grant.expires_at,
            remaining_uses: grant.remaining_uses,
        }
    }

    pub fn challenge(&self) -> Result<[u8; 32], ApprovalProofError> {
        let body = serde_json::to_vec(self)
            .map_err(|e| ApprovalProofError(format!("encode approval statement failed: {e}")))?;
        let mut hasher = Sha256Hasher::new();
        hasher.update(STATEMENT_DOMAIN);
        hasher.update(&body);
        Ok(hasher.finalize_digest())
    }
}

pub fn verify_proof(
    statement: &ApprovalStatement,
    proof: &StepUpProof,
    enrolled: &[EnrolledApprover],
) -> Result<VerifiedProof, ApprovalProofError> {
    if statement.receipt_id.trim().is_empty() || statement.daemon_challenge.trim().is_empty() {
        return Err(ApprovalProofError(
            "a proof must name a daemon receipt and a daemon challenge".to_owned(),
        ));
    }
    let approver = enrolled
        .iter()
        .find(|a| a.credential_id == proof.credential_id)
        .ok_or_else(|| ApprovalProofError("approver credential is not enrolled".to_owned()))?;
    if proof.method != VerificationMethod::WindowsHello || approver.algorithm != proof.algorithm {
        return Err(ApprovalProofError(
            "proof algorithm does not match the enrolled credential".to_owned(),
        ));
    }
    if statement.grade > approver.max_grade {
        return Err(ApprovalProofError(
            "enrolled credential cannot satisfy the requested grade".to_owned(),
        ));
    }
    let signature = B64
        .decode(proof.signature_b64.as_bytes())
        .map_err(|e| ApprovalProofError(format!("proof signature is not base64: {e}")))?;
    let challenge = statement.challenge()?;
    let algorithm = match approver.algorithm {
        ProofAlgorithm::RsaPkcs1Sha256 => ApproverKeyAlgorithm::RsaPkcs1Sha256,
        ProofAlgorithm::EcdsaP256Sha256 => ApproverKeyAlgorithm::EcdsaP256Sha256,
    };
    verify_approver_signature(algorithm, &approver.public_key, &challenge, &signature).map_err(
        |_| ApprovalProofError("proof signature does not match the statement".to_owned()),
    )?;
    Ok(VerifiedProof {
        credential_id: approver.credential_id.clone(),
        grade: statement.grade,
    })
}
