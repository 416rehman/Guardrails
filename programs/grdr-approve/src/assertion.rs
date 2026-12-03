// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Step-up evidence the daemon can verify without trusting the caller.
//!
//! A person's approval is a signature, made by a key that only unlocks after OS user presence,
//! over a statement that names exactly what was approved. The daemon recomputes the statement
//! from the grant (or command) it received and checks the signature against the approver keys
//! it has enrolled. Nothing here depends on the executable or name of the process that asks.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::Sha256Hasher;
use grdr_crypto::approver::{ApproverKeyAlgorithm, verify_approver_signature};
use grdr_model::{ActionClass, ApprovalGrade, Grant, GrantScope};
use serde::{Deserialize, Serialize};

use crate::error::ApproveError;

const STATEMENT_DOMAIN: &[u8] = b"grdr.stepup.v1\0";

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
    WidenRule,
}

/// What the person approved. Field order is the wire order: do not reorder.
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
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpProof {
    pub method: VerificationMethod,
    pub algorithm: ProofAlgorithm,
    pub credential_id: String,
    pub signature_b64: String,
}

/// Carried in `Grant.note` or in the command argument. For a grant the daemon rebuilds the
/// statement from the grant plus the fields here; for a device command `statement` carries every
/// field, and the daemon checks each one against the request it holds before verifying the proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpNote {
    pub summary: String,
    pub action_digest: String,
    pub receipt_id: String,
    pub daemon_challenge: String,
    pub statement: Option<ApprovalStatement>,
    pub proof: Option<StepUpProof>,
}

/// Public half of an approver key, as handed to whatever enrols approvers with the daemon.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverEnrolment {
    pub credential_id: String,
    pub algorithm: ProofAlgorithm,
    pub public_key_b64: String,
    /// Key attestation from the platform, so the daemon can require a hardware-backed key.
    pub attestation_b64: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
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
        }
    }

    pub fn challenge(&self) -> Result<[u8; 32], ApproveError> {
        let body = serde_json::to_vec(self).map_err(|e| {
            ApproveError::StepUpFailed(format!("encode approval statement failed: {e}"))
        })?;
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
) -> Result<VerifiedProof, ApproveError> {
    if statement.receipt_id.trim().is_empty() || statement.daemon_challenge.trim().is_empty() {
        return Err(ApproveError::StepUpFailed(
            "a proof must name a daemon receipt and a daemon challenge".to_owned(),
        ));
    }
    let approver = enrolled
        .iter()
        .find(|a| a.credential_id == proof.credential_id)
        .ok_or_else(|| {
            ApproveError::StepUpFailed("approver credential is not enrolled".to_owned())
        })?;
    if approver.algorithm != proof.algorithm {
        return Err(ApproveError::StepUpFailed(
            "proof algorithm does not match the enrolled credential".to_owned(),
        ));
    }
    if statement.grade > approver.max_grade {
        return Err(ApproveError::StepUpFailed(
            "enrolled credential cannot satisfy the requested grade".to_owned(),
        ));
    }
    let signature = B64
        .decode(proof.signature_b64.as_bytes())
        .map_err(|e| ApproveError::StepUpFailed(format!("proof signature is not base64: {e}")))?;
    let challenge = statement.challenge()?;
    let algorithm = match approver.algorithm {
        ProofAlgorithm::RsaPkcs1Sha256 => ApproverKeyAlgorithm::RsaPkcs1Sha256,
        ProofAlgorithm::EcdsaP256Sha256 => ApproverKeyAlgorithm::EcdsaP256Sha256,
    };
    verify_approver_signature(algorithm, &approver.public_key, &challenge, &signature).map_err(
        |_| ApproveError::StepUpFailed("proof signature does not match the statement".to_owned()),
    )?;
    Ok(VerifiedProof {
        credential_id: approver.credential_id.clone(),
        grade: statement.grade,
    })
}

#[cfg(test)]
mod tests {
    use grdr_crypto::approver_test_keys::TestApproverKey;

    use super::*;

    fn statement() -> ApprovalStatement {
        ApprovalStatement {
            purpose: StatementPurpose::Grant,
            device_id: "dev-1".to_owned(),
            request_id: "gr-1".to_owned(),
            receipt_id: "rcpt-1".to_owned(),
            daemon_challenge: "chal-1".to_owned(),
            rule_id: "rule.read".to_owned(),
            session_id: "sess-1".to_owned(),
            action_class: ActionClass::ConfigChange,
            target_pattern: "/etc/hosts".to_owned(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G1,
            issued_at_unix_ms: 1_700_000_000_000,
            action_digest: "abc".to_owned(),
            summary: "approved".to_owned(),
        }
    }

    fn rsa_pair() -> (TestApproverKey, EnrolledApprover) {
        let pair = TestApproverKey::generate_rsa().expect("rsa key");
        let enrolled = EnrolledApprover {
            credential_id: "hello-1".to_owned(),
            algorithm: ProofAlgorithm::RsaPkcs1Sha256,
            public_key: pair.public_key(),
            max_grade: ApprovalGrade::G1,
        };
        (pair, enrolled)
    }

    fn rsa_proof(pair: &TestApproverKey, st: &ApprovalStatement) -> StepUpProof {
        let sig = pair
            .sign(&st.challenge().expect("challenge"))
            .expect("sign");
        StepUpProof {
            method: VerificationMethod::WindowsHello,
            algorithm: ProofAlgorithm::RsaPkcs1Sha256,
            credential_id: "hello-1".to_owned(),
            signature_b64: B64.encode(sig),
        }
    }

    #[test]
    fn rsa_proof_over_the_statement_verifies() {
        let (pair, enrolled) = rsa_pair();
        let st = statement();
        let proof = rsa_proof(&pair, &st);
        let verified = verify_proof(&st, &proof, &[enrolled]).expect("verified");
        assert_eq!(verified.grade, ApprovalGrade::G1);
        assert_eq!(verified.credential_id, "hello-1");
    }

    #[test]
    fn ecdsa_proof_over_the_statement_verifies() {
        let pair = TestApproverKey::generate_ecdsa().expect("p256 pair");
        let st = statement();
        let sig = pair
            .sign(&st.challenge().expect("challenge"))
            .expect("sign");
        let proof = StepUpProof {
            method: VerificationMethod::WindowsHello,
            algorithm: ProofAlgorithm::EcdsaP256Sha256,
            credential_id: "ec-1".to_owned(),
            signature_b64: B64.encode(sig),
        };
        let enrolled = EnrolledApprover {
            credential_id: "ec-1".to_owned(),
            algorithm: ProofAlgorithm::EcdsaP256Sha256,
            public_key: pair.public_key(),
            max_grade: ApprovalGrade::G2,
        };
        assert!(verify_proof(&st, &proof, &[enrolled]).is_ok());
    }

    #[test]
    fn changing_any_approved_field_invalidates_the_proof() {
        let (pair, enrolled) = rsa_pair();
        let st = statement();
        let proof = rsa_proof(&pair, &st);
        let mut other_target = st.clone();
        other_target.target_pattern = "/etc/shadow".to_owned();
        let mut other_scope = st.clone();
        other_scope.scope = GrantScope::Session;
        let mut other_device = st.clone();
        other_device.device_id = "dev-2".to_owned();
        for tampered in [other_target, other_scope, other_device] {
            assert!(verify_proof(&tampered, &proof, std::slice::from_ref(&enrolled)).is_err());
        }
    }

    #[test]
    fn unenrolled_mismatched_or_underpowered_credentials_are_refused() {
        let (pair, enrolled) = rsa_pair();
        let st = statement();
        let proof = rsa_proof(&pair, &st);
        assert!(verify_proof(&st, &proof, &[]).is_err());

        let mut wrong_algorithm = enrolled.clone();
        wrong_algorithm.algorithm = ProofAlgorithm::EcdsaP256Sha256;
        assert!(verify_proof(&st, &proof, &[wrong_algorithm]).is_err());

        let mut capped = enrolled;
        capped.max_grade = ApprovalGrade::G0;
        assert!(verify_proof(&st, &proof, &[capped]).is_err());
    }

    #[test]
    fn a_statement_without_a_receipt_or_challenge_is_refused() {
        let (pair, enrolled) = rsa_pair();
        let mut no_challenge = statement();
        no_challenge.daemon_challenge = String::new();
        let mut no_receipt = statement();
        no_receipt.receipt_id = String::new();
        for st in [no_challenge, no_receipt] {
            let proof = rsa_proof(&pair, &st);
            assert!(verify_proof(&st, &proof, std::slice::from_ref(&enrolled)).is_err());
        }
    }

    #[test]
    fn a_signature_from_another_key_is_refused() {
        let (_, enrolled) = rsa_pair();
        let (other_pair, _) = rsa_pair();
        let st = statement();
        let proof = rsa_proof(&other_pair, &st);
        assert!(verify_proof(&st, &proof, &[enrolled]).is_err());
    }
}
