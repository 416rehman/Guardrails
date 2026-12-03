// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Shared step-up wire statements and proof verification.

pub use grdr_wire::approval::*;

#[cfg(test)]
mod tests {
    use grdr_crypto::approver_test_keys::TestApproverKey;

    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use grdr_model::{ActionClass, ApprovalGrade, GrantScope};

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
            expires_at: None,
            remaining_uses: None,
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
