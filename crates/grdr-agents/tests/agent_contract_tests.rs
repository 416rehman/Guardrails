// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_agents::{
    AGENT_CONTRACT_DOMAIN, AGENT_CONTRACT_FORMAT, AgentContractPayload, CODE_CONTRACT_INVALID,
    CODE_CONTRACT_UNTRUSTED, ContractCheckStatus, ContractFailMode, EffectiveFailMode,
    ProtectionClaim, REQUIRED_CONFORMANCE_CHECKS, evaluate_assurance_contract,
    render_failure_mode_table, sign_agent_contract, verify_agent_contract_with_signers,
};
use grdr_crypto::SigningKeypair;

fn all_checks(status: ContractCheckStatus) -> BTreeMap<String, ContractCheckStatus> {
    REQUIRED_CONFORMANCE_CHECKS
        .iter()
        .map(|id| ((*id).to_owned(), status))
        .collect()
}

fn sample_payload(
    agent_id: &str,
    signer_ref: &str,
    pubkey: &str,
    fail_mode: ContractFailMode,
    c2: ContractCheckStatus,
) -> AgentContractPayload {
    let mut checks = all_checks(ContractCheckStatus::Passed);
    checks.insert("C2".to_owned(), c2);
    AgentContractPayload {
        format: AGENT_CONTRACT_FORMAT.to_owned(),
        domain: AGENT_CONTRACT_DOMAIN.to_owned(),
        agent_id: agent_id.to_owned(),
        os: "linux".to_owned(),
        install_route: "user".to_owned(),
        min_version: "1.2.0".to_owned(),
        max_version: "1.9.0".to_owned(),
        fail_mode,
        layout: "pre-tool-json".to_owned(),
        checks,
        generated_at: "2026-12-20T00:00:00Z".to_owned(),
        signer_ref: signer_ref.to_owned(),
        verifier_ed25519_b64: pubkey.to_owned(),
    }
}

#[cfg(feature = "content-scan")]
fn trust_roots_toml(signer_ref: &str, pubkey: &str, status: &str) -> String {
    format!(
        "format = \"grdr.trust-roots.v1\"\n\n[[signers]]\nsigner_ref = \"{signer_ref}\"\nverifier_ed25519_b64 = \"{pubkey}\"\nstatus = \"{status}\"\n"
    )
}

#[test]
fn valid_signed_contract_enforces_only_in_range_with_proven_deny() {
    let kp = SigningKeypair::generate().unwrap();
    let payload = sample_payload(
        "claude-code",
        "test-signer-v1",
        &kp.public_key_b64(),
        ContractFailMode::Closed,
        ContractCheckStatus::Passed,
    );
    let signed = sign_agent_contract(payload, &kp).unwrap();
    let json = serde_json::to_string(&signed).unwrap();
    let signers = BTreeMap::from([("test-signer-v1".to_owned(), kp.public_key_b64())]);

    let verified =
        verify_agent_contract_with_signers(&json, &signers, Some("claude-code")).unwrap();
    assert!(verified.deny_proven());

    let in_range = evaluate_assurance_contract(Some(&verified), Some("1.5.4"));
    assert_eq!(in_range.effective_fail_mode, EffectiveFailMode::Closed);
    assert_eq!(in_range.protection_claim, ProtectionClaim::Enforced);
    assert!(!in_range.watch_only);
    assert!(!in_range.unsupported_version);
    assert_eq!(in_range.reason, "contract-verified");

    for out_of_range in [None, Some("1.1.0"), Some("2.0.0"), Some("not-a-semver")] {
        let decision = evaluate_assurance_contract(Some(&verified), out_of_range);
        assert_eq!(decision.effective_fail_mode, EffectiveFailMode::Open);
        assert_eq!(decision.protection_claim, ProtectionClaim::Monitored);
        assert!(decision.watch_only);
        assert!(decision.unsupported_version);
        assert_eq!(decision.reason, "unsupported-version");
    }

    let missing = evaluate_assurance_contract(None, Some("1.5.4"));
    assert_eq!(missing.effective_fail_mode, EffectiveFailMode::Open);
    assert_eq!(missing.protection_claim, ProtectionClaim::Monitored);
    assert_eq!(missing.reason, "no-signed-contract");

    let table = render_failure_mode_table(&[verified]);
    assert!(table.contains("| claude-code | linux | user | 1.2.0 to 1.9.0 | closed | yes |"));
    assert!(table.contains("C2:passed"));
}

#[test]
fn unsigned_tampered_mismatched_and_invalid_contracts_are_rejected() {
    let kp = SigningKeypair::generate().unwrap();
    let other_kp = SigningKeypair::generate().unwrap();
    let signers = BTreeMap::from([("test-signer-v1".to_owned(), kp.public_key_b64())]);

    let valid = sign_agent_contract(
        sample_payload(
            "codex",
            "test-signer-v1",
            &kp.public_key_b64(),
            ContractFailMode::Closed,
            ContractCheckStatus::Passed,
        ),
        &kp,
    )
    .unwrap();

    let mut unsigned = valid.clone();
    unsigned.signature_b64.clear();
    let err = verify_agent_contract_with_signers(
        &serde_json::to_string(&unsigned).unwrap(),
        &signers,
        Some("codex"),
    )
    .unwrap_err();
    assert!(err.starts_with(CODE_CONTRACT_UNTRUSTED), "{err}");

    let mut tampered = valid.clone();
    tampered.payload.max_version = "9.9.0".to_owned();
    let err = verify_agent_contract_with_signers(
        &serde_json::to_string(&tampered).unwrap(),
        &signers,
        Some("codex"),
    )
    .unwrap_err();
    assert!(err.starts_with(CODE_CONTRACT_UNTRUSTED), "{err}");

    let err = verify_agent_contract_with_signers(
        &serde_json::to_string(&valid).unwrap(),
        &signers,
        Some("claude-code"),
    )
    .unwrap_err();
    assert!(err.starts_with(CODE_CONTRACT_INVALID), "{err}");

    let wrong_key_signers =
        BTreeMap::from([("test-signer-v1".to_owned(), other_kp.public_key_b64())]);
    let err = verify_agent_contract_with_signers(
        &serde_json::to_string(&valid).unwrap(),
        &wrong_key_signers,
        Some("codex"),
    )
    .unwrap_err();
    assert!(err.starts_with(CODE_CONTRACT_UNTRUSTED), "{err}");

    let mut bad_range = sample_payload(
        "codex",
        "test-signer-v1",
        &kp.public_key_b64(),
        ContractFailMode::Closed,
        ContractCheckStatus::Passed,
    );
    bad_range.min_version = "2.0.0".to_owned();
    bad_range.max_version = "1.0.0".to_owned();
    let err = sign_agent_contract(bad_range, &kp).unwrap_err();
    assert!(err.starts_with(CODE_CONTRACT_INVALID), "{err}");

    let mut missing_c10 = sample_payload(
        "codex",
        "test-signer-v1",
        &kp.public_key_b64(),
        ContractFailMode::Closed,
        ContractCheckStatus::Passed,
    );
    missing_c10.checks.remove("C10");
    let err = sign_agent_contract(missing_c10, &kp).unwrap_err();
    assert!(err.starts_with(CODE_CONTRACT_INVALID), "{err}");
}

#[test]
fn unproven_deny_keeps_agent_open_and_monitored() {
    let kp = SigningKeypair::generate().unwrap();
    let signers = BTreeMap::from([("test-signer-v1".to_owned(), kp.public_key_b64())]);

    for (fail_mode, c2_status) in [
        (ContractFailMode::Closed, ContractCheckStatus::NotTested),
        (ContractFailMode::Closed, ContractCheckStatus::Failed),
        (
            ContractFailMode::Closed,
            ContractCheckStatus::RequiresHardware,
        ),
        (ContractFailMode::Open, ContractCheckStatus::Passed),
    ] {
        let signed = sign_agent_contract(
            sample_payload(
                "codex",
                "test-signer-v1",
                &kp.public_key_b64(),
                fail_mode,
                c2_status,
            ),
            &kp,
        )
        .unwrap();
        let verified = verify_agent_contract_with_signers(
            &serde_json::to_string(&signed).unwrap(),
            &signers,
            Some("codex"),
        )
        .unwrap();
        assert!(!verified.deny_proven());
        let decision = evaluate_assurance_contract(Some(&verified), Some("1.5.0"));
        assert_eq!(decision.effective_fail_mode, EffectiveFailMode::Open);
        assert_eq!(decision.protection_claim, ProtectionClaim::Monitored);
        assert_eq!(decision.reason, "deny-not-proven");
    }
}

#[cfg(feature = "content-scan")]
#[test]
fn trust_roots_toml_rejects_revoked_signers_and_duplicate_keys() {
    let kp = SigningKeypair::generate().unwrap();
    let signed = sign_agent_contract(
        sample_payload(
            "claude-code",
            "grdr-test-v1",
            &kp.public_key_b64(),
            ContractFailMode::Closed,
            ContractCheckStatus::Passed,
        ),
        &kp,
    )
    .unwrap();
    let json = serde_json::to_string(&signed).unwrap();

    let active_roots = trust_roots_toml("grdr-test-v1", &kp.public_key_b64(), "active");
    assert!(
        grdr_agents::verify_agent_contract_json(&json, &active_roots, Some("claude-code")).is_ok()
    );

    let revoked_roots = trust_roots_toml("grdr-test-v1", &kp.public_key_b64(), "revoked");
    let err = grdr_agents::verify_agent_contract_json(&json, &revoked_roots, Some("claude-code"))
        .unwrap_err();
    assert!(err.starts_with(CODE_CONTRACT_UNTRUSTED), "{err}");

    let dup_json = json.replacen(
        "\"agent_id\":\"claude-code\"",
        "\"agent_id\":\"codex\",\"agent_id\":\"claude-code\"",
        1,
    );
    let err =
        grdr_agents::verify_agent_contract_json(&dup_json, &active_roots, Some("claude-code"))
            .unwrap_err();
    assert!(err.starts_with(CODE_CONTRACT_INVALID), "{err}");
}
