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

    let active_map = BTreeMap::from([("grdr-test-v1".to_owned(), kp.public_key_b64())]);
    let err = verify_agent_contract_with_signers(&dup_json, &active_map, Some("claude-code"))
        .unwrap_err();
    assert!(err.starts_with(CODE_CONTRACT_INVALID), "{err}");
}

#[test]
fn rejects_control_chars_bad_timestamps_strict_versions_and_escapes_table_and_errors() {
    let kp = SigningKeypair::generate().unwrap();
    let signers = BTreeMap::from([("test-signer-v1".to_owned(), kp.public_key_b64())]);

    let mut ctrl_payload = sample_payload(
        "claude\ncode",
        "test-signer-v1",
        &kp.public_key_b64(),
        ContractFailMode::Closed,
        ContractCheckStatus::Passed,
    );
    let err = sign_agent_contract(ctrl_payload.clone(), &kp).unwrap_err();
    assert!(err.starts_with(CODE_CONTRACT_INVALID), "{err}");

    ctrl_payload.agent_id = "claude-code".to_owned();
    ctrl_payload.generated_at = "not-a-timestamp".to_owned();
    let err = sign_agent_contract(ctrl_payload.clone(), &kp).unwrap_err();
    assert!(err.starts_with(CODE_CONTRACT_INVALID), "{err}");

    ctrl_payload.generated_at = "2026-12-20T00:00:00Z".to_owned();
    for bad_version in [
        "+1.2.0",
        "-1.2.0",
        "1_2.0",
        "1.2_3",
        "1.2.0-rc1",
        "1.2.0+meta",
        "1.2.3.4",
        "vv1.2.0",
        " 1.2.0",
        "1.2.0\n",
    ] {
        let mut p = ctrl_payload.clone();
        p.min_version = bad_version.to_owned();
        let err = sign_agent_contract(p, &kp).unwrap_err();
        assert!(
            err.starts_with(CODE_CONTRACT_INVALID),
            "{bad_version}: {err}"
        );
    }

    let valid = sign_agent_contract(ctrl_payload.clone(), &kp).unwrap();
    let verified = verify_agent_contract_with_signers(
        &serde_json::to_string(&valid).unwrap(),
        &signers,
        Some("claude-code"),
    )
    .unwrap();
    for bad_obs in [
        "+1.5.0",
        "1.5_0",
        "1.5.0-pre",
        "1.5.0+b",
        "1.5.0.1",
        " 1.5.0",
    ] {
        assert!(!verified.covers_version(Some(bad_obs)), "{bad_obs}");
    }
    assert!(verified.covers_version(Some("1.5")));
    assert!(verified.covers_version(Some("v1.5.2")));

    let long_signer = format!("signer-`bad`-{}", "x".repeat(80));
    let mut bad_signer_payload = ctrl_payload;
    bad_signer_payload.signer_ref = long_signer.clone();
    let bad_signer = sign_agent_contract(bad_signer_payload, &kp).unwrap();
    let err = verify_agent_contract_with_signers(
        &serde_json::to_string(&bad_signer).unwrap(),
        &signers,
        Some("claude-code"),
    )
    .unwrap_err();
    assert!(err.starts_with(CODE_CONTRACT_UNTRUSTED), "{err}");
    assert!(!err.contains(&long_signer), "{err}");
    assert!(!err.contains("`bad`"), "{err}");

    let md_payload = sample_payload(
        "agent|pipe`tick",
        "test-signer-v1",
        &kp.public_key_b64(),
        ContractFailMode::Closed,
        ContractCheckStatus::Passed,
    );
    let md_signed = sign_agent_contract(md_payload, &kp).unwrap();
    let md_verified = verify_agent_contract_with_signers(
        &serde_json::to_string(&md_signed).unwrap(),
        &signers,
        None,
    )
    .unwrap();
    let table = render_failure_mode_table(&[md_verified]);
    assert!(table.contains(r"agent\|pipe\`tick"), "{table}");
}

#[cfg(feature = "content-scan")]
#[test]
fn repo_catalogue_contracts_verify_against_trust_roots() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let contracts_dir = root.join("packs/catalogue/contracts");
    if !contracts_dir.is_dir() {
        return;
    }
    let trust_roots_toml =
        std::fs::read_to_string(root.join("packs/trust-roots.toml")).expect("read trust-roots");
    for entry in std::fs::read_dir(&contracts_dir).expect("read contracts dir") {
        let path = entry.expect("contract dir entry").path();
        assert_eq!(
            path.extension().and_then(|ext| ext.to_str()),
            Some("json"),
            "unexpected non-json file in packs/catalogue/contracts: {}",
            path.display()
        );
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("utf-8 contract stem");
        let raw = std::fs::read_to_string(&path).expect("read contract json");
        grdr_agents::verify_agent_contract_json(&raw, &trust_roots_toml, Some(stem))
            .unwrap_or_else(|err| panic!("contract {} failed verification: {err}", path.display()));
    }
}
