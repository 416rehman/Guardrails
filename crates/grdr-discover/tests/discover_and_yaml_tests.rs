// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_discover::discover::{
    BehaviorVerdict, BehavioralObservation, ClassifierConfig, IdentityHints, Pass1MatchState,
    ProgramIdentity, classify_agentic_loop, evaluate_pass1_routes, summarize_coverage,
};
use grdr_discover::yaml::{CODE_YAML_INVALID, YamlError, YamlValue, parse_yaml};
use grdr_model::{CodedError, Device};

#[test]
fn yaml_parser_and_error_prefix_match_contract() {
    let parsed =
        parse_yaml("id: claude-code\nroutes:\n  binaries: [claude]\n").expect("valid yaml");
    assert_eq!(
        parsed.get("id").and_then(YamlValue::as_str),
        Some("claude-code")
    );
    assert_eq!(
        parsed
            .get("routes")
            .and_then(|r| r.get("binaries"))
            .expect("binaries")
            .try_to_string_list()
            .expect("list"),
        vec!["claude".to_string()]
    );

    let err = parse_yaml("a:\n\tb: 1\n").expect_err("tabs rejected");
    assert_eq!(
        err.to_string(),
        "GRDR-DETECT-0001: invalid Sigma/YAML detection rule: YAML indentation cannot use tab characters"
    );
    let coded = CodedError::from(err.clone());
    assert_eq!(coded.code, CODE_YAML_INVALID);
    assert_eq!(coded.message, err.to_string());
    assert_eq!(YamlError("dup".into()).0, "dup");
}

#[test]
fn discovery_identity_classifier_and_coverage_work_without_core() {
    let hints = IdentityHints {
        ecosystem: Some("npm".into()),
        package_name: Some("@openai/codex".into()),
        package_version: Some("1.0.0".into()),
        ..IdentityHints::default()
    };
    let id = ProgramIdentity::from_hints(&hints);
    assert_eq!(id.canonical_id(), "pkg:npm:@openai/codex@1.0.0");
    assert_eq!(
        id.try_scoped_identity_id(b"short", &[]).unwrap_err().code,
        "GRDR-SESS-0003"
    );
    assert_eq!(evaluate_pass1_routes(2), Pass1MatchState::InstalledMatched);

    let bad_cfg = ClassifierConfig {
        min_cycles: 0,
        ..Default::default()
    };
    assert_eq!(bad_cfg.validate().unwrap_err().code, "GRDR-DISC-0002");

    let bad_bp = ClassifierConfig {
        suspected_threshold_bp: 8_000,
        classified_threshold_bp: 7_000,
        ..Default::default()
    };
    assert_eq!(bad_bp.validate().unwrap_err().code, "GRDR-DISC-0001");

    let res = classify_agentic_loop(
        &BehavioralObservation {
            process_name: "cli".into(),
            llm_request_timestamps_ms: vec![1_000, 2_000],
            ..BehavioralObservation::default()
        },
        &ClassifierConfig::default(),
    );
    assert_eq!(res.verdict, BehaviorVerdict::LlmClient);

    let empty_cov = summarize_coverage(&Vec::<Device>::new());
    assert_eq!(empty_cov.coverage_percent, 100);
}
