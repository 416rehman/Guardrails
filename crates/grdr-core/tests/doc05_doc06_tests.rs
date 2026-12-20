// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_core::session::{
    GrantInheritancePolicy, SessionEnforcementConstraints, SessionEnforcementOverlay, stricter_mode,
};
use grdr_discover::discover::{
    BehaviorVerdict, BehavioralObservation, ClassifierConfig, ExecutionEnvironmentSignal,
    IdentityHints, Pass1MatchState, ProgramIdentity, ScanBlockedReason, classify_agentic_loop,
    evaluate_pass1_routes,
};
use grdr_model::{ActionClass, Mode};

#[test]
fn doc05_program_identity_routes_classifier_and_abom_drift() {
    let signed = ProgramIdentity::from_hints(&IdentityHints {
        code_signer: Some("Anthropic, Inc.".into()),
        binary_digest: Some("abc123".into()),
        ecosystem: Some("npm".into()),
        package_name: Some("@anthropic-ai/claude-code".into()),
        executable_path: "/usr/local/bin/claude".into(),
        ..IdentityHints::default()
    });
    assert_eq!(signed.canonical_id(), "sig:Anthropic, Inc.:abc123");

    let pkg = ProgramIdentity::from_hints(&IdentityHints {
        ecosystem: Some("npm".into()),
        package_name: Some("@openai/codex".into()),
        package_version: Some("1.2.0".into()),
        executable_path: "/usr/bin/codex".into(),
        ..IdentityHints::default()
    });
    assert_eq!(pkg.canonical_id(), "pkg:npm:@openai/codex@1.2.0");

    assert_eq!(evaluate_pass1_routes(0), Pass1MatchState::NotFound);
    assert_eq!(evaluate_pass1_routes(1), Pass1MatchState::Candidate);
    assert_eq!(evaluate_pass1_routes(2), Pass1MatchState::InstalledMatched);

    let cfg = ClassifierConfig::default();
    assert!(cfg.validate().is_ok());

    let llm_only = classify_agentic_loop(
        &BehavioralObservation {
            process_name: "curl-llm".into(),
            llm_request_timestamps_ms: vec![1_000, 5_000, 10_000],
            tool_effect_timestamps_ms: vec![],
            ..BehavioralObservation::default()
        },
        &cfg,
    );
    assert_eq!(llm_only.verdict, BehaviorVerdict::LlmClient);
    assert!(llm_only.is_advisory_only());

    let mut signals = BTreeSet::new();
    signals.insert(ExecutionEnvironmentSignal::WorkspaceOrSandbox);
    signals.insert(ExecutionEnvironmentSignal::HeadlessEnvMarker);
    let agentic = classify_agentic_loop(
        &BehavioralObservation {
            process_name: "python-agent".into(),
            llm_request_timestamps_ms: vec![10_000, 15_000, 20_000, 25_000],
            tool_effect_timestamps_ms: vec![10_400, 15_500, 20_300, 25_600],
            environment_signals: signals,
            orchestrator_blocks: vec!["langgraph".into()],
            ..BehavioralObservation::default()
        },
        &cfg,
    );
    assert_eq!(agentic.verdict, BehaviorVerdict::AgentClassified);
    assert_eq!(agentic.cycle_count, 4);
    assert_eq!(agentic.coincidence_ratio_bp, 10_000);
    assert!(agentic.is_advisory_only());

    let blocked = classify_agentic_loop(
        &BehavioralObservation {
            process_name: "sealed-proc".into(),
            scan_blocked: Some(ScanBlockedReason::ProtectedContainer),
            ..BehavioralObservation::default()
        },
        &cfg,
    );
    assert_eq!(
        blocked.verdict,
        BehaviorVerdict::ScanBlocked(ScanBlockedReason::ProtectedContainer)
    );
}

#[test]
fn doc05_parallel_tool_events_and_invalid_classifier_weight_rejected() {
    let mut cfg = ClassifierConfig {
        min_cycles: 2,
        ..Default::default()
    };
    let res = classify_agentic_loop(
        &BehavioralObservation {
            process_name: "parallel-agent".into(),
            llm_request_timestamps_ms: vec![1_000, 1_000],
            tool_effect_timestamps_ms: vec![1_000, 1_000, 999_999_999],
            orchestrator_blocks: vec!["langgraph".into()],
            ..BehavioralObservation::default()
        },
        &cfg,
    );
    assert_eq!(res.verdict, BehaviorVerdict::AgentClassified);
    assert_eq!(res.cycle_count, 2);

    cfg.weights.orchestrator_package_bp = 10_001;
    assert!(cfg.validate().is_err());
}

#[test]
fn doc06_enforcement_overlay_carries_taint_denials_and_stricter_ceiling() {
    let mut overlay = SessionEnforcementOverlay::new().expect("embedded limits load");
    overlay
        .register_session(
            "s-2",
            SessionEnforcementConstraints {
                ceiling_mode: Mode::Ask,
                disallowed_classes: vec![ActionClass::Elevate],
            },
        )
        .unwrap();
    overlay.add_taint("s-2", "secret-read").unwrap();
    assert_eq!(overlay.record_denial("s-2").unwrap(), 1);

    let resumed = overlay.resume_session("s-2", "s-3").unwrap();
    assert_eq!(
        resumed.grant_inheritance,
        GrantInheritancePolicy::NeverInherited
    );
    assert!(resumed.taint_labels.contains("secret-read"));
    assert_eq!(resumed.prior_denials, 1);

    let child = overlay
        .spawn_child_session("s-2", "s-child", Mode::Watch, &[ActionClass::NetConnect])
        .unwrap();
    assert_eq!(
        child.grant_inheritance,
        GrantInheritancePolicy::NeverInherited
    );
    assert_eq!(child.prior_denials, 1);
    assert!(child.taint_labels.contains("secret-read"));
    assert_eq!(child.constraints.ceiling_mode, Mode::Ask);
    assert!(
        child
            .constraints
            .disallowed_classes
            .contains(&ActionClass::Elevate)
    );
    assert!(
        child
            .constraints
            .disallowed_classes
            .contains(&ActionClass::NetConnect)
    );
    assert_eq!(stricter_mode(Mode::Watch, Mode::Block), Mode::Block);
}

#[test]
fn doc06_enforcement_overlay_rejects_capacity_exhaustion_and_invalid_session_ids() {
    let mut overlay = SessionEnforcementOverlay::with_max_tracked_sessions(2);

    assert_eq!(
        overlay
            .add_taint("unknown", "secret-read")
            .unwrap_err()
            .code,
        "GRDR-SESS-0001"
    );
    assert_eq!(
        overlay.record_denial("unknown").unwrap_err().code,
        "GRDR-SESS-0001"
    );
    assert_eq!(
        overlay.resume_session("unknown", "s2").unwrap_err().code,
        "GRDR-SESS-0001"
    );
    assert_eq!(
        overlay
            .spawn_child_session("unknown", "s-child", Mode::Watch, &[])
            .unwrap_err()
            .code,
        "GRDR-SESS-0001"
    );

    assert_eq!(
        overlay
            .register_session("", SessionEnforcementConstraints::default())
            .unwrap_err()
            .code,
        "GRDR-SESS-0001"
    );

    overlay
        .register_session("s-1", SessionEnforcementConstraints::default())
        .unwrap();
    assert_eq!(
        overlay
            .register_session("s-1", SessionEnforcementConstraints::default())
            .unwrap_err()
            .code,
        "GRDR-SESS-0001"
    );
    assert_eq!(
        overlay.resume_session("s-1", "s-1").unwrap_err().code,
        "GRDR-SESS-0001"
    );
    assert_eq!(
        overlay
            .spawn_child_session("s-1", "  ", Mode::Watch, &[])
            .unwrap_err()
            .code,
        "GRDR-SESS-0001"
    );

    overlay
        .spawn_child_session("s-1", "s-child", Mode::Ask, &[])
        .unwrap();
    assert_eq!(
        overlay
            .register_session("s-3", SessionEnforcementConstraints::default())
            .unwrap_err()
            .code,
        "GRDR-SESS-0002"
    );
    assert_eq!(
        overlay.resume_session("s-1", "s-4").unwrap_err().code,
        "GRDR-SESS-0002"
    );
    assert_eq!(
        overlay
            .spawn_child_session("s-1", "s-5", Mode::Block, &[])
            .unwrap_err()
            .code,
        "GRDR-SESS-0002"
    );
}
