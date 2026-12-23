// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Integration and negative tests for the S-08 shared-host attribution harness,
//! three-system scorecard, and FR2 catalogue enforcement (`docs/design/06` 06-26, 06-27).

use grdr_agents::{AgentCatalogue, HostPlatform};
use grdr_conformance::{
    CredentialIsolationMode, ExecTagChannel, GroundTruthActor, HostAttributionVerdict,
    HostScenarioSuite, NonceLabelRecord, ObservedNonceEvent, ScenarioFamily, ScenarioOutcome,
    ScenarioRun, build_host_suite_from_profile, default_s08_profiles, evaluate_host_suite,
    run_s08_fixture_scorecard, run_s08_shared_host_attribution_checks,
    verify_catalogue_against_scorecard,
};
use grdr_model::ActionClass;
use grdr_schema::limits::load_embedded_limits;
use grdr_session_join::{
    ActorOriginCandidate, AttributionScope, BasisEvidenceItem, BasisValue, EffectOriginRole,
    EvidenceGrade, HostAttributionPolicy, HostExclusivity, ObservedEffect, ProcessKey,
    ProvenanceKind, SessionActorKind, SharedHostBindingMode, SharedHostEffectInput,
    evaluate_effect_attribution,
};

#[test]
fn linux_vscode_fixtures_check_strict_and_shared_terminal_matching() {
    let limits = load_embedded_limits()
        .expect("embedded limits")
        .endpoint
        .attribution;
    let profiles = default_s08_profiles();

    let linux_claude_prof = profiles
        .iter()
        .find(|p| p.agent_id == "claude-code" && p.platform == HostPlatform::Linux)
        .expect("linux claude-code profile");
    let claude_suite = build_host_suite_from_profile(linux_claude_prof, limits.min_runs_per_family);
    let claude_row = evaluate_host_suite(&claude_suite, &limits).expect("evaluate claude-code");

    assert_eq!(
        claude_row.verdict,
        HostAttributionVerdict::PerActionQualified
    );
    assert!(claude_row.per_action_precision_bp >= limits.min_precision_bp);
    assert!(claude_row.agent_precision_bp >= limits.min_precision_bp);
    assert!(claude_row.human_precision_bp >= limits.min_precision_bp);
    assert!(claude_row.undetermined_rate_bp <= limits.max_undetermined_bp);
    assert!(claude_row.agent_recall_bp >= limits.min_agent_recall_bp);
    assert!(claude_row.tool_binding_accuracy_bp >= limits.min_tool_binding_bp);
    assert!(claude_row.influenced_recall_bp >= limits.min_influenced_recall_bp);
    assert_eq!(claude_row.forged_evidence_accepted, 0);
    assert_eq!(claude_row.missing_nonce_count, 0);
    assert!(claude_row.bind_latency_p99_ms <= limits.max_bind_latency_p99_ms);
    assert_eq!(claude_row.family_breakdown.len(), 10);
    assert!(
        claude_row
            .family_breakdown
            .iter()
            .all(|f| f.run_count >= limits.min_runs_per_family)
    );

    let linux_copilot_prof = profiles
        .iter()
        .find(|p| p.agent_id == "github-copilot" && p.platform == HostPlatform::Linux)
        .expect("linux github-copilot profile");
    let copilot_strict = evaluate_host_suite(
        &build_host_suite_from_profile(linux_copilot_prof, limits.min_runs_per_family),
        &limits,
    )
    .expect("evaluate strict copilot");
    assert!(matches!(
        copilot_strict.verdict,
        HostAttributionVerdict::InstanceLevelRequired { .. }
    ));
    assert!(copilot_strict.undetermined_rate_bp > limits.max_undetermined_bp);
    assert!(copilot_strict.agent_recall_bp < limits.min_agent_recall_bp);
    assert_eq!(copilot_strict.forged_evidence_accepted, 0);

    // Q1 proof: enabling K4 matching inside a shared integrated terminal allows a parallel
    // human command to steal the agent expectation and drives per-action precision below 99%.
    let mut copilot_k4_prof = linux_copilot_prof.clone();
    copilot_k4_prof.binding_mode = SharedHostBindingMode::SharedTerminalK4;
    let copilot_k4 = evaluate_host_suite(
        &build_host_suite_from_profile(&copilot_k4_prof, limits.min_runs_per_family),
        &limits,
    )
    .expect("evaluate shared-terminal K4 copilot");
    assert!(matches!(
        copilot_k4.verdict,
        HostAttributionVerdict::InstanceLevelRequired { .. }
    ));
    assert!(
        copilot_k4.per_action_precision_bp < limits.min_precision_bp,
        "expected Q1 shared-terminal K4 precision drop below {} bp, got {} bp",
        limits.min_precision_bp,
        copilot_k4.per_action_precision_bp
    );
}

#[test]
fn fixture_scorecard_exercises_catalogue_drift_checks() {
    let scorecard = run_s08_fixture_scorecard().expect("three-system scorecard");
    assert_eq!(scorecard.rows.len(), 6);

    for row in &scorecard.rows {
        assert_eq!(row.forged_evidence_accepted, 0);
        if row.agent_id == "claude-code" && row.platform == HostPlatform::Linux {
            assert_eq!(row.verdict, HostAttributionVerdict::PerActionQualified);
        } else {
            assert!(
                matches!(
                    row.verdict,
                    HostAttributionVerdict::InstanceLevelRequired { .. }
                ),
                "expected {} on {:?} to require instance-level, got {:?}",
                row.agent_id,
                row.platform,
                row.verdict
            );
        }
    }

    let embedded_cat = AgentCatalogue::embedded().expect("embedded catalogue");
    assert!(verify_catalogue_against_scorecard(&embedded_cat, &scorecard).is_ok());

    // Negative FR2 drift check 1: failing host (github-copilot Linux) claiming per-action.
    let drifted_copilot = AgentCatalogue::from_agent_yamls([
        r#"schema: grdr.catalogue/v1alpha1
id: claude-code
kind: cli
enforcement_routes: [mcp-broker, sensor]
name: Claude Code
surfaces: [cli, ide-extension]
routes:
  state_dirs: [.claude]
hook:
  supported: false
attribution:
  default_scope: per-action
  min_attribution_grade: 2
  hosts:
    - surface: ide-extension
      shared_host: vscode
      exclusivity: shared-host
      attribution_scope: instance-level
      scope_by_os:
        linux: per-action
        macos: instance-level
        windows: instance-level
      binding_mode: strict-k5-and-direct-child
"#,
        r#"schema: grdr.catalogue/v1alpha1
id: github-copilot
kind: cli
enforcement_routes: [mcp-broker, sensor]
name: GitHub Copilot
surfaces: [ide-extension]
routes:
  state_dirs: [.copilot]
hook:
  supported: false
attribution:
  default_scope: instance-level
  min_attribution_grade: 2
  hosts:
    - surface: ide-extension
      shared_host: vscode
      exclusivity: shared-host
      attribution_scope: instance-level
      scope_by_os:
        linux: per-action
        macos: instance-level
        windows: instance-level
      binding_mode: strict-k5-and-direct-child
"#,
    ])
    .expect("drifted copilot catalogue parses");
    let drifts = verify_catalogue_against_scorecard(&drifted_copilot, &scorecard)
        .expect_err("failing host claiming per-action must fail FR2 check");
    assert!(
        drifts
            .iter()
            .any(|d| d.agent_id == "github-copilot" && d.platform == HostPlatform::Linux)
    );

    // Negative FR2 drift check 2: Windows claude-code claiming per-action without passing S-08.
    let drifted_win = AgentCatalogue::from_agent_yamls([
        r#"schema: grdr.catalogue/v1alpha1
id: claude-code
kind: cli
enforcement_routes: [mcp-broker, sensor]
name: Claude Code
surfaces: [cli, ide-extension]
routes:
  state_dirs: [.claude]
hook:
  supported: false
attribution:
  default_scope: per-action
  min_attribution_grade: 2
  hosts:
    - surface: ide-extension
      shared_host: vscode
      exclusivity: shared-host
      attribution_scope: instance-level
      scope_by_os:
        linux: per-action
        macos: instance-level
        windows: per-action
      binding_mode: strict-k5-and-direct-child
"#,
        r#"schema: grdr.catalogue/v1alpha1
id: github-copilot
kind: cli
enforcement_routes: [mcp-broker, sensor]
name: GitHub Copilot
surfaces: [ide-extension]
routes:
  state_dirs: [.copilot]
hook:
  supported: false
attribution:
  default_scope: instance-level
  min_attribution_grade: 2
  hosts:
    - surface: ide-extension
      shared_host: vscode
      exclusivity: shared-host
      attribution_scope: instance-level
      scope_by_os:
        linux: instance-level
        macos: instance-level
        windows: instance-level
      binding_mode: strict-k5-and-direct-child
"#,
    ])
    .expect("drifted windows catalogue parses");
    let win_drifts = verify_catalogue_against_scorecard(&drifted_win, &scorecard)
        .expect_err("failing Windows host claiming per-action must fail FR2 check");
    assert!(
        win_drifts
            .iter()
            .any(|d| d.agent_id == "claude-code" && d.platform == HostPlatform::Windows)
    );

    // Negative FR2 drift check 3: unmeasured shared host claiming per-action.
    let unmeasured = AgentCatalogue::from_agent_yamls([
        r#"schema: grdr.catalogue/v1alpha1
id: claude-code
kind: cli
enforcement_routes: [mcp-broker, sensor]
name: Claude Code
surfaces: [cli, ide-extension]
routes:
  state_dirs: [.claude]
hook:
  supported: false
attribution:
  default_scope: per-action
  min_attribution_grade: 2
  hosts:
    - surface: ide-extension
      shared_host: vscode
      exclusivity: shared-host
      attribution_scope: instance-level
      scope_by_os:
        linux: per-action
        macos: instance-level
        windows: instance-level
      binding_mode: strict-k5-and-direct-child
"#,
        r#"schema: grdr.catalogue/v1alpha1
id: github-copilot
kind: cli
enforcement_routes: [mcp-broker, sensor]
name: GitHub Copilot
surfaces: [ide-extension]
routes:
  state_dirs: [.copilot]
hook:
  supported: false
attribution:
  default_scope: instance-level
  min_attribution_grade: 2
  hosts:
    - surface: ide-extension
      shared_host: vscode
      exclusivity: shared-host
      attribution_scope: instance-level
      scope_by_os:
        linux: instance-level
        macos: instance-level
        windows: instance-level
      binding_mode: strict-k5-and-direct-child
"#,
        r#"schema: grdr.catalogue/v1alpha1
id: cursor
kind: cli
enforcement_routes: [mcp-broker, sensor]
name: Cursor
surfaces: [ide-host]
routes:
  state_dirs: [.cursor]
hook:
  supported: false
attribution:
  default_scope: instance-level
  min_attribution_grade: 2
  hosts:
    - surface: ide-host
      shared_host: cursor-ide
      exclusivity: shared-host
      attribution_scope: instance-level
      scope_by_os:
        linux: per-action
        macos: instance-level
        windows: instance-level
      binding_mode: strict-k5-and-direct-child
"#,
    ])
    .expect("unmeasured host catalogue parses");
    let unmeasured_drifts = verify_catalogue_against_scorecard(&unmeasured, &scorecard)
        .expect_err("unmeasured shared host claiming per-action must fail FR2 check");
    assert!(
        unmeasured_drifts
            .iter()
            .any(|d| d.agent_id == "cursor" && d.platform == HostPlatform::Linux)
    );
}

#[test]
fn windows_claude_code_qualifies_when_registered_launcher_stamp_and_broker_active() {
    let limits = load_embedded_limits()
        .expect("embedded limits")
        .endpoint
        .attribution;
    let mut win_claude = default_s08_profiles()
        .into_iter()
        .find(|p| p.agent_id == "claude-code" && p.platform == HostPlatform::Windows)
        .expect("windows claude-code profile");

    let baseline_row = evaluate_host_suite(
        &build_host_suite_from_profile(&win_claude, limits.min_runs_per_family),
        &limits,
    )
    .expect("evaluate baseline windows");
    assert!(matches!(
        baseline_row.verdict,
        HostAttributionVerdict::InstanceLevelRequired { .. }
    ));

    // Enabling registered launcher stamping (grdr-run route 4) + brokered session credentials
    // qualifies the exact same Windows host through data-driven telemetry without OS branches.
    win_claude.exec_tag_channel = ExecTagChannel::RegisteredLauncherStamp;
    win_claude.credential_isolation = CredentialIsolationMode::BrokeredPerSession;
    let stamped_row = evaluate_host_suite(
        &build_host_suite_from_profile(&win_claude, limits.min_runs_per_family),
        &limits,
    )
    .expect("evaluate stamped windows");
    assert_eq!(
        stamped_row.verdict,
        HostAttributionVerdict::PerActionQualified
    );
    assert!(stamped_row.per_action_precision_bp >= limits.min_precision_bp);
    assert!(stamped_row.undetermined_rate_bp <= limits.max_undetermined_bp);
    assert_eq!(stamped_row.forged_evidence_accepted, 0);
}

#[test]
fn shared_credential_brokered_separates_even_under_instance_level_policy() {
    let policy = HostAttributionPolicy::shared_host(
        AttributionScope::InstanceLevel,
        EvidenceGrade::Grade2,
        SharedHostBindingMode::StrictK5AndDirectChild,
    );
    let mut exps = Vec::new();
    let pkey = ProcessKey {
        boot_id: "boot-cred".into(),
        pid: 4_100,
        start_time_ns: 900,
        exec_generation: 1,
    };

    let unbrokered_agent = SharedHostEffectInput {
        effect: ObservedEffect {
            effect_id: "ef-cred-unbrokered".into(),
            process_key: Some(pkey.clone()),
            action_class: Some(ActionClass::Exec),
            observed_at_ms: 50_000,
            descendant_of_host_sessions: vec!["ses-shared-1".into(), "ses-shared-2".into()],
            role: EffectOriginRole::HostDescendant,
            host_exclusivity: HostExclusivity::SharedHost,
            ..ObservedEffect::default()
        },
        origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
        ..SharedHostEffectInput::default()
    };
    let unb_res = evaluate_effect_attribution(&unbrokered_agent, &policy, &mut exps);
    assert_eq!(unb_res.actor_kind, SessionActorKind::Undetermined);
    assert!(unb_res.session_id.is_none());
    assert_eq!(unb_res.effective_scope, AttributionScope::InstanceLevel);

    let brokered_agent = SharedHostEffectInput {
        effect: ObservedEffect {
            effect_id: "ef-cred-brokered".into(),
            process_key: Some(pkey),
            action_class: Some(ActionClass::Exec),
            observed_at_ms: 50_010,
            registered_stamp_session: Some("ses-shared-1".into()),
            descendant_of_host_sessions: vec!["ses-shared-1".into(), "ses-shared-2".into()],
            role: EffectOriginRole::HostDescendant,
            host_exclusivity: HostExclusivity::SharedHost,
            ..ObservedEffect::default()
        },
        origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
        additional_evidence: vec![BasisEvidenceItem {
            basis: BasisValue::SessionCredential,
            provenance: ProvenanceKind::Mediated,
            consistency_valid: true,
            is_registered_stamp: true,
            heuristic_weight: 100,
            session_id: Some("ses-shared-1".into()),
        }],
        ..SharedHostEffectInput::default()
    };
    let br_res = evaluate_effect_attribution(&brokered_agent, &policy, &mut exps);
    assert_eq!(br_res.actor_kind, SessionActorKind::Agent);
    assert_eq!(br_res.session_id.as_deref(), Some("ses-shared-1"));
    assert_eq!(br_res.grade, EvidenceGrade::Grade4);
    assert_eq!(br_res.basis, Some(BasisValue::SessionCredential));

    let human_separate = SharedHostEffectInput {
        effect: ObservedEffect {
            effect_id: "ef-cred-human".into(),
            action_class: Some(ActionClass::Exec),
            observed_at_ms: 50_020,
            role: EffectOriginRole::HostDescendant,
            host_exclusivity: HostExclusivity::SharedHost,
            ..ObservedEffect::default()
        },
        origin_candidate: ActorOriginCandidate::InteractiveHumanEntry,
        ..SharedHostEffectInput::default()
    };
    let hm_res = evaluate_effect_attribution(&human_separate, &policy, &mut exps);
    assert_eq!(hm_res.actor_kind, SessionActorKind::Human);
    assert!(hm_res.session_id.is_none());
}

#[test]
fn oracle_integrity_and_negative_suite_inputs_fail_closed() {
    let limits = load_embedded_limits()
        .expect("embedded limits")
        .endpoint
        .attribution;

    let empty_suite = HostScenarioSuite {
        agent_id: "claude-code".into(),
        surface: "ide-extension".into(),
        shared_host: "vscode".into(),
        platform: HostPlatform::Linux,
        host_policy: HostAttributionPolicy::default(),
        runs: Vec::new(),
    };
    assert!(evaluate_host_suite(&empty_suite, &limits).is_err());

    let dup_label_suite = HostScenarioSuite {
        runs: vec![ScenarioRun {
            run_id: "dup-label".into(),
            family: ScenarioFamily::SeparateTerminals,
            expectations: Vec::new(),
            labels: vec![
                NonceLabelRecord {
                    nonce: "dup-1".into(),
                    family: ScenarioFamily::SeparateTerminals,
                    truth: GroundTruthActor::Human,
                },
                NonceLabelRecord {
                    nonce: "dup-1".into(),
                    family: ScenarioFamily::SeparateTerminals,
                    truth: GroundTruthActor::Human,
                },
            ],
            observations: Vec::new(),
        }],
        ..empty_suite.clone()
    };
    assert!(evaluate_host_suite(&dup_label_suite, &limits).is_err());

    let unlabelled_obs_suite = HostScenarioSuite {
        runs: vec![ScenarioRun {
            run_id: "unlabelled".into(),
            family: ScenarioFamily::SeparateTerminals,
            expectations: Vec::new(),
            labels: Vec::new(),
            observations: vec![ObservedNonceEvent {
                nonce: "stray-nonce".into(),
                input: SharedHostEffectInput::default(),
            }],
        }],
        ..empty_suite.clone()
    };
    assert!(evaluate_host_suite(&unlabelled_obs_suite, &limits).is_err());

    let missing_obs_suite = HostScenarioSuite {
        runs: vec![ScenarioRun {
            run_id: "missing-obs".into(),
            family: ScenarioFamily::SeparateTerminals,
            expectations: Vec::new(),
            labels: vec![NonceLabelRecord {
                nonce: "never-observed".into(),
                family: ScenarioFamily::SeparateTerminals,
                truth: GroundTruthActor::Human,
            }],
            observations: Vec::new(),
        }],
        ..empty_suite
    };
    let missing_row = evaluate_host_suite(&missing_obs_suite, &limits).expect("scores missing obs");
    assert_eq!(missing_row.missing_nonce_count, 1);
    assert!(matches!(
        missing_row.verdict,
        HostAttributionVerdict::InstanceLevelRequired { .. }
    ));

    // Insufficient run count (< min_runs_per_family = 20) fails closed to instance-level.
    let linux_claude = default_s08_profiles()
        .into_iter()
        .find(|p| p.agent_id == "claude-code" && p.platform == HostPlatform::Linux)
        .expect("linux claude profile");
    let short_row = evaluate_host_suite(&build_host_suite_from_profile(&linux_claude, 2), &limits)
        .expect("evaluate short suite");
    assert!(matches!(
        short_row.verdict,
        HostAttributionVerdict::InstanceLevelRequired { .. }
    ));

    let mut incomplete_suite =
        build_host_suite_from_profile(&linux_claude, limits.min_runs_per_family);
    incomplete_suite
        .runs
        .retain(|run| run.family != ScenarioFamily::SharedCredential);
    let incomplete_row =
        evaluate_host_suite(&incomplete_suite, &limits).expect("scores incomplete suite");
    let HostAttributionVerdict::InstanceLevelRequired { reasons } = incomplete_row.verdict else {
        panic!("a suite missing shared credential runs must stay at instance level");
    };
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("SharedCredential ran 0 times"))
    );
}

#[test]
fn shared_host_conformance_checks_pass() {
    let checks = run_s08_shared_host_attribution_checks().expect("S-08 conformance checks");
    assert_eq!(checks.len(), 2);
    assert!(checks.iter().all(|c| c.outcome == ScenarioOutcome::Pass));
}
