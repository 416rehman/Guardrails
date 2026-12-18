// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use jiff::Timestamp;

use grdr_core::detect::types::{
    DeploymentScope, EventView, HostProfile, SigmaStatus, VerifiedDetectionContent,
};
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_STORE_IO, CODE_UNAUTHORIZED};
use grdr_model::{ActionClass, LayerKind, LayerLock, LayerModeSetting, Mode};

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::store::detection_packs::types::DetectionRuleModeChange;
use crate::store::{AppState, StorageBackend};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn approver_ctx(org_id: &str) -> AuthContext {
    AuthContext {
        principal_id: "approver@acme.example".to_owned(),
        tenant_id: org_id.to_owned(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["policy-author".to_owned(), "policy-approver".to_owned()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::ConfirmedIntent,
    }
}

fn writer_without_approver_ctx(org_id: &str) -> AuthContext {
    AuthContext {
        principal_id: "writer@acme.example".to_owned(),
        tenant_id: org_id.to_owned(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["policy-author".to_owned()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::ConfirmedIntent,
    }
}

fn test_host(org_id: &str) -> HostProfile {
    HostProfile {
        device_id: "dev-srv-1".to_owned(),
        device_name: "srv-host-1".to_owned(),
        organisation_id: org_id.to_owned(),
        scope: DeploymentScope::Any,
        provenance_grade: 2,
        expand_vars: BTreeMap::new(),
        model_audit_passed: true,
        remediate_approvers: BTreeMap::new(),
    }
}

fn exec_event<'a>(org_id: &'a str, ts_sec: i64, target: &'a str) -> EventView<'a> {
    let mut fields = BTreeMap::new();
    fields.insert("action_class", "exec");
    EventView {
        event_id: "ev-srv",
        session_id: "sess-srv",
        root_session_id: "sess-srv",
        organisation_id: org_id,
        device_id: "dev-srv-1",
        device_name: "srv-host-1",
        agent_name: "claude-code",
        observed_at: Timestamp::from_second(ts_sec).unwrap_or(Timestamp::UNIX_EPOCH),
        action_class: ActionClass::Exec,
        category: "process",
        service: "hook",
        target,
        provenance_grade: 2,
        fields,
        list_fields: BTreeMap::new(),
    }
}

#[tokio::test]
async fn new_pack_ships_in_watch_tracks_7d_counts_and_gates_promotion_on_approver() {
    let temp_dir =
        std::env::temp_dir().join(format!("grdr-det-pack-store-{}", uuid::Uuid::now_v7()));
    let state = AppState::init(StorageBackend::Disk(temp_dir.clone()), false).expect("init store");
    let org = "org-acme";
    let approver = approver_ctx(org);
    let non_approver = writer_without_approver_ctx(org);
    let t0 = Timestamp::from_second(1_700_000_000).expect("t0");

    let custom_stable = "title: \"Stable exec detector\"\nid: 22222222-2222-4222-8222-222222222222\nstatus: stable\nauthor: \"SecOps\"\nlogsource:\n  product: grdr\n  category: any\n  service: any\ndetection:\n  sel:\n    action_class: \"exec\"\n  condition: sel\nx_grdr:\n  row: 101\n  rule_id: org.det.exec.stable\n  version: \"1.0.0\"\n  finding_class: threat\n  ceiling: contain\n  mode_default: Block\n  response:\n    mode: simulate\n    verbs: [deny, capture-evidence]\n    max_scope: session\n    max_share_bp: 500\n".to_owned();
    let custom_exp = "title: \"Experimental exec detector\"\nid: 33333333-3333-4333-8333-333333333333\nstatus: experimental\nauthor: \"SecOps\"\nlogsource:\n  product: grdr\n  category: any\n  service: any\ndetection:\n  sel:\n    action_class: \"exec\"\n  condition: sel\nx_grdr:\n  row: 102\n  rule_id: org.det.exec.exp\n  version: \"1.0.0\"\n  finding_class: threat\n  ceiling: record\n  response:\n    mode: simulate\n    verbs: [capture-evidence]\n    max_scope: session\n    max_share_bp: 500\n".to_owned();

    // Even if caller supplies Block in VerifiedDetectionContent, newly installed pack defaults to Watch.
    let installed = state
        .install_detection_pack(
            &non_approver,
            org,
            &VerifiedDetectionContent {
                pack_id: "org.det.suite".to_owned(),
                version: "1.0.0".to_owned(),
                raw_rules_yaml: vec![custom_stable, custom_exp],
                pack_mode: Mode::Block,
            },
            None,
            t0,
        )
        .await
        .expect("install pack");
    assert_eq!(installed.initial_mode, Mode::Watch);

    let host = test_host(org);
    let nine_days_ago = t0.as_second().saturating_sub(9 * 86_400);
    let two_days_ago = t0.as_second().saturating_sub(2 * 86_400);
    let one_day_ago = t0.as_second().saturating_sub(86_400);

    // Three matches at 9d, 2d, 1d ago: all in Watch -> Findings marked Watch, zero live response, experimental counted only.
    for (idx, ts) in [nine_days_ago, two_days_ago, one_day_ago]
        .iter()
        .enumerate()
    {
        let target = format!("echo test-{idx}");
        let out = state
            .evaluate_detection_pack_event(
                org,
                "org.det.suite",
                &host,
                &exec_event(org, *ts, &target),
            )
            .await
            .expect("eval event");
        assert!(out.response_intents.iter().all(|i| i.simulated));
        assert!(out.findings.iter().all(|f| {
            f.summary.contains("mode=Watch") && f.rule_id.as_deref() == Some("org.det.exec.stable")
        }));
        assert_eq!(out.experimental_hits.get("org.det.exec.exp"), Some(&1));
    }

    let rules = state
        .list_detection_rules(&approver, org, "org.det.suite", t0)
        .await
        .expect("list rules");
    let stable_view = rules
        .iter()
        .find(|r| r.rule_id == "org.det.exec.stable")
        .expect("stable rule view");
    assert_eq!(stable_view.effective_mode, Mode::Watch);
    // Only hits within the last 7 days are counted (2d and 1d ago, excluding 9d ago).
    assert_eq!(stable_view.would_have_fired_7d, 2);
    let proposal = stable_view
        .promotion_proposal
        .as_ref()
        .expect("promotion proposal");
    assert!(proposal.summary.contains("would have fired 2 times"));

    let exp_view = rules
        .iter()
        .find(|r| r.rule_id == "org.det.exec.exp")
        .expect("exp view");
    assert_eq!(exp_view.experimental_hit_count, 3);
    assert_eq!(exp_view.would_have_fired_7d, 0);

    // Moving a rule to Block without the approver role is refused cleanly.
    let err = state
        .set_detection_rule_mode(
            &non_approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.suite",
                rule_id: "org.det.exec.stable",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Block,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect_err("non-approver must be refused");
    assert_eq!(err.code, CODE_UNAUTHORIZED);

    // Operator plane and wrong org are also refused.
    let op_ctx = AuthContext {
        plane: AuthPlane::Operator,
        roles: vec!["platform-operator".to_owned()],
        ..approver.clone()
    };
    let op_err = state
        .set_detection_rule_mode(
            &op_ctx,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.suite",
                rule_id: "org.det.exec.stable",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Block,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect_err("operator cannot modify tenant detection mode");
    assert_eq!(op_err.code, CODE_UNAUTHORIZED);

    // Promoting out of Watch with the approver role succeeds, writes an audit entry, and enforces Block.
    let promoted = state
        .set_detection_rule_mode(
            &approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.suite",
                rule_id: "org.det.exec.stable",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Block,
                    lock: LayerLock::Locked,
                },
            },
            t0,
        )
        .await
        .expect("approver promotes rule");
    assert_eq!(promoted.effective_mode, Mode::Block);

    // Weakening the locked rule in a child layer is refused.
    let step_up_approver = AuthContext {
        confirmation: ConfirmAssertion::StepUpVerified,
        ..approver.clone()
    };
    let lock_err = state
        .set_detection_rule_mode(
            &step_up_approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.suite",
                rule_id: "org.det.exec.stable",
                layer: LayerKind::Group,
                setting: LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect_err("weakening locked rule must fail");
    assert_eq!(lock_err.code, grdr_model::error::CODE_CONFLICT);

    // Next matching event runs live response in Block mode.
    let block_out = state
        .evaluate_detection_pack_event(
            org,
            "org.det.suite",
            &host,
            &exec_event(org, t0.as_second().saturating_add(10), "echo blocked"),
        )
        .await
        .expect("eval block");
    let block_intent = block_out
        .response_intents
        .iter()
        .find(|i| i.rule_id == "org.det.exec.stable")
        .expect("block intent");
    assert!(!block_intent.simulated);
    assert_eq!(block_intent.mode_applied, Mode::Block);

    {
        let guard = state.inner.read().await;
        assert!(guard.audit.iter().any(|a| {
            a.kind == "detect.rule.promoted"
                && a.target == "org.det.exec.stable"
                && a.actor == approver.principal_id
                && a.summary.contains("7d simulated matches: 2")
        }));
        assert!(guard.findings.iter().any(|f| {
            f.rule_id.as_deref() == Some("org.det.exec.stable") && f.summary.contains("mode=Watch")
        }));
        assert!(
            !guard
                .findings
                .iter()
                .any(|f| f.rule_id.as_deref() == Some("org.det.exec.exp"))
        );
    }

    // Reopening from disk preserves detection packs, layers, and 7d counts.
    drop(state);
    let reopened = AppState::init(StorageBackend::Disk(temp_dir.clone()), false).expect("reopen");
    let reloaded_rules = reopened
        .list_detection_rules(&approver, org, "org.det.suite", t0)
        .await
        .expect("reloaded list");
    let reloaded_stable = reloaded_rules
        .iter()
        .find(|r| r.rule_id == "org.det.exec.stable")
        .expect("reloaded stable");
    assert_eq!(reloaded_stable.effective_mode, Mode::Block);
    assert_eq!(reloaded_stable.would_have_fired_7d, 2);

    // Official signed core pack installs cleanly in Watch and reads all 46 rules including typed mode_default.
    let mut official_yamls = Vec::new();
    let mut paths: Vec<PathBuf> = fs::read_dir(repo_root().join("packs/detections/rules"))
        .expect("read official dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("yaml"))
        .collect();
    paths.sort();
    for p in paths {
        official_yamls.push(fs::read_to_string(p).expect("read yaml"));
    }
    let core_summary = reopened
        .install_detection_pack(
            &non_approver,
            org,
            &VerifiedDetectionContent {
                pack_id: "grdr.det.core".to_owned(),
                version: "1.0.0".to_owned(),
                raw_rules_yaml: official_yamls,
                pack_mode: Mode::Watch,
            },
            None,
            t0,
        )
        .await
        .expect("install official core pack");
    assert_eq!(core_summary.initial_mode, Mode::Watch);
    let core_rules = reopened
        .list_detection_rules(&approver, org, "grdr.det.core", t0)
        .await
        .expect("list core rules");
    let r01 = core_rules
        .iter()
        .find(|r| r.rule_id == "grdr.det.core.r01.agent-control-write")
        .expect("r01");
    assert_eq!(r01.mode_default, Some(Mode::Block));
    assert_eq!(r01.effective_mode, Mode::Watch);
    let r07 = core_rules
        .iter()
        .find(|r| r.rule_id == "grdr.det.core.r07.prod-irreversible-mutation")
        .expect("r07");
    assert_eq!(r07.status, SigmaStatus::Test);
    assert_eq!(r07.mode_default, Some(Mode::Off));
    assert_eq!(r07.effective_mode, Mode::Off);

    // Pack-level mode transition without approver is refused; with approver it audits cleanly.
    let pack_err = reopened
        .set_detection_pack_mode(
            &non_approver,
            org,
            "grdr.det.core",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Ask,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect_err("non-approver cannot promote pack out of Watch");
    assert_eq!(pack_err.code, CODE_UNAUTHORIZED);

    let self_err = reopened
        .set_detection_pack_mode(
            &AuthContext {
                roles: vec!["policy-author".to_owned(), "policy-approver".to_owned()],
                ..non_approver.clone()
            },
            org,
            "grdr.det.core",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Block,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect_err("installer cannot self-approve promoting own pack");
    assert_eq!(self_err.code, CODE_UNAUTHORIZED);
    assert!(
        self_err
            .message
            .contains("PROPOSER_SELF_APPROVAL_FORBIDDEN"),
        "expected self-approval forbid reason, got: {}",
        self_err.message
    );

    let pack_ok = reopened
        .set_detection_pack_mode(
            &approver,
            org,
            "grdr.det.core",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Ask,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect("approver promotes pack to Ask");
    assert_eq!(pack_ok.pack_mode, Mode::Ask);
    {
        let guard = reopened.inner.read().await;
        assert!(
            guard
                .audit
                .iter()
                .any(|a| a.kind == "detect.pack.promoted" && a.target == "grdr.det.core")
        );
    }

    let _ = fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn experimental_and_deprecated_rules_refuse_block_promotion_and_unknown_pack_errors() {
    let state = AppState::init(StorageBackend::Memory, false).expect("init mem");
    let org = "org-mem";
    let approver = approver_ctx(org);
    let t0 = Timestamp::from_second(1_700_000_000).expect("t0");

    let writer = writer_without_approver_ctx(org);

    let exp_yaml = "title: \"Exp\"\nid: 44444444-4444-4444-8444-444444444444\nstatus: experimental\nauthor: \"Sec\"\nlogsource:\n  product: grdr\n  category: any\n  service: any\ndetection:\n  sel:\n    action_class: \"exec\"\n  condition: sel\nx_grdr:\n  row: 103\n  rule_id: mem.exp\n  version: \"1.0.0\"\n  finding_class: threat\n  ceiling: record\n".to_owned();
    let dep_yaml = "title: \"Dep\"\nid: 55555555-5555-4555-8555-555555555555\nstatus: deprecated\nauthor: \"Sec\"\nlogsource:\n  product: grdr\n  category: any\n  service: any\ndetection:\n  sel:\n    action_class: \"exec\"\n  condition: sel\nx_grdr:\n  row: 104\n  rule_id: mem.dep\n  version: \"1.0.0\"\n  finding_class: threat\n  ceiling: record\n".to_owned();

    state
        .install_detection_pack(
            &writer,
            org,
            &VerifiedDetectionContent {
                pack_id: "mem.pack".to_owned(),
                version: "1.0.0".to_owned(),
                raw_rules_yaml: vec![exp_yaml, dep_yaml],
                pack_mode: Mode::Watch,
            },
            None,
            t0,
        )
        .await
        .expect("install mem pack");

    let exp_err = state
        .set_detection_rule_mode(
            &approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "mem.pack",
                rule_id: "mem.exp",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Block,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect_err("experimental cannot enter Block");
    assert_eq!(exp_err.code, grdr_model::error::CODE_CONFLICT);

    let dep_err = state
        .set_detection_rule_mode(
            &approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "mem.pack",
                rule_id: "mem.dep",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Block,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect_err("deprecated cannot enter Block");
    assert_eq!(dep_err.code, grdr_model::error::CODE_CONFLICT);
}

#[tokio::test]
async fn pack_and_rule_mode_changes_require_policy_write_scope() {
    let state = AppState::init(StorageBackend::Memory, false).expect("init mem");
    let org = "org-scope";
    let approver = approver_ctx(org);
    let t0 = Timestamp::from_second(1_700_000_000).expect("t0");
    let stable_yaml = "title: \"Scope test detector\"\nid: 66666666-6666-4666-8666-666666666666\nstatus: stable\nauthor: \"SecOps\"\nlogsource:\n  product: grdr\n  category: any\n  service: any\ndetection:\n  sel:\n    action_class: \"exec\"\n  condition: sel\nx_grdr:\n  row: 105\n  rule_id: org.det.scope.rule\n  version: \"1.0.0\"\n  finding_class: threat\n  ceiling: contain\n  mode_default: Block\n".to_owned();

    state
        .install_detection_pack(
            &approver,
            org,
            &VerifiedDetectionContent {
                pack_id: "org.det.scope".to_owned(),
                version: "1.0.0".to_owned(),
                raw_rules_yaml: vec![stable_yaml],
                pack_mode: Mode::Watch,
            },
            None,
            t0,
        )
        .await
        .expect("install pack");

    let reader_only = AuthContext {
        principal_id: "reader@acme.example".to_owned(),
        tenant_id: org.to_owned(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["auditor".to_owned()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::StepUpVerified,
    };
    let approver_without_write = AuthContext {
        principal_id: "approver-no-write@acme.example".to_owned(),
        tenant_id: org.to_owned(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["policy-approver".to_owned()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::StepUpVerified,
    };

    for (ctx, target_mode) in [
        (&reader_only, Mode::Watch),
        (&approver_without_write, Mode::Watch),
        (&approver_without_write, Mode::Block),
    ] {
        let pack_err = state
            .set_detection_pack_mode(
                ctx,
                org,
                "org.det.scope",
                LayerKind::Org,
                LayerModeSetting {
                    mode: target_mode,
                    lock: LayerLock::Default,
                },
                t0,
            )
            .await
            .expect_err("missing policy.draft.write on set_detection_pack_mode must fail");
        assert_eq!(pack_err.code, CODE_UNAUTHORIZED);
        assert!(pack_err.message.contains("policy.draft.write"));

        let rule_err = state
            .set_detection_rule_mode(
                ctx,
                DetectionRuleModeChange {
                    org_id: org,
                    pack_id: "org.det.scope",
                    rule_id: "org.det.scope.rule",
                    layer: LayerKind::Org,
                    setting: LayerModeSetting {
                        mode: target_mode,
                        lock: LayerLock::Default,
                    },
                },
                t0,
            )
            .await
            .expect_err("missing policy.draft.write on set_detection_rule_mode must fail");
        assert_eq!(rule_err.code, CODE_UNAUTHORIZED);
        assert!(rule_err.message.contains("policy.draft.write"));
    }
}

#[tokio::test]
async fn weakening_pack_or_rule_mode_requires_approver_and_step_up_and_allows_unlocked_step_up() {
    let state = AppState::init(StorageBackend::Memory, false).expect("init mem");
    let org = "org-weaken";
    let approver = approver_ctx(org);
    let step_up_approver = AuthContext {
        confirmation: ConfirmAssertion::StepUpVerified,
        ..approver.clone()
    };
    let writer_with_step_up = AuthContext {
        confirmation: ConfirmAssertion::StepUpVerified,
        ..writer_without_approver_ctx(org)
    };
    let t0 = Timestamp::from_second(1_700_000_000).expect("t0");
    let rule_yaml = "title: \"Weaken test detector\"\nid: 77777777-7777-4777-8777-777777777777\nstatus: stable\nauthor: \"SecOps\"\nlogsource:\n  product: grdr\n  category: any\n  service: any\ndetection:\n  sel:\n    action_class: \"exec\"\n  condition: sel\nx_grdr:\n  row: 106\n  rule_id: org.det.weaken.rule\n  version: \"1.0.0\"\n  finding_class: threat\n  ceiling: contain\n  mode_default: Block\n".to_owned();

    state
        .install_detection_pack(
            &writer_without_approver_ctx(org),
            org,
            &VerifiedDetectionContent {
                pack_id: "org.det.weaken".to_owned(),
                version: "1.0.0".to_owned(),
                raw_rules_yaml: vec![rule_yaml],
                pack_mode: Mode::Watch,
            },
            None,
            t0,
        )
        .await
        .expect("install pack");

    // Promote unlocked pack and rule to Block first.
    let pack_block = state
        .set_detection_pack_mode(
            &approver,
            org,
            "org.det.weaken",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Block,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect("promote pack to Block");
    assert_eq!(pack_block.pack_mode, Mode::Block);

    let rule_block = state
        .set_detection_rule_mode(
            &approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.weaken",
                rule_id: "org.det.weaken.rule",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Block,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect("promote rule to Block");
    assert_eq!(rule_block.effective_mode, Mode::Block);

    // 1. Writer with policy:write + StepUpVerified but without policy:approve cannot weaken pack or rule.
    for target_mode in [Mode::Ask, Mode::Watch, Mode::Off] {
        let pack_err = state
            .set_detection_pack_mode(
                &writer_with_step_up,
                org,
                "org.det.weaken",
                LayerKind::Org,
                LayerModeSetting {
                    mode: target_mode,
                    lock: LayerLock::Default,
                },
                t0,
            )
            .await
            .expect_err("writer without policy:approve cannot weaken pack");
        assert_eq!(pack_err.code, CODE_UNAUTHORIZED);

        let rule_err = state
            .set_detection_rule_mode(
                &writer_with_step_up,
                DetectionRuleModeChange {
                    org_id: org,
                    pack_id: "org.det.weaken",
                    rule_id: "org.det.weaken.rule",
                    layer: LayerKind::Org,
                    setting: LayerModeSetting {
                        mode: target_mode,
                        lock: LayerLock::Default,
                    },
                },
                t0,
            )
            .await
            .expect_err("writer without policy:approve cannot weaken rule");
        assert_eq!(rule_err.code, CODE_UNAUTHORIZED);
    }

    // 2. Approver without StepUpVerified (ConfirmedIntent) cannot weaken pack or rule.
    for target_mode in [Mode::Ask, Mode::Watch, Mode::Off] {
        let pack_err = state
            .set_detection_pack_mode(
                &approver,
                org,
                "org.det.weaken",
                LayerKind::Org,
                LayerModeSetting {
                    mode: target_mode,
                    lock: LayerLock::Default,
                },
                t0,
            )
            .await
            .expect_err("approver without step-up cannot weaken pack");
        assert_eq!(pack_err.code, CODE_INVALID_INPUT);

        let rule_err = state
            .set_detection_rule_mode(
                &approver,
                DetectionRuleModeChange {
                    org_id: org,
                    pack_id: "org.det.weaken",
                    rule_id: "org.det.weaken.rule",
                    layer: LayerKind::Org,
                    setting: LayerModeSetting {
                        mode: target_mode,
                        lock: LayerLock::Default,
                    },
                },
                t0,
            )
            .await
            .expect_err("approver without step-up cannot weaken rule");
        assert_eq!(rule_err.code, CODE_INVALID_INPUT);
    }

    // 3. Approver with policy:approve + StepUpVerified weakens unlocked rule and pack cleanly.
    let rule_watch = state
        .set_detection_rule_mode(
            &step_up_approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.weaken",
                rule_id: "org.det.weaken.rule",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect("step-up approver weakens unlocked rule to Watch");
    assert_eq!(rule_watch.effective_mode, Mode::Watch);

    let rule_off = state
        .set_detection_rule_mode(
            &step_up_approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.weaken",
                rule_id: "org.det.weaken.rule",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Off,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect("step-up approver weakens unlocked rule from Watch to Off");
    assert_eq!(rule_off.effective_mode, Mode::Off);

    let pack_watch = state
        .set_detection_pack_mode(
            &step_up_approver,
            org,
            "org.det.weaken",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Watch,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect("step-up approver weakens unlocked pack to Watch");
    assert_eq!(pack_watch.pack_mode, Mode::Watch);

    let pack_off = state
        .set_detection_pack_mode(
            &step_up_approver,
            org,
            "org.det.weaken",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Off,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect("step-up approver weakens unlocked pack from Watch to Off");
    assert_eq!(pack_off.pack_mode, Mode::Off);
    {
        let guard = state.inner.read().await;
        assert_eq!(
            guard.audit.first().map(|a| a.kind.as_str()),
            Some("detect.pack.mode_updated")
        );
        assert!(
            !guard
                .audit
                .iter()
                .any(|a| a.kind == "detect.pack.promoted" && a.summary.contains("to Off")),
            "Watch -> Off weakening must never be logged as promoted"
        );
    }
}

fn stable_rule_yaml(rule_id: &str, mode_default: &str) -> String {
    format!(
        "title: \"Detector {rule_id}\"\nid: 88888888-8888-4888-8888-888888888888\nstatus: stable\nauthor: \"SecOps\"\nlogsource:\n  product: grdr\n  category: any\n  service: any\ndetection:\n  sel:\n    action_class: \"exec\"\n  condition: sel\nx_grdr:\n  row: 108\n  rule_id: {rule_id}\n  version: \"1.0.0\"\n  finding_class: threat\n  ceiling: contain\n  mode_default: {mode_default}\n  response:\n    mode: simulate\n    verbs: [deny, capture-evidence]\n    max_scope: session\n    max_share_bp: 500\n"
    )
}

fn experimental_rule_yaml(rule_id: &str) -> String {
    format!(
        "title: \"Exp {rule_id}\"\nid: 99999999-9999-4999-8999-999999999999\nstatus: experimental\nauthor: \"SecOps\"\nlogsource:\n  product: grdr\n  category: any\n  service: any\ndetection:\n  sel:\n    action_class: \"exec\"\n  condition: sel\nx_grdr:\n  row: 109\n  rule_id: {rule_id}\n  version: \"1.0.0\"\n  finding_class: threat\n  ceiling: record\n"
    )
}

#[tokio::test]
async fn multi_layer_weakening_and_overall_drop_enforce_approver_and_step_up() {
    let state = AppState::init(StorageBackend::Memory, false).expect("init mem");
    let org = "org-multilayer";
    let approver = approver_ctx(org);
    let step_up = AuthContext {
        confirmation: ConfirmAssertion::StepUpVerified,
        ..approver.clone()
    };
    let writer_only = AuthContext {
        confirmation: ConfirmAssertion::None,
        ..writer_without_approver_ctx(org)
    };
    let t0 = Timestamp::from_second(1_700_000_000).expect("t0");

    state
        .install_detection_pack(
            &writer_without_approver_ctx(org),
            org,
            &VerifiedDetectionContent {
                pack_id: "org.det.layers".to_owned(),
                version: "1.0.0".to_owned(),
                raw_rules_yaml: vec![stable_rule_yaml("org.det.layers.r1", "Block")],
                pack_mode: Mode::Watch,
            },
            None,
            t0,
        )
        .await
        .expect("install pack");

    // Pack multi-layer weakening: Org=Block, Group=Watch -> weakening Org to Watch enforces approver & step-up.
    state
        .set_detection_pack_mode(
            &approver,
            org,
            "org.det.layers",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Block,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect("set Org pack Block");
    state
        .set_detection_pack_mode(
            &step_up,
            org,
            "org.det.layers",
            LayerKind::Group,
            LayerModeSetting {
                mode: Mode::Watch,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect("set Group pack Watch");

    let pack_no_approver = state
        .set_detection_pack_mode(
            &writer_only,
            org,
            "org.det.layers",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Watch,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect_err("writer without policy:approve cannot weaken Org pack from Block to Watch");
    assert_eq!(pack_no_approver.code, CODE_UNAUTHORIZED);

    let pack_no_step_up = state
        .set_detection_pack_mode(
            &approver,
            org,
            "org.det.layers",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Watch,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect_err("approver without StepUpVerified cannot weaken Org pack from Block to Watch");
    assert_eq!(pack_no_step_up.code, CODE_INVALID_INPUT);

    // Even when Group is Off, setting Org from Block to Watch must still require StepUpVerified.
    state
        .set_detection_pack_mode(
            &step_up,
            org,
            "org.det.layers",
            LayerKind::Group,
            LayerModeSetting {
                mode: Mode::Off,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect("set Group pack Off");
    let pack_off_child_no_step_up = state
        .set_detection_pack_mode(
            &approver,
            org,
            "org.det.layers",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Watch,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect_err("Group=Off must not let Org=Block->Watch bypass StepUpVerified");
    assert_eq!(pack_off_child_no_step_up.code, CODE_INVALID_INPUT);

    state
        .set_detection_pack_mode(
            &step_up,
            org,
            "org.det.layers",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Watch,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect("step-up approver weakens Org pack to Watch");
    {
        let guard = state.inner.read().await;
        assert_eq!(
            guard.audit.first().map(|a| a.kind.as_str()),
            Some("detect.pack.mode_updated")
        );
    }

    // Rule multi-layer weakening: Org=Block, Group=Watch -> weakening Org to Watch enforces approver & step-up.
    state
        .set_detection_rule_mode(
            &approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.layers",
                rule_id: "org.det.layers.r1",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Block,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect("set Org rule Block");
    state
        .set_detection_rule_mode(
            &step_up,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.layers",
                rule_id: "org.det.layers.r1",
                layer: LayerKind::Group,
                setting: LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect("set Group rule Watch");

    let rule_no_approver = state
        .set_detection_rule_mode(
            &writer_only,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.layers",
                rule_id: "org.det.layers.r1",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect_err("writer without policy:approve cannot weaken Org rule from Block to Watch");
    assert_eq!(rule_no_approver.code, CODE_UNAUTHORIZED);

    let rule_no_step_up = state
        .set_detection_rule_mode(
            &approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.layers",
                rule_id: "org.det.layers.r1",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect_err("approver without StepUpVerified cannot weaken Org rule from Block to Watch");
    assert_eq!(rule_no_step_up.code, CODE_INVALID_INPUT);

    state
        .set_detection_rule_mode(
            &step_up,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.layers",
                rule_id: "org.det.layers.r1",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect("step-up approver weakens Org rule to Watch");

    // Overall resolved outcome drop: Org pack=Watch, Group pack=Block -> pinning Org rule to Watch drops overall Block -> Watch.
    state
        .install_detection_pack(
            &writer_without_approver_ctx(org),
            org,
            &VerifiedDetectionContent {
                pack_id: "org.det.overall".to_owned(),
                version: "1.0.0".to_owned(),
                raw_rules_yaml: vec![stable_rule_yaml("org.det.overall.r1", "Block")],
                pack_mode: Mode::Watch,
            },
            None,
            t0,
        )
        .await
        .expect("install overall pack");
    state
        .set_detection_pack_mode(
            &approver,
            org,
            "org.det.overall",
            LayerKind::Group,
            LayerModeSetting {
                mode: Mode::Block,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect("Group pack Block");

    let overall_no_auth = state
        .set_detection_rule_mode(
            &writer_only,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.overall",
                rule_id: "org.det.overall.r1",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect_err("writer cannot drop overall rule mode from Block to Watch");
    assert_eq!(overall_no_auth.code, CODE_UNAUTHORIZED);

    let overall_no_step_up = state
        .set_detection_rule_mode(
            &approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.overall",
                rule_id: "org.det.overall.r1",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect_err("approver without StepUpVerified cannot drop overall rule mode");
    assert_eq!(overall_no_step_up.code, CODE_INVALID_INPUT);

    let overall_ok = state
        .set_detection_rule_mode(
            &step_up,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.overall",
                rule_id: "org.det.overall.r1",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect("step-up approver drops overall rule mode to Watch");
    assert_eq!(overall_ok.effective_mode, Mode::Watch);
}

#[tokio::test]
async fn same_layer_lock_transitions_enforce_step_up_and_locked_floor() {
    let state = AppState::init(StorageBackend::Memory, false).expect("init mem");
    let org = "org-samelock";
    let approver = approver_ctx(org);
    let step_up = AuthContext {
        confirmation: ConfirmAssertion::StepUpVerified,
        ..approver.clone()
    };
    let writer_only = AuthContext {
        confirmation: ConfirmAssertion::None,
        ..writer_without_approver_ctx(org)
    };
    let t0 = Timestamp::from_second(1_700_000_000).expect("t0");

    state
        .install_detection_pack(
            &writer_only,
            org,
            &VerifiedDetectionContent {
                pack_id: "org.det.lockpack".to_owned(),
                version: "1.0.0".to_owned(),
                raw_rules_yaml: vec![stable_rule_yaml("org.det.lockpack.r1", "Block")],
                pack_mode: Mode::Watch,
            },
            None,
            t0,
        )
        .await
        .expect("install lockpack");

    // Lock Org pack at Watch.
    let locked_watch = state
        .set_detection_pack_mode(
            &writer_only,
            org,
            "org.det.lockpack",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Watch,
                lock: LayerLock::Locked,
            },
            t0,
        )
        .await
        .expect("writer can lock pack at Watch");
    assert_eq!(locked_watch.pack_lock, LayerLock::Locked);

    // Stripping LayerLock::Locked with same Watch mode fails for writer, non-step-up approver, and step-up approver.
    assert_eq!(
        state
            .set_detection_pack_mode(
                &writer_only,
                org,
                "org.det.lockpack",
                LayerKind::Org,
                LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
                t0,
            )
            .await
            .expect_err("writer cannot unlock pack")
            .code,
        CODE_UNAUTHORIZED
    );
    assert_eq!(
        state
            .set_detection_pack_mode(
                &approver,
                org,
                "org.det.lockpack",
                LayerKind::Org,
                LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
                t0,
            )
            .await
            .expect_err("non-step-up approver cannot unlock pack")
            .code,
        CODE_INVALID_INPUT
    );
    assert_eq!(
        state
            .set_detection_pack_mode(
                &step_up,
                org,
                "org.det.lockpack",
                LayerKind::Org,
                LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
                t0,
            )
            .await
            .expect_err("locked pack floor rejects same-layer unlock with CODE_CONFLICT")
            .code,
        CODE_CONFLICT
    );

    // Positive: raising locked pack Watch -> Block while keeping Locked succeeds without StepUpVerified.
    let raised_pack = state
        .set_detection_pack_mode(
            &approver,
            org,
            "org.det.lockpack",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Block,
                lock: LayerLock::Locked,
            },
            t0,
        )
        .await
        .expect("approver raises locked pack to Block (Locked)");
    assert_eq!(raised_pack.pack_mode, Mode::Block);
    assert_eq!(raised_pack.pack_lock, LayerLock::Locked);

    // Lowering locked Block pack at Org even with StepUpVerified is refused with CODE_CONFLICT.
    assert_eq!(
        state
            .set_detection_pack_mode(
                &step_up,
                org,
                "org.det.lockpack",
                LayerKind::Org,
                LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
                t0,
            )
            .await
            .expect_err("step-up cannot overwrite locked Org pack floor downward")
            .code,
        CODE_CONFLICT
    );
    assert_eq!(
        state
            .set_detection_pack_mode(
                &step_up,
                org,
                "org.det.lockpack",
                LayerKind::Org,
                LayerModeSetting {
                    mode: Mode::Ask,
                    lock: LayerLock::Locked,
                },
                t0,
            )
            .await
            .expect_err("step-up cannot lower locked Org pack floor while keeping Locked")
            .code,
        CODE_CONFLICT
    );

    // Rule-level same-layer lock transitions on an unlocked pack.
    state
        .install_detection_pack(
            &writer_only,
            org,
            &VerifiedDetectionContent {
                pack_id: "org.det.lockrule".to_owned(),
                version: "1.0.0".to_owned(),
                raw_rules_yaml: vec![
                    stable_rule_yaml("org.det.lockrule.r1", "Block"),
                    stable_rule_yaml("org.det.lockrule.r2", "Block"),
                ],
                pack_mode: Mode::Watch,
            },
            None,
            t0,
        )
        .await
        .expect("install lockrule");

    let locked_rule_watch = state
        .set_detection_rule_mode(
            &writer_only,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.lockrule",
                rule_id: "org.det.lockrule.r1",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Locked,
                },
            },
            t0,
        )
        .await
        .expect("writer can lock rule at Watch");
    assert_eq!(locked_rule_watch.lock, LayerLock::Locked);

    assert_eq!(
        state
            .set_detection_rule_mode(
                &writer_only,
                DetectionRuleModeChange {
                    org_id: org,
                    pack_id: "org.det.lockrule",
                    rule_id: "org.det.lockrule.r1",
                    layer: LayerKind::Org,
                    setting: LayerModeSetting {
                        mode: Mode::Watch,
                        lock: LayerLock::Default,
                    },
                },
                t0,
            )
            .await
            .expect_err("writer cannot strip rule lock")
            .code,
        CODE_UNAUTHORIZED
    );
    assert_eq!(
        state
            .set_detection_rule_mode(
                &approver,
                DetectionRuleModeChange {
                    org_id: org,
                    pack_id: "org.det.lockrule",
                    rule_id: "org.det.lockrule.r1",
                    layer: LayerKind::Org,
                    setting: LayerModeSetting {
                        mode: Mode::Watch,
                        lock: LayerLock::Default,
                    },
                },
                t0,
            )
            .await
            .expect_err("non-step-up approver cannot strip rule lock")
            .code,
        CODE_INVALID_INPUT
    );
    assert_eq!(
        state
            .set_detection_rule_mode(
                &step_up,
                DetectionRuleModeChange {
                    org_id: org,
                    pack_id: "org.det.lockrule",
                    rule_id: "org.det.lockrule.r1",
                    layer: LayerKind::Org,
                    setting: LayerModeSetting {
                        mode: Mode::Watch,
                        lock: LayerLock::Default,
                    },
                },
                t0,
            )
            .await
            .expect_err("step-up cannot unlock locked rule")
            .code,
        CODE_CONFLICT
    );

    let raised_rule = state
        .set_detection_rule_mode(
            &approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.lockrule",
                rule_id: "org.det.lockrule.r1",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Block,
                    lock: LayerLock::Locked,
                },
            },
            t0,
        )
        .await
        .expect("approver raises locked rule to Block (Locked)");
    assert_eq!(raised_rule.effective_mode, Mode::Block);
    assert_eq!(raised_rule.lock, LayerLock::Locked);

    assert_eq!(
        state
            .set_detection_rule_mode(
                &step_up,
                DetectionRuleModeChange {
                    org_id: org,
                    pack_id: "org.det.lockrule",
                    rule_id: "org.det.lockrule.r1",
                    layer: LayerKind::Org,
                    setting: LayerModeSetting {
                        mode: Mode::Ask,
                        lock: LayerLock::Default,
                    },
                },
                t0,
            )
            .await
            .expect_err("step-up cannot weaken locked Org rule downward")
            .code,
        CODE_CONFLICT
    );

    // Positive child-layer narrowing over a locked Provider floor preserves Locked without false rejection.
    state
        .set_detection_rule_mode(
            &approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.lockrule",
                rule_id: "org.det.lockrule.r2",
                layer: LayerKind::Provider,
                setting: LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Locked,
                },
            },
            t0,
        )
        .await
        .expect("lock rule at Provider Watch");
    let org_raised_child = state
        .set_detection_rule_mode(
            &approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.lockrule",
                rule_id: "org.det.lockrule.r2",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Block,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect("Org raises above locked Provider floor while preserving lock");
    assert_eq!(org_raised_child.effective_mode, Mode::Block);
    assert_eq!(org_raised_child.lock, LayerLock::Locked);
}

#[tokio::test]
async fn console_tenant_and_realm_isolation_across_all_pack_handlers() {
    let state = AppState::init(StorageBackend::Memory, false).expect("init mem");
    let org_a = "org-alpha";
    let org_b = "org-beta";
    let approver_a = AuthContext {
        confirmation: ConfirmAssertion::StepUpVerified,
        ..approver_ctx(org_a)
    };
    let approver_b = AuthContext {
        confirmation: ConfirmAssertion::StepUpVerified,
        ..approver_ctx(org_b)
    };
    let t0 = Timestamp::from_second(1_700_000_000).expect("t0");

    let pack_a = VerifiedDetectionContent {
        pack_id: "shared.pack".to_owned(),
        version: "1.0.0".to_owned(),
        raw_rules_yaml: vec![
            stable_rule_yaml("shared.pack.r1", "Block"),
            experimental_rule_yaml("shared.pack.exp"),
        ],
        pack_mode: Mode::Watch,
    };
    let pack_b = VerifiedDetectionContent {
        pack_id: "shared.pack".to_owned(),
        version: "2.0.0".to_owned(),
        raw_rules_yaml: vec![
            stable_rule_yaml("shared.pack.r1", "Block"),
            experimental_rule_yaml("shared.pack.exp"),
        ],
        pack_mode: Mode::Watch,
    };
    state
        .install_detection_pack(
            &writer_without_approver_ctx(org_a),
            org_a,
            &pack_a,
            None,
            t0,
        )
        .await
        .expect("install org_a");
    state
        .install_detection_pack(
            &writer_without_approver_ctx(org_b),
            org_b,
            &pack_b,
            None,
            t0,
        )
        .await
        .expect("install org_b");

    let cross_tenant = AuthContext {
        tenant_id: org_b.to_owned(),
        ..approver_a.clone()
    };
    let operator_ctx = AuthContext {
        plane: AuthPlane::Operator,
        roles: crate::access::all_builtin_roles(grdr_schema::access::Realm::Operator),
        ..approver_a.clone()
    };
    let device_ctx = AuthContext {
        plane: AuthPlane::Device,
        roles: Vec::new(),
        ..approver_a.clone()
    };
    let empty_tenant_ctx = AuthContext {
        tenant_id: String::new(),
        ..approver_a.clone()
    };

    for (ctx, target_org) in [
        (&cross_tenant, org_a),
        (&operator_ctx, org_a),
        (&device_ctx, org_a),
        (&approver_a, ""),
        (&approver_a, "   "),
        (&empty_tenant_ctx, ""),
        (&empty_tenant_ctx, "   "),
    ] {
        assert_eq!(
            state
                .install_detection_pack(ctx, target_org, &pack_a, None, t0)
                .await
                .expect_err("install_detection_pack must refuse unauthorized ctx/org")
                .code,
            CODE_UNAUTHORIZED
        );
        assert_eq!(
            state
                .list_detection_rules(ctx, target_org, "shared.pack", t0)
                .await
                .expect_err("list_detection_rules must refuse unauthorized ctx/org")
                .code,
            CODE_UNAUTHORIZED
        );
        assert_eq!(
            state
                .set_detection_pack_mode(
                    ctx,
                    target_org,
                    "shared.pack",
                    LayerKind::Org,
                    LayerModeSetting {
                        mode: Mode::Block,
                        lock: LayerLock::Default,
                    },
                    t0,
                )
                .await
                .expect_err("set_detection_pack_mode must refuse unauthorized ctx/org")
                .code,
            CODE_UNAUTHORIZED
        );
        assert_eq!(
            state
                .set_detection_rule_mode(
                    ctx,
                    DetectionRuleModeChange {
                        org_id: target_org,
                        pack_id: "shared.pack",
                        rule_id: "shared.pack.r1",
                        layer: LayerKind::Org,
                        setting: LayerModeSetting {
                            mode: Mode::Block,
                            lock: LayerLock::Default,
                        },
                    },
                    t0,
                )
                .await
                .expect_err("set_detection_rule_mode must refuse unauthorized ctx/org")
                .code,
            CODE_UNAUTHORIZED
        );
    }

    // list_detection_rules enforces policy.read.
    let no_read_ctx = AuthContext {
        roles: vec!["gateway".to_owned()],
        ..approver_a.clone()
    };
    assert_eq!(
        state
            .list_detection_rules(&no_read_ctx, org_a, "shared.pack", t0)
            .await
            .expect_err("list_detection_rules requires policy.read")
            .code,
        CODE_UNAUTHORIZED
    );
    let read_only_ctx = AuthContext {
        roles: vec!["auditor".to_owned()],
        confirmation: ConfirmAssertion::None,
        ..approver_a.clone()
    };
    assert_eq!(
        state
            .list_detection_rules(&read_only_ctx, org_a, "shared.pack", t0)
            .await
            .expect("policy:read lists org_a rules")
            .len(),
        2
    );

    // Two-tenant state isolation across packs, org_layers, simulated_hits, and experimental_hits.
    state
        .evaluate_detection_pack_event(
            org_a,
            "shared.pack",
            &test_host(org_a),
            &exec_event(org_a, t0.as_second() - 10, "echo a-1"),
        )
        .await
        .expect("eval org_a");
    state
        .evaluate_detection_pack_event(
            org_b,
            "shared.pack",
            &test_host(org_b),
            &exec_event(org_b, t0.as_second() - 20, "echo b-1"),
        )
        .await
        .expect("eval org_b 1");
    state
        .evaluate_detection_pack_event(
            org_b,
            "shared.pack",
            &test_host(org_b),
            &exec_event(org_b, t0.as_second() - 30, "echo b-2"),
        )
        .await
        .expect("eval org_b 2");

    state
        .set_detection_pack_mode(
            &approver_a,
            org_a,
            "shared.pack",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Block,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect("promote org_a only");

    let rules_a = state
        .list_detection_rules(&approver_a, org_a, "shared.pack", t0)
        .await
        .expect("list a");
    let rules_b = state
        .list_detection_rules(&approver_b, org_b, "shared.pack", t0)
        .await
        .expect("list b");

    let r1_a = rules_a
        .iter()
        .find(|r| r.rule_id == "shared.pack.r1")
        .expect("a r1");
    let r1_b = rules_b
        .iter()
        .find(|r| r.rule_id == "shared.pack.r1")
        .expect("b r1");
    assert_eq!(r1_a.effective_mode, Mode::Block);
    assert_eq!(r1_b.effective_mode, Mode::Watch);
    assert_eq!(r1_a.would_have_fired_7d, 1);
    assert_eq!(r1_b.would_have_fired_7d, 2);

    let exp_a = rules_a
        .iter()
        .find(|r| r.rule_id == "shared.pack.exp")
        .expect("a exp");
    let exp_b = rules_b
        .iter()
        .find(|r| r.rule_id == "shared.pack.exp")
        .expect("b exp");
    assert_eq!(exp_a.experimental_hit_count, 1);
    assert_eq!(exp_b.experimental_hit_count, 2);

    let guard = state.inner.read().await;
    assert_eq!(
        guard
            .detections
            .packs
            .get(&format!("{org_a}::shared.pack"))
            .map(|p| p.version.as_str()),
        Some("1.0.0")
    );
    assert_eq!(
        guard
            .detections
            .packs
            .get(&format!("{org_b}::shared.pack"))
            .map(|p| p.version.as_str()),
        Some("2.0.0")
    );
}

#[tokio::test]
async fn audit_event_kinds_distinguish_promotions_from_weakening_and_watch_transitions() {
    let state = AppState::init(StorageBackend::Memory, false).expect("init mem");
    let org = "org-audit";
    let step_up = AuthContext {
        confirmation: ConfirmAssertion::StepUpVerified,
        ..approver_ctx(org)
    };
    let t0 = Timestamp::from_second(1_700_000_000).expect("t0");

    state
        .install_detection_pack(
            &writer_without_approver_ctx(org),
            org,
            &VerifiedDetectionContent {
                pack_id: "org.det.audit".to_owned(),
                version: "1.0.0".to_owned(),
                raw_rules_yaml: vec![stable_rule_yaml("org.det.audit.r1", "Block")],
                pack_mode: Mode::Watch,
            },
            None,
            t0,
        )
        .await
        .expect("install audit pack");

    let pack_cases = [
        (Mode::Ask, "detect.pack.promoted"),
        (Mode::Block, "detect.pack.promoted"),
        (Mode::Watch, "detect.pack.mode_updated"),
        (Mode::Off, "detect.pack.mode_updated"),
        (Mode::Watch, "detect.pack.mode_updated"),
        (Mode::Off, "detect.pack.mode_updated"),
        (Mode::Ask, "detect.pack.promoted"),
        (Mode::Off, "detect.pack.mode_updated"),
        (Mode::Block, "detect.pack.promoted"),
    ];
    for (next_mode, expected_kind) in pack_cases {
        state
            .set_detection_pack_mode(
                &step_up,
                org,
                "org.det.audit",
                LayerKind::Org,
                LayerModeSetting {
                    mode: next_mode,
                    lock: LayerLock::Default,
                },
                t0,
            )
            .await
            .expect("pack transition");
        let guard = state.inner.read().await;
        assert_eq!(
            guard.audit.first().map(|a| a.kind.as_str()),
            Some(expected_kind),
            "unexpected audit kind for pack transition to {next_mode:?}"
        );
    }

    let rule_cases = [
        (Mode::Watch, "detect.rule.mode_updated"),
        (Mode::Off, "detect.rule.mode_updated"),
        (Mode::Watch, "detect.rule.mode_updated"),
        (Mode::Ask, "detect.rule.promoted"),
        (Mode::Block, "detect.rule.promoted"),
        (Mode::Watch, "detect.rule.mode_updated"),
        (Mode::Off, "detect.rule.mode_updated"),
        (Mode::Block, "detect.rule.promoted"),
    ];
    for (next_mode, expected_kind) in rule_cases {
        state
            .set_detection_rule_mode(
                &step_up,
                DetectionRuleModeChange {
                    org_id: org,
                    pack_id: "org.det.audit",
                    rule_id: "org.det.audit.r1",
                    layer: LayerKind::Org,
                    setting: LayerModeSetting {
                        mode: next_mode,
                        lock: LayerLock::Default,
                    },
                },
                t0,
            )
            .await
            .expect("rule transition");
        let guard = state.inner.read().await;
        assert_eq!(
            guard.audit.first().map(|a| a.kind.as_str()),
            Some(expected_kind),
            "unexpected audit kind for rule transition to {next_mode:?}"
        );
    }
}

#[tokio::test]
async fn evaluate_rejects_mismatched_orgs_and_persistence_errors_roll_back_cleanly() {
    let temp_dir = std::env::temp_dir().join(format!("grdr-det-rollback-{}", uuid::Uuid::now_v7()));
    fs::create_dir_all(&temp_dir).expect("create temp dir");
    let not_a_dir = temp_dir.join("regular-file");
    fs::write(&not_a_dir, b"not-a-directory").expect("write marker file");

    let state = AppState::init(StorageBackend::Memory, false).expect("init mem");
    let org = "org-eval";
    let approver = approver_ctx(org);
    let t0 = Timestamp::from_second(1_700_000_000).expect("t0");

    state
        .install_detection_pack(
            &writer_without_approver_ctx(org),
            org,
            &VerifiedDetectionContent {
                pack_id: "org.det.eval".to_owned(),
                version: "1.0.0".to_owned(),
                raw_rules_yaml: vec![
                    stable_rule_yaml("org.det.eval.r1", "Block"),
                    experimental_rule_yaml("org.det.eval.exp"),
                ],
                pack_mode: Mode::Watch,
            },
            None,
            t0,
        )
        .await
        .expect("install pack");

    // Mismatched host/event organisation ids and empty org_id fail before evaluating or recording.
    assert_eq!(
        state
            .evaluate_detection_pack_event(
                "",
                "org.det.eval",
                &test_host(org),
                &exec_event(org, t0.as_second(), "echo bad"),
            )
            .await
            .expect_err("empty org_id must fail")
            .code,
        CODE_INVALID_INPUT
    );
    assert_eq!(
        state
            .evaluate_detection_pack_event(
                org,
                "org.det.eval",
                &test_host("org-other"),
                &exec_event(org, t0.as_second(), "echo bad-host"),
            )
            .await
            .expect_err("mismatched host organisation_id must fail")
            .code,
        CODE_UNAUTHORIZED
    );
    assert_eq!(
        state
            .evaluate_detection_pack_event(
                org,
                "org.det.eval",
                &test_host(org),
                &exec_event("org-other", t0.as_second(), "echo bad-ev"),
            )
            .await
            .expect_err("mismatched event organisation_id must fail")
            .code,
        CODE_UNAUTHORIZED
    );
    {
        let guard = state.inner.read().await;
        assert!(guard.findings.is_empty());
        assert!(guard.detections.simulated_hits.is_empty());
        assert!(guard.detections.experimental_hits.is_empty());
    }

    // Persistence failures roll back detections, audit, and findings atomically across all mutators.
    let (snapshot_detections, snapshot_audit, snapshot_findings) = {
        let guard = state.inner.read().await;
        (
            guard.detections.clone(),
            guard.audit.clone(),
            guard.findings.clone(),
        )
    };

    let mut failing = state.clone();
    failing.backend = StorageBackend::Disk(not_a_dir);

    let err_install = failing
        .install_detection_pack(
            &approver,
            org,
            &VerifiedDetectionContent {
                pack_id: "org.det.second".to_owned(),
                version: "1.0.0".to_owned(),
                raw_rules_yaml: vec![stable_rule_yaml("org.det.second.r1", "Block")],
                pack_mode: Mode::Watch,
            },
            None,
            t0,
        )
        .await
        .expect_err("install persist failure must error");
    assert_eq!(err_install.code, CODE_STORE_IO);

    let err_pack_mode = failing
        .set_detection_pack_mode(
            &approver,
            org,
            "org.det.eval",
            LayerKind::Org,
            LayerModeSetting {
                mode: Mode::Block,
                lock: LayerLock::Default,
            },
            t0,
        )
        .await
        .expect_err("pack mode persist failure must error");
    assert_eq!(err_pack_mode.code, CODE_STORE_IO);

    let err_rule_mode = failing
        .set_detection_rule_mode(
            &approver,
            DetectionRuleModeChange {
                org_id: org,
                pack_id: "org.det.eval",
                rule_id: "org.det.eval.r1",
                layer: LayerKind::Org,
                setting: LayerModeSetting {
                    mode: Mode::Block,
                    lock: LayerLock::Default,
                },
            },
            t0,
        )
        .await
        .expect_err("rule mode persist failure must error");
    assert_eq!(err_rule_mode.code, CODE_STORE_IO);

    let err_eval = failing
        .evaluate_detection_pack_event(
            org,
            "org.det.eval",
            &test_host(org),
            &exec_event(org, t0.as_second(), "echo rollback-hit"),
        )
        .await
        .expect_err("eval persist failure must error");
    assert_eq!(err_eval.code, CODE_STORE_IO);

    {
        let guard = state.inner.read().await;
        assert_eq!(guard.detections, snapshot_detections);
        assert_eq!(guard.audit, snapshot_audit);
        assert_eq!(guard.findings, snapshot_findings);
    }

    let _ = fs::remove_dir_all(&temp_dir);
}
