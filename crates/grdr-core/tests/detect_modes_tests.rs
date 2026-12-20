// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Regression tests for #424: typed detection `mode_default`, layer overrides, `Mode` enforcement, and `SigmaStatus` behavior.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use jiff::Timestamp;

use grdr_core::detect::engine::SigmaDetectionEngine;
use grdr_core::detect::modes::{
    DetectionLayerSetting, FindingNotificationTier, resolve_detection_layer_modes,
    resolve_mode_with_default,
};
use grdr_core::detect::sigma::{parse_sigma_rule, parse_sigma_rule_for_pack};
use grdr_core::detect::types::{
    DeploymentScope, DetectError, DetectOutput, DetectionEngine as _, EventView, HostProfile,
    VerifiedDetectionContent,
};
use grdr_model::{ActionClass, LayerKind, LayerLock, LayerModeSetting, Mode};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn host_profile() -> HostProfile {
    HostProfile {
        device_id: "dev-modes-1".to_owned(),
        device_name: "workstation-modes".to_owned(),
        organisation_id: "org-modes".to_owned(),
        scope: DeploymentScope::Any,
        provenance_grade: 2,
        expand_vars: BTreeMap::new(),
        model_audit_passed: true,
        remediate_approvers: BTreeMap::new(),
    }
}

fn make_rule_yaml(status: &str, rule_id: &str, ceiling: &str, extra_x: &str) -> String {
    let verbs = if status == "stable" && matches!(ceiling, "contain" | "remediate") {
        "[deny, capture-evidence]"
    } else {
        "[capture-evidence]"
    };
    let mode_line = if extra_x.trim().is_empty() {
        String::new()
    } else {
        format!("{extra_x}\n")
    };
    format!(
        "title: \"Mode test {rule_id}\"\nid: 11111111-1111-4111-8111-111111111111\nstatus: {status}\nauthor: \"Test Author\"\nlogsource:\n  product: grdr\n  category: any\n  service: any\ndetection:\n  sel:\n    action_class: \"exec\"\n  condition: sel\nx_grdr:\n  row: 99\n  rule_id: {rule_id}\n  version: \"1.0.0\"\n  finding_class: threat\n  ceiling: {ceiling}\n{mode_line}  response:\n    mode: simulate\n    verbs: {verbs}\n    max_scope: session\n    max_share_bp: 500\n"
    )
}

fn make_event(ts_sec: i64, target: &str) -> EventView<'_> {
    let mut fields = BTreeMap::new();
    fields.insert("action_class", "exec");
    EventView {
        event_id: "ev-modes-1",
        session_id: "sess-modes-1",
        root_session_id: "sess-modes-1",
        organisation_id: "org-modes",
        device_id: "dev-modes-1",
        device_name: "workstation-modes",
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

#[test]
fn mode_default_is_typed_on_official_pack_and_rejects_unverified_free_text() {
    let r01 = fs::read_to_string(
        repo_root().join("packs/detections/rules/det-01-agent-control-write.yaml"),
    )
    .expect("read det-01");
    let p01 = parse_sigma_rule_for_pack(&r01, "grdr.det.core", None).expect("parse det-01");
    assert_eq!(p01.mode_default, Some(Mode::Block));
    assert_eq!(p01.effective_default_mode(Mode::Watch), Mode::Watch);
    assert_eq!(p01.effective_default_mode(Mode::Block), Mode::Block);

    let r05 = fs::read_to_string(
        repo_root().join("packs/detections/rules/det-05-credential-store-read.yaml"),
    )
    .expect("read det-05");
    let p05 = parse_sigma_rule_for_pack(&r05, "grdr.det.core", None).expect("parse det-05");
    assert_eq!(p05.mode_default, Some(Mode::Ask));
    assert_eq!(p05.effective_default_mode(Mode::Block), Mode::Ask);

    let r07 = fs::read_to_string(
        repo_root().join("packs/detections/rules/det-07-prod-irreversible-mutation.yaml"),
    )
    .expect("read det-07");
    let p07 = parse_sigma_rule_for_pack(&r07, "grdr.det.core", None).expect("parse det-07");
    assert_eq!(p07.mode_default, Some(Mode::Off));
    assert_eq!(p07.effective_default_mode(Mode::Watch), Mode::Off);

    let typed_ask = make_rule_yaml(
        "stable",
        "custom.typed.ask",
        "contain",
        "  mode_default: Ask",
    );
    let parsed_ask = parse_sigma_rule(&typed_ask).expect("typed mode_default Ask");
    assert_eq!(parsed_ask.mode_default, Some(Mode::Ask));

    let typed_none = make_rule_yaml(
        "stable",
        "custom.typed.none",
        "contain",
        "  mode_default: none",
    );
    let parsed_none = parse_sigma_rule(&typed_none).expect("typed mode_default none");
    assert_eq!(parsed_none.mode_default, None);

    let bad_free_text = make_rule_yaml(
        "stable",
        "custom.bad.freetext",
        "contain",
        "  mode_default: \"essentials.control-files.write (Block)\"",
    );
    let err = parse_sigma_rule(&bad_free_text).expect_err("unverified free text rejected");
    assert!(matches!(err, DetectError::InvalidRule(_)));
}

#[test]
fn detection_layer_settings_merge_and_reject_weakening_locked_parent() {
    let layers = vec![
        DetectionLayerSetting {
            layer: LayerKind::Org,
            pack_mode: Some(LayerModeSetting {
                mode: Mode::Watch,
                lock: LayerLock::Default,
            }),
            rule_modes: BTreeMap::from([(
                "rule.a".to_owned(),
                LayerModeSetting {
                    mode: Mode::Block,
                    lock: LayerLock::Locked,
                },
            )]),
        },
        DetectionLayerSetting {
            layer: LayerKind::Group,
            pack_mode: None,
            rule_modes: BTreeMap::from([(
                "rule.b".to_owned(),
                LayerModeSetting {
                    mode: Mode::Ask,
                    lock: LayerLock::Default,
                },
            )]),
        },
    ];
    let resolved = resolve_detection_layer_modes(Mode::Watch, &layers).expect("valid merge");
    assert_eq!(resolved.pack_mode, Mode::Watch);
    assert_eq!(resolved.rule_modes.get("rule.a"), Some(&Mode::Block));
    assert_eq!(resolved.rule_modes.get("rule.b"), Some(&Mode::Ask));

    let weakening_layers = vec![
        layers[0].clone(),
        DetectionLayerSetting {
            layer: LayerKind::User,
            pack_mode: None,
            rule_modes: BTreeMap::from([(
                "rule.a".to_owned(),
                LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
            )]),
        },
    ];
    let err = resolve_detection_layer_modes(Mode::Watch, &weakening_layers)
        .expect_err("weakening locked rule must fail");
    assert!(matches!(err, DetectError::LayerViolation(_)));
}

#[test]
fn watch_ask_block_off_and_sigma_statuses_enforce_exact_semantics() {
    let host = host_profile();
    let r_exp = make_rule_yaml("experimental", "r.exp", "contain", "");
    let r_test = make_rule_yaml("test", "r.test", "contain", "");
    let r_stable = make_rule_yaml("stable", "r.stable", "contain", "");
    let r_off = make_rule_yaml("stable", "r.off", "contain", "  mode_default: Off");
    let r_depr = make_rule_yaml("deprecated", "r.depr", "contain", "");

    // 1. Watch pack: experimental counted only; test & stable emit Watch Findings with simulated responses and no paging.
    let watch_content = VerifiedDetectionContent {
        pack_id: "org.det.custom".to_owned(),
        version: "1.0.0".to_owned(),
        raw_rules_yaml: vec![
            r_exp.clone(),
            r_test.clone(),
            r_stable.clone(),
            r_off.clone(),
            r_depr.clone(),
        ],
        pack_mode: Mode::Watch,
    };
    let (mut watch_eng, report) =
        SigmaDetectionEngine::load(&watch_content, &host).expect("load watch pack");
    assert_eq!(report.loaded_rules.len(), 4);
    assert_eq!(report.skipped_rules.len(), 1);
    assert_eq!(report.skipped_rules[0].rule_id, "r.depr");

    let ev = make_event(1_700_000_000, "echo hi");
    let mut watch_out = DetectOutput::default();
    watch_eng.on_event(&ev, &mut watch_out);
    assert_eq!(watch_out.experimental_hits.get("r.exp"), Some(&1));
    assert_eq!(watch_eng.experimental_hits().get("r.exp"), Some(&1));
    let mut second_out = DetectOutput::default();
    watch_eng.on_event(&make_event(1_700_000_120, "echo hi"), &mut second_out);
    assert_eq!(
        second_out.experimental_hits.get("r.exp"),
        Some(&1),
        "DetectOutput::experimental_hits emits per-event deltas, not cumulative totals"
    );
    assert_eq!(watch_eng.experimental_hits().get("r.exp"), Some(&2));
    assert!(
        !watch_out
            .findings
            .iter()
            .any(|f| f.rule_id.as_deref() == Some("r.exp"))
    );
    assert!(
        !watch_out
            .findings
            .iter()
            .any(|f| f.rule_id.as_deref() == Some("r.off"))
    );
    assert_eq!(watch_out.findings.len(), 2);
    assert!(
        watch_out
            .findings
            .iter()
            .all(|f| f.summary.contains("mode=Watch"))
    );
    assert!(watch_out.response_intents.iter().all(|i| i.simulated));
    assert!(
        watch_out
            .finding_dispositions
            .iter()
            .all(|d| d.notification != FindingNotificationTier::PageEligible)
    );

    // 2. Per-rule Ask override on r.stable holds next call for grant (`hold-for-grant`, simulated = false).
    let (mut ask_eng, _) = SigmaDetectionEngine::load_with_overrides(
        &watch_content,
        BTreeMap::from([("r.stable".to_owned(), Mode::Ask)]),
        &host,
    )
    .expect("load with ask override");
    let mut ask_out = DetectOutput::default();
    ask_eng.on_event(&ev, &mut ask_out);
    let ask_intent = ask_out
        .response_intents
        .iter()
        .find(|i| i.rule_id == "r.stable")
        .expect("r.stable intent");
    assert_eq!(ask_intent.mode_applied, Mode::Ask);
    assert_eq!(ask_intent.verbs, vec!["hold-for-grant"]);
    assert!(!ask_intent.simulated);
    let test_intent_under_watch = ask_out
        .response_intents
        .iter()
        .find(|i| i.rule_id == "r.test")
        .expect("r.test intent");
    assert!(test_intent_under_watch.simulated);

    // 3. Block pack: r.test emits visible finding but NEVER pages and ceiling stays Notify (`capture-evidence`);
    //    r.stable pages (`PageEligible`) and executes containment up to ceiling (`deny`);
    //    r.off stays Off due to `mode_default: Off` unless overridden.
    let block_content = VerifiedDetectionContent {
        pack_mode: Mode::Block,
        ..watch_content.clone()
    };
    let (mut block_eng, _) = SigmaDetectionEngine::load(&block_content, &host).expect("load block");
    let mut block_out = DetectOutput::default();
    block_eng.on_event(&ev, &mut block_out);
    assert!(
        !block_out
            .findings
            .iter()
            .any(|f| f.rule_id.as_deref() == Some("r.exp"))
    );
    assert!(
        !block_out
            .findings
            .iter()
            .any(|f| f.rule_id.as_deref() == Some("r.off"))
    );
    let test_disp = block_out
        .finding_dispositions
        .iter()
        .find(|d| d.rule_id == "r.test")
        .expect("r.test disp");
    assert_eq!(
        test_disp.notification,
        FindingNotificationTier::VisibleNoPage
    );
    let test_intent = block_out
        .response_intents
        .iter()
        .find(|i| i.rule_id == "r.test")
        .expect("r.test block intent");
    assert_eq!(test_intent.verbs, vec!["capture-evidence"]);

    let stable_disp = block_out
        .finding_dispositions
        .iter()
        .find(|d| d.rule_id == "r.stable")
        .expect("r.stable disp");
    assert_eq!(
        stable_disp.notification,
        FindingNotificationTier::PageEligible
    );
    let stable_intent = block_out
        .response_intents
        .iter()
        .find(|i| i.rule_id == "r.stable")
        .expect("r.stable block intent");
    assert!(!stable_intent.simulated);
    assert!(stable_intent.verbs.contains(&"deny".to_owned()));

    // 4. Deprecated loads only via `load_for_replay`.
    let (replay_eng, replay_rep) =
        SigmaDetectionEngine::load_for_replay(&watch_content, BTreeMap::new(), &host)
            .expect("load for replay");
    assert_eq!(replay_rep.loaded_rules.len(), 5);
    assert!(replay_eng.loaded_rules().any(|r| r.rule_id == "r.depr"));
}

#[test]
fn locked_pack_floor_rejects_child_weakening_and_same_layer_below_floor() {
    let locked_org_with_default_rule = vec![
        DetectionLayerSetting {
            layer: LayerKind::Org,
            pack_mode: Some(LayerModeSetting {
                mode: Mode::Block,
                lock: LayerLock::Locked,
            }),
            rule_modes: BTreeMap::from([(
                "rule.a".to_owned(),
                LayerModeSetting {
                    mode: Mode::Block,
                    lock: LayerLock::Default,
                },
            )]),
        },
        DetectionLayerSetting {
            layer: LayerKind::Group,
            pack_mode: None,
            rule_modes: BTreeMap::from([(
                "rule.a".to_owned(),
                LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                },
            )]),
        },
    ];
    let child_err = resolve_detection_layer_modes(Mode::Watch, &locked_org_with_default_rule)
        .expect_err("child Group cannot weaken default rule below locked Org Block pack floor");
    assert!(matches!(child_err, DetectError::LayerViolation(_)));

    let child_same_as_floor = vec![
        locked_org_with_default_rule[0].clone(),
        DetectionLayerSetting {
            layer: LayerKind::Group,
            pack_mode: None,
            rule_modes: BTreeMap::from([(
                "rule.a".to_owned(),
                LayerModeSetting {
                    mode: Mode::Block,
                    lock: LayerLock::Default,
                },
            )]),
        },
    ];
    let ok_floor = resolve_detection_layer_modes(Mode::Watch, &child_same_as_floor)
        .expect("child keeping rule at locked pack floor succeeds");
    assert_eq!(ok_floor.rule_modes.get("rule.a"), Some(&Mode::Block));

    let same_layer_below_floor = vec![DetectionLayerSetting {
        layer: LayerKind::Org,
        pack_mode: Some(LayerModeSetting {
            mode: Mode::Block,
            lock: LayerLock::Locked,
        }),
        rule_modes: BTreeMap::from([(
            "rule.b".to_owned(),
            LayerModeSetting {
                mode: Mode::Watch,
                lock: LayerLock::Default,
            },
        )]),
    }];
    let same_layer_err = resolve_detection_layer_modes(Mode::Watch, &same_layer_below_floor)
        .expect_err("same-layer rule override below locked Block pack floor must fail");
    assert!(matches!(same_layer_err, DetectError::LayerViolation(_)));
}

#[test]
fn locked_org_pack_floor_lifts_earlier_provider_rule_and_keeps_mode_default_behavior() {
    let layers = vec![
        DetectionLayerSetting {
            layer: LayerKind::Provider,
            pack_mode: Some(LayerModeSetting {
                mode: Mode::Watch,
                lock: LayerLock::Default,
            }),
            rule_modes: BTreeMap::from([
                (
                    "rule.a".to_owned(),
                    LayerModeSetting {
                        mode: Mode::Watch,
                        lock: LayerLock::Default,
                    },
                ),
                (
                    "rule.high".to_owned(),
                    LayerModeSetting {
                        mode: Mode::Block,
                        lock: LayerLock::Default,
                    },
                ),
            ]),
        },
        DetectionLayerSetting {
            layer: LayerKind::Org,
            pack_mode: Some(LayerModeSetting {
                mode: Mode::Block,
                lock: LayerLock::Locked,
            }),
            rule_modes: BTreeMap::new(),
        },
    ];
    let resolved = resolve_detection_layer_modes(Mode::Watch, &layers)
        .expect("locked Org Block pack floor lifts earlier Provider Watch rule");
    assert_eq!(resolved.pack_mode, Mode::Block);
    assert_eq!(resolved.pack_lock, LayerLock::Locked);
    assert_eq!(resolved.rule_modes.get("rule.a"), Some(&Mode::Block));
    assert_eq!(resolved.rule_locks.get("rule.a"), Some(&LayerLock::Locked));
    assert_eq!(resolved.rule_modes.get("rule.high"), Some(&Mode::Block));

    let mut with_child_weaken = layers;
    with_child_weaken.push(DetectionLayerSetting {
        layer: LayerKind::Group,
        pack_mode: None,
        rule_modes: BTreeMap::from([(
            "rule.a".to_owned(),
            LayerModeSetting {
                mode: Mode::Watch,
                lock: LayerLock::Default,
            },
        )]),
    });
    let err = resolve_detection_layer_modes(Mode::Watch, &with_child_weaken)
        .expect_err("child cannot weaken lifted locked rule");
    assert!(matches!(err, DetectError::LayerViolation(_)));

    assert_eq!(
        resolve_mode_with_default(Mode::Block, Some(Mode::Watch), None),
        Mode::Watch
    );
    assert_eq!(
        resolve_mode_with_default(Mode::Ask, Some(Mode::Block), None),
        Mode::Ask
    );
    assert_eq!(
        resolve_mode_with_default(Mode::Block, None, None),
        Mode::Block
    );
    assert_eq!(
        resolve_mode_with_default(Mode::Watch, Some(Mode::Block), Some(Mode::Ask)),
        Mode::Ask
    );
}
