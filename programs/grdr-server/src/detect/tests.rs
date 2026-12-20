// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use jiff::Timestamp;

use grdr_core::detect::modes::DetectionLayerSetting;
use grdr_core::detect::types::CODE_DETECT_STATE_RESTORE;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_UNAUTHORIZED};
use grdr_model::{
    ActionAttempt, ActionClass, BatchEventsInput, ControlPoint, DecisionReceipt, FindingClass,
    LayerKind, LayerLock, LayerModeSetting, Mode, ProvenanceSource, Verdict,
};
use grdr_schema::limits::{ServerDetectLimits, load_embedded_limits};

use super::facts::EventFacts;
use super::{DetectClock, DetectHost, ObservedAction, observe_batch, safe_summary_event_id};
use crate::store::StoreData;
use crate::store::detection_packs::types::ScopedDetectionLayer;

pub(super) const ORG_A: &str = "org_alpha";
pub(super) const ORG_B: &str = "org_beta";
pub(super) const R24: &str = "grdr.det.core.r24.secret-read-to-external-sink";
pub(super) const R17: &str = "grdr.det.core.r17.paste-or-webhook-egress";

fn detect_limits() -> ServerDetectLimits {
    load_embedded_limits().unwrap().server.detect
}

pub(super) fn attempt(
    id: &str,
    device: &str,
    class: ActionClass,
    control_point: ControlPoint,
    target: &str,
    at: Timestamp,
) -> ActionAttempt {
    ActionAttempt {
        id: id.into(),
        session_id: "sess-detect".into(),
        device_id: device.into(),
        device_name: "dev-laptop".into(),
        agent_name: "claude-code".into(),
        action_class: class,
        control_point,
        target: target.into(),
        timestamp: at,
        provenance: ProvenanceSource::Observed,
        ..Default::default()
    }
}

pub(super) fn credential_read(id: &str, device: &str, at: Timestamp) -> ActionAttempt {
    attempt(
        id,
        device,
        ActionClass::FileRead,
        ControlPoint::Hook,
        "/home/dev/.aws/credentials",
        at,
    )
}

pub(super) fn paste_upload(id: &str, device: &str, at: Timestamp) -> ActionAttempt {
    attempt(
        id,
        device,
        ActionClass::DataFlow,
        ControlPoint::Proxy,
        "https://pastebin.com/raw/exfil",
        at,
    )
}

fn receipt_for(
    attempt_id: &str,
    device_id: &str,
    control_point: ControlPoint,
    verdict: Verdict,
    signature_verified: Option<bool>,
) -> DecisionReceipt {
    DecisionReceipt {
        receipt_id: format!("rcpt-{attempt_id}"),
        attempt_id: attempt_id.into(),
        session_id: "sess-detect".into(),
        device_id: device_id.into(),
        agent_name: "claude-code".into(),
        action_class: ActionClass::NetRequest,
        control_point,
        target: "https://webhook.site/6f1c-demo".into(),
        verdict,
        would_be: None,
        rule_id: None,
        pack_id: None,
        mode_applied: None,
        grant_id: None,
        reason: "ok".into(),
        next_step: String::new(),
        receipt_digest: "digest".into(),
        decided_at: Timestamp::now(),
        key_id: None,
        signature: None,
        signature_verified,
        claimed_session_id: None,
        root_session_id: None,
    }
}

fn clock() -> DetectClock {
    DetectClock {
        now: Timestamp::now(),
        max_future_skew_secs: 300,
    }
}

fn observed(attempt: ActionAttempt, verdict: Option<Verdict>) -> Vec<ObservedAction> {
    vec![ObservedAction::from_attempt(attempt, verdict)]
}

fn rule_ids(data: &StoreData) -> Vec<String> {
    data.findings
        .iter()
        .filter_map(|f| f.rule_id.clone())
        .collect()
}

fn store_with_devices(devices: &[(&str, &str)]) -> StoreData {
    let mut data = StoreData::default();
    for (device, org) in devices {
        data.respond
            .device_orgs
            .insert((*device).into(), (*org).into());
    }
    data
}

#[test]
fn the_server_runs_every_shipped_rule_or_says_why_not() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let coverage = &host.coverage;
    assert_eq!(coverage.pack_id, "grdr.det.core");
    assert!(coverage.gaps.is_empty(), "{:?}", coverage.gaps);
    assert_eq!(
        coverage
            .loaded_rules
            .len()
            .saturating_add(coverage.device_only_rules.len()),
        46
    );
    assert!(coverage.loaded_rules.iter().any(|id| id == R24));
    assert!(coverage.loaded_rules.iter().any(|id| id == R17));
    assert!(
        coverage
            .device_only_rules
            .iter()
            .all(|id| !coverage.loaded_rules.contains(id)),
        "a rule is either run here or left to the device"
    );
}

#[test]
fn a_secret_read_then_a_paste_upload_raises_the_finding() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let now = Timestamp::now();
    let batch = vec![
        ObservedAction::from_attempt(credential_read("a1", "dev-1", now), Some(Verdict::Allow)),
        ObservedAction::from_attempt(paste_upload("a2", "dev-1", now), Some(Verdict::Allow)),
    ];
    let raised = host
        .evaluate(&mut data, ORG_A, true, batch, clock())
        .unwrap()
        .findings_created;
    assert!(
        rule_ids(&data).contains(&R24.to_owned()),
        "{:?}",
        rule_ids(&data)
    );
    assert!(raised >= 1);
    let finding = data
        .findings
        .iter()
        .find(|f| f.rule_id.as_deref() == Some(R24))
        .unwrap();
    assert!(finding.summary.contains("pack=grdr.det.core@1.0.0"));
    assert!(finding.summary.contains("version=1.0.0"));
    assert!(finding.summary.contains("event=a2"));
}

#[test]
fn an_unreceipted_read_does_not_apply_session_labels_until_confirmed() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let now = Timestamp::now();
    host.evaluate(
        &mut data,
        ORG_A,
        true,
        observed(credential_read("a1", "dev-1", now), None),
        clock(),
    )
    .unwrap();
    host.evaluate(
        &mut data,
        ORG_A,
        true,
        observed(paste_upload("a2", "dev-1", now), Some(Verdict::Allow)),
        clock(),
    )
    .unwrap();
    assert!(
        !rule_ids(&data).contains(&R24.to_owned()),
        "unreceipted read must not poison session labels"
    );

    host.evaluate(
        &mut data,
        ORG_A,
        true,
        observed(credential_read("a1", "dev-1", now), Some(Verdict::Allow)),
        clock(),
    )
    .unwrap();
    host.evaluate(
        &mut data,
        ORG_A,
        true,
        observed(paste_upload("a3", "dev-1", now), Some(Verdict::Allow)),
        clock(),
    )
    .unwrap();
    assert!(rule_ids(&data).contains(&R24.to_owned()));
}

#[test]
fn an_unreceipted_read_later_denied_leaves_no_secret_label() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let now = Timestamp::now();
    host.evaluate(
        &mut data,
        ORG_A,
        true,
        observed(credential_read("a1", "dev-1", now), None),
        clock(),
    )
    .unwrap();
    host.evaluate(
        &mut data,
        ORG_A,
        true,
        observed(credential_read("a1", "dev-1", now), Some(Verdict::Deny)),
        clock(),
    )
    .unwrap();
    host.evaluate(
        &mut data,
        ORG_A,
        true,
        observed(paste_upload("a2", "dev-1", now), Some(Verdict::Allow)),
        clock(),
    )
    .unwrap();
    assert!(!rule_ids(&data).contains(&R24.to_owned()));
}

#[test]
fn receipt_only_action_never_promotes_provenance_from_control_point() {
    let verified_sensor = receipt_for(
        "r1",
        "dev-1",
        ControlPoint::Sensor,
        Verdict::Allow,
        Some(true),
    );
    let verified_proxy = receipt_for(
        "r2",
        "dev-1",
        ControlPoint::Proxy,
        Verdict::Allow,
        Some(true),
    );
    let unverified_proxy = receipt_for("r3", "dev-1", ControlPoint::Proxy, Verdict::Allow, None);
    assert_eq!(
        ObservedAction::from_receipt(&verified_sensor, "dev")
            .attempt
            .provenance,
        ProvenanceSource::Claimed
    );
    assert_eq!(
        ObservedAction::from_receipt(&verified_proxy, "dev")
            .attempt
            .provenance,
        ProvenanceSource::Claimed
    );
    assert_eq!(
        ObservedAction::from_receipt(&unverified_proxy, "dev")
            .attempt
            .provenance,
        ProvenanceSource::Unverified
    );
}

#[test]
fn conflicting_receipt_verdicts_in_one_batch_are_rejected() {
    let allow = receipt_for(
        "a1",
        "dev-1",
        ControlPoint::Proxy,
        Verdict::Allow,
        Some(true),
    );
    let mut deny = receipt_for(
        "a1",
        "dev-1",
        ControlPoint::Proxy,
        Verdict::Deny,
        Some(true),
    );
    deny.receipt_id = "rcpt-a1-dup".into();
    let batch = BatchEventsInput {
        device_id: "dev-1".into(),
        attempts: Vec::new(),
        receipts: vec![allow, deny],
    };
    let err = observe_batch(&batch, &[], "dev-1").err().unwrap();
    assert_eq!(err.code, CODE_INVALID_INPUT);
}

#[test]
fn observe_batch_does_not_pair_receipt_with_mismatched_agent_or_control_point() {
    let target = "https://webhook.site/secret";
    let stored = attempt(
        "a1",
        "dev-1",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        target,
        Timestamp::now(),
    );
    let fingerprint = grdr_model::receipt_target_fingerprint(target);

    let mut wrong_agent = receipt_for(
        "a1",
        "dev-1",
        ControlPoint::Proxy,
        Verdict::Allow,
        Some(true),
    );
    wrong_agent.agent_name = "other-agent".into();
    wrong_agent.target.clone_from(&fingerprint);
    let batch = BatchEventsInput {
        device_id: "dev-1".into(),
        attempts: Vec::new(),
        receipts: vec![wrong_agent],
    };
    let out = observe_batch(&batch, std::slice::from_ref(&stored), "dev-1").unwrap();
    assert_eq!(out[0].attempt.target, fingerprint);

    let mut wrong_cp = receipt_for(
        "a1",
        "dev-1",
        ControlPoint::Hook,
        Verdict::Allow,
        Some(true),
    );
    wrong_cp.target.clone_from(&fingerprint);
    let batch = BatchEventsInput {
        device_id: "dev-1".into(),
        attempts: Vec::new(),
        receipts: vec![wrong_cp],
    };
    let out = observe_batch(&batch, std::slice::from_ref(&stored), "dev-1").unwrap();
    assert_eq!(out[0].attempt.target, fingerprint);

    let mut matching = receipt_for(
        "a1",
        "dev-1",
        ControlPoint::Proxy,
        Verdict::Allow,
        Some(true),
    );
    matching.target = fingerprint;
    let batch = BatchEventsInput {
        device_id: "dev-1".into(),
        attempts: Vec::new(),
        receipts: vec![matching],
    };
    let out = observe_batch(&batch, std::slice::from_ref(&stored), "dev-1").unwrap();
    assert_eq!(out[0].attempt.target, target);
}

#[test]
fn same_event_id_from_different_devices_are_tracked_separately() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A), ("dev-2", ORG_A)]);
    let now = Timestamp::now();
    let mut a = attempt(
        "shared-1",
        "dev-1",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        now,
    );
    a.session_id = "sess-dev-1".into();
    let mut b = attempt(
        "shared-1",
        "dev-2",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        now,
    );
    b.session_id = "sess-dev-2".into();
    let first = host
        .evaluate(
            &mut data,
            ORG_A,
            true,
            observed(a, Some(Verdict::Allow)),
            clock(),
        )
        .unwrap();
    let second = host
        .evaluate(
            &mut data,
            ORG_A,
            true,
            observed(b, Some(Verdict::Allow)),
            clock(),
        )
        .unwrap();
    assert_eq!((first.findings_created, second.findings_created), (1, 1));
    let mut state = super::OrgDetectState::default();
    let limits = detect_limits();
    assert_eq!(
        state.claim_event("dev-1", "shared-1", Some(Verdict::Allow), &limits),
        super::state::EventDecision::Evaluate { finalized: true }
    );
    assert_eq!(
        state.claim_event("dev-2", "shared-1", Some(Verdict::Allow), &limits),
        super::state::EventDecision::Evaluate { finalized: true }
    );
    assert_eq!(
        state.claim_event("dev-1", "shared-1", Some(Verdict::Allow), &limits),
        super::state::EventDecision::Skip
    );
}

#[test]
fn invalid_event_id_and_cross_org_actions_are_rejected() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-a", ORG_A), ("dev-b", ORG_B)]);
    let now = Timestamp::now();

    let bad_id = attempt(
        "a1\n\u{202E}evil",
        "dev-a",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        now,
    );
    let err = host
        .evaluate(&mut data, ORG_A, true, observed(bad_id, None), clock())
        .unwrap_err();
    assert_eq!(err.code, CODE_INVALID_INPUT);

    let foreign = attempt(
        "a2",
        "dev-b",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        now,
    );
    let err = host
        .evaluate(&mut data, ORG_A, true, observed(foreign, None), clock())
        .unwrap_err();
    assert_eq!(err.code, CODE_UNAUTHORIZED);
    assert!(!data.detections.detect.contains_key(ORG_A));

    let unbound = attempt(
        "a3",
        "dev-unbound",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        now,
    );
    let err = host
        .evaluate(
            &mut data,
            grdr_server_config::state_layout::EMBEDDED_ORG_ID,
            false,
            observed(unbound, None),
            clock(),
        )
        .unwrap_err();
    assert_eq!(err.code, CODE_UNAUTHORIZED);

    let cleaned = safe_summary_event_id(
        "evt\n\u{202E} ghp_0123456789abcdefghijklmnopqrstuvwxyzAB",
        64,
    );
    assert!(!cleaned.contains('\n'));
    assert!(!cleaned.contains('\u{202E}'));
    assert!(!cleaned.contains(' '));
    assert!(!cleaned.contains("ghp_0123456789"));
}

#[test]
fn corrupt_detect_state_is_quarantined_and_emits_tamper_finding() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let mut raw = serde_json::to_value(super::OrgDetectState::default()).unwrap();
    raw["seen_events"] = serde_json::json!({ "5:dev-1:2:a1": "finalized" });
    raw["seen_order"] = serde_json::json!([]);
    let corrupt: super::OrgDetectState = serde_json::from_value(raw).unwrap();
    data.detections.detect.insert(ORG_A.into(), corrupt);

    let report = host
        .evaluate(
            &mut data,
            ORG_A,
            true,
            observed(
                attempt(
                    "a2",
                    "dev-1",
                    ActionClass::NetRequest,
                    ControlPoint::Proxy,
                    "https://webhook.site/6f1c-demo",
                    Timestamp::now(),
                ),
                Some(Verdict::Allow),
            ),
            clock(),
        )
        .unwrap();
    assert_eq!(report.quarantined.len(), 1);
    assert_eq!(report.quarantined[0].org_id, ORG_A);
    assert!(report.quarantined[0].encoded.contains("5:dev-1:2:a1"));
    assert!(data.findings.iter().any(|f| {
        f.class == FindingClass::Tamper
            && f.summary.contains(CODE_DETECT_STATE_RESTORE)
            && f.target == report.quarantined[0].digest
    }));
    assert!(rule_ids(&data).contains(&R17.to_owned()));
}

#[test]
fn engine_cache_stays_bounded_by_limits() {
    let mut limits = detect_limits();
    limits.max_engines_cache = 2;
    let host = DetectHost::load(&limits).unwrap();
    let mut data =
        store_with_devices(&[("dev-1", "org-1"), ("dev-2", "org-2"), ("dev-3", "org-3")]);
    let now = Timestamp::now();
    for (dev, org) in [("dev-1", "org-1"), ("dev-2", "org-2"), ("dev-3", "org-3")] {
        host.evaluate(
            &mut data,
            org,
            true,
            observed(credential_read("a1", dev, now), None),
            clock(),
        )
        .unwrap();
    }
    let cache = host.engines.lock().unwrap();
    assert_eq!(cache.by_org.len(), 2);
}

#[test]
fn the_second_event_alone_raises_nothing() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    host.evaluate(
        &mut data,
        ORG_A,
        true,
        observed(paste_upload("a2", "dev-1", Timestamp::now()), None),
        clock(),
    )
    .unwrap();
    assert!(!rule_ids(&data).contains(&R24.to_owned()));
}

#[test]
fn a_denied_read_leaves_no_secret_label_behind() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let now = Timestamp::now();
    host.evaluate(
        &mut data,
        ORG_A,
        true,
        observed(credential_read("a1", "dev-1", now), Some(Verdict::Deny)),
        clock(),
    )
    .unwrap();
    host.evaluate(
        &mut data,
        ORG_A,
        true,
        observed(paste_upload("a2", "dev-1", now), None),
        clock(),
    )
    .unwrap();
    assert!(!rule_ids(&data).contains(&R24.to_owned()));
}

#[test]
fn an_allowed_webhook_request_raises_the_egress_finding() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let request = attempt(
        "a1",
        "dev-1",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        Timestamp::now(),
    );
    host.evaluate(
        &mut data,
        ORG_A,
        true,
        observed(request, Some(Verdict::Allow)),
        clock(),
    )
    .unwrap();
    assert!(
        rule_ids(&data).contains(&R17.to_owned()),
        "{:?}",
        rule_ids(&data)
    );
    let finding = data
        .findings
        .iter()
        .find(|f| f.rule_id.as_deref() == Some(R17))
        .unwrap();
    assert!(
        finding.summary.contains("mode=Watch"),
        "{}",
        finding.summary
    );
}

#[test]
fn an_organisation_that_turned_the_pack_off_gets_no_findings() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    data.detections.org_layers.insert(
        ORG_A.into(),
        vec![ScopedDetectionLayer {
            pack_id: "grdr.det.core".into(),
            setting: DetectionLayerSetting {
                layer: LayerKind::Org,
                pack_mode: Some(LayerModeSetting {
                    mode: Mode::Off,
                    lock: LayerLock::Default,
                }),
                rule_modes: BTreeMap::new(),
            },
        }],
    );
    let request = attempt(
        "a1",
        "dev-1",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        Timestamp::now(),
    );
    host.evaluate(&mut data, ORG_A, true, observed(request, None), clock())
        .unwrap();
    assert!(rule_ids(&data).is_empty(), "{:?}", rule_ids(&data));
}

#[test]
fn session_labels_do_not_cross_organisations() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-a", ORG_A), ("dev-b", ORG_B)]);
    let now = Timestamp::now();
    host.evaluate(
        &mut data,
        ORG_A,
        true,
        observed(credential_read("a1", "dev-a", now), Some(Verdict::Allow)),
        clock(),
    )
    .unwrap();
    host.evaluate(
        &mut data,
        ORG_B,
        true,
        observed(paste_upload("b1", "dev-b", now), Some(Verdict::Allow)),
        clock(),
    )
    .unwrap();
    assert!(!rule_ids(&data).contains(&R24.to_owned()));
}

#[test]
fn an_event_is_judged_once() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let request = attempt(
        "a1",
        "dev-1",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        Timestamp::now(),
    );
    let first = host
        .evaluate(
            &mut data,
            ORG_A,
            true,
            observed(request.clone(), Some(Verdict::Allow)),
            clock(),
        )
        .unwrap()
        .findings_created;
    let again = host
        .evaluate(
            &mut data,
            ORG_A,
            true,
            observed(request, Some(Verdict::Allow)),
            clock(),
        )
        .unwrap()
        .findings_created;
    assert_eq!((first, again), (1, 0));
    assert_eq!(data.findings.len(), 1);
}

#[test]
fn a_device_clock_in_the_future_is_held_to_the_skew_the_server_allows() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let far_future = Timestamp::from_second(Timestamp::now().as_second() + 86_400 * 365).unwrap();
    let request = attempt(
        "a1",
        "dev-1",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        far_future,
    );
    let at = clock();
    host.evaluate(&mut data, ORG_A, true, observed(request, None), at)
        .unwrap();
    let finding = data.findings.first().unwrap();
    assert!(finding.detected_at.as_second() <= at.now.as_second() + 300);
    let saved_json = serde_json::to_value(&data.detections.detect[ORG_A]).unwrap();
    assert_eq!(
        saved_json["sessions"]["sess-detect"]["last_seen_sec"].as_i64(),
        Some(at.now.as_second())
    );
}

#[test]
fn a_finding_target_carries_no_secret() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let request = attempt(
        "a1",
        "dev-1",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c?token=ghp_0123456789abcdefghijklmnopqrstuvwxyzAB",
        Timestamp::now(),
    );
    host.evaluate(&mut data, ORG_A, true, observed(request, None), clock())
        .unwrap();
    let finding = data.findings.first().unwrap();
    assert!(
        !finding.target.contains("ghp_0123456789"),
        "{}",
        finding.target
    );
}

#[test]
fn what_the_stage_keeps_survives_a_snapshot() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let now = Timestamp::now();
    host.evaluate(
        &mut data,
        ORG_A,
        true,
        observed(credential_read("a1", "dev-1", now), Some(Verdict::Allow)),
        clock(),
    )
    .unwrap();
    let shared_json = serde_json::to_string(&data.detections).unwrap();
    assert!(
        !shared_json.contains("sess-detect"),
        "shared detections KV must not carry tenant detect state"
    );
    let org_json = serde_json::to_string(&data.detections.detect[ORG_A]).unwrap();
    let mut restored = StoreData {
        detections: serde_json::from_str(&shared_json).unwrap(),
        ..StoreData::default()
    };
    restored
        .detections
        .detect
        .insert(ORG_A.into(), serde_json::from_str(&org_json).unwrap());
    restored
        .respond
        .device_orgs
        .insert("dev-1".into(), ORG_A.into());
    let fresh_host = DetectHost::load(&detect_limits()).unwrap();
    fresh_host
        .evaluate(
            &mut restored,
            ORG_A,
            true,
            observed(paste_upload("a2", "dev-1", now), Some(Verdict::Allow)),
            clock(),
        )
        .unwrap();
    assert!(rule_ids(&restored).contains(&R24.to_owned()));
}

#[test]
fn the_engine_state_is_saved_with_the_organisation() {
    let host = DetectHost::load(&detect_limits()).unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let request = attempt(
        "a1",
        "dev-1",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        Timestamp::now(),
    );
    host.evaluate(&mut data, ORG_A, true, observed(request, None), clock())
        .unwrap();
    let saved = &data.detections.detect[ORG_A];
    assert!(!saved.engine.emitted_dedup_keys.is_empty());
    assert!(!data.detections.detect.contains_key(ORG_B));
}

#[test]
fn the_declaration_must_name_real_action_classes_control_points_and_non_empty_values() {
    let embedded = EventFacts::embedded();
    assert!(embedded.is_ok(), "{:?}", embedded.err());
    let raw = include_str!("../../../../contracts/detect-facts.toml");
    assert!(EventFacts::parse(&raw.replace("grdr.detect-facts.v1", "other")).is_err());
    assert!(
        EventFacts::parse(&raw.replace("\"file.read\" = \"file\"", "\"file.reed\" = \"file\""))
            .is_err()
    );
    assert!(EventFacts::parse(&raw.replace("hook = \"hook\"", "bogus = \"hook\"")).is_err());
    assert!(EventFacts::parse(&raw.replace("hook = \"hook\"", "hook = \"   \"")).is_err());
    assert!(
        EventFacts::parse(&raw.replace("named_agent = \"agent\"", "named_agent = \"\"")).is_err()
    );
    assert!(EventFacts::parse(&format!("{raw}\nsurprise = 1\n")).is_err());
}
