// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use jiff::Timestamp;

use grdr_core::detect::modes::DetectionLayerSetting;
use grdr_model::{
    ActionAttempt, ActionClass, ControlPoint, LayerKind, LayerLock, LayerModeSetting, Mode,
    ProvenanceSource, Verdict,
};

use super::facts::EventFacts;
use super::{DetectClock, DetectHost, ObservedAction};
use crate::store::StoreData;
use crate::store::detection_packs::types::ScopedDetectionLayer;

pub(super) const ORG_A: &str = "org_alpha";
pub(super) const ORG_B: &str = "org_beta";
pub(super) const R24: &str = "grdr.det.core.r24.secret-read-to-external-sink";
pub(super) const R17: &str = "grdr.det.core.r17.paste-or-webhook-egress";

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
    let host = DetectHost::load().unwrap();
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
    let host = DetectHost::load().unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let now = Timestamp::now();
    let batch = vec![
        ObservedAction::from_attempt(credential_read("a1", "dev-1", now), None),
        ObservedAction::from_attempt(paste_upload("a2", "dev-1", now), None),
    ];
    let raised = host.evaluate(&mut data, batch, clock()).unwrap();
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
fn the_second_event_alone_raises_nothing() {
    let host = DetectHost::load().unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    host.evaluate(
        &mut data,
        observed(paste_upload("a2", "dev-1", Timestamp::now()), None),
        clock(),
    )
    .unwrap();
    assert!(!rule_ids(&data).contains(&R24.to_owned()));
}

#[test]
fn a_denied_read_leaves_no_secret_label_behind() {
    let host = DetectHost::load().unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let now = Timestamp::now();
    host.evaluate(
        &mut data,
        observed(credential_read("a1", "dev-1", now), Some(Verdict::Deny)),
        clock(),
    )
    .unwrap();
    host.evaluate(
        &mut data,
        observed(paste_upload("a2", "dev-1", now), None),
        clock(),
    )
    .unwrap();
    assert!(!rule_ids(&data).contains(&R24.to_owned()));
}

#[test]
fn an_allowed_webhook_request_raises_the_egress_finding() {
    let host = DetectHost::load().unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let request = attempt(
        "a1",
        "dev-1",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        Timestamp::now(),
    );
    host.evaluate(&mut data, observed(request, Some(Verdict::Allow)), clock())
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
    let host = DetectHost::load().unwrap();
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
    host.evaluate(&mut data, observed(request, None), clock())
        .unwrap();
    assert!(rule_ids(&data).is_empty(), "{:?}", rule_ids(&data));
}

#[test]
fn session_labels_do_not_cross_organisations() {
    let host = DetectHost::load().unwrap();
    let mut data = store_with_devices(&[("dev-a", ORG_A), ("dev-b", ORG_B)]);
    let now = Timestamp::now();
    host.evaluate(
        &mut data,
        observed(credential_read("a1", "dev-a", now), None),
        clock(),
    )
    .unwrap();
    host.evaluate(
        &mut data,
        observed(paste_upload("b1", "dev-b", now), None),
        clock(),
    )
    .unwrap();
    assert!(!rule_ids(&data).contains(&R24.to_owned()));
}

#[test]
fn an_event_is_judged_once() {
    let host = DetectHost::load().unwrap();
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
        .evaluate(&mut data, observed(request.clone(), None), clock())
        .unwrap();
    let again = host
        .evaluate(&mut data, observed(request, None), clock())
        .unwrap();
    assert_eq!((first, again), (1, 0));
    assert_eq!(data.findings.len(), 1);
}

#[test]
fn a_device_clock_in_the_future_is_held_to_the_skew_the_server_allows() {
    let host = DetectHost::load().unwrap();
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
    host.evaluate(&mut data, observed(request, None), at)
        .unwrap();
    let finding = data.findings.first().unwrap();
    assert!(finding.detected_at.as_second() <= at.now.as_second() + 300);
}

#[test]
fn a_finding_target_carries_no_secret() {
    let host = DetectHost::load().unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let request = attempt(
        "a1",
        "dev-1",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c?token=ghp_0123456789abcdefghijklmnopqrstuvwxyzAB",
        Timestamp::now(),
    );
    host.evaluate(&mut data, observed(request, None), clock())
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
    let host = DetectHost::load().unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let now = Timestamp::now();
    host.evaluate(
        &mut data,
        observed(credential_read("a1", "dev-1", now), None),
        clock(),
    )
    .unwrap();
    let json = serde_json::to_string(&data.detections).unwrap();
    let mut restored = StoreData {
        detections: serde_json::from_str(&json).unwrap(),
        ..StoreData::default()
    };
    restored
        .respond
        .device_orgs
        .insert("dev-1".into(), ORG_A.into());
    let fresh_host = DetectHost::load().unwrap();
    fresh_host
        .evaluate(
            &mut restored,
            observed(paste_upload("a2", "dev-1", now), None),
            clock(),
        )
        .unwrap();
    assert!(rule_ids(&restored).contains(&R24.to_owned()));
}

#[test]
fn the_engine_state_is_saved_with_the_organisation() {
    let host = DetectHost::load().unwrap();
    let mut data = store_with_devices(&[("dev-1", ORG_A)]);
    let request = attempt(
        "a1",
        "dev-1",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        Timestamp::now(),
    );
    host.evaluate(&mut data, observed(request, None), clock())
        .unwrap();
    let saved = &data.detections.detect[ORG_A];
    assert!(!saved.engine.emitted_dedup_keys.is_empty());
    assert!(!data.detections.detect.contains_key(ORG_B));
}

#[test]
fn the_declaration_must_name_real_action_classes_and_its_format() {
    let embedded = EventFacts::embedded();
    assert!(embedded.is_ok(), "{:?}", embedded.err());
    let raw = include_str!("../../../../contracts/detect-facts.toml");
    assert!(EventFacts::parse(&raw.replace("grdr.detect-facts.v1", "other")).is_err());
    assert!(
        EventFacts::parse(&raw.replace("\"file.read\" = \"file\"", "\"file.reed\" = \"file\""))
            .is_err()
    );
    assert!(EventFacts::parse(&format!("{raw}\nsurprise = 1\n")).is_err());
}
