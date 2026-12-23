// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The one Finding and Incident message round-trips over the wire and as JSON.

use prost::Message;

use grdr_proto::canonical::common_types::{ProtoTimestamp, TargetRef};
use grdr_proto::canonical::finding::{Finding, Incident};
use grdr_proto::common::{FindingClass, FindingLifecycle, FindingSeverity, SessionLabel};

const DETECTED_AT_SECONDS: i64 = 1_780_315_200;

#[test]
fn finding_round_trips_over_the_wire_and_as_json() {
    let finding = Finding {
        finding_id: "fnd-1".into(),
        org_id: "org-1".into(),
        finding_class: FindingClass::Other as i32,
        finding_class_other: Some("supply_chain_drift".into()),
        severity: FindingSeverity::High as i32,
        lifecycle: FindingLifecycle::Resolved as i32,
        target: Some(TargetRef {
            target_digest: "sha256:abc".into(),
            classification: String::new(),
            value: Some("mcp.json".into()),
        }),
        detected_at: Some(ProtoTimestamp {
            seconds: DETECTED_AT_SECONDS,
            nanos: 0,
        }),
        device_name: "ws-1".into(),
        agent_name: "claude-code".into(),
        ..Finding::default()
    };

    let decoded = Finding::decode(finding.encode_to_vec().as_slice()).expect("decode Finding");
    assert_eq!(decoded, finding);

    let json = serde_json::to_value(&finding).expect("serialise Finding");
    assert_eq!(json["findingId"], "fnd-1");
    assert_eq!(json["lifecycle"], "FINDING_LIFECYCLE_RESOLVED");
    assert_eq!(json["deviceName"], "ws-1");
    assert_eq!(json["target"]["value"], "mcp.json");
    let from_json: Finding = serde_json::from_value(json).expect("deserialise Finding");
    assert_eq!(from_json, finding);
}

#[test]
fn incident_round_trips_over_the_wire_and_as_json() {
    let incident = Incident {
        incident_id: "inc-1".into(),
        org_id: "org-1".into(),
        severity: FindingSeverity::Critical as i32,
        lifecycle: FindingLifecycle::Open as i32,
        finding_ids: vec!["fnd-1".into(), "fnd-2".into()],
        first_seen_at: Some(ProtoTimestamp {
            seconds: DETECTED_AT_SECONDS,
            nanos: 0,
        }),
        last_seen_at: Some(ProtoTimestamp {
            seconds: DETECTED_AT_SECONDS,
            nanos: 0,
        }),
        device_name: "ws-1".into(),
        agent_name: "claude-code".into(),
        labels: vec![SessionLabel::CredentialAccessed as i32],
        finding_count: 2,
        ..Incident::default()
    };

    let decoded = Incident::decode(incident.encode_to_vec().as_slice()).expect("decode Incident");
    assert_eq!(decoded, incident);

    let json = serde_json::to_value(&incident).expect("serialise Incident");
    assert_eq!(json["incidentId"], "inc-1");
    assert_eq!(json["findingCount"], 2);
    let from_json: Incident = serde_json::from_value(json).expect("deserialise Incident");
    assert_eq!(from_json, incident);
}
