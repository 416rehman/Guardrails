// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_integrations::notifications::{
    ChatButtonPolicy, NotificationAlert, NotificationChannelKind, QuietHoursPolicy,
};
use grdr_integrations::outbox::CircuitState;
use grdr_model::{ApprovalGrade, FindingClass};
use grdr_ports::OrgId;
use jiff::Timestamp;
use tokio::net::TcpListener;

use super::OutboxWorker;
use super::bootstrap::parse_declared_destinations;
use super::dispatch::{OutboxDestinationSpec, OutboxDispatchPayload, OutboxSinkKind};
use crate::store::{AppState, StorageBackend};

fn bulk_destination(addr: std::net::SocketAddr) -> OutboxDestinationSpec {
    OutboxDestinationSpec {
        destination_id: "siem".to_owned(),
        endpoint_url: format!("http://{addr}/_bulk"),
        allow_private_ranges: true,
        host_constraints: Vec::new(),
        sink_kind: OutboxSinkKind::ElasticBulk {
            index: "guardrails".to_owned(),
        },
        paused: false,
        feed: Default::default(),
    }
}

fn threat_alert() -> NotificationAlert {
    NotificationAlert {
        alert_id: "al-quiet".to_owned(),
        finding_class: FindingClass::Threat,
        severity_label: "high".to_owned(),
        title: "Threat".to_owned(),
        untrusted_summary: "details".to_owned(),
        console_url: "https://console.invalid/f/1".to_owned(),
        rule_id: "r1".to_owned(),
        rule_min_grade: ApprovalGrade::G1,
        author_principal_id: "u1".to_owned(),
        created_at: Timestamp::UNIX_EPOCH,
    }
}

#[tokio::test]
async fn refused_connection_is_retried_and_never_dead_lettered_on_first_failure() {
    let closed = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = closed.local_addr().expect("addr");
    drop(closed);

    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = OrgId::new("org_retry").expect("org");
    worker
        .register_destination(&org, bulk_destination(addr))
        .expect("register");
    worker
        .enqueue_dispatch(
            "siem",
            "bulk-1",
            org.as_str(),
            OutboxDispatchPayload::ElasticBulk {
                ndjson_body: "{\"index\":{}}\n{}\n".to_owned(),
            },
        )
        .expect("enqueue");

    let summary = worker.drain_once(None).await.expect("drain");
    assert_eq!(summary.retried, 1, "{summary:?}");
    assert_eq!(summary.dead_lettered, 0);
    let snap = worker.snapshot_destination(&org, "siem");
    assert_eq!(snap.dead_letter_count, 0);
    assert_eq!(snap.queued_count, 1);
    let last_error = snap.last_error.expect("last error recorded");
    assert!(
        !last_error.contains("127.0.0.1"),
        "url leaked: {last_error}"
    );
}

#[tokio::test]
async fn quiet_hours_deferral_does_not_burn_attempts_or_trip_the_breaker() {
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = OrgId::new("org_quiet").expect("org");
    worker
        .register_destination(
            &org,
            OutboxDestinationSpec {
                destination_id: "slack".to_owned(),
                endpoint_url: "https://hooks.example.test/slack".to_owned(),
                allow_private_ranges: false,
                host_constraints: Vec::new(),
                sink_kind: OutboxSinkKind::Notification {
                    channel: NotificationChannelKind::Slack,
                    routing_key_secret: None,
                },
                paused: false,
                feed: Default::default(),
            },
        )
        .expect("register");
    let hour = u8::try_from(Timestamp::now().as_second().rem_euclid(86_400) / 3_600).unwrap_or(0);
    worker
        .enqueue_dispatch(
            "slack",
            "alert-quiet",
            org.as_str(),
            OutboxDispatchPayload::Notification {
                alert: threat_alert(),
                buttons: ChatButtonPolicy {
                    buttons_enabled: false,
                },
                quiet: QuietHoursPolicy {
                    enabled: true,
                    start_hour_utc: hour,
                    end_hour_utc: hour.saturating_add(1) % 24,
                    bypass_for_tamper: false,
                },
                brand_name: "Guardrails".to_owned(),
            },
        )
        .expect("enqueue");

    let summary = worker.drain_once(None).await.expect("drain");
    assert_eq!(summary.deferred, 1, "{summary:?}");
    assert_eq!(summary.retried, 0);
    assert_eq!(summary.dead_lettered, 0);
    let snap = worker.snapshot_destination(&org, "slack");
    assert_eq!(snap.queued_count, 1);
    assert_eq!(
        snap.circuit_state,
        CircuitState::Closed {
            consecutive_failures: 0
        }
    );
    assert!(worker.pending_attempt_counts(&org).iter().all(|n| *n == 0));
}

#[test]
fn declared_destinations_parse_every_sink_kind_and_require_an_organisation() {
    let text = r#"[
        {"organisation_id": "org_a", "destination_id": "siem", "endpoint_url": "https://hec.siem.invalid/event",
         "allow_private_ranges": false, "host_constraints": ["siem.invalid"],
         "sink_kind": {"kind": "splunk_hec", "secret_ref": {"key": "tok", "store": "keystore"}, "index": "main"},
         "paused": false},
        {"organisation_id": "org_a", "destination_id": "grc", "endpoint_url": "https://grc.invalid/hook",
         "allow_private_ranges": true, "host_constraints": [], "sink_kind": {"kind": "webhook_ed25519"}, "paused": true}
    ]"#;
    let parsed = parse_declared_destinations(text).expect("parse");
    assert_eq!(parsed.len(), 2);
    assert!(!parsed[0].1.allow_private_ranges);
    assert!(parsed[1].1.allow_private_ranges && parsed[1].1.paused);

    let missing_org = r#"[{"destination_id": "x", "endpoint_url": "https://x.invalid",
        "allow_private_ranges": false, "host_constraints": [], "sink_kind": {"kind": "elastic_bulk"}, "paused": false}]"#;
    assert!(parse_declared_destinations(missing_org).is_err());
    let blank_org = missing_org.replace("[{", "[{\"organisation_id\": \"\", ");
    assert!(parse_declared_destinations(&blank_org).is_err());
}
