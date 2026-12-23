// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::http::StatusCode;
use grdr_model::proto_conv::attempt_to_proto;
use grdr_model::{ActionAttempt, ActionClass, ControlPoint};
use grdr_wire::device_request::PUSH_BATCH_PATH;
use jiff::Timestamp;
use serde_json::{Value, json};

use crate::device_auth_tests::{TestEndpoint, post};
use crate::routes;
use crate::store::{AppState, StorageBackend};

struct Fixture {
    state: AppState,
    app: Router,
    endpoint: TestEndpoint,
}

async fn fixture() -> Fixture {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, "ingest-rpc");
    endpoint.enrol(&app, &state, "ingest-rpc-host").await;
    Fixture {
        state,
        app,
        endpoint,
    }
}

fn attempt_json(device_id: &str, id: &str) -> Value {
    let attempt = ActionAttempt {
        id: id.into(),
        session_id: "sess-ingest-rpc".into(),
        device_id: device_id.into(),
        agent_name: "local-agent".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: format!("echo {id}"),
        timestamp: Timestamp::now(),
        ..Default::default()
    };
    serde_json::to_value(attempt_to_proto(&attempt)).unwrap()
}

impl Fixture {
    async fn push(&self, body: Value) -> (StatusCode, Value) {
        post(
            &self.app,
            self.endpoint.request(PUSH_BATCH_PATH, &body, None),
        )
        .await
    }

    fn batch(&self, first: u64, ids: &[&str]) -> Value {
        json!({
            "deviceId": self.endpoint.id,
            "epoch": 1,
            "lane": "LANE_DECISION",
            "firstSeq": first,
            "lastSeq": first + u64::try_from(ids.len()).unwrap() - 1,
            "attempts": ids.iter().map(|id| attempt_json(&self.endpoint.id, id)).collect::<Vec<_>>(),
        })
    }
}

fn ack(body: &Value) -> &Value {
    &body["acks"][0]
}

#[tokio::test]
async fn a_batch_is_acknowledged_per_lane_and_a_repeat_returns_the_same_watermark() {
    let f = fixture().await;
    let (status, body) = f.push(f.batch(1, &["a1", "a2"])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["deviceId"], f.endpoint.id);
    assert_eq!(ack(&body)["lane"], "LANE_DECISION");
    assert_eq!(ack(&body)["status"], "LANE_ACK_STATUS_DURABLE");
    assert_eq!(ack(&body)["ackedThrough"], 2);
    assert_eq!(ack(&body)["durableThrough"], 2);
    assert_eq!(ack(&body)["expectedSeq"], 3);

    let (status, again) = f.push(f.batch(1, &["a1", "a2"])).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(ack(&again)["status"], "LANE_ACK_STATUS_DUPLICATE");
    assert_eq!(ack(&again)["ackedThrough"], 2);
    assert_eq!(f.state.inner.read().await.attempts.len(), 2);
}

#[tokio::test]
async fn a_batch_past_the_expected_number_is_stored_and_reports_the_gap() {
    let f = fixture().await;
    f.push(f.batch(1, &["a1"])).await;
    let (status, body) = f.push(f.batch(3, &["a3"])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(ack(&body)["status"], "LANE_ACK_STATUS_GAP_DETECTED");
    assert_eq!(ack(&body)["ackedThrough"], 1);
    assert_eq!(ack(&body)["expectedSeq"], 2);
    assert_eq!(f.state.inner.read().await.attempts.len(), 2);
}

#[tokio::test]
async fn a_spool_full_gap_record_reaches_the_device_with_its_reason() {
    let f = fixture().await;
    f.push(f.batch(1, &["a1"])).await;
    let mut body = f.batch(5, &["a5"]);
    body["firstSeq"] = json!(5);
    body["lastSeq"] = json!(6);
    body["gaps"] = json!([{
        "deviceId": f.endpoint.id,
        "epoch": 1,
        "lane": "LANE_DECISION",
        "startSeq": 2,
        "endSeq": 4,
        "droppedCount": 3,
        "reason": "GAP_REASON_SPOOL_FULL",
        "detectedAt": "2026-12-01T10:00:00Z",
    }]);
    let (status, reply) = f.push(body).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(ack(&reply)["status"], "LANE_ACK_STATUS_DURABLE");
    assert_eq!(ack(&reply)["ackedThrough"], 6);

    let guard = f.state.inner.read().await;
    let device = guard
        .devices
        .iter()
        .find(|d| d.id == f.endpoint.id)
        .unwrap();
    assert_eq!(device.telemetry.open_gap_count(), 0);
    let gap = device.telemetry.gaps.first().unwrap();
    assert_eq!(
        gap.state,
        grdr_model::TelemetryGapState::Explained(grdr_model::GapReason::SpoolFull)
    );
}

#[tokio::test]
async fn malformed_batches_are_refused_and_record_nothing() {
    let f = fixture().await;
    let cases: Vec<(&str, Value)> = vec![
        ("INVALID_EPOCH", {
            let mut b = f.batch(1, &["x1"]);
            b["epoch"] = json!(0);
            b
        }),
        ("INVALID_LANE", {
            let mut b = f.batch(1, &["x1"]);
            b["lane"] = json!("LANE_LOCAL");
            b
        }),
        ("INVALID_WINDOW", {
            let mut b = f.batch(1, &["x1"]);
            b["firstSeq"] = json!(0);
            b["lastSeq"] = json!(0);
            b["attempts"] = json!([attempt_json(&f.endpoint.id, "x1")]);
            b
        }),
        ("WINDOW_MISMATCH", {
            let mut b = f.batch(1, &["x1"]);
            b["lastSeq"] = json!(3);
            b
        }),
        ("EVENTS_NOT_SUPPORTED", {
            let mut b = f.batch(1, &["x1"]);
            b["events"] = json!([{}]);
            b
        }),
        ("INVALID_GAP", {
            let mut b = f.batch(2, &[]);
            b["gaps"] = json!([{ "startSeq": 1, "endSeq": 1 }]);
            b["firstSeq"] = json!(2);
            b["lastSeq"] = json!(2);
            b
        }),
        ("INVALID_EPOCH", {
            let mut b = f.batch(1, &["x-max"]);
            b["epoch"] = json!(u64::MAX);
            b
        }),
        ("INVALID_GAP", {
            let mut b = f.batch(2, &[]);
            b["gaps"] = json!([{ "startSeq": 1, "endSeq": u64::MAX, "droppedCount": u64::MAX, "reason": "GAP_REASON_SPOOL_FULL" }]);
            b["firstSeq"] = json!(2);
            b["lastSeq"] = json!(2);
            b
        }),
        ("INVALID_GAP", {
            let mut b = f.batch(2, &[]);
            b["gaps"] = json!([{ "startSeq": 1, "endSeq": 1, "droppedCount": 2, "reason": "GAP_REASON_SPOOL_FULL" }]);
            b["firstSeq"] = json!(2);
            b["lastSeq"] = json!(2);
            b
        }),
        ("INVALID_GAP", {
            let mut b = f.batch(2, &[]);
            b["gaps"] = json!([{ "startSeq": 3, "endSeq": 4, "droppedCount": 2, "reason": "GAP_REASON_SPOOL_FULL" }]);
            b["firstSeq"] = json!(2);
            b["lastSeq"] = json!(2);
            b
        }),
    ];
    for (reason, body) in cases {
        let (status, reply) = f.push(body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reason}: {reply}");
        assert!(reply.to_string().contains(reason), "{reason}: {reply}");
    }
    let mut foreign_gap = f.batch(2, &[]);
    foreign_gap["gaps"] = json!([{ "orgId": "org-other", "startSeq": 1, "endSeq": 1, "droppedCount": 1, "reason": "GAP_REASON_SPOOL_FULL" }]);
    foreign_gap["firstSeq"] = json!(2);
    foreign_gap["lastSeq"] = json!(2);
    let (status, reply) = f.push(foreign_gap).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");

    let max_gaps = f.state.limits.server.ingest.max_gaps_per_stream;
    let mut too_many = f.batch(1, &[]);
    too_many["firstSeq"] = json!(1);
    too_many["lastSeq"] = json!(max_gaps + 1);
    too_many["gaps"] = Value::Array(
        (0..=max_gaps)
            .map(|i| {
                let seq = i + 1;
                json!({ "startSeq": seq, "endSeq": seq, "droppedCount": 1, "reason": "GAP_REASON_SPOOL_FULL" })
            })
            .collect(),
    );
    let (status, reply) = f.push(too_many).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
    assert!(reply.to_string().contains("TOO_MANY_GAPS"), "{reply}");
    assert!(f.state.inner.read().await.attempts.is_empty());
}

#[tokio::test]
async fn a_batch_over_the_record_limit_is_refused() {
    let f = fixture().await;
    let limit = f.state.limits.server.rest.max_batch_events;
    let ids: Vec<String> = (0..=limit).map(|i| format!("big-{i}")).collect();
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let (status, reply) = f.push(f.batch(1, &refs)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
    assert!(reply.to_string().contains("BATCH_TOO_LARGE"), "{reply}");
}

#[tokio::test]
async fn a_batch_naming_another_device_is_forbidden() {
    let f = fixture().await;
    let mut body = f.batch(1, &["a1"]);
    body["deviceId"] = json!("dev-someone-else");
    let (status, reply) = f.push(body).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");
}

#[test]
fn the_verdict_service_serves_decisions_only_and_telemetry_has_one_entry_point() {
    let verdict_methods: Vec<&str> = grdr_proto::common::ALL_METHODS
        .iter()
        .filter(|m| m.service == "grdr.api.verdict.v1alpha1.VerdictService")
        .map(|m| m.method)
        .collect();
    assert_eq!(
        verdict_methods,
        vec!["Evaluate", "EvaluateDryRun", "EvaluateBrowser"]
    );
    assert_eq!(
        PUSH_BATCH_PATH,
        "/grdr.ingest.v1alpha1.IngestService/PushBatch"
    );
}
