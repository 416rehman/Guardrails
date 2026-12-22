// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The detect stage reached the way a device reaches it: a signed `IngestBatch` over the router.

use std::path::PathBuf;

use axum::Router;
use axum::http::StatusCode;
use jiff::Timestamp;
use serde_json::json;

use grdr_model::proto_conv::{attempt_to_proto, receipt_to_proto};
use grdr_model::{
    ActionAttempt, ActionClass, ControlPoint, KillSwitchState, SigningKeypairExt as _, Verdict,
    receipt_target_fingerprint,
};

use grdr_schema::capture::CaptureLevel;

use super::tests::{R17, R24, attempt, credential_read, paste_upload};
use crate::auth::DEFAULT_TENANT;
use crate::device_auth_tests::{TestEndpoint, post};
use crate::routes;
use crate::store::surfaces_comply_seed::ensure_compliance_seeded_for;
use crate::store::{AppState, StorageBackend};

const DEVICE_NAME: &str = "detect-rpc-device";

async fn ingest(
    app: &Router,
    endpoint: &TestEndpoint,
    attempts: &[ActionAttempt],
    allowed: &[&ActionAttempt],
) -> serde_json::Value {
    let attempts: Vec<_> = attempts
        .iter()
        .map(|a| serde_json::to_value(attempt_to_proto(a)).unwrap())
        .collect();
    let receipts: Vec<_> = allowed
        .iter()
        .map(|attempt| {
            let mut receipt = grdr_core::policy::evaluate(
                attempt,
                &[],
                &[],
                &KillSwitchState::Inactive,
                attempt.timestamp,
            );
            assert_eq!(receipt.verdict, Verdict::Allow);
            receipt.target = receipt_target_fingerprint(&attempt.target);
            endpoint.key.sign_receipt(&mut receipt).unwrap();
            serde_json::to_value(receipt_to_proto(&receipt)).unwrap()
        })
        .collect();
    let body = json!({ "deviceId": endpoint.id, "attempts": attempts, "receipts": receipts });
    let (status, value) = post(
        app,
        endpoint.request(grdr_wire::device_request::INGEST_PATH, &body, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value
}

async fn rule_ids(state: &AppState) -> Vec<String> {
    let guard = state.inner.read().await;
    guard
        .findings
        .iter()
        .filter_map(|f| f.rule_id.clone())
        .collect()
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "grdr-detect-restart-{}",
        uuid::Uuid::now_v7().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn allow_redacted_arguments(state: &AppState) {
    let mut guard = state.inner.write().await;
    ensure_compliance_seeded_for(&mut guard, DEFAULT_TENANT, Timestamp::now());
    guard
        .compliance_mut(DEFAULT_TENANT)
        .expect("seeded compliance")
        .capture_level = CaptureLevel::RedactedArguments;
    state.persist_store(&guard).unwrap();
}

#[tokio::test]
async fn an_allowed_upload_to_a_webhook_host_raises_the_egress_finding() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, DEVICE_NAME);
    endpoint.enrol(&app, &state, "detect-host").await;
    allow_redacted_arguments(&state).await;
    let request = attempt(
        "att-webhook",
        &endpoint.id,
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        Timestamp::now(),
    );

    let response = ingest(&app, &endpoint, std::slice::from_ref(&request), &[&request]).await;

    assert_eq!(response["accepted"], 2);
    assert!(rule_ids(&state).await.contains(&R17.to_owned()));
    let guard = state.inner.read().await;
    assert!(
        guard.attempts.iter().all(|a| a.target.is_empty()),
        "detection must see allowed targets in memory without leaving plaintext on stored attempts"
    );
    assert!(
        guard.receipts.iter().all(|r| r.verdict == Verdict::Allow),
        "no policy rule denied it, so only the detection can have raised the Finding"
    );
}

#[tokio::test]
async fn metadata_level_withholds_raw_target_from_findings() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, DEVICE_NAME);
    endpoint.enrol(&app, &state, "detect-host").await;
    let request = attempt(
        "att-webhook-meta",
        &endpoint.id,
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        Timestamp::now(),
    );

    let response = ingest(&app, &endpoint, std::slice::from_ref(&request), &[&request]).await;

    assert_eq!(response["accepted"], 2);
    assert_eq!(response["findingsCreated"], 0);
    assert!(rule_ids(&state).await.is_empty());
    let guard = state.inner.read().await;
    assert!(guard.attempts.iter().all(|a| a.target.is_empty()));
}

#[tokio::test]
async fn a_credential_read_then_a_paste_upload_raises_the_finding() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, DEVICE_NAME);
    endpoint.enrol(&app, &state, "detect-host").await;
    allow_redacted_arguments(&state).await;
    let now = Timestamp::now();
    let read = credential_read("att-read", &endpoint.id, now);
    let upload = paste_upload("att-upload", &endpoint.id, now);

    let response = ingest(&app, &endpoint, &[read.clone(), upload], &[&read]).await;

    assert!(
        response["findingsCreated"].as_u64().unwrap_or(0) >= 1,
        "{response}"
    );
    assert!(rule_ids(&state).await.contains(&R24.to_owned()));
}

#[tokio::test]
async fn the_finding_follows_a_restart_between_the_two_events() {
    let dir = temp_dir();
    let now = Timestamp::now();
    {
        crate::fleet_key::ensure_online_keys(&dir);
        let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
        let app = routes::build_router(state.clone(), None);
        let endpoint = TestEndpoint::named(&state, DEVICE_NAME);
        endpoint.enrol(&app, &state, "detect-host").await;
        allow_redacted_arguments(&state).await;
        let read = credential_read("att-read", &endpoint.id, now);
        ingest(&app, &endpoint, std::slice::from_ref(&read), &[&read]).await;
        assert!(!rule_ids(&state).await.contains(&R24.to_owned()));
        let shared = state
            .storage
            .as_ref()
            .unwrap()
            .kv_get("server_state", "detections")
            .unwrap()
            .unwrap();
        assert!(
            !shared.contains("sess-detect"),
            "shared detections row must not hold tenant detect state"
        );
    }

    {
        crate::fleet_key::ensure_online_keys(&dir);
        let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
        let app = routes::build_router(state.clone(), None);
        let endpoint = TestEndpoint::named(&state, DEVICE_NAME);
        let upload = paste_upload("att-upload", &endpoint.id, now);
        ingest(&app, &endpoint, &[upload], &[]).await;
        assert!(rule_ids(&state).await.contains(&R24.to_owned()));
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_batch_of_another_device_raises_nothing_for_this_one() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, DEVICE_NAME);
    endpoint.enrol(&app, &state, "detect-host").await;
    let foreign = attempt(
        "att-foreign",
        "dev-someone-else",
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        Timestamp::now(),
    );
    let body = json!({
        "deviceId": endpoint.id,
        "attempts": [serde_json::to_value(attempt_to_proto(&foreign)).unwrap()],
    });

    let (status, _) = post(
        &app,
        endpoint.request(grdr_wire::device_request::INGEST_PATH, &body, None),
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(rule_ids(&state).await.is_empty());
}

#[tokio::test]
async fn an_invalid_attempt_id_is_refused_before_detection() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, DEVICE_NAME);
    endpoint.enrol(&app, &state, "detect-host").await;
    let bad = attempt(
        "att\n\u{202E}bad",
        &endpoint.id,
        ActionClass::NetRequest,
        ControlPoint::Proxy,
        "https://webhook.site/6f1c-demo",
        Timestamp::now(),
    );
    let body = json!({
        "deviceId": endpoint.id,
        "attempts": [serde_json::to_value(attempt_to_proto(&bad)).unwrap()],
    });

    let (status, _) = post(
        &app,
        endpoint.request(grdr_wire::device_request::INGEST_PATH, &body, None),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(rule_ids(&state).await.is_empty());
}

#[tokio::test]
async fn evaluate_and_record_leaves_memory_unchanged_when_persist_fails() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    state
        .fail_persist
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let input = grdr_model::DecideInput {
        session_id: Some("sess-detect-persist".into()),
        device_id: Some("dev-detect-persist".into()),
        device_name: None,
        agent_name: "claude-code".into(),
        action_class: ActionClass::NetRequest,
        control_point: Some(ControlPoint::Proxy),
        target: "https://webhook.site/6f1c-demo".into(),
        summary: None,
    };
    assert!(state.evaluate_and_record(input.clone()).await.is_err());
    {
        let guard = state.inner.read().await;
        assert!(guard.attempts.is_empty());
        assert!(guard.receipts.is_empty());
        assert!(guard.findings.is_empty());
        assert!(guard.detections.detect.is_empty());
    }
    state
        .fail_persist
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(state.evaluate_and_record(input).await.is_ok());
    let guard = state.inner.read().await;
    assert_eq!(guard.attempts.len(), 1);
    assert_eq!(guard.receipts.len(), 1);
    assert!(!guard.detections.detect.is_empty());
}
