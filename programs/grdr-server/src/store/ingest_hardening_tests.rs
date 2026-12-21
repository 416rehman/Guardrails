// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::time::Duration;

use grdr_model::{
    ActionAttempt, ActionClass, ControlPoint, DecisionReceipt, KillSwitchState, ProvenanceSource,
    SigningKeypairExt as _, Verdict, receipt_target_fingerprint,
};
use jiff::Timestamp;

use super::{AppState, StorageBackend};
use crate::device_auth_tests::TestEndpoint;
use crate::routes;

fn make_attempt(device_id: &str, id: &str, session_id: &str, now: Timestamp) -> ActionAttempt {
    ActionAttempt {
        id: id.into(),
        session_id: session_id.into(),
        device_id: device_id.into(),
        device_name: "test-host".into(),
        agent_name: "local-agent".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: format!("echo {id}"),
        summary: format!("run {id}"),
        timestamp: now,
        user_id: None,
        user_display: None,
        turn_index: 1,
        span_id: None,
        parent_span_id: None,
        span_kind: Default::default(),
        duration_ms: 1,
        provenance: ProvenanceSource::Claimed,
        secondary_actions: Vec::new(),
        skill_used: None,
        compaction: false,
        ..Default::default()
    }
}

fn sign_policy_violation_receipt(
    endpoint: &TestEndpoint,
    attempt: &ActionAttempt,
    receipt_id: &str,
    grant_id: Option<String>,
    decided_at: Timestamp,
) -> DecisionReceipt {
    let mut receipt =
        grdr_core::policy::evaluate(attempt, &[], &[], &KillSwitchState::Inactive, decided_at);
    receipt.receipt_id = receipt_id.into();
    receipt.verdict = Verdict::Deny;
    receipt.rule_id = Some("rule-hardening-test".into());
    receipt.grant_id = grant_id;
    receipt.target = receipt_target_fingerprint(&attempt.target);
    endpoint.key.sign_receipt(&mut receipt).unwrap();
    receipt
}

#[tokio::test]
async fn skewed_grant_receipt_stays_protected_for_full_acceptance_window() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, "ha1-skew");
    endpoint.enrol(&app, &state, "ha1-host").await;

    let mut limits = (*state.limits).clone();
    limits.server.rest.idempotency_entries_per_tenant = 1;
    limits.server.ingest.max_skew_seconds = 300;
    let t0 = Timestamp::from_second(1_700_000_000).unwrap();

    let attempt = make_attempt(&endpoint.id, "att-skew-1", "sess-skew", t0);
    let skewed_time = t0.checked_add(Duration::from_secs(300)).unwrap();
    let grant_receipt = sign_policy_violation_receipt(
        &endpoint,
        &attempt,
        "rcpt-skew-1",
        Some("grt-1".into()),
        skewed_time,
    );
    let later_receipt =
        sign_policy_violation_receipt(&endpoint, &attempt, "rcpt-other-2", None, t0);

    let mut dedup = state.load_receipt_dedup(&endpoint.id).unwrap();
    assert!(!dedup.check_and_stage(&grant_receipt, &limits, t0).unwrap());

    let t_past_seen_skew = t0.checked_add(Duration::from_secs(301)).unwrap();
    assert!(
        dedup
            .check_and_stage(&later_receipt, &limits, t_past_seen_skew)
            .is_err()
    );
    assert!(
        dedup
            .check_and_stage(&grant_receipt, &limits, t_past_seen_skew)
            .unwrap()
    );

    let t_after_full_skew = t0.checked_add(Duration::from_secs(601)).unwrap();
    assert!(
        !dedup
            .check_and_stage(&later_receipt, &limits, t_after_full_skew)
            .unwrap()
    );
}

#[tokio::test]
async fn attempt_dedup_persists_past_500_ring_and_rejects_mismatched_replay() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, "ha2-dedup");
    endpoint.enrol(&app, &state, "ha2-dedup-host").await;
    let now = Timestamp::now();

    let spooled = make_attempt(&endpoint.id, "att-spooled-0", "sess-spooled-0", now);
    let proof_0 =
        endpoint.endpoint_request(&state, grdr_wire::device_request::PUSH_BATCH_PATH, b"{}");
    let first = crate::store::push_test_support::push_next(
        &state,
        &proof_0,
        grdr_model::BatchEventsInput {
            device_id: endpoint.id.clone(),
            attempts: vec![spooled.clone()],
            receipts: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(first.accepted, 1);

    let filler: Vec<ActionAttempt> = (1..=510)
        .map(|i| make_attempt(&endpoint.id, &format!("att-fill-{i}"), "sess-fill", now))
        .collect();
    let proof_fill =
        endpoint.endpoint_request(&state, grdr_wire::device_request::PUSH_BATCH_PATH, b"{}");
    crate::store::push_test_support::push_next(
        &state,
        &proof_fill,
        grdr_model::BatchEventsInput {
            device_id: endpoint.id.clone(),
            attempts: filler,
            receipts: Vec::new(),
        },
    )
    .await
    .unwrap();

    let count_before = state
        .sessions()
        .await
        .into_iter()
        .find(|s| s.id == "sess-spooled-0")
        .map_or(0, |s| s.total_actions);

    let proof_replay =
        endpoint.endpoint_request(&state, grdr_wire::device_request::PUSH_BATCH_PATH, b"{}");
    let replay_res = crate::store::push_test_support::push_next(
        &state,
        &proof_replay,
        grdr_model::BatchEventsInput {
            device_id: endpoint.id.clone(),
            attempts: vec![spooled.clone()],
            receipts: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(replay_res.accepted, 1);
    let count_after = state
        .sessions()
        .await
        .into_iter()
        .find(|s| s.id == "sess-spooled-0")
        .map_or(0, |s| s.total_actions);
    assert_eq!(count_before, count_after);

    let mut tampered = spooled;
    tampered.target = "cat /etc/shadow".into();
    let proof_tamper =
        endpoint.endpoint_request(&state, grdr_wire::device_request::PUSH_BATCH_PATH, b"{}");
    let tamper_err = crate::store::push_test_support::push_next(
        &state,
        &proof_tamper,
        grdr_model::BatchEventsInput {
            device_id: endpoint.id.clone(),
            attempts: vec![tampered],
            receipts: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        tamper_err.code,
        crate::store::device_credentials::CODE_DEVICE_FORBIDDEN
    );
}

#[tokio::test]
async fn failed_bus_commit_rolls_back_sqlite_finding_session_and_dedup() {
    let dir = std::env::temp_dir().join(format!("grdr-ha2-rollback-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&dir);
    let now = Timestamp::now();
    let (spooled_attempt, spooled_receipt, dev_key, dev_id) = {
        crate::fleet_key::ensure_online_keys(&dir);
        let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
        let app = routes::build_router(state.clone(), None);
        let endpoint = TestEndpoint::named(&state, "ha2-rollback");
        endpoint.enrol(&app, &state, "ha2-rb-host").await;

        let seed_attempt = make_attempt(&endpoint.id, "att-init-1", "sess-init-1", now);
        let seed_proof =
            endpoint.endpoint_request(&state, grdr_wire::device_request::PUSH_BATCH_PATH, b"{}");
        crate::store::push_test_support::push_next(
            &state,
            &seed_proof,
            grdr_model::BatchEventsInput {
                device_id: endpoint.id.clone(),
                attempts: vec![seed_attempt],
                receipts: Vec::new(),
            },
        )
        .await
        .unwrap();

        state
            .storage
            .as_ref()
            .unwrap()
            .force_stale_bus_fence_for_test();

        let fail_attempt = make_attempt(&endpoint.id, "att-rb-1", "sess-rb-1", now);
        let fail_receipt =
            sign_policy_violation_receipt(&endpoint, &fail_attempt, "rcpt-rb-1", None, now);

        let fail_proof =
            endpoint.endpoint_request(&state, grdr_wire::device_request::PUSH_BATCH_PATH, b"{}");
        let err = crate::store::push_test_support::push_next(
            &state,
            &fail_proof,
            grdr_model::BatchEventsInput {
                device_id: endpoint.id.clone(),
                attempts: vec![fail_attempt.clone()],
                receipts: vec![fail_receipt.clone()],
            },
        )
        .await;
        assert!(err.is_err(), "stale bus fence must fail push_batch");
        (
            Some(fail_attempt),
            Some(fail_receipt),
            Some(endpoint.key),
            endpoint.id,
        )
    };

    let reopened = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    assert!(
        reopened.inner.read().await.findings.is_empty(),
        "failed batch must not leak finding into SQLite across restart"
    );
    assert!(
        reopened
            .sessions()
            .await
            .into_iter()
            .all(|s| s.id != "sess-rb-1"),
        "failed batch must not leak session summary into SQLite"
    );

    let endpoint = TestEndpoint::with_key(&reopened, dev_key.unwrap(), dev_id.clone());
    let retry_proof =
        endpoint.endpoint_request(&reopened, grdr_wire::device_request::PUSH_BATCH_PATH, b"{}");
    let retry_ok = crate::store::push_test_support::push_next(
        &reopened,
        &retry_proof,
        grdr_model::BatchEventsInput {
            device_id: dev_id,
            attempts: vec![spooled_attempt.unwrap()],
            receipts: vec![spooled_receipt.unwrap()],
        },
    )
    .await
    .unwrap();
    assert_eq!(
        retry_ok.status,
        grdr_proto::canonical::ingest::LaneAckStatus::Durable
    );
    assert_eq!(reopened.inner.read().await.findings.len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn failed_bus_commit_does_not_leak_to_event_feed_or_outbox() {
    use std::collections::BTreeSet;

    use grdr_integrations::outbox::ExportStream;

    use crate::auth::DEFAULT_TENANT;
    use crate::feed::FeedSubscription;
    use crate::store::outbox::OutboxWorker;
    use crate::store::outbox::bootstrap::resolve_org_id;
    use crate::store::outbox::dispatch::OutboxDestinationSpec;
    use crate::store::outbox::sink_spec::SinkSpec;

    let dir = std::env::temp_dir().join(format!("grdr-b1-feed-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&dir);
    let now = Timestamp::now();

    let (spooled_attempt, spooled_receipt, dev_key, dev_id) = {
        crate::fleet_key::ensure_online_keys(&dir);
        let mut state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
        state.ephemeral_outbox = true;
        state.start_event_feed().await.expect("feed");
        let worker = OutboxWorker::for_app_state(&state).expect("worker");
        let org = resolve_org_id(DEFAULT_TENANT).expect("org");
        worker
            .register_local_destination(
                &org,
                OutboxDestinationSpec {
                    destination_id: "b1-sink".into(),
                    endpoint_url: "http://127.0.0.1:9/hook".into(),
                    host_constraints: Vec::new(),
                    sink_kind: SinkSpec::webhook_ed25519(),
                    paused: false,
                    feed: FeedSubscription {
                        streams: BTreeSet::from([ExportStream::Finding]),
                        min_severity: None,
                        notify: None,
                        email: None,
                    },
                },
            )
            .expect("register");

        let app = routes::build_router(state.clone(), None);
        let endpoint = TestEndpoint::named(&state, "b1-feed-rb");
        endpoint.enrol(&app, &state, "b1-feed-host").await;

        let seed_attempt = make_attempt(&endpoint.id, "att-b1-init", "sess-b1-init", now);
        let seed_proof =
            endpoint.endpoint_request(&state, grdr_wire::device_request::PUSH_BATCH_PATH, b"{}");
        crate::store::push_test_support::push_next(
            &state,
            &seed_proof,
            grdr_model::BatchEventsInput {
                device_id: endpoint.id.clone(),
                attempts: vec![seed_attempt],
                receipts: Vec::new(),
            },
        )
        .await
        .unwrap();
        assert_eq!(worker.snapshot_destination(&org, "b1-sink").queued_count, 0);

        state
            .storage
            .as_ref()
            .unwrap()
            .force_stale_bus_fence_for_test();

        let fail_attempt = make_attempt(&endpoint.id, "att-b1-rb", "sess-b1-rb", now);
        let fail_receipt =
            sign_policy_violation_receipt(&endpoint, &fail_attempt, "rcpt-b1-rb", None, now);
        let fail_proof =
            endpoint.endpoint_request(&state, grdr_wire::device_request::PUSH_BATCH_PATH, b"{}");
        let err = crate::store::push_test_support::push_next(
            &state,
            &fail_proof,
            grdr_model::BatchEventsInput {
                device_id: endpoint.id.clone(),
                attempts: vec![fail_attempt.clone()],
                receipts: vec![fail_receipt.clone()],
            },
        )
        .await;
        assert!(err.is_err());
        assert_eq!(
            worker.snapshot_destination(&org, "b1-sink").queued_count,
            0,
            "rolled-back batch must never queue outbox deliveries"
        );
        (fail_attempt, fail_receipt, endpoint.key, endpoint.id)
    };

    let mut reopened = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    reopened.ephemeral_outbox = true;
    reopened.start_event_feed().await.expect("reopen feed");
    let worker = OutboxWorker::for_app_state(&reopened).expect("reopen worker");
    let org = resolve_org_id(DEFAULT_TENANT).expect("org");
    let endpoint = TestEndpoint::with_key(&reopened, dev_key, dev_id.clone());
    let retry_proof =
        endpoint.endpoint_request(&reopened, grdr_wire::device_request::PUSH_BATCH_PATH, b"{}");
    let ok = crate::store::push_test_support::push_next(
        &reopened,
        &retry_proof,
        grdr_model::BatchEventsInput {
            device_id: dev_id,
            attempts: vec![spooled_attempt],
            receipts: vec![spooled_receipt],
        },
    )
    .await
    .unwrap();
    assert_eq!(
        ok.status,
        grdr_proto::canonical::ingest::LaneAckStatus::Durable
    );
    assert_eq!(reopened.inner.read().await.findings.len(), 1);
    assert!(
        worker.snapshot_destination(&org, "b1-sink").queued_count >= 1,
        "committed retry must publish finding/receipt to registered outbox sink"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn report_update_persists_audits_deduplicates_and_rejects_mismatch() {
    use axum::http::StatusCode;
    use tower::ServiceExt as _;

    let dir = std::env::temp_dir().join(format!(
        "grdr-srv-report-upd-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    crate::fleet_key::ensure_online_keys(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let app = routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, "upd-rep-dev");
    endpoint.enrol(&app, &state, "upd-host").await;

    let report = grdr_model::UpdateReport {
        device_id: endpoint.id.clone(),
        report_id: "upd-rep-001".into(),
        channel: "binary".into(),
        outcome: grdr_model::UpdateAttemptOutcome::Applied,
        from_version: "0.1.0".into(),
        target_version: "0.2.0".into(),
        active_slot: "slot_b".into(),
        authority: grdr_model::UpdateAuthority::SelfManaged,
        reason_code: String::new(),
        reason: "activated slot_b".into(),
        reported_at: Timestamp::now(),
    };
    let proto_req = grdr_model::proto_conv::update_report_to_proto(&report);
    let req = endpoint.request(
        grdr_wire::device_request::REPORT_UPDATE_PATH,
        &proto_req,
        None,
    );
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().contains_key("x-grdr-server-time"));
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64)
        .await
        .unwrap();
    let ack: grdr_proto::canonical::fleet::ReportUpdateResponse =
        serde_json::from_slice(&bytes).unwrap();
    assert!(ack.accepted);

    let dup_req = endpoint.request(
        grdr_wire::device_request::REPORT_UPDATE_PATH,
        &proto_req,
        None,
    );
    let dup_resp = app.clone().oneshot(dup_req).await.unwrap();
    assert_eq!(dup_resp.status(), StatusCode::OK);

    let mut mismatched = proto_req.clone();
    mismatched.device_id = "dev-foreign".into();
    let bad_req = endpoint.request(
        grdr_wire::device_request::REPORT_UPDATE_PATH,
        &mismatched,
        None,
    );
    let bad_resp = app.clone().oneshot(bad_req).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::FORBIDDEN);

    let unauth_req = axum::http::Request::builder()
        .method("POST")
        .uri(format!(
            "https://{}{}",
            crate::device_auth_tests::HOST,
            grdr_wire::device_request::REPORT_UPDATE_PATH
        ))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            serde_json::to_vec(&proto_req).unwrap(),
        ))
        .unwrap();
    let unauth_resp = app.clone().oneshot(unauth_req).await.unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    {
        let guard = state.inner.read().await;
        assert_eq!(guard.update_reports.len(), 1);
        assert_eq!(guard.update_reports[0].report_id, "upd-rep-001");
        assert!(
            guard
                .audit
                .iter()
                .any(|a| a.kind == "device.update_report" && a.target == endpoint.id)
        );
    }

    drop(app);
    drop(state);
    let reopened = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let reopened_guard = reopened.inner.read().await;
    assert_eq!(reopened_guard.update_reports.len(), 1);
    assert_eq!(reopened_guard.update_reports[0].target_version, "0.2.0");
    drop(reopened_guard);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_pod_workload_is_kept_only_on_attempts_of_the_node_that_sent_it() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);
    let node = TestEndpoint::named(&state, "k8s-node-a");
    node.enrol(&app, &state, "node-a").await;
    let other = TestEndpoint::named(&state, "k8s-node-b");
    other.enrol(&app, &state, "node-b").await;
    let now = Timestamp::now();
    let workload = grdr_model::Workload {
        cluster: "prod".into(),
        node: "node-a".into(),
        namespace: "agents".into(),
        pod: "coder-0".into(),
        pod_uid: "8d7e-11".into(),
        container_id: "0123456789abcdef".into(),
        ..grdr_model::Workload::default()
    };
    let mut attempt = make_attempt(&node.id, "att-pod-1", "sess-pod", now);
    attempt.control_point = ControlPoint::Sensor;
    attempt.workload = Some(Box::new(workload.clone()));

    let proof = node.endpoint_request(&state, grdr_wire::device_request::PUSH_BATCH_PATH, b"{}");
    let accepted = crate::store::push_test_support::push_next(
        &state,
        &proof,
        grdr_model::BatchEventsInput {
            device_id: node.id.clone(),
            attempts: vec![attempt.clone()],
            receipts: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(accepted.accepted, 1);
    let stored = state
        .inner
        .read()
        .await
        .attempts
        .iter()
        .find(|a| a.id == "att-pod-1")
        .and_then(|a| a.workload.clone());
    assert_eq!(stored.as_deref(), Some(&workload));

    let mut foreign = attempt;
    foreign.id = "att-pod-2".into();
    foreign.device_id = other.id.clone();
    let proof = node.endpoint_request(&state, grdr_wire::device_request::PUSH_BATCH_PATH, b"{}");
    let refused = crate::store::push_test_support::push_next(
        &state,
        &proof,
        grdr_model::BatchEventsInput {
            device_id: node.id.clone(),
            attempts: vec![foreign],
            receipts: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        refused.code,
        crate::store::device_credentials::CODE_DEVICE_FORBIDDEN
    );
    assert!(
        !state
            .inner
            .read()
            .await
            .attempts
            .iter()
            .any(|a| a.id == "att-pod-2"),
        "a workload on another device's attempt is never stored"
    );
}
