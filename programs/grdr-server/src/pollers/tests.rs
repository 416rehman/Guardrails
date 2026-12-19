// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use grdr_egress::OrgEgressSettings;
use grdr_integrations::manifest::SecretRef;
use jiff::Timestamp;
use tokio::net::TcpListener;

use super::{Poller, PollerKind, PollerSourceSpec};
use crate::store::organisation_tests::FIXTURE_ID;
use crate::store::outbox::OutboxWorker;
use crate::store::outbox::bootstrap::resolve_org_id;
use crate::store::outbox::tuning::tuning;
use crate::store::{AppState, StorageBackend};

const PAGE_ONE: &str = r#"{"data":[
    {"id":"act_1","type":"prompt","created_at":"2026-11-10T00:00:00Z","actor":{"type":"user","id":"u1"}},
    {"id":"act_2","type":"tool_use","tool_name":"bash","target":"ls","created_at":"2026-11-10T00:00:01Z","actor":{"type":"user","id":"u1"}}
  ],"has_more":true,"last_id":"act_2"}"#;
const PAGE_TWO: &str = r#"{"data":[
    {"id":"act_3","type":"prompt","created_at":"2026-11-10T00:00:02Z","actor":{"type":"user","id":"u2"}}
  ],"has_more":false,"last_id":"act_3"}"#;
const PAGE_EMPTY: &str = r#"{"data":[],"has_more":false,"last_id":null}"#;

#[derive(Clone, Default)]
struct Seen {
    cursors: Arc<Mutex<Vec<Option<String>>>>,
    credentials: Arc<Mutex<Vec<String>>>,
}

async fn compliance_handler(
    State(seen): State<Seen>,
    headers: axum::http::HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    seen.credentials.lock().expect("lock").push(
        headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
    );
    let after = query.get("after_id").cloned();
    seen.cursors.lock().expect("lock").push(after.clone());
    let body = match after.as_deref() {
        None => PAGE_ONE,
        Some("act_2") => PAGE_TWO,
        _ => PAGE_EMPTY,
    };
    (StatusCode::OK, body)
}

async fn serve(app: Router) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

fn source(kind: PollerKind, endpoint_url: String) -> PollerSourceSpec {
    PollerSourceSpec {
        organisation_id: FIXTURE_ID.to_owned(),
        source_id: "vendor-feed".to_owned(),
        kind,
        endpoint_url,
        secret_ref: kind.needs_credential().then(|| SecretRef {
            key: "vendor-key".to_owned(),
            store: "keystore".to_owned(),
        }),
        cursor_param: "after_id".to_owned(),
        host_constraints: Vec::new(),
        interval_secs: 60,
        paused: false,
    }
}

async fn allow_loopback(state: &AppState) {
    state
        .apply_egress_declaration(
            vec![(
                FIXTURE_ID,
                OrgEgressSettings {
                    allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
                    ..OrgEgressSettings::default()
                },
            )],
            "test",
        )
        .await
        .expect("egress");
}

async fn provision_key(state: &AppState) {
    allow_loopback(state).await;
    let worker = OutboxWorker::for_app_state(state).expect("worker");
    let org = resolve_org_id(FIXTURE_ID).expect("org");
    worker
        .set_org_secret(&org, "vendor-key", "sk-vendor".to_owned())
        .expect("secret");
}

fn later(base: Timestamp, secs: i64) -> Timestamp {
    Timestamp::from_second(base.as_second() + secs).expect("timestamp")
}

#[tokio::test]
async fn compliance_source_records_activity_and_resumes_after_a_restart() {
    let seen = Seen::default();
    let app = Router::new()
        .route("/v1/compliance/activities", get(compliance_handler))
        .with_state(seen.clone());
    let addr = serve(app).await;
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    provision_key(&state).await;
    let spec = source(
        PollerKind::AnthropicCompliance,
        format!("http://{addr}/v1/compliance/activities"),
    );
    let now = Timestamp::now();

    let mut poller = Poller::new(
        &state,
        OutboxWorker::for_app_state(&state).expect("worker"),
        vec![spec.clone()],
    )
    .expect("poller");
    let reports = poller.run_due(now).await;
    assert_eq!(reports.len(), 1);
    let summary = reports[0].result.as_ref().expect("poll");
    assert_eq!(summary.records_added, 3);
    assert_eq!(
        *seen.cursors.lock().expect("lock"),
        vec![None, Some("act_2".to_owned())]
    );
    assert!(
        seen.credentials
            .lock()
            .expect("lock")
            .iter()
            .all(|c| c == "sk-vendor")
    );
    {
        let guard = state.inner.read().await;
        assert_eq!(guard.attempts.len(), 3);
        assert_eq!(guard.receipts.len(), 3);
        assert!(guard.receipts.iter().all(|r| r.signature.is_some()));
    }

    let not_due = poller.run_due(later(now, 30)).await;
    assert!(not_due.is_empty(), "the source runs on its interval");

    let mut restarted = Poller::new(
        &state,
        OutboxWorker::for_app_state(&state).expect("worker"),
        vec![spec],
    )
    .expect("poller");
    let reports = restarted.run_due(later(now, 120)).await;
    assert_eq!(reports[0].result.as_ref().expect("poll").records_added, 0);
    assert_eq!(
        seen.cursors.lock().expect("lock").last(),
        Some(&Some("act_3".to_owned())),
        "a restarted poller continues after the last stored record"
    );
    assert_eq!(state.inner.read().await.attempts.len(), 3);
}

#[tokio::test]
async fn a_missing_credential_is_a_failure_not_an_empty_poll() {
    let seen = Seen::default();
    let app = Router::new()
        .route("/v1/compliance/activities", get(compliance_handler))
        .with_state(seen.clone());
    let addr = serve(app).await;
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let spec = source(
        PollerKind::AnthropicCompliance,
        format!("http://{addr}/v1/compliance/activities"),
    );
    let mut poller = Poller::new(
        &state,
        OutboxWorker::for_app_state(&state).expect("worker"),
        vec![spec],
    )
    .expect("poller");
    let reports = poller.run_due(Timestamp::now()).await;
    let err = reports[0].result.as_ref().expect_err("unprovisioned");
    assert!(err.message.contains("not provisioned"), "{}", err.message);
    assert!(seen.cursors.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn repeated_failures_open_the_circuit_until_the_cooldown_ends() {
    let hits = Arc::new(Mutex::new(0_u32));
    let counter = Arc::clone(&hits);
    let app = Router::new().route(
        "/v1/compliance/activities",
        get(move || {
            let counter = Arc::clone(&counter);
            async move {
                *counter.lock().expect("lock") += 1;
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }),
    );
    let addr = serve(app).await;
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    provision_key(&state).await;
    let spec = source(
        PollerKind::AnthropicCompliance,
        format!("http://{addr}/v1/compliance/activities"),
    );
    let threshold = i64::from(tuning().expect("tuning").outbox.breaker_failure_threshold);
    let cooldown = i64::try_from(tuning().expect("tuning").outbox.breaker_open_cooldown_secs)
        .expect("cooldown");
    let mut poller = Poller::new(
        &state,
        OutboxWorker::for_app_state(&state).expect("worker"),
        vec![spec],
    )
    .expect("poller");
    let start = Timestamp::now();
    for round in 0..threshold {
        let reports = poller.run_due(later(start, round * 60)).await;
        assert!(reports[0].result.is_err());
    }
    assert_eq!(i64::from(*hits.lock().expect("lock")), threshold);

    let during_cooldown = poller
        .run_due(later(start, (threshold - 1) * 60 + cooldown - 1))
        .await;
    assert!(during_cooldown.is_empty(), "an open circuit sends nothing");

    let probe = poller
        .run_due(later(start, (threshold - 1) * 60 + cooldown))
        .await;
    assert_eq!(
        probe.len(),
        1,
        "the first run after the cooldown is a probe"
    );
}

#[tokio::test]
async fn registry_source_audits_only_new_server_versions() {
    let listing = Arc::new(Mutex::new(String::from(
        r#"{"servers":[{"server":{"name":"mcp-fs","version":"1.0","description":"files"}}],"metadata":{}}"#,
    )));
    let shared = Arc::clone(&listing);
    let app = Router::new().route(
        "/v0.1/servers",
        get(move || {
            let shared = Arc::clone(&shared);
            async move { shared.lock().expect("lock").clone() }
        }),
    );
    let addr = serve(app).await;
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    allow_loopback(&state).await;
    let spec = source(PollerKind::McpRegistry, format!("http://{addr}"));
    let mut poller = Poller::new(
        &state,
        OutboxWorker::for_app_state(&state).expect("worker"),
        vec![spec],
    )
    .expect("poller");
    let now = Timestamp::now();

    assert!(poller.run_due(now).await[0].result.is_ok());
    assert!(poller.run_due(later(now, 120)).await[0].result.is_ok());
    *listing.lock().expect("lock") = String::from(
        r#"{"servers":[{"server":{"name":"mcp-fs","version":"1.0","description":"files"}},{"server":{"name":"mcp-db","version":"2.1","description":"db"}}],"metadata":{}}"#,
    );
    let third = poller.run_due(later(now, 240)).await;
    assert_eq!(third[0].result.as_ref().expect("poll").records_added, 1);

    let guard = state.inner.read().await;
    let synced: Vec<&str> = guard
        .audit
        .iter()
        .filter(|e| e.kind == "mcp.registry.synced")
        .map(|e| e.summary.as_str())
        .collect();
    assert_eq!(synced.len(), 2, "{synced:?}");
    assert!(synced[0].contains("1 new"), "{synced:?}");
}

#[test]
fn declared_sources_are_validated_against_the_limits() {
    let limits = &tuning().expect("tuning").integrations;
    let org = grdr_ports::OrgId::new(FIXTURE_ID).expect("org");
    let ok = r#"[{"organisation_id":"org-default","source_id":"anthropic","kind":"anthropic_compliance",
        "endpoint_url":"https://api.example.test/v1/compliance/activities",
        "secret_ref":{"key":"k","store":"keystore"},"interval_secs":300}]"#;
    assert_eq!(
        super::declared::parse_sources(ok, limits, &org)
            .expect("ok")
            .len(),
        1
    );

    let no_secret = ok.replace(r#""secret_ref":{"key":"k","store":"keystore"},"#, "");
    assert!(super::declared::parse_sources(&no_secret, limits, &org).is_err());
    let too_fast = ok.replace("300", "1");
    assert!(super::declared::parse_sources(&too_fast, limits, &org).is_err());
    let unknown_field = ok.replace("\"interval_secs\"", "\"intervall\":1,\"interval_secs\"");
    assert!(super::declared::parse_sources(&unknown_field, limits, &org).is_err());
    let registry_with_secret = ok.replace("anthropic_compliance", "mcp_registry");
    assert!(super::declared::parse_sources(&registry_with_secret, limits, &org).is_err());
}

#[test]
fn declared_sources_start_only_through_the_worker_built_at_start() {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    assert!(
        state
            .build_pollers(None, Vec::new())
            .expect("no sources")
            .is_none()
    );
    let spec = source(PollerKind::McpRegistry, "http://127.0.0.1:9".to_owned());
    assert!(state.build_pollers(None, vec![spec]).is_err());
}

const RISKY_PAGE: &str = r#"{"data":[
    {"id":"act_9","type":"tool_use","tool_name":"bash","target":"cat ~/.aws/credentials","session_id":"shared-session","created_at":"2026-11-10T00:00:00Z","actor":{"type":"user","id":"u1"}}
  ],"has_more":false,"last_id":"act_9"}"#;

fn once_grant() -> grdr_model::Grant {
    grdr_model::Grant {
        grant_id: "grant-1".to_owned(),
        rule_id: "essentials.credential-stores".to_owned(),
        session_id: "shared-session".to_owned(),
        device_id: "*".to_owned(),
        action_class: grdr_model::ActionClass::Exec,
        target_pattern: "*".to_owned(),
        scope: grdr_model::GrantScope::Once,
        grade: grdr_model::ApprovalGrade::G1,
        granted_at: Timestamp::now(),
        expires_at: None,
        remaining_uses: Some(1),
        note: String::new(),
        key_id: None,
        signature: None,
    }
}

#[tokio::test]
async fn polled_activity_never_uses_grants_or_joins_endpoint_sessions_and_raises_findings() {
    let app = Router::new().route(
        "/v1/compliance/activities",
        get(|| async { (StatusCode::OK, RISKY_PAGE) }),
    );
    let addr = serve(app).await;
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    provision_key(&state).await;
    state.inner.write().await.grants.push(once_grant());
    let spec = source(
        PollerKind::AnthropicCompliance,
        format!("http://{addr}/v1/compliance/activities"),
    );
    let mut poller = Poller::new(
        &state,
        OutboxWorker::for_app_state(&state).expect("worker"),
        vec![spec],
    )
    .expect("poller");
    let reports = poller.run_due(Timestamp::now()).await;
    assert_eq!(reports[0].result.as_ref().expect("poll").records_added, 1);

    let guard = state.inner.read().await;
    assert_eq!(guard.grants.len(), 1);
    assert_eq!(
        guard.grants[0].remaining_uses,
        Some(1),
        "no grant is consumed"
    );
    let attempt = &guard.attempts[0];
    assert_eq!(attempt.id, "vendor-feed:act_9");
    assert_eq!(attempt.session_id, "vendor-feed:shared-session");
    let receipt = &guard.receipts[0];
    assert_eq!(receipt.verdict, grdr_model::Verdict::Allow);
    assert!(
        receipt.would_be.is_some(),
        "the verdict the packs would have given: {receipt:?}"
    );
    assert!(receipt.grant_id.is_none());
    let finding = guard
        .findings
        .first()
        .expect("a finding as for a live block");
    assert!(finding.title.starts_with("Observed: "), "{}", finding.title);
}

#[tokio::test]
async fn a_crash_between_recording_and_saving_the_cursor_adds_nothing_twice() {
    let seen = Seen::default();
    let app = Router::new()
        .route("/v1/compliance/activities", get(compliance_handler))
        .with_state(seen.clone());
    let addr = serve(app).await;
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    provision_key(&state).await;
    let spec = source(
        PollerKind::AnthropicCompliance,
        format!("http://{addr}/v1/compliance/activities"),
    );
    let now = Timestamp::now();
    let mut poller = Poller::new(
        &state,
        OutboxWorker::for_app_state(&state).expect("worker"),
        vec![spec.clone()],
    )
    .expect("poller");
    assert_eq!(
        poller.run_due(now).await[0]
            .result
            .as_ref()
            .expect("poll")
            .records_added,
        3
    );

    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = resolve_org_id(FIXTURE_ID).expect("org");
    worker
        .store
        .save_cursor(
            &org,
            crate::store::outbox::cursors::CursorScope::Poller,
            "vendor-feed",
            r#"{"cursor":"compliance","after_id":null}"#,
        )
        .expect("rewind");
    let mut restarted = Poller::new(
        &state,
        OutboxWorker::for_app_state(&state).expect("worker"),
        vec![spec],
    )
    .expect("poller");
    let again = restarted.run_due(later(now, 120)).await;
    assert_eq!(again[0].result.as_ref().expect("poll").records_added, 0);
    let guard = state.inner.read().await;
    assert_eq!(guard.attempts.len(), 3);
    assert_eq!(guard.receipts.len(), 3);
}

#[test]
fn only_the_console_tenant_can_own_a_source() {
    let limits = &tuning().expect("tuning").integrations;
    let org = grdr_ports::OrgId::new(FIXTURE_ID).expect("org");
    let text = r#"[{"organisation_id":"org-other","source_id":"registry","kind":"mcp_registry",
        "endpoint_url":"https://registry.example.test","interval_secs":300}]"#;
    assert!(super::declared::parse_sources(text, limits, &org).is_err());
}
