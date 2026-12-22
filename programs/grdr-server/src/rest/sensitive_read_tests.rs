// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Parity, scoping, and fail-closed tests for `audit.access` recording on Console REST reads.

use std::collections::BTreeMap;
use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use grdr_core::policy;
use grdr_model::{ActionAttempt, ActionClass, AuditEntry, ControlPoint, KillSwitchState};
use jiff::Timestamp;
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use uuid::Uuid;

use crate::auth::{
    AuthPlane, ConfirmAssertion, PrincipalIdentity, PrincipalKind, ServerSecurityConfig,
};
use crate::routes;
use crate::store::access_audit::{AccessChannel, AccessRecord};
use crate::store::users::DirectoryUserRecord;
use crate::store::{AppState, MAX_RETAINED_EVENTS, StorageBackend};

const ALPHA_TOK: &str = "rest-alpha-admin";
const ALPHA_TENANT: &str = "org-default";
const ALPHA_PRINCIPAL: &str = "admin@alpha.example";
const BETA_TOK: &str = "rest-beta-admin";
const BETA_TENANT: &str = "org-beta";
const BETA_PRINCIPAL: &str = "admin@beta.example";
const NARROW_TOK: &str = "rest-narrow-reader";
const OPERATOR_TOK: &str = "rest-operator-token";
const SESSION_ID: &str = "sess-rest-audit-1";
const OTHER_SESSION_ID: &str = "sess-rest-audit-other";
const USER_ID: &str = "usr_rest_audit";

struct RestReply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

fn scratch_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("grdr-rest-audit-{name}-{}", Uuid::now_v7()))
}

fn console_app(state: AppState) -> Router {
    let mut principal_tokens = BTreeMap::new();
    for (token, principal, tenant, roles) in [
        (
            ALPHA_TOK,
            ALPHA_PRINCIPAL,
            ALPHA_TENANT,
            crate::access::builtin_roles_without_response(),
        ),
        (
            BETA_TOK,
            BETA_PRINCIPAL,
            BETA_TENANT,
            crate::access::builtin_roles_without_response(),
        ),
        (NARROW_TOK, "narrow@alpha.example", ALPHA_TENANT, Vec::new()),
    ] {
        principal_tokens.insert(
            token.to_owned(),
            PrincipalIdentity {
                principal_id: principal.to_owned(),
                tenant_id: tenant.to_owned(),
                plane: AuthPlane::Console,
                kind: PrincipalKind::Person,
                roles,
                assurance: ConfirmAssertion::ConfirmedIntent,
            },
        );
    }
    routes::build_router_with_security(
        state,
        None,
        ServerSecurityConfig {
            api_token: Some("rest-default-console".into()),
            operator_token: Some(OPERATOR_TOK.into()),
            principal_tokens,
            ..Default::default()
        },
    )
}

async fn seed_user_and_session(state: &AppState) {
    let now = Timestamp::now();
    let attempt = ActionAttempt {
        id: "att-rest-audit-1".into(),
        session_id: SESSION_ID.into(),
        device_id: "dev-rest-audit-1".into(),
        device_name: "laptop-rest".into(),
        agent_name: "claude-code".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: "git status".into(),
        summary: "Inspect status".into(),
        timestamp: now,
        user_id: Some(USER_ID.into()),
        user_display: Some("Rest Audit User".into()),
        turn_index: 1,
        ..Default::default()
    };
    let receipt = policy::evaluate(
        &attempt,
        &[policy::essentials_pack()],
        &[],
        &KillSwitchState::Inactive,
        now,
    );
    let mut guard = state.inner.write().await;
    guard
        .respond
        .device_orgs
        .insert("dev-rest-audit-1".into(), ALPHA_TENANT.into());
    guard.user_directory.push(DirectoryUserRecord {
        id: USER_ID.into(),
        display_name: "Rest Audit User".into(),
        email: "rest-audit@alpha.example".into(),
        department: "Platform".into(),
        idp_source: "scim".into(),
        pseudonym_id: "prn_rest_audit".into(),
    });
    guard.attempts.push(attempt);
    guard.receipts.push(receipt);
    guard.audit.push(AuditEntry {
        organisation: Some(ALPHA_TENANT.into()),
        id: "aud-rest-seed-1".into(),
        timestamp: now,
        kind: "policy.pack.loaded".into(),
        actor: "system".into(),
        summary: "Seeded admin audit event".into(),
        target: "pack-essentials-slice0".into(),
        policy_change: None,
    });
}

async fn rest_get(
    app: &Router,
    token: Option<&str>,
    uri: &str,
    extra: &[(&str, &str)],
) -> RestReply {
    let mut builder = Request::builder().method(Method::GET).uri(uri);
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    RestReply {
        status,
        headers,
        body,
    }
}

async fn connect_post(app: &Router, token: &str, path: &str, payload: Value) -> RestReply {
    let resp = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("connect-protocol-version", "1")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    RestReply {
        status,
        headers,
        body,
    }
}

fn access_records(state: &AppState, tenant: &str) -> Vec<AccessRecord> {
    state.access_records(tenant).unwrap()
}

fn install_access_audit_failure_trigger(dir: &std::path::Path) {
    let db_path = dir.join(grdr_server_config::state_layout::RELATIONAL_FILE);
    let conn = Connection::open(db_path).expect("open relational sqlite");
    conn.execute_batch(
        "CREATE TRIGGER fail_audit_access BEFORE INSERT ON tenant_kv
         WHEN NEW.namespace = 'audit.access'
         BEGIN
             SELECT RAISE(ABORT, 'injected access audit write failure');
         END;",
    )
    .expect("create fail_audit_access trigger");
}

fn drop_access_audit_failure_trigger(dir: &std::path::Path) {
    let db_path = dir.join(grdr_server_config::state_layout::RELATIONAL_FILE);
    let conn = Connection::open(db_path).expect("open relational sqlite");
    conn.execute_batch("DROP TRIGGER fail_audit_access;")
        .expect("drop fail_audit_access trigger");
}

fn install_state_audit_failure_trigger(dir: &std::path::Path) {
    let db_path = dir.join(grdr_server_config::state_layout::RELATIONAL_FILE);
    let conn = Connection::open(db_path).expect("open relational sqlite");
    conn.execute_batch(
        "CREATE TRIGGER fail_state_audit_insert BEFORE INSERT ON tenant_kv
         WHEN NEW.namespace = 'state' AND NEW.key = 'audit'
         BEGIN
             SELECT RAISE(ABORT, 'injected state audit insert failure');
         END;
         CREATE TRIGGER fail_state_audit_update BEFORE UPDATE ON tenant_kv
         WHEN NEW.namespace = 'state' AND NEW.key = 'audit'
         BEGIN
             SELECT RAISE(ABORT, 'injected state audit update failure');
         END;",
    )
    .expect("create fail_state_audit triggers");
}

fn drop_state_audit_failure_trigger(dir: &std::path::Path) {
    let db_path = dir.join(grdr_server_config::state_layout::RELATIONAL_FILE);
    let conn = Connection::open(db_path).expect("open relational sqlite");
    conn.execute_batch(
        "DROP TRIGGER fail_state_audit_insert;
         DROP TRIGGER fail_state_audit_update;",
    )
    .expect("drop fail_state_audit triggers");
}

#[tokio::test]
async fn rest_sensitive_reads_record_scoped_access_entries_with_rpc_parity() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    seed_user_and_session(&state).await;
    let app = console_app(state.clone());
    assert!(access_records(&state, ALPHA_TENANT).is_empty());

    let users = rest_get(&app, Some(ALPHA_TOK), "/v1/users", &[]).await;
    assert_eq!(users.status, StatusCode::OK, "{}", users.body);
    let users_len = users.body["users"].as_array().unwrap().len() as u64;
    assert!(users_len >= 1);
    let records = access_records(&state, ALPHA_TENANT);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].principal, ALPHA_PRINCIPAL);
    assert_eq!(records[0].organisation, ALPHA_TENANT);
    assert_eq!(records[0].channel, AccessChannel::Api);
    assert_eq!(records[0].method, "UserService/ListUsers");
    assert_eq!(
        records[0].target,
        "/grdr.api.tenancy.v1alpha1.UserService/ListUsers"
    );
    assert_eq!(records[0].rows, users_len);
    assert_eq!(
        records[0].request_id.as_deref(),
        users.headers["grdr-request-id"].to_str().ok()
    );

    let users_paged = rest_get(
        &app,
        Some(ALPHA_TOK),
        "/v1/users?page_size=1",
        &[("grdr-request-id", "req_rest_users_query")],
    )
    .await;
    assert_eq!(users_paged.status, StatusCode::OK, "{}", users_paged.body);
    let records = access_records(&state, ALPHA_TENANT);
    assert_eq!(records.len(), 2);
    assert!(records[0].target.starts_with("sha256:"));
    assert_eq!(records[0].rows, 1);
    assert_eq!(
        records[0].request_id.as_deref(),
        Some("req_rest_users_query")
    );
    assert_eq!(
        users_paged.headers["grdr-request-id"].to_str().ok(),
        Some("req_rest_users_query")
    );

    let sessions = rest_get(&app, Some(ALPHA_TOK), "/v1/sessions", &[]).await;
    assert_eq!(sessions.status, StatusCode::OK, "{}", sessions.body);
    let sessions_len = sessions.body["sessions"].as_array().unwrap().len() as u64;
    assert!(sessions_len >= 1);
    let records = access_records(&state, ALPHA_TENANT);
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].method, "SessionService/ListSessions");
    assert_eq!(
        records[0].target,
        "/grdr.api.activity.v1alpha1.SessionService/ListSessions"
    );
    assert_eq!(records[0].rows, sessions_len);
    assert_eq!(records[0].channel, AccessChannel::Api);
    assert_eq!(
        records[0].request_id.as_deref(),
        sessions.headers["grdr-request-id"].to_str().ok()
    );

    let detail = rest_get(
        &app,
        Some(ALPHA_TOK),
        &format!("/v1/sessions/{SESSION_ID}"),
        &[],
    )
    .await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.body);
    let connect_detail = connect_post(
        &app,
        ALPHA_TOK,
        "/grdr.api.activity.v1alpha1.SessionService/GetSession",
        json!({ "id": SESSION_ID }),
    )
    .await;
    assert_eq!(
        connect_detail.status,
        StatusCode::OK,
        "{}",
        connect_detail.body
    );

    let records = access_records(&state, ALPHA_TENANT);
    assert_eq!(records.len(), 5);
    let connect_record = &records[0];
    let rest_record = &records[1];
    assert_eq!(rest_record.method, "SessionService/GetSession");
    assert_eq!(rest_record.target, SESSION_ID);
    assert_eq!(rest_record.channel, AccessChannel::Api);
    assert_eq!(rest_record.principal, ALPHA_PRINCIPAL);
    assert_eq!(rest_record.organisation, ALPHA_TENANT);
    assert_eq!(
        rest_record.request_id.as_deref(),
        detail.headers["grdr-request-id"].to_str().ok()
    );
    assert_eq!(rest_record.method, connect_record.method);
    assert_eq!(rest_record.target, connect_record.target);
    assert_eq!(rest_record.rows, connect_record.rows);
    assert_eq!(rest_record.channel, connect_record.channel);

    assert!(
        access_records(&state, BETA_TENANT).is_empty(),
        "sensitive reads stay isolated to the caller's organisation"
    );
    let cross_org = rest_get(&app, Some(BETA_TOK), "/v1/users", &[]).await;
    assert_eq!(cross_org.status, StatusCode::FORBIDDEN);
    assert!(access_records(&state, BETA_TENANT).is_empty());

    let beta_state =
        crate::store::organisation_tests::tenant_with_id("Beta", BETA_PRINCIPAL, BETA_TENANT);
    let beta_app = console_app(beta_state.clone());
    let beta_users = rest_get(&beta_app, Some(BETA_TOK), "/v1/users", &[]).await;
    assert_eq!(beta_users.status, StatusCode::OK);
    let beta_user_list = beta_users.body["users"].as_array().unwrap();
    assert!(
        beta_user_list.is_empty(),
        "BETA_TENANT GET /v1/users must exclude ALPHA_TENANT users: {}",
        beta_users.body
    );
    assert!(!beta_users.body.to_string().contains(USER_ID));
    let beta_records = access_records(&beta_state, BETA_TENANT);
    assert_eq!(beta_records.len(), 1);
    assert_eq!(beta_records[0].principal, BETA_PRINCIPAL);
    assert_eq!(beta_records[0].organisation, BETA_TENANT);
    assert!(access_records(&state, BETA_TENANT).is_empty());
    assert_eq!(access_records(&state, ALPHA_TENANT).len(), 5);

    let missing_session = rest_get(&app, Some(ALPHA_TOK), "/v1/sessions/sess_absent", &[]).await;
    assert_eq!(missing_session.status, StatusCode::NOT_FOUND);
    let bad_filter = rest_get(
        &app,
        Some(ALPHA_TOK),
        "/v1/users?filter=nope%3D%22x%22",
        &[],
    )
    .await;
    assert_eq!(bad_filter.status, StatusCode::BAD_REQUEST);
    let forbidden_users = rest_get(&app, Some(NARROW_TOK), "/v1/users", &[]).await;
    assert_eq!(forbidden_users.status, StatusCode::FORBIDDEN);
    let forbidden_sessions = rest_get(&app, Some(NARROW_TOK), "/v1/sessions", &[]).await;
    assert_eq!(forbidden_sessions.status, StatusCode::FORBIDDEN);
    let unauth = rest_get(&app, None, "/v1/users", &[]).await;
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);
    let op_on_console = rest_get(&app, Some(OPERATOR_TOK), "/v1/users", &[]).await;
    assert_eq!(op_on_console.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        access_records(&state, ALPHA_TENANT).len(),
        5,
        "refused or failed reads never write audit.access"
    );

    for (tok, non_sensitive) in [
        (ALPHA_TOK, "/v1/overview"),
        (ALPHA_TOK, "/v1/findings"),
        (ALPHA_TOK, "/v1/incidents"),
        (ALPHA_TOK, "/v1/approvals"),
        ("rest-default-console", "/v1/devices"),
        ("rest-default-console", "/v1/audit-events"),
    ] {
        let resp = rest_get(&app, Some(tok), non_sensitive, &[]).await;
        assert_eq!(
            resp.status,
            StatusCode::OK,
            "{non_sensitive}: {}",
            resp.body
        );
    }
    assert_eq!(
        access_records(&state, ALPHA_TENANT).len(),
        5,
        "non-sensitive Read endpoints write no audit.access entry"
    );
    assert!(
        access_records(&state, BETA_TENANT).is_empty(),
        "non-sensitive org-scoped Read endpoints write no audit.access entry"
    );
}

#[tokio::test]
async fn rest_sensitive_reads_fail_closed_when_audit_recording_fails() {
    let dir = scratch_dir("fail-closed");
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    seed_user_and_session(&state).await;
    let app = console_app(state.clone());

    install_access_audit_failure_trigger(&dir);

    for (idx, uri) in [
        "/v1/users".to_owned(),
        "/v1/sessions".to_owned(),
        format!("/v1/sessions/{SESSION_ID}"),
    ]
    .into_iter()
    .enumerate()
    {
        let req_id = format!("req_fail_closed_{idx}");
        let reply = rest_get(&app, Some(ALPHA_TOK), &uri, &[("grdr-request-id", &req_id)]).await;
        assert!(
            !reply.status.is_success(),
            "{uri} must fail closed when audit recording fails: {} {}",
            reply.status,
            reply.body
        );
        assert_eq!(
            reply.headers["grdr-request-id"].to_str().ok(),
            Some(req_id.as_str())
        );
        assert!(reply.body.get("users").is_none());
        assert!(reply.body.get("sessions").is_none());
        assert!(reply.body.get("session").is_none());
        assert!(reply.body.get("attempts").is_none());
        assert!(reply.body.get("receipts").is_none());
        assert!(reply.body.get("turns").is_none());
    }

    let connect_fail = connect_post(
        &app,
        ALPHA_TOK,
        "/grdr.api.tenancy.v1alpha1.UserService/ListUsers",
        json!({}),
    )
    .await;
    assert!(!connect_fail.status.is_success());
    assert!(connect_fail.body.get("users").is_none());
    assert!(access_records(&state, ALPHA_TENANT).is_empty());

    drop_access_audit_failure_trigger(&dir);

    for uri in [
        "/v1/users".to_owned(),
        "/v1/sessions".to_owned(),
        format!("/v1/sessions/{SESSION_ID}"),
    ] {
        let reply = rest_get(&app, Some(ALPHA_TOK), &uri, &[]).await;
        assert_eq!(reply.status, StatusCode::OK, "{uri}: {}", reply.body);
    }
    assert_eq!(access_records(&state, ALPHA_TENANT).len(), 3);

    drop(app);
    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rest_sensitive_reads_work_on_standby_and_never_evict_admin_audit() {
    let dir = scratch_dir("standby-retention");
    let mut state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let mut limits = (*state.limits).clone();
    limits.server.rest.rate_limit_default_per_min = 2000;
    state.limits = std::sync::Arc::new(limits);
    seed_user_and_session(&state).await;
    state
        .audit_endpoint(
            "operation.cancelled",
            ALPHA_PRINCIPAL,
            "operations/job_1",
            "Admin event that must outlive reads",
        )
        .await
        .unwrap();
    state.storage.as_ref().unwrap().force_standby_for_test();
    let app = console_app(state.clone());

    let detail = rest_get(
        &app,
        Some(ALPHA_TOK),
        &format!("/v1/sessions/{SESSION_ID}"),
        &[],
    )
    .await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.body);
    let records = access_records(&state, ALPHA_TENANT);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].method, "SessionService/GetSession");
    assert_eq!(records[0].target, SESSION_ID);

    let extra_reads = MAX_RETAINED_EVENTS + 20;
    for i in 0..extra_reads {
        let uri = if i % 2 == 0 {
            "/v1/users"
        } else {
            "/v1/sessions"
        };
        let listed = rest_get(&app, Some(ALPHA_TOK), uri, &[]).await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    }
    assert_eq!(access_records(&state, ALPHA_TENANT).len(), extra_reads + 1);
    let admin_kinds: Vec<String> = {
        let store = state.inner.read().await;
        state
            .audit_snapshot(&store)
            .unwrap()
            .into_iter()
            .map(|e| e.kind)
            .collect()
    };
    assert!(
        admin_kinds.contains(&"operation.cancelled".to_owned()),
        "REST audit.access records never evict audit.admin entries"
    );

    drop(app);
    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rest_sensitive_read_path_parameters_remain_authoritative_over_query_params() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    seed_user_and_session(&state).await;
    {
        let now = Timestamp::now();
        let attempt = ActionAttempt {
            id: "att-rest-audit-other".into(),
            session_id: OTHER_SESSION_ID.into(),
            device_id: "dev-rest-audit-1".into(),
            device_name: "laptop-rest".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "git diff".into(),
            summary: "Inspect diff".into(),
            timestamp: now,
            user_id: Some(USER_ID.into()),
            user_display: Some("Rest Audit User".into()),
            turn_index: 1,
            ..Default::default()
        };
        let receipt = policy::evaluate(
            &attempt,
            &[policy::essentials_pack()],
            &[],
            &KillSwitchState::Inactive,
            now,
        );
        let mut guard = state.inner.write().await;
        guard
            .respond
            .device_orgs
            .insert("dev-rest-audit-2".into(), ALPHA_TENANT.into());
        guard.devices.push(grdr_model::Device {
            id: "dev-rest-audit-2".into(),
            hostname: "laptop-rest-2".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            install_profile: grdr_model::InstallProfile::Protected,
            daemon_version: "0.1.0".into(),
            online: true,
            hook_effective: true,
            agents: Vec::new(),
            artifacts: Vec::new(),
            mcp_servers: Vec::new(),
            user_id: Some("usr_rest_audit_2".into()),
            user_display: Some("Rest Audit User Two".into()),
            last_seen: now,
            public_key: None,
            last_refusal: None,
        });
        guard.user_directory.push(DirectoryUserRecord {
            id: "usr_rest_audit_2".into(),
            display_name: "Rest Audit User Two".into(),
            email: "rest-audit-2@alpha.example".into(),
            department: "Platform".into(),
            idp_source: "scim".into(),
            pseudonym_id: "prn_rest_audit_2".into(),
        });
        guard.attempts.push(attempt);
        guard.receipts.push(receipt);
    }
    let app = console_app(state.clone());

    let cases = [
        format!("/v1/sessions/{SESSION_ID}?id={OTHER_SESSION_ID}"),
        format!("/v1/sessions/{SESSION_ID}?session_id={OTHER_SESSION_ID}"),
        format!("/v1/sessions/{SESSION_ID}?sessionId={OTHER_SESSION_ID}"),
        format!("/v1/sessions/{SESSION_ID}?id={OTHER_SESSION_ID}&page_size=25"),
        format!("/v1/sessions/{SESSION_ID}?%69%64={OTHER_SESSION_ID}&page_size=25"),
    ];

    for (idx, uri) in cases.iter().enumerate() {
        let req_id = format!("req_path_precedence_{idx}");
        let reply = rest_get(&app, Some(ALPHA_TOK), uri, &[("grdr-request-id", &req_id)]).await;
        assert_eq!(reply.status, StatusCode::OK, "{uri}: {}", reply.body);
        assert_eq!(reply.body["session"]["id"], SESSION_ID);
        let records = access_records(&state, ALPHA_TENANT);
        assert_eq!(records.len(), idx + 1, "{uri}");
        assert_eq!(records[0].method, "SessionService/GetSession");
        assert_eq!(records[0].target, SESSION_ID, "{uri}");
        assert_ne!(records[0].target, OTHER_SESSION_ID, "{uri}");
        assert_eq!(records[0].channel, AccessChannel::Api);
        assert_eq!(records[0].principal, ALPHA_PRINCIPAL);
        assert_eq!(records[0].organisation, ALPHA_TENANT);
        assert_eq!(records[0].request_id.as_deref(), Some(req_id.as_str()));
    }

    let connect_detail = connect_post(
        &app,
        ALPHA_TOK,
        "/grdr.api.activity.v1alpha1.SessionService/GetSession",
        json!({ "id": SESSION_ID }),
    )
    .await;
    assert_eq!(
        connect_detail.status,
        StatusCode::OK,
        "{}",
        connect_detail.body
    );
    let records = access_records(&state, ALPHA_TENANT);
    assert_eq!(records.len(), cases.len() + 1);
    assert_eq!(records[0].method, records[1].method);
    assert_eq!(records[0].target, records[1].target);
    assert_eq!(records[0].rows, records[1].rows);
    assert_eq!(records[0].channel, records[1].channel);

    let absent = rest_get(
        &app,
        Some(ALPHA_TOK),
        &format!("/v1/sessions/sess_absent?id={SESSION_ID}"),
        &[],
    )
    .await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND);
    assert_eq!(access_records(&state, ALPHA_TENANT).len(), cases.len() + 1);

    let endpoint =
        super::endpoints::find_endpoint(&Method::GET, &format!("/v1/sessions/{SESSION_ID}"))
            .unwrap();
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/sessions/{SESSION_ID}?id={OTHER_SESSION_ID}&page_size=25"
        ))
        .body(Body::empty())
        .unwrap();
    let built = super::access_audit::build_audit_request(endpoint, &req);
    assert_eq!(built["id"], SESSION_ID);
    assert_eq!(built["page_size"], "25");

    let users_p1 = rest_get(&app, Some(ALPHA_TOK), "/v1/users?page_size=1", &[]).await;
    assert_eq!(users_p1.status, StatusCode::OK, "{}", users_p1.body);
    let users_p2 = rest_get(&app, Some(ALPHA_TOK), "/v1/users?page_size=2", &[]).await;
    assert_eq!(users_p2.status, StatusCode::OK, "{}", users_p2.body);
    let records = access_records(&state, ALPHA_TENANT);
    assert_eq!(records.len(), cases.len() + 3);
    assert_eq!(records[1].rows, 1);
    assert_eq!(records[0].rows, 2);
    assert!(records[1].target.starts_with("sha256:"));
    assert!(records[0].target.starts_with("sha256:"));
    assert_ne!(records[0].target, records[1].target);
}

#[tokio::test]
async fn connect_and_rest_activity_reads_keep_kv_and_audit_entries_atomic() {
    let dir = scratch_dir("atomic-parity");
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    seed_user_and_session(&state).await;
    let app = console_app(state.clone());

    let alpha_audit_access_count = || async {
        let store = state.inner.read().await;
        state
            .audit_snapshot_for(&store, ALPHA_TENANT)
            .unwrap()
            .into_iter()
            .filter(|e| e.kind == crate::store::AUDIT_ACCESS)
            .count()
    };

    install_access_audit_failure_trigger(&dir);
    for uri in [
        "/v1/sessions".to_owned(),
        format!("/v1/sessions/{SESSION_ID}"),
    ] {
        let reply = rest_get(&app, Some(ALPHA_TOK), &uri, &[]).await;
        assert!(!reply.status.is_success(), "{uri}: {}", reply.body);
    }
    let connect_fail = connect_post(
        &app,
        ALPHA_TOK,
        "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
        json!({}),
    )
    .await;
    assert!(!connect_fail.status.is_success(), "{}", connect_fail.body);
    assert!(access_records(&state, ALPHA_TENANT).is_empty());
    assert_eq!(alpha_audit_access_count().await, 0);
    drop_access_audit_failure_trigger(&dir);

    install_state_audit_failure_trigger(&dir);
    for uri in [
        "/v1/sessions".to_owned(),
        format!("/v1/sessions/{SESSION_ID}"),
    ] {
        let reply = rest_get(&app, Some(ALPHA_TOK), &uri, &[]).await;
        assert!(!reply.status.is_success(), "{uri}: {}", reply.body);
    }
    for (method, body) in [
        (
            "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
            json!({}),
        ),
        (
            "/grdr.api.activity.v1alpha1.ActivityService/SearchEvents",
            json!({}),
        ),
    ] {
        let reply = connect_post(&app, ALPHA_TOK, method, body).await;
        assert!(!reply.status.is_success(), "{method}: {}", reply.body);
    }
    assert!(
        access_records(&state, ALPHA_TENANT).is_empty(),
        "KV AccessRecord must roll back when audit_access fails"
    );
    assert_eq!(alpha_audit_access_count().await, 0);
    drop_state_audit_failure_trigger(&dir);

    let rest_list = rest_get(&app, Some(ALPHA_TOK), "/v1/sessions", &[]).await;
    assert_eq!(rest_list.status, StatusCode::OK, "{}", rest_list.body);
    let rest_get_one = rest_get(
        &app,
        Some(ALPHA_TOK),
        &format!("/v1/sessions/{SESSION_ID}"),
        &[],
    )
    .await;
    assert_eq!(rest_get_one.status, StatusCode::OK, "{}", rest_get_one.body);
    let connect_list = connect_post(
        &app,
        ALPHA_TOK,
        "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
        json!({}),
    )
    .await;
    assert_eq!(connect_list.status, StatusCode::OK, "{}", connect_list.body);
    let connect_search = connect_post(
        &app,
        ALPHA_TOK,
        "/grdr.api.activity.v1alpha1.ActivityService/SearchEvents",
        json!({}),
    )
    .await;
    assert_eq!(
        connect_search.status,
        StatusCode::OK,
        "{}",
        connect_search.body
    );

    assert_eq!(access_records(&state, ALPHA_TENANT).len(), 4);
    assert_eq!(alpha_audit_access_count().await, 4);

    drop(app);
    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

fn rest_inventory_device(
    id: &str,
    tag: &str,
    os: &str,
    user_id: &str,
    user_display: &str,
) -> grdr_model::Device {
    use grdr_model::{
        ArtifactEntry, ArtifactKind, ArtifactScope, AssuranceLevel, AssuranceRecord,
        ControlStrength, Device, DiscoveredAgent, InstallProfile, McpServerEntry, OnFailure,
        TamperGrade, Visibility,
    };
    let now = Timestamp::now();
    let hostname = format!("rest-{tag}-host");
    let agent_id = format!("ag-rest-{tag}");
    let mcp_name = format!("mcp-rest-{tag}");
    let artifact_id = format!("art-rest-{tag}");
    Device {
        id: id.into(),
        hostname: hostname.clone(),
        os: os.into(),
        arch: "x86_64".into(),
        install_profile: InstallProfile::Protected,
        daemon_version: "0.4.0".into(),
        online: true,
        hook_effective: true,
        user_id: Some(user_id.into()),
        user_display: Some(user_display.into()),
        agents: vec![DiscoveredAgent {
            id: agent_id.clone(),
            name: format!("Agent {agent_id}"),
            kind: "claude-code".into(),
            config_path: "~/.claude".into(),
            hook_installed: true,
            mcp_count: 1,
            assurance_level: AssuranceLevel::Al2Guided,
            assurance: AssuranceRecord {
                visibility: Visibility::Observed,
                control: ControlStrength::ScopedBoundary,
                on_failure: OnFailure::Open,
                tamper: TamperGrade::User,
            },
            sponsor: None,
            detected_at: now,
        }],
        mcp_servers: vec![McpServerEntry {
            name: mcp_name,
            transport: "stdio".into(),
            command: "npx server".into(),
            source_agent: format!("Agent {agent_id}"),
            source_agents: vec![format!("Agent {agent_id}")],
            config_path: "~/.mcp.json".into(),
            pinned: true,
        }],
        artifacts: vec![ArtifactEntry {
            id: artifact_id.clone(),
            name: format!("skill-{artifact_id}"),
            kind: ArtifactKind::Skill,
            kind_other: None,
            scope: ArtifactScope::Workspace,
            source_agent: format!("Agent {agent_id}"),
            source_agents: vec![format!("Agent {agent_id}")],
            path: format!("/tmp/{artifact_id}"),
            content_digest: "sha256:4567".into(),
            file_count: 1,
            total_bytes: 128,
            usage_count: 1,
            pinned: false,
            risk_signals: Vec::new(),
            device_id: id.into(),
            device_name: hostname,
            user_id: Some(user_id.into()),
            detected_at: now,
        }],
        last_seen: now,
        public_key: None,
        last_refusal: None,
    }
}

async fn seed_rest_inventory_isolation(state: &AppState) {
    let mut guard = state.inner.write().await;
    guard.user_directory.push(DirectoryUserRecord {
        id: "usr_rest_def".into(),
        display_name: "Rest Default User".into(),
        email: "def@default.example".into(),
        department: "Eng".into(),
        idp_source: "scim".into(),
        pseudonym_id: "prn_rest_def".into(),
    });
    guard.devices.push(rest_inventory_device(
        "dev-rest-default",
        "def",
        "linux",
        "usr_rest_def",
        "Rest Default User",
    ));
    guard.devices.push(rest_inventory_device(
        "dev-rest-second",
        "sec",
        "macos",
        "usr_rest_extra",
        "Rest Extra User",
    ));
    guard.devices.push(rest_inventory_device(
        "dev-rest-foreign",
        "foreign",
        "linux",
        USER_ID,
        "Alpha Foreign User",
    ));
    let org_id = state.org_id().as_str().to_owned();
    guard
        .respond
        .device_orgs
        .insert("dev-rest-default".into(), org_id.clone());
    guard
        .respond
        .device_orgs
        .insert("dev-rest-second".into(), org_id.clone());
    guard
        .respond
        .device_orgs
        .insert("dev-rest-foreign".into(), BETA_TENANT.into());
    drop(guard);
    for (dev_id, device_org) in [
        ("dev-rest-default", org_id.as_str()),
        ("dev-rest-second", org_id.as_str()),
        ("dev-rest-foreign", BETA_TENANT),
    ] {
        let kp = grdr_crypto::SigningKeypair::generate().unwrap();
        state
            .seed_test_admitted_device(
                dev_id,
                device_org,
                grdr_model::TrustedKeyInfo::device_key(kp.key_id().to_owned(), kp.public_key_b64()),
            )
            .unwrap();
    }
}

#[tokio::test]
async fn rest_inventory_endpoints_scope_to_organisation() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    seed_rest_inventory_isolation(&state).await;
    let app = console_app(state);

    for (uri, included, excluded) in [
        (
            "/v1/devices",
            "dev-rest-default",
            &["dev-rest-foreign", USER_ID, "Alpha Foreign User"][..],
        ),
        (
            "/v1/agents",
            "ag-rest-def",
            &["ag-rest-foreign", "dev-rest-foreign"][..],
        ),
        (
            "/v1/mcp-servers",
            "mcp-rest-def",
            &["mcp-rest-foreign", "dev-rest-foreign"][..],
        ),
        (
            "/v1/artifacts",
            "art-rest-def",
            &["art-rest-foreign", "dev-rest-foreign"][..],
        ),
    ] {
        let reply = rest_get(&app, Some("rest-default-console"), uri, &[]).await;
        assert_eq!(reply.status, StatusCode::OK, "{uri}: {}", reply.body);
        let text = reply.body.to_string();
        assert!(text.contains(included), "{uri}: {}", reply.body);
        for foreign in excluded {
            assert!(
                !text.contains(foreign),
                "{uri} leaked {foreign}: {}",
                reply.body
            );
        }

        let denied = rest_get(&app, Some(BETA_TOK), uri, &[]).await;
        assert_eq!(
            denied.status,
            StatusCode::FORBIDDEN,
            "{uri}: {}",
            denied.body
        );
    }
}

#[tokio::test]
async fn rest_list_devices_and_artifacts_enforce_pseudonymous_mode_and_etag() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    seed_rest_inventory_isolation(&state).await;
    let app = console_app(state.clone());

    let named = rest_get(
        &app,
        Some("rest-default-console"),
        "/v1/devices?page_size=1",
        &[],
    )
    .await;
    assert_eq!(named.status, StatusCode::OK, "{}", named.body);
    let named_etag = named.headers[header::ETAG]
        .to_str()
        .expect("ETag header")
        .to_owned();
    let named_tok = named.body["pageInfo"]["nextPageToken"]
        .as_str()
        .expect("nextPageToken")
        .to_owned();

    let not_mod = rest_get(
        &app,
        Some("rest-default-console"),
        "/v1/devices?page_size=1",
        &[("if-none-match", &named_etag)],
    )
    .await;
    assert_eq!(not_mod.status, StatusCode::NOT_MODIFIED);

    let named_filter = rest_get(
        &app,
        Some("rest-default-console"),
        "/v1/devices?filter=user_id%3D%22usr_rest_def%22",
        &[],
    )
    .await;
    assert_eq!(named_filter.status, StatusCode::OK, "{}", named_filter.body);

    let org_id = state.org_id().as_str().to_owned();
    state
        .inner
        .write()
        .await
        .org_privacy_mut(&org_id)
        .identity_mode = grdr_model::IdentityMode::Pseudonymous;

    let invalidated = rest_get(
        &app,
        Some("rest-default-console"),
        "/v1/devices?page_size=1",
        &[("if-none-match", &named_etag)],
    )
    .await;
    assert_eq!(
        invalidated.status,
        StatusCode::OK,
        "privacy transition must invalidate cached If-None-Match 304: {}",
        invalidated.body
    );
    let pseudo_etag = invalidated.headers[header::ETAG].to_str().unwrap();
    assert_ne!(pseudo_etag, named_etag);

    let full_pseudo = rest_get(&app, Some("rest-default-console"), "/v1/devices", &[]).await;
    assert_eq!(full_pseudo.status, StatusCode::OK, "{}", full_pseudo.body);
    let full_text = full_pseudo.body.to_string();
    assert!(
        !full_text.contains("usr_rest_def")
            && !full_text.contains("usr_rest_extra")
            && !full_text.contains("Rest Default User")
            && !full_text.contains("Rest Extra User"),
        "pseudonymous GET /v1/devices exposed raw identity fields: {}",
        full_pseudo.body
    );
    let devs = full_pseudo.body["devices"].as_array().unwrap();
    let def_dev = devs.iter().find(|d| d["id"] == "dev-rest-default").unwrap();
    assert_eq!(def_dev["userDisplay"], "prn_rest_def");
    assert!(
        def_dev.get("userId").is_none_or(Value::is_null),
        "{def_dev}"
    );
    assert!(
        def_dev["artifacts"][0]
            .get("userId")
            .is_none_or(Value::is_null),
        "{def_dev}"
    );
    let sec_dev = devs.iter().find(|d| d["id"] == "dev-rest-second").unwrap();
    assert_eq!(sec_dev["userDisplay"], "prn_masked");
    assert!(
        sec_dev.get("userId").is_none_or(Value::is_null),
        "{sec_dev}"
    );

    let replay = rest_get(
        &app,
        Some("rest-default-console"),
        &format!("/v1/devices?page_size=1&page_token={named_tok}"),
        &[],
    )
    .await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST, "{}", replay.body);

    let has_grdr_code = |body: &Value, expected: &str| {
        body["details"].as_array().is_some_and(|details| {
            details.iter().any(|detail| {
                detail["debug"]["code"] == expected
                    || detail["debug"]["metadata"]["code"] == expected
            })
        })
    };

    for filter_qs in [
        "filter=user_id%3D%22usr_rest_def%22",
        "filter=(os%3D%22linux%22%20AND%20user_id%3D%22usr_rest_def%22)",
    ] {
        let refused = rest_get(
            &app,
            Some("rest-default-console"),
            &format!("/v1/devices?{filter_qs}"),
            &[],
        )
        .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert!(
            has_grdr_code(&refused.body, "GRDR-ACTIVITY-0003"),
            "{}",
            refused.body
        );
    }

    let ok_filter = rest_get(
        &app,
        Some("rest-default-console"),
        "/v1/devices?filter=os%3D%22linux%22",
        &[],
    )
    .await;
    assert_eq!(ok_filter.status, StatusCode::OK, "{}", ok_filter.body);
    assert_eq!(ok_filter.body["devices"].as_array().unwrap().len(), 1);

    let arts_pseudo = rest_get(&app, Some("rest-default-console"), "/v1/artifacts", &[]).await;
    assert_eq!(arts_pseudo.status, StatusCode::OK, "{}", arts_pseudo.body);
    assert!(
        !arts_pseudo.body.to_string().contains("usr_rest_def")
            && !arts_pseudo.body.to_string().contains("usr_rest_extra"),
        "pseudonymous GET /v1/artifacts exposed userId: {}",
        arts_pseudo.body
    );
    let arts_refused = rest_get(
        &app,
        Some("rest-default-console"),
        "/v1/artifacts?filter=user_id%3D%22usr_rest_def%22",
        &[],
    )
    .await;
    assert_eq!(
        arts_refused.status,
        StatusCode::BAD_REQUEST,
        "{}",
        arts_refused.body
    );
    assert!(
        has_grdr_code(&arts_refused.body, "GRDR-ACTIVITY-0003"),
        "{}",
        arts_refused.body
    );
}
