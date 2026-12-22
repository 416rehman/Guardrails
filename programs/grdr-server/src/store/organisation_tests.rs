// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use futures_util::StreamExt as _;
use grdr_model::{
    ActionClass, ApprovalGrade, ApprovalRequest, ApprovalState, AuditEntry, Finding, FindingClass,
    FindingLifecycle, FindingSeverity,
};
use grdr_ports::{OrgId, ProfileKind, SingleCtx, TenantUserRecord, UserRepo as _};
use grdr_proto::api::operator_organisation::{CREATE, DELETE, GET, LIST, SUSPEND};
use grdr_rel_postgres::{PostgresConfig, PostgresRelationalStore};
use jiff::Timestamp;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::organisation::{Organisation, OrganisationDirectory, OwnerOfRecord};
use super::users::DirectoryUserRecord;
use super::{AppState, StorageBackend};
use crate::auth::{
    AuthPlane, ConfirmAssertion, DEVICE_CHECKIN, DEVICE_INGEST, ENROLL_HEADER, PrincipalIdentity,
    ServerSecurityConfig,
};

const PEOPLE: &str = "/grdr.api.tenancy.v1alpha1.UserService/ListUsers";
const PERSON: &str = "/grdr.api.tenancy.v1alpha1.UserService/GetUser";
const EXPORT: &str = "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl";
const ISSUE_TICKET: &str = "/grdr.api.overview.v1alpha1.OverviewService/IssueLiveTicket";
const MUTATION: &str = "/grdr.api.tenancy.v1alpha1.UserService/UpdatePrivacyConfig";
const FINDINGS: &str = "/grdr.api.response.v1alpha1.ResponseService/ListFindings";
const UPDATE_FINDING: &str = "/grdr.api.response.v1alpha1.ResponseService/UpdateFinding";
const DEVICES: &str = "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices";
pub(crate) const FIXTURE_ID: &str = "org-default";

#[cfg(unix)]
#[test]
fn tenant_state_refuses_aliased_key_and_catalogue_directory() {
    let root = std::env::temp_dir().join(format!("grdr-state-alias-{}", uuid::Uuid::now_v7()));
    let state = root.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let backend = StorageBackend::Ha {
        postgres_dsn: String::new().into(),
        operator_postgres_dsn: String::new().into(),
        lake: grdr_server_config::ClusterLake::Dir(root.join("objects")),
        state_dir: state.clone(),
    };
    let org_a = OrgId::new("org_a").unwrap();
    let org_b = OrgId::new("org_b").unwrap();
    backend.for_organisation(&org_a).unwrap();
    let tenants = state.join("organisations");
    std::os::unix::fs::symlink(tenants.join(org_a.as_str()), tenants.join(org_b.as_str())).unwrap();
    assert!(backend.for_organisation(&org_b).is_err());
    std::fs::remove_dir_all(root).unwrap();
}

pub(crate) fn tenant(name: &str, account: &str) -> AppState {
    let record = Organisation::new(name, OwnerOfRecord::Customer, account.into()).unwrap();
    open_tenant(record)
}

pub(crate) fn tenant_with_id(name: &str, account: &str, id: &str) -> AppState {
    let mut record = Organisation::new(name, OwnerOfRecord::Customer, account.into()).unwrap();
    record.id = OrgId::new(id).unwrap();
    open_tenant(record)
}

fn open_tenant(record: Organisation) -> AppState {
    let directory = OrganisationDirectory::open_embedded(None).unwrap();
    directory.insert_initial(&record).unwrap();
    AppState::open_organisation(StorageBackend::Memory, record, Arc::new(directory), false).unwrap()
}

fn principal(app: &AppState, account: &str) -> PrincipalIdentity {
    PrincipalIdentity {
        tenant_id: app.org_id().to_string(),
        principal_id: account.into(),
        plane: AuthPlane::Console,
        kind: crate::auth::PrincipalKind::Person,
        roles: crate::access::builtin_roles_without_response(),
        assurance: ConfirmAssertion::None,
    }
}

fn responder_principal(app: &AppState, account: &str) -> PrincipalIdentity {
    PrincipalIdentity {
        tenant_id: app.org_id().to_string(),
        principal_id: account.into(),
        plane: AuthPlane::Console,
        kind: crate::auth::PrincipalKind::Person,
        roles: vec!["responder".into()],
        assurance: ConfirmAssertion::None,
    }
}

async fn post(router: &Router, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
    post_with_headers(
        router,
        path,
        [("authorization", format!("Bearer {token}"))],
        body,
    )
    .await
}

async fn post_with_headers<const N: usize>(
    router: &Router,
    path: &str,
    headers: [(&str, String); N],
    body: Value,
) -> (StatusCode, Value) {
    let raw_bytes = body.to_string().into_bytes();
    let mut src_pairs: Vec<(&str, &str)> = Vec::with_capacity(N + 1);
    src_pairs.push(("content-type", "application/json"));
    for (name, value) in &headers {
        src_pairs.push((*name, value.as_str()));
    }
    let src = crate::confirm::test_support::pair_headers(&src_pairs);
    let confirm = crate::confirm::test_support::preview_confirm_headers(
        router,
        axum::http::Method::POST,
        path,
        &src,
        &raw_bytes,
    )
    .await;
    let mut request = Request::post(path).header("content-type", "application/json");
    for (name, value) in &headers {
        request = request.header(*name, value.as_str());
    }
    for (name, value) in confirm {
        request = request.header(name, value);
    }
    let response = router
        .clone()
        .oneshot(request.body(Body::from(raw_bytes)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn enrolment_header_requires_explicit_device_scope_and_matching_organisation() {
    use grdr_wire::device_request::ENROL_DEVICE_PATH;

    let app = tenant("A", "acc_a");
    app.register_bootstrap_deployment_key("bootstrap").unwrap();
    let endpoint = crate::device_auth_tests::TestEndpoint::named(&app, "device-a");
    let security = ServerSecurityConfig {
        api_token: Some("admin".into()),
        operator_token: Some("operator".into()),
        enroll_token: Some("bootstrap".into()),
        ..Default::default()
    };
    let router = crate::routes::build_console_router_with_security(app.clone(), None, security);
    let report = endpoint.report("endpoint-a");
    for (token, expected) in [
        ("admin", StatusCode::UNAUTHORIZED),
        ("operator", StatusCode::UNAUTHORIZED),
        ("unknown", StatusCode::FORBIDDEN),
    ] {
        let req = endpoint.request(ENROL_DEVICE_PATH, &report, Some(token));
        let (status, _) = crate::device_auth_tests::post(&router, req).await;
        assert_eq!(status, expected, "{token}");
    }
    let mut mixed = endpoint.request(ENROL_DEVICE_PATH, &report, Some("bootstrap"));
    mixed
        .headers_mut()
        .insert("authorization", "Bearer operator".parse().unwrap());
    let (status, _) = crate::device_auth_tests::post(&router, mixed).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for path in [DEVICE_INGEST, DEVICES] {
        let (status, _) = post_with_headers(
            &router,
            path,
            [(ENROLL_HEADER, "bootstrap".into())],
            json!({"deviceId": endpoint.id}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let ok_req = endpoint.request(ENROL_DEVICE_PATH, &report, Some("bootstrap"));
    let (status, body) = crate::device_auth_tests::post(&router, ok_req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn organisation_credentials_scope_resources_exports_and_live_events() {
    let a = tenant("A", "acc_a");
    let b = tenant("B", "acc_b");
    let mut security = ServerSecurityConfig::default();
    security
        .principal_tokens
        .insert("a".into(), principal(&a, "acc_a"));
    security
        .principal_tokens
        .insert("b".into(), principal(&b, "acc_b"));
    security.principal_tokens.insert(
        "b_responder".into(),
        responder_principal(&b, "acc_b_responder"),
    );
    security
        .principal_tokens
        .insert("agent".into(), principal(&a, "agent:sensor"));
    let app_a =
        crate::routes::build_console_router_with_security(a.clone(), None, security.clone());
    let app_b = crate::routes::build_console_router_with_security(b.clone(), None, security);
    {
        let mut store = a.inner.write().await;
        store.user_directory.push(DirectoryUserRecord {
            id: "usr_a".into(),
            display_name: "Organisation A user".into(),
            email: String::new(),
            department: String::new(),
            idp_source: String::new(),
            pseudonym_id: "p_a".into(),
        });
        store.audit.push(AuditEntry {
            organisation: None,
            policy_change: None,
            id: "audit_a".into(),
            timestamp: Timestamp::now(),
            kind: "organisation.test".into(),
            actor: "acc_a".into(),
            summary: "only organisation A".into(),
            target: "usr_a".into(),
        });
        store.findings.push(Finding {
            organisation: None,
            id: "fnd_a".into(),
            session_id: "ses_a".into(),
            device_id: "dev_a".into(),
            device_name: "Endpoint A".into(),
            agent_name: "Agent A".into(),
            class: FindingClass::PolicyViolation,
            finding_class_other: None,
            severity: FindingSeverity::Medium,
            lifecycle: FindingLifecycle::Open,
            rule_id: None,
            title: "Finding A".into(),
            summary: String::new(),
            target: String::new(),
            detected_at: Timestamp::now(),
        });
        a.persist_store(&mut store).unwrap();
    }

    let (status, people) = post(&app_a, PEOPLE, "a", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(people.to_string().contains("usr_a"));
    let (status, people) = post(&app_b, PEOPLE, "b", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!people.to_string().contains("usr_a"));
    assert_eq!(
        post(&app_a, PEOPLE, "b", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&app_a, EXPORT, "agent", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&app_b, PERSON, "b", json!({"id":"usr_a"})).await.0,
        StatusCode::NOT_FOUND
    );

    let (status, findings) = post(&app_a, FINDINGS, "a", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(findings["findings"][0]["organisation"], a.org_id().as_str());
    let (status, findings) = post(&app_b, FINDINGS, "b", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!findings.to_string().contains("fnd_a"));
    let update = json!({"id":"fnd_a", "lifecycle":"FINDING_LIFECYCLE_ACKNOWLEDGED"});
    assert_eq!(
        post(&app_b, UPDATE_FINDING, "b", update.clone()).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        post(
            &app_b,
            "/grdr.api.response.v1alpha1.ResponseService/SetKillSwitch",
            "b_responder",
            json!({"action": "KILL_ACTION_RELEASE", "scope": "KILL_SCOPE_ORGANISATION", "targetId": a.org_id().as_str()}),
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        post(&app_a, UPDATE_FINDING, "agent", update.clone())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&app_a, UPDATE_FINDING, "a", update).await.0,
        StatusCode::OK
    );

    let (status, audit) = post(&app_a, EXPORT, "a", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(audit.to_string().contains("audit_a"));
    let (status, audit) = post(&app_b, EXPORT, "b", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!audit.to_string().contains("audit_a"));

    let (status, reply) = post(&app_b, ISSUE_TICKET, "b", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let ticket = reply["ticket"].as_str().unwrap();
    let path = format!("{}?ticket={ticket}", crate::auth::LIVE_EVENTS);
    let request = || Request::get(&path).body(Body::empty()).unwrap();
    assert_eq!(
        app_a.oneshot(request()).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let mixed = Request::get(&path)
        .header("authorization", "Bearer a")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app_b.clone().oneshot(mixed).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let stream = app_b.oneshot(request()).await.unwrap();
    assert_eq!(stream.status(), StatusCode::OK);
    a.emit_live(
        a.org_id().as_str(),
        crate::access::perm::OVERVIEW_READ,
        "exclusive-a",
        "only organisation A".into(),
        None,
    );
    b.emit_live(
        b.org_id().as_str(),
        crate::access::perm::OVERVIEW_READ,
        "exclusive-b",
        "only organisation B".into(),
        None,
    );
    let mut stream = stream.into_body().into_data_stream();
    let bytes = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let event = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(event.contains("exclusive-b"));
    assert!(!event.contains("exclusive-a"));
}

#[tokio::test]
async fn operator_lifecycle_is_separate_and_suspension_restricts_work() {
    let app = tenant("A", "acc_a");
    let security = ServerSecurityConfig {
        api_token: Some("console".into()),
        operator_token: Some("operator".into()),
        ..Default::default()
    };
    let console =
        crate::routes::build_console_router_with_security(app.clone(), None, security.clone());
    let endpoint = crate::device_auth_tests::TestEndpoint::named(&app, "dev-a");
    endpoint.enrol(&console, &app, "endpoint-a").await;
    let operator = crate::routes::build_operator_router_with_security(app.clone(), None, security);
    let target = json!({"organisationId": app.org_id().as_str()});
    assert_eq!(
        post(&operator, GET, "console", target.clone()).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(&console, PEOPLE, "operator", json!({})).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(&operator, EXPORT, "operator", json!({})).await.0,
        StatusCode::NOT_FOUND
    );
    let (status, record) = post(&operator, SUSPEND, "operator", target).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        record["organisation"]["state"],
        "ORGANISATION_STATE_SUSPENDED"
    );
    assert_eq!(
        post(&console, PEOPLE, "console", json!({})).await.0,
        StatusCode::OK
    );
    assert_eq!(
        post(&console, MUTATION, "console", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    for (idx, route) in [DEVICE_INGEST, "/v1/ingest"].into_iter().enumerate() {
        let req = endpoint.request(
            route,
            &json!({"deviceId": endpoint.id, "receipts": []}),
            None,
        );
        let (status, body) = crate::device_auth_tests::post(&console, req).await;
        assert_eq!(status, StatusCode::OK, "{route}: {body}");

        let spine = json!({
            "deviceId": endpoint.id,
            "attempts": [{
                "id": format!("att_spine_{idx}"),
                "sessionId": format!("ses_spine_{idx}"),
                "deviceId": endpoint.id,
                "deviceName": "endpoint-a",
                "agentName": "Agent",
                "actionClass": "ACTION_CLASS_EXEC",
                "controlPoint": "CONTROL_POINT_HOOK",
                "target": "agent-start",
                "summary": "spine lifecycle",
                "timestamp": Timestamp::now().to_string(),
                "spanKind": "SPAN_KIND_INVOKE_AGENT"
            }],
            "receipts": []
        });
        let req = endpoint.request(route, &spine, None);
        let (status, body) = crate::device_auth_tests::post(&console, req).await;
        assert_eq!(status, StatusCode::OK, "spine {route}: {body}");

        let evidence = json!({
            "deviceId": endpoint.id,
            "attempts": [{
                "id": format!("att_ev_{idx}"),
                "sessionId": format!("ses_ev_{idx}"),
                "deviceId": endpoint.id,
                "deviceName": "endpoint-a",
                "agentName": "Agent",
                "actionClass": "ACTION_CLASS_EXEC",
                "controlPoint": "CONTROL_POINT_HOOK",
                "target": "cat /etc/passwd",
                "summary": "tool evidence",
                "timestamp": Timestamp::now().to_string(),
                "spanKind": "SPAN_KIND_EXECUTE_TOOL"
            }],
            "receipts": []
        });
        let req = endpoint.request(route, &evidence, None);
        let resp = console.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let retry_after = resp.headers().get(axum::http::header::RETRY_AFTER).cloned();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "bulk/evidence {route} must be deferred while suspended: {body}"
        );
        assert!(
            retry_after.is_some(),
            "deferred ingest must set Retry-After"
        );
        assert_eq!(body["code"], "unavailable");
    }
    assert_eq!(
        post(
            &console,
            "/v1/ingest",
            "console",
            json!({"deviceId": endpoint.id})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    let next_endpoint = crate::device_auth_tests::TestEndpoint::named(&app, "dev-a-next");
    let next_key = grdr_model::SigningKeypairExt::public_info_for(
        &next_endpoint.key,
        &grdr_model::KeyPurpose::DEVICE_REPORTED,
    );
    let rotate_payload = grdr_wire::device_request::next_device_key_payload(
        app.fleet_replies.deployment_id(),
        &endpoint.id,
        endpoint.key.key_id(),
        &next_key,
    )
    .unwrap();
    let old_sig = endpoint.key.sign_bytes(
        grdr_wire::device_request::NEXT_DEVICE_KEY_DOMAIN,
        &rotate_payload,
    );
    let new_sig = next_endpoint.key.sign_bytes(
        grdr_wire::device_request::NEXT_DEVICE_KEY_DOMAIN,
        &rotate_payload,
    );
    let rotate_req = endpoint.request(
        grdr_wire::device_request::ROTATE_DEVICE_KEY_PATH,
        &json!({
            "deviceId": endpoint.id,
            "newKey": next_key,
            "oldKeySignatureB64": old_sig,
            "newKeySignatureB64": new_sig,
        }),
        None,
    );
    let (status, body) = crate::device_auth_tests::post(&console, rotate_req).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "key rotation is admitted as Maintain while suspended: {body}"
    );
    let record = app
        .organisation_directory
        .get(app.org_id())
        .unwrap()
        .unwrap();
    assert_eq!(record.lifecycle_audit.len(), 1);
    assert_eq!(record.lifecycle_audit[0].actor, "operator-admin");
}

#[tokio::test]
#[ignore = "requires PostgreSQL with migrations and separate tenant and directory roles"]
async fn postgres_listener_routes_authenticated_principals_to_distinct_organisations() {
    let postgres_dsn = std::env::var("GRDR_TEST_TENANT_POSTGRES_DSN").unwrap();
    let directory_dsn = std::env::var("GRDR_TEST_DIRECTORY_POSTGRES_DSN").unwrap();
    let dir = std::env::temp_dir().join(format!("grdr-tenancy-{}", uuid::Uuid::now_v7()));
    let backend = StorageBackend::Ha {
        postgres_dsn: postgres_dsn.clone().into(),
        operator_postgres_dsn: directory_dsn.clone().into(),
        lake: grdr_server_config::ClusterLake::Dir(dir.join("blobs")),
        state_dir: dir.join("state"),
    };
    let state = AppState::init_with_profile(
        ProfileKind::Ha,
        backend,
        false,
        Some("Organisation A".into()),
        Some(&directory_dsn),
    )
    .unwrap();
    let mut security =
        super::organisation_delete_tests::with_second_operator(ServerSecurityConfig {
            api_token: Some("a".into()),
            operator_token: Some("operator".into()),
            ..Default::default()
        });
    let operator =
        crate::routes::build_operator_router_with_security(state.clone(), None, security.clone());
    let (status, created) = post(&operator, CREATE, "operator", json!({"name":"B"})).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let b = OrgId::new(created["organisation"]["organisationId"].as_str().unwrap()).unwrap();
    assert_ne!(&b, state.org_id());
    let (status, listed) = post(&operator, LIST, "operator", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(listed.to_string().contains(b.as_str()));

    let tenant_db =
        PostgresRelationalStore::connect(PostgresConfig::parse_dsn(&postgres_dsn).unwrap())
            .unwrap();
    tenant_db
        .upsert_user(
            &SingleCtx::new(b.clone()),
            &TenantUserRecord {
                id: "usr_b".into(),
                display_name: "Organisation B user".into(),
                email: String::new(),
                department: String::new(),
                idp_source: String::new(),
                pseudonym_id: "p_b".into(),
            },
        )
        .unwrap();
    security.principal_tokens.insert(
        "b".into(),
        PrincipalIdentity {
            tenant_id: b.to_string(),
            principal_id: "acc_b".into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::Person,
            roles: crate::access::all_builtin_roles(grdr_schema::access::Realm::Console),
            assurance: ConfirmAssertion::None,
        },
    );
    security.principal_token_hashes.insert(
        grdr_crypto::sha256_hex(b"enrolment-b"),
        PrincipalIdentity {
            tenant_id: b.to_string(),
            principal_id: "device-enroller-b".into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["owner".into()],
            assurance: ConfirmAssertion::None,
        },
    );
    let federation = crate::federation::FederationState::from_app(state.clone());
    let console = crate::routes::build_tenant_listener(state.clone(), None, security, federation);
    let (status, _) = post_with_headers(
        &console,
        DEVICE_CHECKIN,
        [
            (ENROLL_HEADER, "enrolment-b".into()),
            ("authorization", "Bearer a".into()),
        ],
        json!({"deviceId": "dev_b", "hostname": "endpoint-b"}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = post_with_headers(
        &console,
        DEVICE_CHECKIN,
        [(ENROLL_HEADER, "enrolment-b".into())],
        json!({"deviceId": "dev_b", "hostname": "endpoint-b"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for (token, visible) in [("a", false), ("b", true)] {
        let (status, devices) = post(&console, DEVICES, token, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{devices}");
        assert_eq!(devices.to_string().contains("dev_b"), visible);
    }
    let (status, people) = post(&console, PEOPLE, "b", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{people}");
    assert!(people.to_string().contains("usr_b"));
    let (status, people) = post(&console, PEOPLE, "a", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!people.to_string().contains("usr_b"));
    assert_eq!(
        post(&console, PERSON, "a", json!({"id":"usr_b"})).await.0,
        StatusCode::FORBIDDEN
    );
    let target = json!({"organisationId": b.as_str()});
    assert_eq!(
        post(&operator, SUSPEND, "operator", target.clone()).await.0,
        StatusCode::OK
    );
    assert_eq!(
        post(&console, MUTATION, "b", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    let delete = json!({"organisationId": b.as_str(), "confirmation": b.as_str()});
    for approver in ["operator", "operator-2"] {
        let (status, deleted) = post(&operator, DELETE, approver, delete.clone()).await;
        assert_eq!(status, StatusCode::OK, "{deleted}");
    }
    let window = i64::from(state.limits.server.tenancy.deletion_cancel_window_days);
    let past_window = Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs((window + 1) * 86_400))
        .unwrap();
    assert_eq!(
        state
            .operator_plane
            .sweep_deletions(past_window)
            .await
            .unwrap(),
        vec![b.clone()]
    );
    assert_eq!(
        post(&console, PEOPLE, "b", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    assert!(
        !dir.join("blobs")
            .join(format!("org={}", b.as_str()))
            .exists(),
        "deleted org blobs must be purged"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cross_organisation_isolation_across_approvals_incidents_rest_and_mcp() {
    let a = tenant("Alpha", "acc_a");
    let b = tenant("Beta", "acc_b");
    let now = Timestamp::now();
    {
        let mut store = a.inner.write().await;
        store.approvals.push(ApprovalRequest {
            organisation: None,
            requested_by: Some("acc_a_req".into()),
            id: "apr_a".into(),
            receipt_id: "rcp_a".into(),
            session_id: "ses_a".into(),
            device_id: "dev_a".into(),
            device_name: "Device A".into(),
            agent_name: "Agent A".into(),
            action_class: ActionClass::Exec,
            target: "curl secret.internal".into(),
            rule_id: "essentials.exec".into(),
            rule_title: "Exec rule".into(),
            required_grade: ApprovalGrade::G1,
            reason: "Check".into(),
            requested_at: now,
            state: ApprovalState::Pending {
                expires_at: Timestamp::from_second(now.as_second() + 600).unwrap(),
            },
        });
        store.findings.push(Finding {
            organisation: Some(a.org_id().to_string()),
            id: "fnd_alpha".into(),
            session_id: "ses_a".into(),
            device_id: "dev_a".into(),
            device_name: "Device A".into(),
            agent_name: "Agent A".into(),
            class: FindingClass::Threat,
            finding_class_other: None,
            severity: FindingSeverity::High,
            lifecycle: FindingLifecycle::Open,
            rule_id: None,
            title: "Incident A".into(),
            summary: "Alpha only".into(),
            target: "curl secret.internal".into(),
            detected_at: now,
        });
        store.audit.push(AuditEntry {
            organisation: Some(a.org_id().to_string()),
            policy_change: None,
            id: "aud_alpha".into(),
            timestamp: now,
            kind: "response.test".into(),
            actor: "acc_a".into(),
            summary: "Alpha only audit".into(),
            target: "apr_a".into(),
        });
        a.persist_store(&mut store).unwrap();
    }

    let mut security = ServerSecurityConfig::default();
    security
        .principal_tokens
        .insert("a".into(), principal(&a, "acc_a"));
    security
        .principal_tokens
        .insert("b".into(), principal(&b, "acc_b"));
    security.principal_tokens.insert(
        "b_responder".into(),
        responder_principal(&b, "acc_b_responder"),
    );
    let app_a =
        crate::routes::build_console_router_with_security(a.clone(), None, security.clone());
    let app_b = crate::routes::build_console_router_with_security(b.clone(), None, security);

    let (status, b_approvals) = post(
        &app_b,
        "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
        "b",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!b_approvals.to_string().contains("apr_a"));

    let (status, a_incidents) = post(
        &app_a,
        "/grdr.api.response.v1alpha1.ResponseService/ListIncidents",
        "a",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(a_incidents.to_string().contains("ses_a"));

    let (status, b_incidents) = post(
        &app_b,
        "/grdr.api.response.v1alpha1.ResponseService/ListIncidents",
        "b",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!b_incidents.to_string().contains("ses_a"));

    let (status, b_audit) = post(
        &app_b,
        "/grdr.api.response.v1alpha1.ResponseService/ListAuditEvents",
        "b",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!b_audit.to_string().contains("aud_alpha"));

    assert_eq!(
        post(
            &app_a,
            "/grdr.api.response.v1alpha1.ResponseService/DecideApproval",
            "b",
            json!({"id": "apr_a", "approve": true}),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(
            &app_b,
            "/grdr.api.response.v1alpha1.ResponseService/DecideApproval",
            "b",
            json!({"id": "apr_a", "approve": true}),
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );

    let rest_get_b = app_b
        .clone()
        .oneshot(
            Request::get("/v1/findings")
                .header("authorization", "Bearer b")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rest_get_b.status(), StatusCode::OK);
    let rest_cross = app_a
        .clone()
        .oneshot(
            Request::get("/v1/findings")
                .header("authorization", "Bearer b")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rest_cross.status(), StatusCode::FORBIDDEN);

    let (mcp_status, _) = post(
        &app_a,
        "/mcp",
        "b",
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    )
    .await;
    assert!(
        matches!(mcp_status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
        "cross-org MCP token must be rejected, got {mcp_status}"
    );
}

#[test]
fn respond_state_is_isolated_per_organisation_in_shared_object_store() {
    let shared_dir =
        std::env::temp_dir().join(format!("grdr-respond-iso-{}", uuid::Uuid::now_v7()));
    let ha_a = StorageBackend::Ha {
        postgres_dsn: "postgres://grdr:pw@127.0.0.1:5432/grdr".to_owned().into(),
        operator_postgres_dsn: "postgres://grdr_operator:pw@127.0.0.1:5432/grdr"
            .to_owned()
            .into(),
        lake: grdr_server_config::ClusterLake::Dir(shared_dir.clone()),
        state_dir: shared_dir.join("node-a"),
    };
    let ha_b = StorageBackend::Ha {
        postgres_dsn: "postgres://grdr:pw@127.0.0.1:5432/grdr".to_owned().into(),
        operator_postgres_dsn: "postgres://grdr_operator:pw@127.0.0.1:5432/grdr"
            .to_owned()
            .into(),
        lake: grdr_server_config::ClusterLake::Dir(shared_dir.clone()),
        state_dir: shared_dir.join("node-b"),
    };
    let org_a = OrgId::new("org_alpha_resp").unwrap();
    let org_b = OrgId::new("org_beta_resp").unwrap();
    let kp_a = grdr_crypto::SigningKeypair::generate().unwrap();
    let kp_b = grdr_crypto::SigningKeypair::generate().unwrap();
    let mut state_a = crate::store::surfaces_respond::RespondOperationsState::default();
    state_a
        .session_orgs
        .insert("ses_a".into(), org_a.to_string());
    let mut state_b = crate::store::surfaces_respond::RespondOperationsState::default();
    state_b
        .session_orgs
        .insert("ses_b".into(), org_b.to_string());

    super::surfaces_respond_store::save_persisted_respond_for_org(&ha_a, &org_a, &kp_a, &state_a)
        .unwrap();
    super::surfaces_respond_store::save_persisted_respond_for_org(&ha_b, &org_b, &kp_b, &state_b)
        .unwrap();

    let loaded_a =
        super::surfaces_respond_store::load_persisted_respond_for_org(&ha_a, &org_a, &kp_a)
            .unwrap()
            .unwrap();
    let loaded_b =
        super::surfaces_respond_store::load_persisted_respond_for_org(&ha_b, &org_b, &kp_b)
            .unwrap()
            .unwrap();
    assert!(loaded_a.session_orgs.contains_key("ses_a"));
    assert!(!loaded_a.session_orgs.contains_key("ses_b"));
    assert!(loaded_b.session_orgs.contains_key("ses_b"));

    super::surfaces_respond_store::purge_persisted_respond_for_org(&ha_a, &org_a).unwrap();
    assert!(
        super::surfaces_respond_store::load_persisted_respond_for_org(&ha_a, &org_a, &kp_a)
            .unwrap()
            .is_none()
    );
    assert!(
        super::surfaces_respond_store::load_persisted_respond_for_org(&ha_b, &org_b, &kp_b)
            .unwrap()
            .is_some()
    );
    let _ = std::fs::remove_dir_all(&shared_dir);
}

#[tokio::test]
async fn operator_plane_isolates_tenant_store_audits_chain_and_lists_all_org_keys() {
    use grdr_core::policy;
    use grdr_model::{
        ActionAttempt, ActionClass, AuditEntry, ControlPoint, KillSwitchState, ProvenanceSource,
        SpanKind,
    };
    use grdr_proto::api::operator::{
        ListDeploymentKeysResponse, RunBackupDrillResponse, StageConfigRevisionResponse,
    };
    use grdr_proto::api::operator_organisation::{CREATE, DELETE, SUSPEND};

    let dir = std::env::temp_dir().join(format!("grdr-op-iso-{}", uuid::Uuid::now_v7().simple()));
    let app = AppState::init_with_profile(
        ProfileKind::Embedded,
        StorageBackend::Disk(dir.clone()),
        false,
        Some("Primary Co".into()),
        None,
    )
    .unwrap();

    // Seed tenant secret marker that must NEVER leak into OperatorPlaneData or backup drills.
    let now = Timestamp::now();
    {
        let mut store = app.inner.write().await;
        let attempt = ActionAttempt {
            id: "att_secret_iso".into(),
            session_id: "ses_secret_iso".into(),
            device_id: "dev_secret_iso".into(),
            device_name: "secret-workstation".into(),
            agent_name: "secret-agent".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "/var/secret-tenant-payload".into(),
            summary: "SECRET_TENANT_CANARY".into(),
            timestamp: now,
            user_id: None,
            user_display: None,
            turn_index: 1,
            span_id: None,
            parent_span_id: None,
            span_kind: SpanKind::ExecuteTool,
            duration_ms: 1,
            provenance: ProvenanceSource::Observed,
            secondary_actions: Vec::new(),
            skill_used: None,
            compaction: false,
            workload: None,
            attributes: std::collections::BTreeMap::new(),
        };
        let receipt =
            policy::evaluate(&attempt, &store.packs, &[], &KillSwitchState::Inactive, now);
        store.attempts.push(attempt);
        store.receipts.push(receipt);
        store.audit.push(AuditEntry {
            organisation: Some(app.org_id().to_string()),
            policy_change: None,
            id: "aud_tenant_only".into(),
            timestamp: now,
            kind: "tenant.baseline".into(),
            actor: "console-admin".into(),
            summary: "Tenant baseline".into(),
            target: "baseline".into(),
        });
        app.persist_store(&mut store).unwrap();
    }
    let tenant_audit_before = app.inner.read().await.audit.clone();

    let security = super::organisation_delete_tests::with_second_operator(ServerSecurityConfig {
        api_token: Some("console".into()),
        operator_token: Some("operator".into()),
        ..Default::default()
    });
    let operator = crate::routes::build_operator_router_with_security(app.clone(), None, security);

    // 1. Primary org key is listed in ListDeploymentKeys; embedded storage rejects extra Create.
    let (st_dup, _) = post(&operator, CREATE, "operator", json!({"name": "Second Co"})).await;
    assert_eq!(st_dup, StatusCode::PRECONDITION_FAILED);

    let (st, listed_raw) = post(
        &operator,
        "/grdr.operator.v1alpha1.OperatorService/ListDeploymentKeys",
        "operator",
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{listed_raw}");
    let listed: ListDeploymentKeysResponse = serde_json::from_value(listed_raw).unwrap();
    assert_eq!(listed.keys.len(), 1, "must include primary active org key");

    // Multi-org ListDeploymentKeys enumerates all active org keys and evicts deleted org keys.
    {
        let multi = AppState::init(StorageBackend::Memory, false).unwrap();
        let multi_op = crate::routes::build_operator_router_with_security(
            multi.clone(),
            None,
            super::organisation_delete_tests::with_second_operator(ServerSecurityConfig {
                api_token: Some("console".into()),
                operator_token: Some("operator".into()),
                ..Default::default()
            }),
        );
        let second = super::organisation::Organisation::new(
            "Second Multi Co",
            super::organisation::OwnerOfRecord::Customer,
            "operator-admin".to_owned(),
        )
        .unwrap();
        multi
            .organisation_directory
            .insert_test_organisation(&second)
            .unwrap();
        let kp2 = grdr_crypto::SigningKeypair::generate().unwrap();
        let kp2_info = grdr_model::SigningKeypairExt::public_info_for(
            &kp2,
            &grdr_model::KeyPurpose::fleet_delegable(),
        );
        multi
            .operator_plane
            .register_deployment_keys(&second.id, std::slice::from_ref(&kp2_info))
            .unwrap();
        let (st, multi_list_raw) = post(
            &multi_op,
            "/grdr.operator.v1alpha1.OperatorService/ListDeploymentKeys",
            "operator",
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{multi_list_raw}");
        let multi_list: ListDeploymentKeysResponse =
            serde_json::from_value(multi_list_raw).unwrap();
        assert_eq!(multi_list.keys.len(), 2);
        assert!(multi_list.keys.iter().any(|k| k.key_id == kp2_info.key_id));

        assert_eq!(
            post(
                &multi_op,
                SUSPEND,
                "operator",
                json!({"organisationId": second.id.as_str()})
            )
            .await
            .0,
            StatusCode::OK
        );
        for approver in ["operator", "operator-2"] {
            assert_eq!(
                post(
                    &multi_op,
                    DELETE,
                    approver,
                    json!({"organisationId": second.id.as_str(), "confirmation": second.id.as_str()})
                )
                .await
                .0,
                StatusCode::OK
            );
        }
        let window = i64::from(multi.limits.server.tenancy.deletion_cancel_window_days);
        let past_window = jiff::Timestamp::now()
            .checked_add(jiff::SignedDuration::from_secs((window + 1) * 86_400))
            .unwrap();
        assert_eq!(
            multi
                .operator_plane
                .sweep_deletions(past_window)
                .await
                .unwrap(),
            vec![second.id.clone()]
        );
        let (st, after_del_raw) = post(
            &multi_op,
            "/grdr.operator.v1alpha1.OperatorService/ListDeploymentKeys",
            "operator",
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let after_del: ListDeploymentKeysResponse = serde_json::from_value(after_del_raw).unwrap();
        assert_eq!(after_del.keys.len(), 1);
        assert!(!after_del.keys.iter().any(|k| k.key_id == kp2_info.key_id));
    }

    // 2. Operator BIOS config + drill leave tenant audit/store untouched and isolate drill payload.
    let (st, staged_raw) = post(
        &operator,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        "operator",
        json!({
            "captureLevel": "metadata-only",
            "privacyProfile": "standard",
            "retentionPreset": "default",
            "otlpEnabled": false,
            "releaseChannel": "stable",
            "summary": "BIOS test"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{staged_raw}");
    let _: StageConfigRevisionResponse = serde_json::from_value(staged_raw).unwrap();

    let (st, drill_raw) = post(
        &operator,
        "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
        "operator",
        json!({"kind": "backup", "note": "BIOS drill"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{drill_raw}");
    let drill: RunBackupDrillResponse = serde_json::from_value(drill_raw).unwrap();
    assert!(drill.drill.is_some());

    // The operator store beside the directory must never hold tenant canary content.
    let op_bytes = std::fs::read(dir.join("organisation.sqlite3")).unwrap();
    let op_text = String::from_utf8_lossy(&op_bytes);
    assert!(
        !op_text.contains("SECRET_TENANT_CANARY"),
        "operator_kv must never serialize tenant StoreData"
    );

    // Tenant audit log must have ZERO operator.* entries.
    let tenant_audit_after = app.inner.read().await.audit.clone();
    assert_eq!(tenant_audit_before, tenant_audit_after);
    assert!(
        !tenant_audit_after
            .iter()
            .any(|a| a.kind.starts_with("operator.")),
        "operator events must never enter tenant guard.audit"
    );

    // 3. Suspend + request deletion of the primary org appends verifiable hash-chained operator audit.
    assert_eq!(
        post(
            &operator,
            SUSPEND,
            "operator",
            json!({"organisationId": app.org_id().as_str()})
        )
        .await
        .0,
        StatusCode::OK
    );
    for approver in ["operator", "operator-2"] {
        assert_eq!(
            post(
                &operator,
                DELETE,
                approver,
                json!({"organisationId": app.org_id().as_str(), "confirmation": app.org_id().as_str()})
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    let (st, listed_after) = post(
        &operator,
        "/grdr.operator.v1alpha1.OperatorService/ListDeploymentKeys",
        "operator",
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let listed_after: ListDeploymentKeysResponse = serde_json::from_value(listed_after).unwrap();
    assert_eq!(
        listed_after.keys.len(),
        1,
        "a deletion inside its cancel window keeps the organisation's deployment key"
    );

    let op_audit = app.operator_plane.operator_audit_entries().unwrap();
    for kind in [
        "operator.config.staged",
        "operator.drill.backup",
        "operator.organisation.suspended",
        "operator.organisation.deletion_requested",
    ] {
        assert!(
            op_audit.iter().any(|e| e.kind == kind),
            "missing signed operator audit entry `{kind}`"
        );
    }

    drop(operator);
    drop(app);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn an_organisation_hint_without_a_credential_is_answered_like_no_hint() {
    let app = tenant("A", "acc_a");
    let security = ServerSecurityConfig {
        api_token: Some("console".into()),
        ..Default::default()
    };
    let federation = crate::federation::FederationState::from_app(app.clone());
    let console = crate::routes::build_tenant_listener(app.clone(), None, security, federation);
    let answer = |(status, body): (StatusCode, Value)| (status, body["message"].clone());
    let baseline = answer(post_with_headers(&console, PEOPLE, [], json!({})).await);
    assert_eq!(baseline.0, StatusCode::UNAUTHORIZED);
    let missing = "org_01jzzzzzzzzzzzzzzzzzzzzzzz";
    let hinted = post_with_headers(
        &console,
        PEOPLE,
        [("x-grdr-org", missing.into())],
        json!({}),
    )
    .await;
    assert_eq!(answer(hinted), baseline);
    let queried = post_with_headers(
        &console,
        &format!("{PEOPLE}?org_id={missing}"),
        [],
        json!({}),
    )
    .await;
    assert_eq!(answer(queried), baseline);

    // An existing secondary organisation in the directory is never opened or leaked on an
    // unauthenticated hint: both response and timing match an unknown identifier.
    let mut existing =
        Organisation::new("Existing Co", OwnerOfRecord::Customer, "opr".into()).unwrap();
    existing.id = OrgId::new("org_existing_unopened").unwrap();
    app.organisation_directory
        .insert_test_organisation(&existing)
        .unwrap();
    let hinted_existing = post_with_headers(
        &console,
        PEOPLE,
        [("x-grdr-org", existing.id.as_str().to_owned())],
        json!({}),
    )
    .await;
    assert_eq!(answer(hinted_existing), baseline);
    let queried_existing = post_with_headers(
        &console,
        &format!("{PEOPLE}?org_id={}", existing.id),
        [],
        json!({}),
    )
    .await;
    assert_eq!(answer(queried_existing), baseline);
    assert!(
        app.tenant_routers.lock().await.is_empty(),
        "unauthenticated hint must never open secondary storage"
    );
}

#[test]
fn the_directory_copy_follows_changes_made_on_this_replica() {
    let app = tenant("A", "acc_a");
    let directory = &app.organisation_directory;
    let before = directory.current(app.org_id()).unwrap().unwrap();
    assert_eq!(before.state, super::organisation::OrganisationState::Active);
    directory
        .change(
            app.org_id(),
            super::organisation::LifecycleChange::Suspend,
            "operator-admin",
        )
        .unwrap();
    let after = directory.current(app.org_id()).unwrap().unwrap();
    assert_eq!(
        after.state,
        super::organisation::OrganisationState::Suspended
    );
    let missing = OrgId::new("org_01jzzzzzzzzzzzzzzzzzzzzzzz").unwrap();
    assert!(directory.current(&missing).unwrap().is_none());
    assert_eq!(directory.confirm().unwrap().len(), 1);
}

#[tokio::test]
async fn lifecycle_services_follow_the_replicas_directory_copy() {
    let app = tenant("Copy Co", "acc_copy");
    let org = app.org_id().clone();
    let federation = crate::federation::FederationState::from_app(app.clone());
    let security = ServerSecurityConfig {
        api_token: Some("console".into()),
        ..Default::default()
    };
    let console = crate::routes::build_console_router_with_security(app.clone(), None, security);

    // Warm the replica's TenancyTable copy as Active.
    assert!(app.organisation_directory.current(&org).unwrap().is_some());

    // Mutate the directory's backing storage directly without invalidating the replica copy:
    // admission and service checks must keep reading the copy via current() without DB round-trips.
    if let super::organisation::DirectoryBackend::Embedded(conn) =
        &app.organisation_directory.backend
    {
        let suspended = app
            .organisation_directory
            .get(&org)
            .unwrap()
            .unwrap()
            .apply(super::organisation::LifecycleChange::Suspend, "opr-other")
            .unwrap()
            .unwrap();
        let json = serde_json::to_string(&suspended).unwrap();
        super::organisation::lock(conn)
            .unwrap()
            .execute(
                "UPDATE organisation SET record = ?2 WHERE organisation_id = ?1",
                rusqlite::params![org.as_str(), json],
            )
            .unwrap();
    }

    assert!(
        federation.ensure_org_active().is_ok(),
        "federation active check must read replica TenancyTable copy"
    );
    assert!(federation.ensure_org_non_deleted().is_ok());
    let (status, _) = post(
        &console,
        "/grdr.api.overview.v1alpha1.OverviewService/GetHealth",
        "console",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Once the replica refreshes its copy, the updated state applies immediately everywhere.
    app.organisation_directory.confirm().unwrap();
    assert!(
        federation.ensure_org_active().is_err(),
        "refreshed TenancyTable Suspended state blocks federation token issuance"
    );
    assert!(federation.ensure_org_non_deleted().is_ok());

    // Simulate Deleted behind the copy, verify GetHealth rejects after confirm.
    if let super::organisation::DirectoryBackend::Embedded(conn) =
        &app.organisation_directory.backend
    {
        let mut deleted = app.organisation_directory.get(&org).unwrap().unwrap();
        deleted.state = super::organisation::OrganisationState::Deleted;
        let json = serde_json::to_string(&deleted).unwrap();
        super::organisation::lock(conn)
            .unwrap()
            .execute(
                "UPDATE organisation SET record = ?2 WHERE organisation_id = ?1",
                rusqlite::params![org.as_str(), json],
            )
            .unwrap();
    }
    app.organisation_directory.confirm().unwrap();
    assert!(federation.ensure_org_non_deleted().is_err());
    let (status, _) = post(
        &console,
        "/grdr.api.overview.v1alpha1.OverviewService/GetHealth",
        "console",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn create_organisation_enforces_db_idempotency_and_list_uses_keyset_pages() {
    let dir = std::env::temp_dir().join(format!("grdr-dir-page-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let directory = OrganisationDirectory::open_embedded(Some(&dir)).unwrap();
    let org_a = Organisation::new("Alpha", OwnerOfRecord::Customer, "opr-1".into()).unwrap();
    directory.insert_initial(&org_a).unwrap();

    // Idempotent insert by (created_by, request_id) prevents duplicate concurrent rows.
    let mut org_b = Organisation::new("Beta", OwnerOfRecord::Customer, "opr-1".into()).unwrap();
    org_b.id = OrgId::new("org_page_b").unwrap();
    org_b.request_id = Some("req-shared".into());
    // Replace sole org scenario by seeding test records directly, then testing idempotency index.
    let mut org_deleted = org_a.clone();
    org_deleted.state = super::organisation::OrganisationState::Deleted;
    if let super::organisation::DirectoryBackend::Embedded(conn) = &directory.backend {
        let json = serde_json::to_string(&org_deleted).unwrap();
        super::organisation::lock(conn)
            .unwrap()
            .execute(
                "UPDATE organisation SET record = ?2 WHERE organisation_id = ?1",
                rusqlite::params![org_a.id.as_str(), json],
            )
            .unwrap();
    }

    let first = directory.create_idempotent(&org_b).unwrap();
    assert!(matches!(
        first,
        super::organisation_copy::CreateOutcome::Created(_)
    ));

    let mut concurrent_retry =
        Organisation::new("Beta Retry", OwnerOfRecord::Customer, "opr-1".into()).unwrap();
    concurrent_retry.id = OrgId::new("org_page_b_dup").unwrap();
    concurrent_retry.request_id = Some("req-shared".into());
    let second = directory.create_idempotent(&concurrent_retry).unwrap();
    let super::organisation_copy::CreateOutcome::Existing(replayed) = second else {
        panic!("expected idempotent replay");
    };
    assert_eq!(replayed.id, org_b.id);

    // Keyset pagination scans in ID order with page limit+1 without reading whole table into RPC.
    let mut org_c = Organisation::new("Gamma", OwnerOfRecord::Customer, "opr-2".into()).unwrap();
    org_c.id = OrgId::new("org_page_c").unwrap();
    directory.insert_test_organisation(&org_c).unwrap();
    let page1 = directory.list_page(None, 1).unwrap();
    assert_eq!(page1.len(), 2, "asks for limit+1 rows to detect next page");
    let page2 = directory.list_page(Some(&page1[0].id), 1).unwrap();
    assert!(page2.iter().all(|rec| rec.id > page1[0].id));
    assert_eq!(page2[0].id, page1[1].id);

    // Verify ListOrganisations Connect RPC pages cleanly via keyset nextPageToken.
    let app = tenant("List RPC", "acc_list_rpc");
    let app_dir = &app.organisation_directory;
    let mut extra = Organisation::new("Extra", OwnerOfRecord::Customer, "opr".into()).unwrap();
    extra.id = OrgId::new("org_zzz_extra").unwrap();
    app_dir.insert_test_organisation(&extra).unwrap();
    let operator = crate::routes::build_operator_router_with_security(
        app,
        None,
        ServerSecurityConfig {
            operator_token: Some("operator".into()),
            ..Default::default()
        },
    );
    let (st1, res1) = post(&operator, LIST, "operator", json!({"pageSize": 1})).await;
    assert_eq!(st1, StatusCode::OK, "{res1}");
    assert_eq!(res1["organisations"].as_array().unwrap().len(), 1);
    let token = res1["nextPageToken"].as_str().unwrap();
    assert!(!token.is_empty());
    let (st2, res2) = post(
        &operator,
        LIST,
        "operator",
        json!({"pageSize": 10, "pageToken": token}),
    )
    .await;
    assert_eq!(st2, StatusCode::OK, "{res2}");
    assert_eq!(
        res2["organisations"][0]["organisationId"],
        extra.id.as_str()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn concurrent_create_idempotent_aborts_unused_candidate_audit_entry() {
    let app = tenant("Create Audit", "acc_create_audit");
    let first_org = Organisation::new("Alpha", OwnerOfRecord::Customer, "opr-1".into()).unwrap();
    if let super::organisation::DirectoryBackend::Embedded(conn) =
        &app.organisation_directory.backend
    {
        let initial = app.org_id().clone();
        let json = serde_json::to_string(&Organisation {
            state: super::organisation::OrganisationState::Deleted,
            ..app.organisation_directory.get(&initial).unwrap().unwrap()
        })
        .unwrap();
        super::organisation::lock(conn)
            .unwrap()
            .execute(
                "UPDATE organisation SET record = ?2 WHERE organisation_id = ?1",
                rusqlite::params![initial.as_str(), json],
            )
            .unwrap();
    }
    let mut primary = first_org;
    primary.id = OrgId::new("org_audit_primary").unwrap();
    primary.request_id = Some("req-race".into());
    let created = app
        .operator_plane
        .audited_when(
            "operator.organisation.created",
            "opr-1",
            primary.id.as_str(),
            &format!("Created organisation {} ({})", primary.id, primary.name),
            || {
                let outcome = app.organisation_directory.create_idempotent(&primary)?;
                let landed = matches!(outcome, super::organisation_copy::CreateOutcome::Created(_));
                Ok((outcome, landed))
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        created,
        super::organisation_copy::CreateOutcome::Created(_)
    ));

    let mut duplicate =
        Organisation::new("Alpha Retry", OwnerOfRecord::Customer, "opr-1".into()).unwrap();
    duplicate.id = OrgId::new("org_audit_duplicate").unwrap();
    duplicate.request_id = Some("req-race".into());
    let replayed = app
        .operator_plane
        .audited_when(
            "operator.organisation.created",
            "opr-1",
            duplicate.id.as_str(),
            &format!("Created organisation {} ({})", duplicate.id, duplicate.name),
            || {
                let outcome = app.organisation_directory.create_idempotent(&duplicate)?;
                let landed = matches!(outcome, super::organisation_copy::CreateOutcome::Created(_));
                Ok((outcome, landed))
            },
        )
        .await
        .unwrap();
    let super::organisation_copy::CreateOutcome::Existing(existing) = replayed else {
        panic!("expected idempotent replay on duplicate request_id");
    };
    assert_eq!(existing.id, primary.id);

    let entries = app.operator_audit_entries().unwrap();
    let dup_intent = entries
        .iter()
        .find(|entry| {
            entry.kind == "operator.organisation.created" && entry.target == duplicate.id.as_str()
        })
        .expect("write-ahead intent for duplicate attempt");
    assert!(
        entries.iter().any(|entry| {
            entry.kind == "operator.change.aborted" && entry.target == dup_intent.id
        }),
        "unused candidate creation intent must be marked aborted: {entries:?}"
    );
    let primary_intent = entries
        .iter()
        .find(|entry| {
            entry.kind == "operator.organisation.created" && entry.target == primary.id.as_str()
        })
        .expect("intent for landed creation");
    assert!(!entries.iter().any(|entry| {
        entry.kind == "operator.change.aborted" && entry.target == primary_intent.id
    }));
}

#[test]
fn register_deployment_keys_merges_across_replicas_and_preserves_kids() {
    use grdr_model::{KeyPurpose, SigningKeypairExt as _};

    let app = tenant("MergeKeys", "acc_mk");
    let second = Organisation::new("Merge Target", OwnerOfRecord::Customer, "opr".into()).unwrap();
    app.organisation_directory
        .insert_test_organisation(&second)
        .unwrap();

    let kp1 = grdr_crypto::SigningKeypair::generate().unwrap();
    let kp2 = grdr_crypto::SigningKeypair::generate().unwrap();
    let kp1_info = kp1.public_info_for(&KeyPurpose::fleet_delegable());
    let kp2_info = kp2.public_info_for(&KeyPurpose::fleet_delegable());

    app.operator_plane
        .register_deployment_keys(&second.id, std::slice::from_ref(&kp1_info))
        .unwrap();
    app.operator_plane
        .register_deployment_keys(&second.id, std::slice::from_ref(&kp2_info))
        .unwrap();

    let keys = app.operator_plane.list_deployment_keys().unwrap();
    assert!(keys.iter().any(|k| k.key_id == kp1_info.key_id));
    assert!(keys.iter().any(|k| k.key_id == kp2_info.key_id));
    assert_eq!(
        app.operator_plane
            .deployment_key_organisation(&kp1_info.key_id)
            .unwrap()
            .as_ref()
            .map(|(org, _)| org),
        Some(&second.id)
    );
    assert_eq!(
        app.operator_plane
            .deployment_key_organisation(&kp2_info.key_id)
            .unwrap()
            .as_ref()
            .map(|(org, _)| org),
        Some(&second.id)
    );

    app.operator_plane
        .remove_deployment_keys(&second.id)
        .unwrap();
    assert!(
        app.operator_plane
            .deployment_key_organisation(&kp1_info.key_id)
            .unwrap()
            .is_none()
    );
    assert!(
        app.operator_plane
            .deployment_key_organisation(&kp2_info.key_id)
            .unwrap()
            .is_none()
    );
}
