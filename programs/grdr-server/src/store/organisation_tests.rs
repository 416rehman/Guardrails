// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use futures_util::StreamExt as _;
use grdr_model::{AuditEntry, Finding, FindingClass, FindingLifecycle, FindingSeverity};
use grdr_ports::{OrgId, ProfileKind, SingleCtx, TenantUserRecord, UserRepo};
use grdr_proto::api::operator_organisation::{CREATE, GET, LIST, SUSPEND};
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
        postgres_dsn: String::new(),
        object_store_dir: root.join("objects"),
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
        scopes: vec!["*".into()],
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
    let mut request = Request::post(path)
        .header("content-type", "application/json")
        .header("x-grdr-confirm", "confirmed");
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = router
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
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
    let app = tenant("A", "acc_a");
    let mut security = ServerSecurityConfig {
        api_token: Some("admin".into()),
        operator_token: Some("operator".into()),
        enroll_token: Some("bootstrap".into()),
        ..Default::default()
    };
    security.principal_token_hashes.insert(
        grdr_crypto::sha256_hex(b"enrolment"),
        PrincipalIdentity {
            scopes: vec!["device:checkin".into()],
            ..principal(&app, "device-a")
        },
    );
    let router = crate::routes::build_console_router_with_security(app, None, security);
    let checkin = json!({"deviceId": "device-a", "hostname": "endpoint-a"});
    for token in ["admin", "operator", "unknown"] {
        let (status, _) = post_with_headers(
            &router,
            DEVICE_CHECKIN,
            [(ENROLL_HEADER, token.into())],
            checkin.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{token}");
    }
    let (status, _) = post_with_headers(
        &router,
        DEVICE_CHECKIN,
        [
            (ENROLL_HEADER, "enrolment".into()),
            ("authorization", "Bearer operator".into()),
        ],
        checkin.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for path in [DEVICE_INGEST, DEVICES] {
        let (status, _) = post_with_headers(
            &router,
            path,
            [(ENROLL_HEADER, "enrolment".into())],
            json!({"deviceId": "device-a"}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let (status, body) = post_with_headers(
        &router,
        DEVICE_CHECKIN,
        [
            (ENROLL_HEADER, "enrolment".into()),
            ("authorization", "Bearer admin".into()),
        ],
        checkin,
    )
    .await;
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
        StatusCode::FORBIDDEN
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
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(
            &app_b,
            "/grdr.api.response.v1alpha1.ResponseService/SetKillSwitch",
            "b",
            json!({"action": "KILL_ACTION_RELEASE", "scope": "KILL_SCOPE_ORGANISATION", "targetId": a.org_id().as_str()}),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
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
        "overview:read",
        "exclusive-a",
        "only organisation A".into(),
        None,
    );
    b.emit_live(
        b.org_id().as_str(),
        "overview:read",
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
    for route in [DEVICE_INGEST, "/v1/ingest"] {
        let (status, body) = post(&console, route, "console", json!({"deviceId": "dev_a"})).await;
        assert_eq!(status, StatusCode::OK, "{route}: {body}");
    }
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
        postgres_dsn: postgres_dsn.clone(),
        object_store_dir: dir.join("blobs"),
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
    let mut security = ServerSecurityConfig {
        api_token: Some("a".into()),
        operator_token: Some("operator".into()),
        ..Default::default()
    };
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
            scopes: vec!["*".into()],
            assurance: ConfirmAssertion::None,
        },
    );
    security.principal_token_hashes.insert(
        grdr_crypto::sha256_hex(b"enrolment-b"),
        PrincipalIdentity {
            tenant_id: b.to_string(),
            principal_id: "device-enroller-b".into(),
            plane: AuthPlane::Console,
            scopes: vec!["device:checkin".into(), "ingest:write".into()],
            assurance: ConfirmAssertion::None,
        },
    );
    let federation = crate::federation::FederationState::from_app(state.clone());
    let console = crate::routes::build_tenant_listener(state, None, security, federation);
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
        post(&operator, SUSPEND, "operator", target).await.0,
        StatusCode::OK
    );
    assert_eq!(
        post(&console, MUTATION, "b", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
}
