// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use futures_util::StreamExt as _;
use grdr_blob::FilesystemBlobStore;
use grdr_lake::{LakeStore, LocalLakeKek};
use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, ApprovalRequest, ApprovalState, AuditEntry,
    ControlPoint, Device, Finding, FindingClass, FindingLifecycle, FindingSeverity, InstallProfile,
    SpanKind,
};
use grdr_ports::{
    BlobPort as _, DeviceRepo as _, FindingRepo as _, KvSnapshotRepo as _, OrgId, ProfileKind,
    SingleCtx, TenantCtx, TenantPath, TenantUserRecord, UserRepo as _,
};
use grdr_proto::api::operator_organisation::{CREATE, DELETE, GET, LIST, SUSPEND};
use grdr_rel_postgres::{PostgresConfig, PostgresRelationalStore};
use grdr_rel_sqlite::SqliteRelationalStore;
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
    for route in [DEVICE_INGEST, "/v1/ingest"] {
        let req = endpoint.request(
            route,
            &json!({"deviceId": endpoint.id, "receipts": []}),
            None,
        );
        let (status, body) = crate::device_auth_tests::post(&console, req).await;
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
        postgres_dsn: postgres_dsn.clone().into(),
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
        post(&operator, SUSPEND, "operator", target.clone()).await.0,
        StatusCode::OK
    );
    assert_eq!(
        post(&console, MUTATION, "b", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, deleted) = post(&operator, DELETE, "operator", target).await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(
        deleted["organisation"]["state"],
        "ORGANISATION_STATE_DELETED"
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
async fn delete_organisation_shreds_kek_purges_rows_and_blobs_and_audits_operator() {
    let dir = std::env::temp_dir().join(format!("grdr-org-del-{}", uuid::Uuid::now_v7()));
    // Deleting evicts the organisation from every delivery worker in the process, so it must
    // not be the fixture organisation other tests run under.
    std::fs::create_dir_all(&dir).unwrap();
    let own =
        Organisation::new("Shred Co", OwnerOfRecord::Customer, "operator-admin".into()).unwrap();
    OrganisationDirectory::open_embedded(Some(&dir))
        .unwrap()
        .insert_initial(&own)
        .unwrap();
    let app = AppState::init_with_profile(
        ProfileKind::Embedded,
        StorageBackend::Disk(dir.clone()),
        false,
        Some("Shred Co".into()),
        None,
    )
    .unwrap();
    let org = app.org_id().clone();
    let ctx = SingleCtx::new(org.clone());
    assert_eq!(org, own.id);
    let now = Timestamp::now();
    {
        let mut store = app.inner.write().await;
        store.devices.push(Device {
            id: "dev_shred".into(),
            hostname: "shred-host".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            install_profile: InstallProfile::Protected,
            daemon_version: "0.1.0".into(),
            online: true,
            hook_effective: true,
            agents: Vec::new(),
            mcp_servers: Vec::new(),
            artifacts: Vec::new(),
            user_id: Some("usr_shred".into()),
            user_display: Some("Shred User".into()),
            last_seen: now,
            public_key: None,
            last_refusal: None,
        });
        store.user_directory.push(DirectoryUserRecord {
            id: "usr_shred".into(),
            display_name: "Shred User".into(),
            email: "shred@example.test".into(),
            department: "sec".into(),
            idp_source: String::new(),
            pseudonym_id: "p_shred".into(),
        });
        store.findings.push(Finding {
            organisation: Some(org.to_string()),
            id: "fnd_shred".into(),
            session_id: "ses_shred".into(),
            device_id: "dev_shred".into(),
            device_name: "shred-host".into(),
            agent_name: "agent".into(),
            class: FindingClass::Threat,
            finding_class_other: None,
            severity: FindingSeverity::High,
            lifecycle: FindingLifecycle::Open,
            rule_id: None,
            title: "Shred Finding".into(),
            summary: "Pending shred".into(),
            target: "/tmp/secret".into(),
            detected_at: now,
        });
        app.persist_store(&mut store).unwrap();
    }
    let attempt = ActionAttempt {
        id: "att_shred".into(),
        session_id: "ses_shred".into(),
        device_id: "dev_shred".into(),
        device_name: "shred-host".into(),
        agent_name: "agent".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: "echo hi".into(),
        summary: "echo hi".into(),
        timestamp: now,
        user_id: Some("usr_shred".into()),
        user_display: Some("Shred User".into()),
        turn_index: 1,
        span_id: Some("spn_shred".into()),
        parent_span_id: None,
        span_kind: SpanKind::ExecuteTool,
        duration_ms: 5,
        provenance: grdr_model::ProvenanceSource::Observed,
        secondary_actions: Vec::new(),
        skill_used: None,
        compaction: false,
    };
    app.storage
        .as_ref()
        .unwrap()
        .append_and_commit_event("dev_shred", &serde_json::to_vec(&attempt).unwrap())
        .unwrap();
    let _ = app.flush_lake(now.as_millisecond()).unwrap();
    FilesystemBlobStore::open(&dir.join("blobs"))
        .unwrap()
        .put(
            &ctx,
            &TenantPath::parse(&ctx, "evidence/secret.bin").unwrap(),
            b"tenant-ciphertext",
        )
        .unwrap();
    assert!(dir.join("lake.kek").is_file());
    assert!(
        dir.join("blobs")
            .join(format!("org={}", org.as_str()))
            .is_dir()
    );

    let security = ServerSecurityConfig {
        api_token: Some("console".into()),
        operator_token: Some("operator".into()),
        ..Default::default()
    };
    let operator =
        crate::routes::build_operator_router_with_security(app.clone(), None, security.clone());
    let console = crate::routes::build_console_router_with_security(app.clone(), None, security);
    let endpoint = crate::device_auth_tests::TestEndpoint::named(&app, "dev-shred-endpoint");
    endpoint.enrol(&console, &app, "endpoint-shred").await;

    let unconfirmed = Request::post(DELETE)
        .header("content-type", "application/json")
        .header("authorization", "Bearer operator")
        .body(Body::from(
            json!({"organisationId": org.as_str()}).to_string(),
        ))
        .unwrap();
    assert_eq!(
        operator
            .clone()
            .oneshot(unconfirmed)
            .await
            .unwrap()
            .status(),
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        post(
            &operator,
            DELETE,
            "console",
            json!({"organisationId": org.as_str()})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    let (status, missing) = post(
        &operator,
        DELETE,
        "operator",
        json!({"organisationId": "org_missing"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");

    let (status, body) = post(
        &operator,
        DELETE,
        "operator",
        json!({"organisationId": org.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["organisation"]["state"], "ORGANISATION_STATE_DELETED");

    assert!(!dir.join("lake.kek").exists(), "KEK must be shredded");
    assert!(
        dir.join("lake.kek.destroyed").is_file(),
        "KEK tombstone must block key regeneration"
    );
    assert!(!dir.join("signing.key").exists(), "signing key removed");
    assert!(!dir.join("respond-ops.json").exists(), "respond ops purged");
    assert!(
        !dir.join("blobs")
            .join(format!("org={}", org.as_str()))
            .exists(),
        "tenant blob directory must be purged"
    );

    let kek = LocalLakeKek::open(&dir).unwrap();
    let reopened_blobs = FilesystemBlobStore::open(&dir.join("blobs")).unwrap();
    assert!(
        LakeStore::open_with_local_key(&dir.join("lake-catalogue.sqlite3"), reopened_blobs, &kek,)
            .is_err(),
        "reopening lake after KEK destruction must fail closed"
    );

    let rel = SqliteRelationalStore::open(&dir.join("relational.sqlite3")).unwrap();
    let read_ctx = TenantCtx::Single(ctx);
    assert!(rel.list_devices(&read_ctx).unwrap().is_empty());
    assert!(rel.list_findings(&read_ctx).unwrap().is_empty());
    assert!(rel.list_users(&read_ctx).unwrap().is_empty());
    assert!(rel.list_kv(&read_ctx, "server_state").unwrap().is_empty());

    for path in [PEOPLE, FINDINGS, EXPORT, MUTATION] {
        assert_eq!(
            post(&console, path, "console", json!({})).await.0,
            StatusCode::FORBIDDEN,
            "deleted org must reject {path}"
        );
    }
    let ingest = endpoint.request(
        DEVICE_INGEST,
        &json!({"deviceId": endpoint.id, "receipts": []}),
        None,
    );
    let (status, body) = crate::device_auth_tests::post(&console, ingest).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(
        body.to_string()
            .contains(grdr_wire::device_request::DEVICE_NOT_ENROLLED),
        "{body}"
    );

    let (status, fetched) = post(
        &operator,
        GET,
        "operator",
        json!({"organisationId": org.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        fetched["organisation"]["state"],
        "ORGANISATION_STATE_DELETED"
    );
    let record = app.organisation_directory.get(&org).unwrap().unwrap();
    assert!(
        record.lifecycle_audit.iter().any(|entry| {
            entry.state == super::organisation::OrganisationState::Deleted
                && entry.actor == "operator-admin"
        }),
        "operator lifecycle audit must record the deleting operator"
    );

    let (status, again) = post(
        &operator,
        DELETE,
        "operator",
        json!({"organisationId": org.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["organisation"]["state"], "ORGANISATION_STATE_DELETED");
    drop(rel);
    drop(console);
    drop(operator);
    drop(app);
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
        StatusCode::FORBIDDEN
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
        object_store_dir: shared_dir.clone(),
        state_dir: shared_dir.join("node-a"),
    };
    let ha_b = StorageBackend::Ha {
        postgres_dsn: "postgres://grdr:pw@127.0.0.1:5432/grdr".to_owned().into(),
        object_store_dir: shared_dir.clone(),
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
        };
        let receipt =
            policy::evaluate(&attempt, &store.packs, &[], &KillSwitchState::Inactive, now);
        store.attempts.push(attempt);
        store.receipts.push(receipt);
        store.audit.push(AuditEntry {
            organisation: Some(app.org_id().to_string()),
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

    let security = ServerSecurityConfig {
        api_token: Some("console".into()),
        operator_token: Some("operator".into()),
        ..Default::default()
    };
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
            ServerSecurityConfig {
                api_token: Some("console".into()),
                operator_token: Some("operator".into()),
                ..Default::default()
            },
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
            .register_deployment_keys(&second.id, vec![kp2_info.clone()])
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
        assert_eq!(
            post(
                &multi_op,
                DELETE,
                "operator",
                json!({"organisationId": second.id.as_str()})
            )
            .await
            .0,
            StatusCode::OK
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

    // Operator sqlite must never hold tenant canary content.
    let op_bytes = std::fs::read(dir.join("operator.sqlite3")).unwrap();
    let op_text = String::from_utf8_lossy(&op_bytes);
    assert!(
        !op_text.contains("SECRET_TENANT_CANARY"),
        "operator.sqlite3 must never serialize tenant StoreData"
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

    // 3. Suspend + delete primary org appends verifiable hash-chained operator audit.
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
    assert_eq!(
        post(
            &operator,
            DELETE,
            "operator",
            json!({"organisationId": app.org_id().as_str()})
        )
        .await
        .0,
        StatusCode::OK
    );
    let (st, listed_after) = post(
        &operator,
        "/grdr.operator.v1alpha1.OperatorService/ListDeploymentKeys",
        "operator",
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let listed_after: ListDeploymentKeysResponse = serde_json::from_value(listed_after).unwrap();
    assert!(
        listed_after.keys.is_empty(),
        "deleted org deployment key must be evicted from ListDeploymentKeys"
    );

    let op_audit = app.operator_plane.audit_snapshot().unwrap();
    assert!(super::operator_state::verify_operator_audit_chain(
        &op_audit
    ));
    for kind in [
        "operator.config.staged",
        "operator.drill.backup",
        "operator.organisation.suspended",
        "operator.organisation.deleted",
    ] {
        assert!(
            op_audit
                .iter()
                .any(|e| e.kind == kind && e.realm == "operator"),
            "missing hash-chained operator audit entry `{kind}`"
        );
    }

    drop(operator);
    drop(app);
    let _ = std::fs::remove_dir_all(&dir);
}
