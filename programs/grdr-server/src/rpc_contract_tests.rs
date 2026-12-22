// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The descriptor contract every Connect RPC passes, end to end through the console router:
//! rate-class quotas, `Idempotency-Key` replay, `If-Match`, dry runs, sensitive-read audit,
//! the configured body limit and the operations service.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use grdr_ports::{JobEnqueueOutcome, JobEnqueueRequest, OrgId, SingleCtx};

use crate::auth::{
    AuthPlane, ConfirmAssertion, PrincipalIdentity, PrincipalKind, ServerSecurityConfig,
};
use crate::routes;
use crate::store::access_audit::{AccessChannel, AccessRecord};
use crate::store::{AppState, StorageBackend};

#[path = "rpc_contract_hardening_tests.rs"]
mod hardening;
#[path = "rpc_service_account_tests.rs"]
mod service_accounts;
#[path = "rpc_suppressed_addresses_tests.rs"]
mod suppressed_addresses;

const ALPHA_TOK: &str = "alpha-admin-token";
const ALPHA_RESPONDER_TOK: &str = "alpha-responder-token";
const ALPHA_TENANT: &str = "org-default";
const ALPHA_PRINCIPAL: &str = "admin@alpha.example";
const BETA_TOK: &str = "beta-admin-token";
const BETA_RESPONDER_TOK: &str = "beta-responder-token";
const CONSOLE_TOK: &str = "contract-console-token";
const SECOND_ADMIN_TOK: &str = "default-second-admin-token";
const OPS: &str = "/grdr.api.operations.v1alpha1.OperationsService";
const PRIVACY_GET: &str = "/grdr.api.tenancy.v1alpha1.UserService/GetPrivacyConfig";
const PRIVACY_UPDATE: &str = "/grdr.api.tenancy.v1alpha1.UserService/UpdatePrivacyConfig";
const CREATE_KEY: &str = "/grdr.api.inventory.v1alpha1.InventoryService/CreateDeploymentKey";
const CONNECT_CONFIG: &str = "/grdr.api.inventory.v1alpha1.InventoryService/GetConnectConfig";

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

fn security(max_body_bytes: usize) -> ServerSecurityConfig {
    let mut principal_tokens = BTreeMap::new();
    for (token, principal, tenant, roles) in [
        (
            ALPHA_TOK,
            ALPHA_PRINCIPAL,
            ALPHA_TENANT,
            crate::access::builtin_roles_without_response(),
        ),
        (
            ALPHA_RESPONDER_TOK,
            "responder@alpha.example",
            ALPHA_TENANT,
            vec!["responder".into()],
        ),
        (
            BETA_TOK,
            "admin@beta.example",
            "org-beta",
            crate::access::builtin_roles_without_response(),
        ),
        (
            BETA_RESPONDER_TOK,
            "responder@beta.example",
            "org-beta",
            vec!["responder".into()],
        ),
        (
            SECOND_ADMIN_TOK,
            "second@default.example",
            "org-default",
            crate::access::builtin_roles_without_response(),
        ),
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
    ServerSecurityConfig {
        api_token: Some(CONSOLE_TOK.into()),
        operator_token: Some("contract-operator-token".into()),
        max_body_bytes,
        principal_tokens,
        ..Default::default()
    }
}

fn app_with(state: AppState, max_body_bytes: usize) -> Router {
    routes::build_router_with_security(state, None, security(max_body_bytes))
}

fn app() -> (AppState, Router) {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    (state.clone(), app_with(state, 1024 * 1024))
}

fn beta_state_and_app(demo: bool) -> (AppState, Router) {
    let dir = crate::store::organisation::OrganisationDirectory::open_embedded(None).unwrap();
    let mut record = crate::store::organisation::Organisation::new(
        "Beta",
        crate::store::organisation::OwnerOfRecord::Customer,
        "admin@beta.example".into(),
    )
    .unwrap();
    record.id = OrgId::new("org-beta").unwrap();
    dir.insert_initial(&record).unwrap();
    let state =
        AppState::open_organisation(StorageBackend::Memory, record, Arc::new(dir), demo).unwrap();
    let app = app_with(state.clone(), 1024 * 1024);
    (state, app)
}

fn beta_app() -> Router {
    beta_state_and_app(false).1
}

async fn call(app: &Router, token: &str, path: &str, body: Value, extra: &[(&str, &str)]) -> Reply {
    let auth_header = format!("Bearer {token}");
    let raw = body.to_string();
    let src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &auth_header),
        ("content-type", "application/json"),
        ("connect-protocol-version", "1"),
    ]);
    let has_explicit_confirm = extra.iter().any(|(k, _)| {
        k.eq_ignore_ascii_case("x-grdr-confirm") || k.eq_ignore_ascii_case("x-grdr-confirm-nonce")
    });
    let confirm = if has_explicit_confirm {
        Vec::new()
    } else {
        crate::confirm::test_support::preview_confirm_headers(
            app,
            axum::http::Method::POST,
            path,
            &src,
            raw.as_bytes(),
        )
        .await
    };
    let mut builder = Request::post(path)
        .header(header::AUTHORIZATION, auth_header)
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1");
    for (k, v) in confirm {
        builder = builder.header(k, v);
    }
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(raw)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Reply {
        status,
        headers,
        body,
    }
}

async fn call_rest(
    app: &Router,
    method: axum::http::Method,
    token: &str,
    path: &str,
    body: Option<Value>,
) -> Reply {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    let payload = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(payload).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Reply {
        status,
        headers,
        body,
    }
}

fn reason(reply: &Reply) -> &str {
    reply.body["details"][0]["debug"]["reason"]
        .as_str()
        .unwrap_or_default()
}

fn grdr_code(reply: &Reply) -> &str {
    reply.body["details"][0]["debug"]["metadata"]["code"]
        .as_str()
        .unwrap_or_default()
}

fn access_records(state: &AppState, tenant: &str) -> Vec<AccessRecord> {
    state.access_records(tenant).unwrap()
}

const CANCELLABLE: &str = "policy_change.simulate";

fn enqueue(state: &AppState, tenant: &str, key: &str) -> String {
    enqueue_kind(state, tenant, key, CANCELLABLE)
}

fn enqueue_kind(state: &AppState, tenant: &str, key: &str, kind: &str) -> String {
    let ctx = SingleCtx::new(OrgId::new(tenant).unwrap());
    let req = JobEnqueueRequest {
        kind: kind.into(),
        idempotency_key: key.into(),
        payload_json: "{}".into(),
        not_before_ms: 0,
    };
    match state.kv.jobs_journal().enqueue(&ctx, &req).unwrap() {
        JobEnqueueOutcome::Enqueued(job) | JobEnqueueOutcome::AlreadyExists(job) => job.id,
    }
}

#[tokio::test]
async fn rate_class_quota_refuses_one_organisation_with_retry_metadata() {
    let mut state = AppState::init(StorageBackend::Memory, false).unwrap();
    let mut limits = (*state.limits).clone();
    limits.server.rpc.interactive_per_window = 2;
    state.limits = Arc::new(limits);
    let app = app_with(state, 1024 * 1024);
    let get = format!("{OPS}/GetOperation");

    for remaining in [1, 0] {
        let reply = call(
            &app,
            ALPHA_TOK,
            &get,
            json!({"name": "operations/job_absent"}),
            &[],
        )
        .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        assert!(
            reply.headers["ratelimit"]
                .to_str()
                .unwrap()
                .starts_with(&format!("default;r={remaining};"))
        );
        assert!(
            reply.headers["ratelimit-policy"]
                .to_str()
                .unwrap()
                .starts_with("default;q=2;")
        );
    }
    let refused = call(
        &app,
        ALPHA_TOK,
        &get,
        json!({"name": "operations/job_absent"}),
        &[],
    )
    .await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.body["code"], "resource_exhausted");
    assert_eq!(reason(&refused), "RATE_LIMIT_EXCEEDED");
    assert_eq!(grdr_code(&refused), "GRDR-API-0020");
    let retry_after: i64 = refused.headers[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(retry_after >= 1);
    assert!(
        refused.body["details"][0]["debug"]["metadata"]["retry_after_seconds"]
            .as_str()
            .is_some()
    );

    let beta = beta_app();
    let other_org = call(
        &beta,
        BETA_TOK,
        &get,
        json!({"name": "operations/job_absent"}),
        &[],
    )
    .await;
    assert_eq!(
        other_org.status,
        StatusCode::NOT_FOUND,
        "another organisation keeps its quota"
    );

    for _ in 0..4 {
        let health = call(
            &app,
            ALPHA_TOK,
            "/grdr.api.overview.v1alpha1.OverviewService/GetHealth",
            json!({}),
            &[],
        )
        .await;
        assert_eq!(
            health.status,
            StatusCode::OK,
            "health checks are never throttled"
        );
    }
}

#[tokio::test]
async fn idempotency_key_deduplicates_secret_creation_without_storing_or_replaying_token() {
    let (state, app) = app();
    let create = json!({"label": "Pilot", "wave": "wave-1", "installProfile": "protected", "maxUses": 5, "ttlDays": 7});
    let keyed = [("idempotency-key", "create-pilot-key")];

    let first = call(&app, CONSOLE_TOK, CREATE_KEY, create.clone(), &keyed).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(
        first.headers.get(header::CACHE_CONTROL),
        Some(&axum::http::HeaderValue::from_static("no-store"))
    );
    let token = first.body["plaintextToken"]
        .as_str()
        .expect("plaintext token")
        .to_owned();
    assert!(!token.is_empty());

    let records = state
        .kv
        .list::<serde_json::Value>(crate::routes::rest::idempotency::NAMESPACE, "")
        .expect("idempotency records");
    assert!(!records.is_empty());
    for (_, entry) in records {
        let serialized = serde_json::to_string(&entry.value).expect("serialize");
        assert!(
            !serialized.contains(&token),
            "idempotency store must never persist plaintext token"
        );
        assert!(!serialized.contains("plaintextToken"));
        assert!(!serialized.contains("plaintext_token"));
        assert!(!serialized.contains("body_b64"));
    }

    let replay = call(&app, CONSOLE_TOK, CREATE_KEY, create.clone(), &keyed).await;
    assert_eq!(replay.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(reason(&replay), "IDEMPOTENCY_REPLAY_REDACTED");
    assert_eq!(
        replay.headers.get(header::CACHE_CONTROL),
        Some(&axum::http::HeaderValue::from_static("no-store"))
    );
    assert!(!replay.body.to_string().contains(&token));

    let config = call(&app, CONSOLE_TOK, CONNECT_CONFIG, json!({}), &[]).await;
    let created_id = first.body["key"]["id"].as_str().unwrap().to_owned();
    let copies = config.body["deploymentKeys"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["label"] == "Pilot")
        .count();
    assert_eq!(copies, 1, "the retry created no second key ({created_id})");

    let changed = json!({"label": "Other", "wave": "wave-1", "installProfile": "protected", "maxUses": 5, "ttlDays": 7});
    let reused = call(&app, CONSOLE_TOK, CREATE_KEY, changed, &keyed).await;
    assert_eq!(reused.status, StatusCode::BAD_REQUEST);
    assert_eq!(reason(&reused), "IDEMPOTENCY_KEY_REUSED");
    assert_eq!(grdr_code(&reused), "GRDR-API-0021");

    let other_principal = call(&app, SECOND_ADMIN_TOK, CREATE_KEY, create, &keyed).await;
    assert_eq!(other_principal.status, StatusCode::OK);
    assert!(!other_principal.headers.contains_key("idempotent-replay"));
}

#[tokio::test]
async fn stale_if_match_is_refused_and_validate_only_is_refused_unchecked() {
    let (_state, app) = app();
    let read = call(&app, ALPHA_TOK, PRIVACY_GET, json!({}), &[]).await;
    let etag = read.body["revision"]["etag"].as_str().unwrap().to_owned();
    let original_mode = read.body["config"]["identityMode"].clone();

    let dry = call(
        &app,
        ALPHA_TOK,
        PRIVACY_UPDATE,
        json!({"identityMode": "IDENTITY_MODE_PSEUDONYMOUS"}),
        &[
            ("grdr-validate-only", "true"),
            (header::IF_MATCH.as_str(), &etag),
        ],
    )
    .await;
    assert_eq!(dry.status, StatusCode::NOT_IMPLEMENTED, "{}", dry.body);
    assert_eq!(dry.body["code"], "unimplemented");
    assert_eq!(reason(&dry), "VALIDATE_ONLY_UNSUPPORTED");
    let after_dry = call(&app, ALPHA_TOK, PRIVACY_GET, json!({}), &[]).await;
    assert_eq!(after_dry.body["config"]["identityMode"], original_mode);
    assert_eq!(after_dry.body["revision"]["etag"], etag.as_str());

    let applied = call(
        &app,
        ALPHA_TOK,
        PRIVACY_UPDATE,
        json!({"userRiskScoring": false}),
        &[(header::IF_MATCH.as_str(), &etag)],
    )
    .await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.body);
    let current = call(&app, ALPHA_TOK, PRIVACY_GET, json!({}), &[]).await;

    let stale = call(
        &app,
        ALPHA_TOK,
        PRIVACY_UPDATE,
        json!({"identityMode": "IDENTITY_MODE_PSEUDONYMOUS"}),
        &[(header::IF_MATCH.as_str(), &etag)],
    )
    .await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert_eq!(stale.body["code"], "aborted");
    assert_eq!(reason(&stale), "ETAG_MISMATCH");
    let unchanged = call(&app, ALPHA_TOK, PRIVACY_GET, json!({}), &[]).await;
    assert_eq!(unchanged.body["config"], current.body["config"]);
    assert_eq!(unchanged.body["config"]["identityMode"], original_mode);

    let no_etag = call(
        &app,
        ALPHA_TOK,
        &format!("{OPS}/CancelOperation"),
        json!({"name": "operations/job_absent"}),
        &[(header::IF_MATCH.as_str(), &etag)],
    )
    .await;
    assert_eq!(reason(&no_etag), "PRECONDITION_UNSUPPORTED");
}

#[tokio::test]
async fn sensitive_reads_append_audit_access_naming_the_principal() {
    let (state, app) = app();
    {
        let now = jiff::Timestamp::now();
        let mut guard = state.inner.write().await;
        guard
            .respond
            .device_orgs
            .insert("dev-contract-alpha".into(), ALPHA_TENANT.into());
        guard.devices.push(grdr_model::Device {
            id: "dev-contract-alpha".into(),
            hostname: "alpha-contract-ws".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            install_profile: grdr_model::InstallProfile::Protected,
            daemon_version: "0.1.0".into(),
            online: true,
            hook_effective: true,
            agents: Vec::new(),
            artifacts: Vec::new(),
            mcp_servers: Vec::new(),
            user_id: Some("usr_contract".into()),
            user_display: Some("Contract User".into()),
            last_seen: now,
            public_key: None,
            last_refusal: None,
        });
        guard
            .respond
            .device_orgs
            .insert("dev-contract-beta".into(), "org-beta".into());
        guard.devices.push(grdr_model::Device {
            id: "dev-contract-beta".into(),
            hostname: "beta-contract-ws".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            install_profile: grdr_model::InstallProfile::Protected,
            daemon_version: "0.1.0".into(),
            online: true,
            hook_effective: true,
            agents: Vec::new(),
            artifacts: Vec::new(),
            mcp_servers: Vec::new(),
            user_id: Some("usr_beta_only".into()),
            user_display: Some("Beta Only User".into()),
            last_seen: now,
            public_key: None,
            last_refusal: None,
        });
        guard.findings.push(grdr_model::Finding {
            organisation: None,
            id: "fnd-beta-contract".into(),
            session_id: "sess-beta-contract".into(),
            device_id: "dev-contract-beta".into(),
            device_name: "beta-contract-ws".into(),
            agent_name: "claude-code".into(),
            class: grdr_model::FindingClass::PolicyViolation,
            finding_class_other: None,
            severity: grdr_model::FindingSeverity::High,
            lifecycle: grdr_model::FindingLifecycle::Open,
            rule_id: None,
            title: "Beta finding".into(),
            summary: "Beta finding".into(),
            target: "/tmp/beta".into(),
            detected_at: now,
        });
        guard
            .user_directory
            .push(crate::store::users::DirectoryUserRecord {
                id: "usr_contract".into(),
                display_name: "Contract User".into(),
                email: "contract@alpha.example".into(),
                department: "Platform".into(),
                idp_source: "scim".into(),
                pseudonym_id: "prn_contract".into(),
            });
        guard
            .user_directory
            .push(crate::store::users::DirectoryUserRecord {
                id: "usr_beta_only".into(),
                display_name: "Beta Only User".into(),
                email: "beta@beta.example".into(),
                department: "Sec".into(),
                idp_source: "scim".into(),
                pseudonym_id: "prn_beta_only".into(),
            });
        guard
            .user_directory
            .push(crate::store::users::DirectoryUserRecord {
                id: "usr_unassigned".into(),
                display_name: "Unassigned User".into(),
                email: "unassigned@default.example".into(),
                department: "Ops".into(),
                idp_source: "scim".into(),
                pseudonym_id: "prn_unassigned".into(),
            });
    }
    assert!(access_records(&state, ALPHA_TENANT).is_empty());

    let listed = call(
        &app,
        ALPHA_TOK,
        "/grdr.api.tenancy.v1alpha1.UserService/ListUsers",
        json!({}),
        &[],
    )
    .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let records = access_records(&state, ALPHA_TENANT);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].principal, ALPHA_PRINCIPAL);
    assert_eq!(records[0].organisation, ALPHA_TENANT);
    assert_eq!(records[0].method, "UserService/ListUsers");
    assert_eq!(records[0].channel, AccessChannel::Api);
    let listed_users = listed.body["users"].as_array().unwrap().len();
    assert!(listed_users >= 1);
    assert_eq!(records[0].rows, listed_users as u64);
    assert_eq!(
        records[0].request_id.as_deref(),
        listed.headers["grdr-request-id"].to_str().ok(),
        "the record joins the request by its id"
    );

    let missing = call(
        &app,
        ALPHA_TOK,
        "/grdr.api.tenancy.v1alpha1.UserService/GetUser",
        json!({"id": "usr_nobody"}),
        &[],
    )
    .await;
    assert_ne!(missing.status, StatusCode::OK);
    assert_eq!(
        access_records(&state, ALPHA_TENANT).len(),
        1,
        "a refused read discloses nothing"
    );

    let got = call(
        &app,
        ALPHA_TOK,
        "/grdr.api.tenancy.v1alpha1.UserService/GetUser",
        json!({ "id": "usr_contract" }),
        &[],
    )
    .await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.body);
    let records = access_records(&state, ALPHA_TENANT);
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].target, "usr_contract");
    assert_eq!(records[0].method, "UserService/GetUser");
    assert_eq!(records[0].rows, 1);
    assert!(
        access_records(&state, "org-beta").is_empty(),
        "records stay in their organisation"
    );

    let plain = call(&app, ALPHA_TOK, PRIVACY_GET, json!({}), &[]).await;
    assert_eq!(plain.status, StatusCode::OK);
    assert_eq!(
        access_records(&state, ALPHA_TENANT).len(),
        2,
        "a read of class READ adds no access record"
    );

    let alpha_ids: Vec<&str> = listed.body["users"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|u| u["id"].as_str())
        .collect();
    assert_eq!(alpha_ids, vec!["usr_contract", "usr_unassigned"]);

    let beta_list = call(
        &app,
        BETA_TOK,
        "/grdr.api.tenancy.v1alpha1.UserService/ListUsers",
        json!({}),
        &[],
    )
    .await;
    assert_eq!(
        beta_list.status,
        StatusCode::FORBIDDEN,
        "{}",
        beta_list.body
    );

    let (beta_state, beta_router) = beta_state_and_app(false);
    {
        let mut guard = beta_state.inner.write().await;
        guard
            .user_directory
            .push(crate::store::users::DirectoryUserRecord {
                id: "usr_beta_only".into(),
                display_name: "Beta Only User".into(),
                email: "beta@beta.example".into(),
                department: "Sec".into(),
                idp_source: "scim".into(),
                pseudonym_id: "prn_beta_only".into(),
            });
    }
    let beta_list = call(
        &beta_router,
        BETA_TOK,
        "/grdr.api.tenancy.v1alpha1.UserService/ListUsers",
        json!({}),
        &[],
    )
    .await;
    assert_eq!(beta_list.status, StatusCode::OK, "{}", beta_list.body);
    let beta_ids: Vec<&str> = beta_list.body["users"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|u| u["id"].as_str())
        .collect();
    assert_eq!(
        beta_ids,
        vec!["usr_beta_only"],
        "BETA_TOK ListUsers must exclude ALPHA_TENANT and unassigned users: {}",
        beta_list.body
    );

    for foreign_id in ["usr_contract", "prn_contract", "usr_unassigned"] {
        let beta_get = call(
            &beta_router,
            BETA_TOK,
            "/grdr.api.tenancy.v1alpha1.UserService/GetUser",
            json!({ "id": foreign_id }),
            &[],
        )
        .await;
        assert_eq!(
            beta_get.status,
            StatusCode::NOT_FOUND,
            "BETA_TOK GetUser({foreign_id}) must return NOT_FOUND: {}",
            beta_get.body
        );
    }
    assert!(
        access_records(&beta_state, "org-beta").len() == 1,
        "refused cross-tenant GetUser must not write access audit"
    );
}

#[tokio::test]
async fn configured_body_limit_governs_connect_requests() {
    let padded = json!({ "pad": "x".repeat(40 * 1024) });
    let list = "/grdr.api.tenancy.v1alpha1.UserService/ListUsers";

    let small = app_with(
        AppState::init(StorageBackend::Memory, false).unwrap(),
        32 * 1024,
    );
    let refused = call(&small, ALPHA_TOK, list, padded.clone(), &[]).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(reason(&refused), "BODY_TOO_LARGE");

    let large = app_with(
        AppState::init(StorageBackend::Memory, false).unwrap(),
        64 * 1024,
    );
    let accepted = call(&large, ALPHA_TOK, list, padded, &[]).await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.body);
}

#[tokio::test]
async fn operations_service_lists_inspects_waits_on_and_cancels_jobs() {
    let (state, app) = app();
    let older = enqueue(&state, ALPHA_TENANT, "older");
    let newer = enqueue(&state, ALPHA_TENANT, "newer");
    let foreign = enqueue(&state, "org-beta", "foreign");

    let page = call(
        &app,
        ALPHA_TOK,
        &format!("{OPS}/ListOperations"),
        json!({"pageSize": 1}),
        &[],
    )
    .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert_eq!(
        page.body["operations"][0]["name"],
        format!("operations/{newer}")
    );
    assert_eq!(page.body["pageInfo"]["hasMore"], true);
    let token = page.body["pageInfo"]["nextPageToken"]
        .as_str()
        .unwrap()
        .to_owned();
    let next = call(
        &app,
        ALPHA_TOK,
        &format!("{OPS}/ListOperations"),
        json!({"pageSize": 1, "pageToken": token}),
        &[],
    )
    .await;
    assert_eq!(
        next.body["operations"][0]["name"],
        format!("operations/{older}")
    );
    assert_eq!(next.body["operations"].as_array().unwrap().len(), 1);
    let (beta_state, beta) = beta_state_and_app(false);
    let stolen = call(
        &beta,
        BETA_TOK,
        &format!("{OPS}/ListOperations"),
        json!({"pageSize": 1, "pageToken": token}),
        &[],
    )
    .await;
    assert_eq!(reason(&stolen), "PAGE_TOKEN_INVALID");

    let got = call(
        &app,
        ALPHA_TOK,
        &format!("{OPS}/GetOperation"),
        json!({"name": format!("operations/{older}")}),
        &[],
    )
    .await;
    assert_eq!(got.body["operation"]["state"], "OPERATION_STATE_QUEUED");
    assert_eq!(got.body["operation"]["done"], false);
    assert_eq!(got.body["operation"]["kind"], CANCELLABLE);
    let hidden = call(
        &app,
        ALPHA_TOK,
        &format!("{OPS}/GetOperation"),
        json!({"name": format!("operations/{foreign}")}),
        &[],
    )
    .await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);

    let waited = call(
        &app,
        ALPHA_TOK,
        &format!("{OPS}/WaitOperation"),
        json!({"name": format!("operations/{older}"), "timeoutMs": 20}),
        &[],
    )
    .await;
    assert_eq!(waited.status, StatusCode::OK);
    assert_eq!(
        waited.body["operation"]["done"], false,
        "the wait ends at its timeout"
    );

    let cancelled = call(
        &app,
        ALPHA_TOK,
        &format!("{OPS}/CancelOperation"),
        json!({"name": format!("operations/{older}")}),
        &[],
    )
    .await;
    assert_eq!(cancelled.status, StatusCode::OK, "{}", cancelled.body);
    assert_eq!(
        cancelled.body["operation"]["state"],
        "OPERATION_STATE_CANCELLED"
    );
    {
        let guard = state.inner.read().await;
        let beta_guard = beta_state.inner.read().await;
        let alpha_audit = state
            .audit_snapshot_for(&guard, ALPHA_TENANT)
            .expect("alpha audit");
        let beta_audit = beta_state
            .audit_snapshot_for(&beta_guard, "org-beta")
            .expect("beta audit");
        assert!(
            alpha_audit.iter().any(|a| {
                a.kind == "operation.cancelled" && a.organisation.as_deref() == Some(ALPHA_TENANT)
            }),
            "expected operation.cancelled in ALPHA_TENANT audit snapshot"
        );
        assert!(
            !beta_audit.iter().any(|a| {
                a.kind == "operation.cancelled" || a.organisation.as_deref() == Some(ALPHA_TENANT)
            }),
            "unexpected operation.cancelled or alpha audit entry in beta audit"
        );
    }
    let done = call(
        &app,
        ALPHA_TOK,
        &format!("{OPS}/WaitOperation"),
        json!({"name": older}),
        &[],
    )
    .await;
    assert_eq!(done.body["operation"]["done"], true);
    assert_eq!(done.body["operation"]["state"], "OPERATION_STATE_CANCELLED");
    let again = call(
        &app,
        ALPHA_TOK,
        &format!("{OPS}/CancelOperation"),
        json!({"name": older}),
        &[],
    )
    .await;
    assert_eq!(reason(&again), "INVALID_OPERATION_STATE");
    let cross = call(
        &beta,
        BETA_TOK,
        &format!("{OPS}/CancelOperation"),
        json!({"name": newer}),
        &[],
    )
    .await;
    assert_eq!(
        cross.status,
        StatusCode::NOT_FOUND,
        "another organisation cannot cancel it"
    );
    let bad_name = call(
        &app,
        ALPHA_TOK,
        &format!("{OPS}/GetOperation"),
        json!({"name": "operations/"}),
        &[],
    )
    .await;
    assert_eq!(reason(&bad_name), "INVALID_OPERATION_NAME");
}

#[tokio::test]
async fn response_inventory_and_policy_rpcs_scope_audits_and_live_events_to_caller_org() {
    use std::collections::BTreeSet;

    use grdr_model::proto_conv::{
        action_class_to_proto, finding_lifecycle_to_proto, grant_scope_to_proto, mode_to_proto,
    };
    use grdr_model::{
        ActionAttempt, ActionClass, ApprovalGrade, ApprovalRequest, ApprovalState, ControlPoint,
        DecisionReceipt, Finding, FindingClass, FindingLifecycle, FindingSeverity, GrantScope,
        Mode, Verdict,
    };
    use grdr_proto::api::inventory::CheckIntegrationReadinessRequest;
    use grdr_proto::api::policy::{
        CreateRuleRequest, DeleteRuleRequest, ReplayRuleRequest, UpdateRuleModeRequest,
        UpdateRuleRequest,
    };
    use grdr_proto::api::response::{
        DecideApprovalRequest, SetKillSwitchRequest, UpdateFindingRequest,
    };
    use grdr_proto::common::{KillAction, KillScope, RuleMatch};

    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let alpha_key =
        grdr_crypto::SigningKeypair::from_seed(grdr_crypto::sha256_digest(b"alpha-581"));
    let mut sec = security(1024 * 1024);
    sec.step_up_public_keys
        .insert(ALPHA_PRINCIPAL.to_owned(), alpha_key.public_key_b64());
    let app = routes::build_router_with_security(state.clone(), None, sec);
    let (beta_state, beta) = beta_state_and_app(false);
    let mut rx = state.live_tx.subscribe();

    let now = jiff::Timestamp::now();
    let future = jiff::Timestamp::from_second(now.as_second() + 3600).unwrap();
    let (integration_id, private_integration_id, baseline_last_sync) = {
        let mut data = state.inner.write().await;
        let first_int = data.integrations.first().expect("demo integration").clone();
        let integration_id = first_int.id.clone();
        let baseline_last_sync = first_int.last_sync_at.clone();
        let mut private_int = first_int;
        private_int.id = "int-alpha-private".into();
        private_int.name = "Alpha Private SIEM".into();
        let private_id = private_int.id.clone();
        data.org_integrations_mut(ALPHA_TENANT).push(private_int);
        data.respond
            .register_tenant_binding(
                ALPHA_TENANT,
                Some("sess-alpha-neg-1"),
                Some("dev-alpha-neg-1"),
            )
            .expect("bind alpha resources");
        data.attempts.push(ActionAttempt {
            id: "att-alpha-neg-1".into(),
            session_id: "sess-alpha-neg-1".into(),
            device_id: "dev-alpha-neg-1".into(),
            device_name: "alpha-mac".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "/Users/alpha/.ssh/id_rsa".into(),
            summary: "Read SSH key".into(),
            timestamp: now,
            ..Default::default()
        });
        data.receipts.push(DecisionReceipt {
            receipt_id: "rcpt-alpha-neg-1".into(),
            attempt_id: "att-alpha-neg-1".into(),
            session_id: "sess-alpha-neg-1".into(),
            device_id: "dev-alpha-neg-1".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "/Users/alpha/.ssh/id_rsa".into(),
            verdict: Verdict::StepUp,
            would_be: None,
            rule_id: Some("rule-alpha-neg".into()),
            pack_id: None,
            mode_applied: Some(Mode::Ask),
            grant_id: None,
            reason: "secret path read".into(),
            next_step: "Approve or deny".into(),
            receipt_digest: "dig-alpha-neg-1".into(),
            decided_at: now,
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        });
        let mut alpha_packs = data.packs.clone();
        alpha_packs.push(grdr_model::PolicyPack {
            id: "pack-alpha-neg".into(),
            name: "Alpha Test Pack".into(),
            description: "Seeded rule for isolation test".into(),
            version: "1.0.0".into(),
            channel: "stable".into(),
            rules: vec![grdr_model::PolicyRule {
                id: "rule-alpha-neg".into(),
                title: "Alpha SSH Guard".into(),
                description: "Guard SSH reads".into(),
                mode: Mode::Ask,
                min_grade: ApprovalGrade::G1,
                enabled: true,
                locked: false,
                matcher: grdr_model::RuleMatch {
                    action_classes: vec![ActionClass::FileRead],
                    target_prefixes: Vec::new(),
                    target_contains: vec![".ssh".into()],
                    agents: Vec::new(),
                },
                hits: 0,
                would_ask_hits: 0,
                would_block_hits: 0,
                reason_template: "secret path read".into(),
                cedar: None,
            }],
            declared_reads: Default::default(),
            key_id: None,
            signature: None,
        });
        data.packs_by_org.insert(ALPHA_TENANT.into(), alpha_packs);
        data.approvals.push(ApprovalRequest {
            organisation: Some(ALPHA_TENANT.into()),
            requested_by: Some("usr_contract".into()),
            id: "apr-alpha-neg-1".into(),
            receipt_id: "rcpt-alpha-neg-1".into(),
            session_id: "sess-alpha-neg-1".into(),
            device_id: "dev-alpha-neg-1".into(),
            device_name: "alpha-mac".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileRead,
            target: "/Users/alpha/.ssh/id_rsa".into(),
            rule_id: "rule-alpha-neg".into(),
            rule_title: "Alpha SSH Guard".into(),
            required_grade: ApprovalGrade::G1,
            reason: "secret path read".into(),
            requested_at: now,
            state: ApprovalState::Pending { expires_at: future },
        });
        data.findings.push(Finding {
            organisation: Some(ALPHA_TENANT.into()),
            id: "fnd-alpha-neg-1".into(),
            session_id: "sess-alpha-neg-1".into(),
            device_id: "dev-alpha-neg-1".into(),
            device_name: "alpha-mac".into(),
            agent_name: "claude-code".into(),
            class: FindingClass::PolicyViolation,
            finding_class_other: None,
            severity: FindingSeverity::High,
            lifecycle: FindingLifecycle::Open,
            rule_id: Some("rule-alpha-neg".into()),
            title: "Alpha secret probe".into(),
            summary: "Agent touched SSH directory".into(),
            target: "/Users/alpha/.ssh/id_rsa".into(),
            detected_at: now,
        });
        (integration_id, private_id, baseline_last_sync)
    };

    let beta_before_ids: BTreeSet<String> = {
        let guard = beta_state.inner.read().await;
        beta_state
            .audit_snapshot_for(&guard, "org-beta")
            .expect("beta audit before")
            .into_iter()
            .map(|a| a.id)
            .collect()
    };

    let ready = call(
        &app,
        ALPHA_TOK,
        "/grdr.api.inventory.v1alpha1.InventoryService/CheckIntegrationReadiness",
        serde_json::to_value(CheckIntegrationReadinessRequest { id: integration_id }).unwrap(),
        &[],
    )
    .await;
    assert_eq!(ready.status, StatusCode::OK, "{}", ready.body);

    let created = call(
        &app,
        ALPHA_TOK,
        "/grdr.api.policy.v1alpha1.PolicyService/CreateRule",
        serde_json::to_value(CreateRuleRequest {
            pack_id: None,
            title: "Alpha Net Guard".into(),
            description: "Ask before plaintext http".into(),
            mode: mode_to_proto(Mode::Watch),
            min_grade: None,
            matcher: Some(RuleMatch {
                action_classes: vec![action_class_to_proto(ActionClass::NetRequest)],
                target_prefixes: vec!["http://".into()],
                target_contains: vec![],
                agents: vec![],
            }),
            reason_template: "Blocked HTTP".into(),
            cedar: None,
        })
        .unwrap(),
        &[],
    )
    .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    let rule_id = created.body["rule"]["id"]
        .as_str()
        .expect("rule id")
        .to_owned();

    let mode_updated = call(
        &app,
        ALPHA_TOK,
        "/grdr.api.policy.v1alpha1.PolicyService/UpdateRuleMode",
        serde_json::to_value(UpdateRuleModeRequest {
            id: rule_id.clone(),
            mode: mode_to_proto(Mode::Ask),
            replay_confirmed: Some(true),
        })
        .unwrap(),
        &[],
    )
    .await;
    assert_eq!(mode_updated.status, StatusCode::OK, "{}", mode_updated.body);

    let rule_updated = call(
        &app,
        ALPHA_TOK,
        "/grdr.api.policy.v1alpha1.PolicyService/UpdateRule",
        serde_json::to_value(UpdateRuleRequest {
            id: rule_id.clone(),
            title: Some("Alpha Net Guard v2".into()),
            ..Default::default()
        })
        .unwrap(),
        &[],
    )
    .await;
    assert_eq!(rule_updated.status, StatusCode::OK, "{}", rule_updated.body);

    // Cross-tenant (BETA_TOK) negative isolation checks before ALPHA_TOK decides/mutates Respond resources.
    for (rpc, body) in [
        (
            "/grdr.api.inventory.v1alpha1.InventoryService/CheckIntegrationReadiness",
            serde_json::to_value(CheckIntegrationReadinessRequest {
                id: private_integration_id.clone(),
            })
            .unwrap(),
        ),
        (
            "/grdr.api.response.v1alpha1.ResponseService/DecideApproval",
            serde_json::to_value(DecideApprovalRequest {
                id: "apr-alpha-neg-1".into(),
                approve: true,
                scope: Some(grant_scope_to_proto(GrantScope::Once)),
                note: Some("cross-tenant hijack".into()),
                actor: None,
            })
            .unwrap(),
        ),
        (
            "/grdr.api.response.v1alpha1.ResponseService/UpdateFinding",
            serde_json::to_value(UpdateFindingRequest {
                id: "fnd-alpha-neg-1".into(),
                lifecycle: finding_lifecycle_to_proto(FindingLifecycle::Resolved),
                note: Some("cross-tenant close".into()),
            })
            .unwrap(),
        ),
        (
            "/grdr.api.response.v1alpha1.ResponseService/SetKillSwitch",
            serde_json::to_value(SetKillSwitchRequest {
                action: KillAction::Freeze as i32,
                scope: KillScope::Device as i32,
                target_id: "dev-alpha-neg-1".into(),
                reason: "cross-tenant freeze".into(),
                duration_minutes: Some(15),
            })
            .unwrap(),
        ),
        (
            "/grdr.api.policy.v1alpha1.PolicyService/UpdateRuleMode",
            serde_json::to_value(UpdateRuleModeRequest {
                id: rule_id.clone(),
                mode: mode_to_proto(Mode::Block),
                replay_confirmed: Some(true),
            })
            .unwrap(),
        ),
        (
            "/grdr.api.policy.v1alpha1.PolicyService/UpdateRule",
            serde_json::to_value(UpdateRuleRequest {
                id: rule_id.clone(),
                title: Some("Hijacked Rule".into()),
                ..Default::default()
            })
            .unwrap(),
        ),
        (
            "/grdr.api.policy.v1alpha1.PolicyService/DeleteRule",
            serde_json::to_value(DeleteRuleRequest {
                id: rule_id.clone(),
            })
            .unwrap(),
        ),
        (
            "/grdr.api.policy.v1alpha1.PolicyService/ReplayRule",
            serde_json::to_value(ReplayRuleRequest {
                id: rule_id.clone(),
                candidate_mode: mode_to_proto(Mode::Block),
            })
            .unwrap(),
        ),
        (
            "/grdr.api.surfaces.v1alpha1.SurfaceService/ExplainReceipt",
            json!({ "reference": "rcpt-alpha-neg-1" }),
        ),
    ] {
        let tok = if rpc.ends_with("SetKillSwitch") || rpc.ends_with("UpdateFinding") {
            BETA_RESPONDER_TOK
        } else {
            BETA_TOK
        };
        let cross = call(&app, tok, rpc, body.clone(), &[]).await;
        assert_eq!(
            cross.status,
            StatusCode::FORBIDDEN,
            "cross `{rpc}`: {}",
            cross.body
        );
        let reply = call(&beta, tok, rpc, body, &[]).await;
        assert_eq!(
            reply.status,
            StatusCode::NOT_FOUND,
            "BETA `{rpc}` must return NOT_FOUND for ALPHA_TENANT resource: {}",
            reply.body
        );
    }

    // REST parity negative checks for BETA_TOK.
    for (idx, (method, path, body)) in [
        (
            axum::http::Method::PATCH,
            "/v1/findings/fnd-alpha-neg-1".to_owned(),
            Some(json!({ "lifecycle": "resolved" })),
        ),
        (
            axum::http::Method::POST,
            "/v1/approvals/apr-alpha-neg-1:decide".to_owned(),
            Some(json!({ "approve": true })),
        ),
        (
            axum::http::Method::PUT,
            "/v1/kill-switch".to_owned(),
            Some(json!({
                "action": "freeze",
                "scope": "session",
                "targetId": "sess-alpha-neg-1",
                "reason": "cross-tenant session freeze"
            })),
        ),
        (
            axum::http::Method::PATCH,
            format!("/v1/rules/{rule_id}"),
            Some(json!({ "title": "Hijacked" })),
        ),
        (
            axum::http::Method::POST,
            format!("/v1/rules/{rule_id}:mode"),
            Some(json!({ "mode": "block", "replayConfirmed": true })),
        ),
        (
            axum::http::Method::POST,
            format!("/v1/rules/{rule_id}:replay"),
            Some(json!({ "candidateMode": "block" })),
        ),
        (
            axum::http::Method::DELETE,
            format!("/v1/rules/{rule_id}"),
            None,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let tok = if path == "/v1/kill-switch" || path.starts_with("/v1/findings/") {
            BETA_RESPONDER_TOK
        } else {
            BETA_TOK
        };
        let auth_header = format!("Bearer {tok}");
        let raw_bytes = match body {
            Some(v) => v.to_string().into_bytes(),
            None => Vec::new(),
        };
        let has_body = !raw_bytes.is_empty();
        let src = if has_body {
            crate::confirm::test_support::pair_headers(&[
                ("authorization", &auth_header),
                ("content-type", "application/json"),
            ])
        } else {
            crate::confirm::test_support::pair_headers(&[("authorization", &auth_header)])
        };
        let confirm = crate::confirm::test_support::preview_confirm_headers(
            &beta,
            method.clone(),
            &path,
            &src,
            &raw_bytes,
        )
        .await;
        let mut builder = Request::builder()
            .method(method.clone())
            .uri(&path)
            .header(header::AUTHORIZATION, &auth_header)
            .header("idempotency-key", format!("neg-beta-{idx}"));
        if has_body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        for (k, v) in confirm {
            builder = builder.header(k, v);
        }
        let payload = if has_body {
            Body::from(raw_bytes)
        } else {
            Body::empty()
        };
        let resp = beta
            .clone()
            .oneshot(builder.body(payload).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let resp_body = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "BETA_TOK REST `{method} {path}` must return NOT_FOUND: {resp_body}"
        );
    }

    let beta_approvals = call(
        &beta,
        BETA_TOK,
        "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
        json!({}),
        &[],
    )
    .await;
    assert_eq!(beta_approvals.status, StatusCode::OK);
    assert!(!beta_approvals.body.to_string().contains("apr-alpha-neg-1"));
    let beta_findings = call(
        &beta,
        BETA_TOK,
        "/grdr.api.response.v1alpha1.ResponseService/ListFindings",
        json!({}),
        &[],
    )
    .await;
    assert_eq!(beta_findings.status, StatusCode::OK);
    assert!(!beta_findings.body.to_string().contains("fnd-alpha-neg-1"));
    let beta_packs = call(
        &beta,
        BETA_TOK,
        "/grdr.api.policy.v1alpha1.PolicyService/ListPacks",
        json!({}),
        &[],
    )
    .await;
    assert_eq!(beta_packs.status, StatusCode::OK);
    assert!(!beta_packs.body.to_string().contains(&rule_id));
    let beta_ints = call(
        &beta,
        BETA_TOK,
        "/grdr.api.inventory.v1alpha1.InventoryService/ListIntegrations",
        json!({}),
        &[],
    )
    .await;
    assert_eq!(beta_ints.status, StatusCode::OK);
    assert!(!beta_ints.body.to_string().contains(&private_integration_id));
    let beta_overview = call(
        &beta,
        BETA_TOK,
        "/grdr.api.overview.v1alpha1.OverviewService/GetOverview",
        json!({}),
        &[],
    )
    .await;
    assert_eq!(beta_overview.status, StatusCode::OK);
    assert_eq!(beta_overview.body["openFindings"].as_u64(), Some(0));
    assert_eq!(beta_overview.body["pendingApprovals"].as_u64(), Some(0));
    assert_eq!(beta_overview.body["openIncidents"].as_u64(), Some(0));

    let beta_rest_findings = call_rest(
        &beta,
        axum::http::Method::GET,
        BETA_TOK,
        "/v1/findings",
        None,
    )
    .await;
    assert_eq!(beta_rest_findings.status, StatusCode::OK);
    assert!(
        !beta_rest_findings
            .body
            .to_string()
            .contains("fnd-alpha-neg-1")
    );
    let beta_rest_approvals = call_rest(
        &beta,
        axum::http::Method::GET,
        BETA_TOK,
        "/v1/approvals",
        None,
    )
    .await;
    assert_eq!(beta_rest_approvals.status, StatusCode::OK);
    assert!(
        !beta_rest_approvals
            .body
            .to_string()
            .contains("apr-alpha-neg-1")
    );

    let decide_path = "/grdr.api.response.v1alpha1.ResponseService/DecideApproval";
    let decide_body = serde_json::to_value(DecideApprovalRequest {
        id: "apr-alpha-neg-1".into(),
        approve: true,
        scope: Some(grant_scope_to_proto(GrantScope::Once)),
        note: Some("alpha approved".into()),
        actor: None,
    })
    .unwrap();
    let chal = call(&app, ALPHA_TOK, "/v1/step-up:challenge", json!({}), &[]).await;
    assert_eq!(chal.status, StatusCode::OK, "{}", chal.body);
    let challenge = chal.body["challenge"]["challenge"]
        .as_str()
        .expect("step-up challenge")
        .to_owned();
    let sig = alpha_key.sign_bytes(
        crate::step_up::STEP_UP_DOMAIN,
        &crate::step_up::proof_payload(
            ALPHA_PRINCIPAL,
            &challenge,
            crate::step_up::ProofScope {
                method: "POST",
                path: decide_path,
                if_match: "",
                body_sha256: &grdr_crypto::sha256_hex(decide_body.to_string().as_bytes()),
            },
        ),
    );
    let decided = call(
        &app,
        ALPHA_TOK,
        decide_path,
        decide_body,
        &[
            (crate::step_up::CHALLENGE_HEADER, &challenge),
            (crate::step_up::PROOF_HEADER, &sig),
        ],
    )
    .await;
    assert_eq!(decided.status, StatusCode::OK, "{}", decided.body);

    let finding_updated = call(
        &app,
        ALPHA_RESPONDER_TOK,
        "/grdr.api.response.v1alpha1.ResponseService/UpdateFinding",
        serde_json::to_value(UpdateFindingRequest {
            id: "fnd-alpha-neg-1".into(),
            lifecycle: finding_lifecycle_to_proto(FindingLifecycle::Acknowledged),
            note: Some("alpha triaged".into()),
        })
        .unwrap(),
        &[],
    )
    .await;
    assert_eq!(
        finding_updated.status,
        StatusCode::OK,
        "{}",
        finding_updated.body
    );

    let ks = call(
        &app,
        ALPHA_RESPONDER_TOK,
        "/grdr.api.response.v1alpha1.ResponseService/SetKillSwitch",
        serde_json::to_value(SetKillSwitchRequest {
            action: KillAction::Freeze as i32,
            scope: KillScope::Session as i32,
            target_id: "sess-alpha-neg-1".into(),
            reason: "isolate alpha session".into(),
            duration_minutes: Some(15),
        })
        .unwrap(),
        &[],
    )
    .await;
    assert_eq!(ks.status, StatusCode::OK, "{}", ks.body);

    // BETA_RESPONDER_TOK kill switch release/freeze is isolated per org and never alters ALPHA_TENANT or DEFAULT_TENANT.
    let beta_ks = call(
        &beta,
        BETA_RESPONDER_TOK,
        "/grdr.api.response.v1alpha1.ResponseService/SetKillSwitch",
        serde_json::to_value(SetKillSwitchRequest {
            action: KillAction::Release as i32,
            scope: KillScope::Organisation as i32,
            target_id: "org-beta".into(),
            reason: "release beta only".into(),
            duration_minutes: None,
        })
        .unwrap(),
        &[],
    )
    .await;
    assert_eq!(beta_ks.status, StatusCode::OK, "{}", beta_ks.body);
    let alpha_ks_get = call(
        &app,
        ALPHA_TOK,
        "/grdr.api.response.v1alpha1.ResponseService/GetKillSwitch",
        json!({}),
        &[],
    )
    .await;
    assert_eq!(alpha_ks_get.status, StatusCode::OK);
    assert_eq!(
        alpha_ks_get.body["killSwitch"]["targetId"].as_str(),
        Some("sess-alpha-neg-1")
    );
    let beta_ks_rest = call_rest(
        &beta,
        axum::http::Method::GET,
        BETA_TOK,
        "/v1/kill-switch",
        None,
    )
    .await;
    assert_eq!(beta_ks_rest.status, StatusCode::OK);
    assert_eq!(
        beta_ks_rest.body["killSwitch"]["state"].as_str(),
        Some("KILL_STATE_INACTIVE")
    );

    let beta_wildcard_freeze = call(
        &beta,
        BETA_RESPONDER_TOK,
        "/grdr.api.response.v1alpha1.ResponseService/SetKillSwitch",
        serde_json::to_value(SetKillSwitchRequest {
            action: KillAction::Freeze as i32,
            scope: KillScope::Organisation as i32,
            target_id: "*".into(),
            reason: "fleet-wide org-beta containment".into(),
            duration_minutes: None,
        })
        .unwrap(),
        &[],
    )
    .await;
    assert_eq!(
        beta_wildcard_freeze.status,
        StatusCode::OK,
        "KillScope::Organisation with target_id `*` must succeed: {}",
        beta_wildcard_freeze.body
    );
    assert_eq!(
        beta_wildcard_freeze.body["killSwitch"]["targetId"].as_str(),
        Some("*")
    );
    assert_eq!(
        beta_wildcard_freeze.body["killSwitch"]["state"].as_str(),
        Some("KILL_STATE_FROZEN")
    );

    let beta_foreign_org = call(
        &beta,
        BETA_RESPONDER_TOK,
        "/grdr.api.response.v1alpha1.ResponseService/SetKillSwitch",
        serde_json::to_value(SetKillSwitchRequest {
            action: KillAction::Freeze as i32,
            scope: KillScope::Organisation as i32,
            target_id: ALPHA_TENANT.into(),
            reason: "foreign org probe".into(),
            duration_minutes: None,
        })
        .unwrap(),
        &[],
    )
    .await;
    assert_eq!(
        beta_foreign_org.status,
        StatusCode::NOT_FOUND,
        "KillScope::Organisation targeting a foreign org must fail: {}",
        beta_foreign_org.body
    );

    let beta_rest_body = json!({
        "action": "release",
        "scope": "organisation",
        "targetId": "*",
        "reason": "resume org-beta"
    })
    .to_string()
    .into_bytes();
    let beta_rest_auth = format!("Bearer {BETA_RESPONDER_TOK}");
    let beta_rest_src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &beta_rest_auth),
        ("content-type", "application/json"),
    ]);
    let beta_rest_confirm = crate::confirm::test_support::preview_confirm_headers(
        &beta,
        axum::http::Method::PUT,
        "/v1/kill-switch",
        &beta_rest_src,
        &beta_rest_body,
    )
    .await;
    let mut beta_rest_builder = Request::builder()
        .method(axum::http::Method::PUT)
        .uri("/v1/kill-switch")
        .header(header::AUTHORIZATION, &beta_rest_auth)
        .header(header::CONTENT_TYPE, "application/json")
        .header("idempotency-key", "idem-beta-wildcard-release");
    for (k, v) in beta_rest_confirm {
        beta_rest_builder = beta_rest_builder.header(k, v);
    }
    let beta_rest_req = beta_rest_builder.body(Body::from(beta_rest_body)).unwrap();
    let beta_rest_resp = beta.clone().oneshot(beta_rest_req).await.unwrap();
    let beta_rest_status = beta_rest_resp.status();
    let beta_rest_bytes = axum::body::to_bytes(beta_rest_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let beta_rest_release: Value = serde_json::from_slice(&beta_rest_bytes).unwrap_or(Value::Null);
    assert_eq!(beta_rest_status, StatusCode::OK, "{beta_rest_release}");
    assert_eq!(
        beta_rest_release["killSwitch"]["state"].as_str(),
        Some("KILL_STATE_INACTIVE")
    );

    let alpha_ks_still = call(
        &app,
        ALPHA_TOK,
        "/grdr.api.response.v1alpha1.ResponseService/GetKillSwitch",
        json!({}),
        &[],
    )
    .await;
    assert_eq!(
        alpha_ks_still.body["killSwitch"]["targetId"].as_str(),
        Some("sess-alpha-neg-1"),
        "org-beta wildcard freeze/release must leave ALPHA_TENANT kill switch intact"
    );

    // Verify per-org isolation across packs, integrations, grants, and kill switch in StoreData.
    {
        let data = state.inner.read().await;
        assert_eq!(
            data.integrations
                .first()
                .and_then(|i| i.last_sync_at.as_ref()),
            baseline_last_sync.as_ref(),
            "shared baseline integrations must stay unmodified"
        );
        assert!(
            !data
                .packs
                .iter()
                .flat_map(|p| &p.rules)
                .any(|r| r.id == rule_id),
            "ALPHA_TENANT custom rule must stay partitioned out of shared packs"
        );
        assert_eq!(
            data.kill_switch,
            grdr_model::KillSwitchState::Inactive,
            "DEFAULT_TENANT kill_switch must remain Inactive"
        );
        assert_eq!(data.grants.len(), 1);
    }

    let deleted_alpha_rule = call(
        &app,
        ALPHA_TOK,
        "/grdr.api.policy.v1alpha1.PolicyService/DeleteRule",
        serde_json::to_value(DeleteRuleRequest {
            id: rule_id.clone(),
        })
        .unwrap(),
        &[],
    )
    .await;
    assert_eq!(
        deleted_alpha_rule.status,
        StatusCode::PRECONDITION_FAILED,
        "ALPHA_TOK direct delete should reach approval gate rather than NOT_FOUND: {}",
        deleted_alpha_rule.body
    );
    let restored_alpha_rule = call(
        &app,
        ALPHA_TOK,
        "/grdr.api.policy.v1alpha1.PolicyService/UpdateRule",
        serde_json::to_value(UpdateRuleRequest {
            id: rule_id,
            title: Some("Alpha Net Guard v3".into()),
            ..Default::default()
        })
        .unwrap(),
        &[],
    )
    .await;
    assert_eq!(
        restored_alpha_rule.status,
        StatusCode::OK,
        "{}",
        restored_alpha_rule.body
    );

    let mut live_events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        live_events.push(ev);
    }
    let bad_tenants: Vec<(&str, &str)> = live_events
        .iter()
        .filter(|ev| ev.tenant != ALPHA_TENANT && ev.tenant != "org-beta")
        .map(|ev| (ev.tenant.as_str(), ev.event.topic.as_str()))
        .collect();
    assert!(
        bad_tenants.is_empty(),
        "unexpected default-tenant live events: {bad_tenants:?}"
    );
    assert!(
        !live_events
            .iter()
            .any(|ev| ev.event.topic == "kill_switch.updated"
                && ev.event.summary.contains("release beta only")
                && ev.tenant == ALPHA_TENANT),
        "org-beta kill_switch live event leaked to org-alpha"
    );
    for topic in [
        "policy.changed",
        "approval.decided",
        "finding.updated",
        "kill_switch.updated",
    ] {
        assert!(
            live_events
                .iter()
                .any(|ev| ev.event.topic == topic && ev.tenant == ALPHA_TENANT),
            "expected `{topic}` live event scoped to `{ALPHA_TENANT}`"
        );
    }

    let guard = state.inner.read().await;
    let beta_guard = beta_state.inner.read().await;
    let alpha_audit = state
        .audit_snapshot_for(&guard, ALPHA_TENANT)
        .expect("alpha audit");
    let beta_after = beta_state
        .audit_snapshot_for(&beta_guard, "org-beta")
        .expect("beta audit after");
    let leaked_from_alpha: Vec<_> = beta_after
        .into_iter()
        .filter(|a| {
            !beta_before_ids.contains(&a.id) && a.organisation.as_deref() == Some(ALPHA_TENANT)
        })
        .collect();
    assert!(
        leaked_from_alpha.is_empty(),
        "unexpected ALPHA_TENANT entries leaked into beta: {leaked_from_alpha:?}"
    );
    assert!(
        alpha_audit
            .iter()
            .all(|a| a.organisation.as_deref() == Some(ALPHA_TENANT))
    );
    for kind in [
        "integration.readiness.checked",
        "policy.rule.created",
        "policy.rule.mode_updated",
        "policy.rule.updated",
        "approval.granted",
        "finding.lifecycle_updated",
        "kill_switch.updated",
    ] {
        assert!(
            alpha_audit.iter().any(|a| a.kind == kind),
            "expected `{kind}` in ALPHA_TENANT audit snapshot"
        );
    }
}

#[tokio::test]
async fn multi_org_device_admin_checkin_rotation_denials_and_ingest_scope_to_owning_org() {
    use grdr_crypto::SigningKeypair;
    use grdr_model::{
        ActionClass, BatchEventsInput, CheckinRefusal, ControlPoint, DecideInput, DecisionReceipt,
        DeviceCheckinRequest, InstallProfile, KeyPurpose, Mode, SigningKeypairExt as _, Verdict,
    };
    use grdr_wire::device_request::{
        CHECKIN_PATH, INGEST_PATH, NEXT_DEVICE_KEY_DOMAIN, ROTATE_DEVICE_KEY_PATH,
        next_device_key_payload,
    };

    use crate::device_auth_tests::{TestEndpoint, post, test_key};

    let state = AppState::init(StorageBackend::Memory, true)
        .unwrap()
        .with_placed_fleet_key();
    let app = app_with(state.clone(), 1024 * 1024);
    let (beta_state, beta) = beta_state_and_app(false);

    let ep = TestEndpoint::named(&state, "alpha-owned-device");
    ep.enrol(&app, &state, "alpha-owned-host").await;
    state
        .bind_test_device_org(&ep.id, ALPHA_TENANT)
        .expect("bind device credential to org-alpha");
    {
        let mut guard = state.inner.write().await;
        guard
            .respond
            .register_tenant_binding(ALPHA_TENANT, Some("sess-alpha-eval"), Some(&ep.id))
            .expect("bind device and session to org-alpha");
    }

    let beta_before_ids: std::collections::BTreeSet<String> = {
        let guard = beta_state.inner.read().await;
        beta_state
            .audit_snapshot_for(&guard, "org-beta")
            .expect("beta audit before")
            .into_iter()
            .map(|e| e.id)
            .collect()
    };

    let mut rx = state.live_tx.subscribe();

    // 1. Check-in with a refusal emits device.checkin_refused audit + live event under org-alpha,
    // and receives org-alpha's kill switch rather than DEFAULT_TENANT's.
    let ks_alpha = call(
        &app,
        ALPHA_RESPONDER_TOK,
        "/grdr.api.response.v1alpha1.ResponseService/SetKillSwitch",
        json!({
            "action": "KILL_ACTION_FREEZE",
            "scope": "KILL_SCOPE_ORGANISATION",
            "targetId": ALPHA_TENANT,
            "reason": "alpha containment",
            "durationMinutes": 10
        }),
        &[],
    )
    .await;
    assert_eq!(ks_alpha.status, StatusCode::OK, "{}", ks_alpha.body);

    let req_checkin = ep.endpoint_request(&state, CHECKIN_PATH, b"{}");
    let checkin_reply = state
        .checkin_device(
            &req_checkin,
            DeviceCheckinRequest {
                device_id: Some(ep.id.clone()),
                hostname: "alpha-owned-host".into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                install_profile: InstallProfile::Protected,
                daemon_version: "0.1.0".into(),
                hook_effective: true,
                agents: Vec::new(),
                mcp_servers: Vec::new(),
                artifacts: Vec::new(),
                user_id: None,
                user_display: None,
                device_public_key: Some(ep.key.public_info_for(&KeyPurpose::DEVICE_REPORTED)),
                last_refusal: Some(CheckinRefusal {
                    code: grdr_model::error::CODE_STORE_IO.into(),
                    refused_at: jiff::Timestamp::now(),
                }),
                server_tls: None,
                leaving: false,
            },
            jiff::Timestamp::now(),
        )
        .await
        .expect("checkin");
    assert_ne!(
        checkin_reply.kill_switch,
        grdr_model::KillSwitchState::Inactive
    );

    // 2. Key rotation denial + success both stamp owning org-alpha rather than DEFAULT_TENANT.
    let rogue_key = test_key("rogue-rotation-signer");
    let next_ep = TestEndpoint::with_key(&state, test_key("alpha-next-key"), ep.id.clone());
    let next_key_info = next_ep.key.public_info_for(&KeyPurpose::DEVICE_REPORTED);
    let payload = next_device_key_payload(
        state.fleet_replies.deployment_id(),
        &ep.id,
        ep.key.key_id(),
        &next_key_info,
    )
    .expect("rotation payload");
    let rot_req = |old: &SigningKeypair| {
        json!({
            "deviceId": ep.id,
            "newKey": next_key_info,
            "oldKeySignatureB64": old.sign_bytes(NEXT_DEVICE_KEY_DOMAIN, &payload),
            "newKeySignatureB64": next_ep.key.sign_bytes(NEXT_DEVICE_KEY_DOMAIN, &payload),
        })
    };
    let (denied_rot_status, _) = post(
        &app,
        ep.request(ROTATE_DEVICE_KEY_PATH, &rot_req(&rogue_key), None),
    )
    .await;
    assert_eq!(denied_rot_status, StatusCode::UNAUTHORIZED);
    let (ok_rot_status, ok_rot_body) = post(
        &app,
        ep.request(ROTATE_DEVICE_KEY_PATH, &rot_req(&ep.key), None),
    )
    .await;
    assert_eq!(ok_rot_status, StatusCode::OK, "{ok_rot_body}");

    // 3. audit_denial from an authenticated device proof attributes the denial to org-alpha.
    let bad_req = next_ep.endpoint_request(&state, INGEST_PATH, b"{}");
    let denied_ingest = crate::device_auth::audit_denial::<()>(
        &state,
        "device.ingest_denied",
        &bad_req,
        Err(crate::store::device_credentials::invalid_proof()),
    )
    .await;
    assert!(denied_ingest.is_err());

    // Unauthenticated denials (org_id: None) never surface in DEFAULT_TENANT's audit snapshot.
    state
        .audit_endpoint(
            "device.enrol_denied",
            "unauthenticated",
            "",
            grdr_wire::device_request::DEVICE_NOT_ENROLLED,
        )
        .await
        .expect("unauth audit");

    // 4. evaluate_and_record + ingest_batch route live events and rule hits strictly to org-alpha.
    let eval_receipt = state
        .evaluate_and_record(
            DecideInput {
                session_id: Some("sess-alpha-eval".into()),
                device_id: Some(ep.id.clone()),
                device_name: Some("alpha-owned-host".into()),
                agent_name: "claude-code".into(),
                action_class: ActionClass::FileRead,
                control_point: Some(ControlPoint::Hook),
                target: "/Users/alpha/.env".into(),
                summary: None,
            },
            ALPHA_PRINCIPAL,
        )
        .await
        .expect("evaluate_and_record");
    assert_eq!(eval_receipt.device_id, ep.id);

    let mut batch_receipt = DecisionReceipt {
        receipt_id: "rcpt-alpha-batch-1".into(),
        attempt_id: "att-alpha-batch-1".into(),
        session_id: "sess-alpha-eval".into(),
        device_id: ep.id.clone(),
        agent_name: "claude-code".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: "echo alpha".into(),
        verdict: Verdict::Allow,
        would_be: None,
        rule_id: None,
        pack_id: None,
        mode_applied: Some(Mode::Watch),
        grant_id: None,
        reason: "Observed".into(),
        next_step: "None".into(),
        receipt_digest: "dig-alpha-batch-1".into(),
        decided_at: jiff::Timestamp::now(),
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    };
    next_ep.key.sign_receipt(&mut batch_receipt).expect("sign");
    let ingest_req = next_ep.endpoint_request(&state, INGEST_PATH, b"{}");
    let ingested = state
        .ingest_batch(
            &ingest_req,
            BatchEventsInput {
                device_id: ep.id.clone(),
                attempts: Vec::new(),
                receipts: vec![batch_receipt],
            },
        )
        .await
        .expect("ingest_batch");
    assert_eq!(ingested.accepted, 1);

    // 4b. An org-alpha device carrying a session_id owned by org-beta cannot inject into org-beta
    // or pollute org-beta rule hit counters / packs_by_org / org-alpha approvals.
    let (beta_rule_id, beta_approvals_before, alpha_approvals_before, beta_hits_before) = {
        let mut guard = state.inner.write().await;
        guard
            .respond
            .session_orgs
            .insert("sess-beta-shared-neg".into(), "org-beta".into());
        let rid = guard
            .packs_for("org-beta")
            .iter()
            .flat_map(|p| &p.rules)
            .find(|r| r.id == "essentials.credential-stores")
            .or_else(|| {
                guard
                    .packs_for("org-beta")
                    .iter()
                    .flat_map(|p| &p.rules)
                    .next()
            })
            .map(|r| r.id.clone())
            .expect("rule id");
        let beta_hits = guard
            .rule_hits_by_org
            .get("org-beta")
            .and_then(|m| m.get(&rid))
            .map_or(0, |c| c.hits);
        let beta_apps = guard
            .approvals
            .iter()
            .filter(|a| a.session_id == "sess-beta-shared-neg")
            .count();
        (rid, beta_apps, guard.approvals.len(), beta_hits)
    };
    let mut forged_session_receipt = DecisionReceipt {
        receipt_id: "rcpt-alpha-forged-beta-sess".into(),
        attempt_id: "att-alpha-forged-beta-sess".into(),
        session_id: "sess-beta-shared-neg".into(),
        device_id: ep.id.clone(),
        agent_name: "claude-code".into(),
        action_class: ActionClass::FileRead,
        control_point: ControlPoint::Hook,
        target: "/Users/alpha/.ssh/id_rsa".into(),
        verdict: Verdict::StepUp,
        would_be: None,
        rule_id: Some(beta_rule_id.clone()),
        pack_id: Some("pack-essentials-slice0".into()),
        mode_applied: Some(Mode::Ask),
        grant_id: None,
        reason: "Cross-org probe".into(),
        next_step: "Blocked".into(),
        receipt_digest: "dig-forged-beta-sess".into(),
        decided_at: jiff::Timestamp::now(),
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    };
    next_ep
        .key
        .sign_receipt(&mut forged_session_receipt)
        .expect("sign forged receipt");
    let forged_req = next_ep.endpoint_request(&state, INGEST_PATH, b"{}");
    let forged_err = state
        .ingest_batch(
            &forged_req,
            BatchEventsInput {
                device_id: ep.id.clone(),
                attempts: Vec::new(),
                receipts: vec![forged_session_receipt],
            },
        )
        .await
        .expect_err("org-alpha device must not ingest into org-beta owned session");
    assert_eq!(
        forged_err.code,
        crate::store::device_credentials::CODE_DEVICE_FORBIDDEN
    );
    {
        let guard = state.inner.read().await;
        assert!(
            !guard.packs_by_org.contains_key("org-beta"),
            "rejected shared session ingest must not fork org-beta packs_by_org"
        );
        let beta_hits_after = guard
            .rule_hits_by_org
            .get("org-beta")
            .and_then(|m| m.get(&beta_rule_id))
            .map_or(0, |c| c.hits);
        assert_eq!(beta_hits_after, beta_hits_before);
        assert_eq!(guard.approvals.len(), alpha_approvals_before);
        assert_eq!(
            guard
                .approvals
                .iter()
                .filter(|a| a.session_id == "sess-beta-shared-neg")
                .count(),
            beta_approvals_before
        );
    }

    // 5. Device admin: BETA_TOK cannot touch ALPHA_TENANT's router or device; ALPHA_TOK succeeds.
    let rep_ep = TestEndpoint::with_key(&state, test_key("alpha-replacement"), ep.id.clone());
    let rep_proto_key = grdr_model::proto_conv::key_to_proto(
        &rep_ep.key.public_info_for(&KeyPurpose::DEVICE_REPORTED),
    );
    let rev_cross = call(
        &app,
        BETA_TOK,
        "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDevice",
        json!({ "deviceId": ep.id }),
        &[],
    )
    .await;
    assert_eq!(
        rev_cross.status,
        StatusCode::FORBIDDEN,
        "{}",
        rev_cross.body
    );
    let rev_denied = call(
        &beta,
        BETA_TOK,
        "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDevice",
        json!({ "deviceId": ep.id }),
        &[],
    )
    .await;
    assert_eq!(
        rev_denied.status,
        StatusCode::NOT_FOUND,
        "{}",
        rev_denied.body
    );
    let reenrol_denied = call(
        &beta,
        BETA_TOK,
        "/grdr.api.inventory.v1alpha1.InventoryService/AllowDeviceReenrolment",
        json!({ "deviceId": ep.id, "replacementKey": rep_proto_key }),
        &[],
    )
    .await;
    assert_eq!(
        reenrol_denied.status,
        StatusCode::NOT_FOUND,
        "{}",
        reenrol_denied.body
    );

    let rev_ok = call(
        &app,
        ALPHA_TOK,
        "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDevice",
        json!({ "deviceId": ep.id }),
        &[],
    )
    .await;
    assert_eq!(rev_ok.status, StatusCode::OK, "{}", rev_ok.body);
    let reenrol_ok = call(
        &app,
        ALPHA_TOK,
        "/grdr.api.inventory.v1alpha1.InventoryService/AllowDeviceReenrolment",
        json!({ "deviceId": ep.id, "replacementKey": rep_proto_key }),
        &[],
    )
    .await;
    assert_eq!(reenrol_ok.status, StatusCode::OK, "{}", reenrol_ok.body);

    let mut live = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        live.push(ev);
    }
    assert!(!live.is_empty());
    assert!(
        live.iter().all(|ev| ev.tenant == ALPHA_TENANT),
        "all multi-org device/verdict/ingest live events must target {ALPHA_TENANT}: {:?}",
        live.iter()
            .map(|ev| (&ev.tenant, &ev.event.topic))
            .collect::<Vec<_>>()
    );
    for topic in ["inventory.device", "session.verdict", "uplink.batch"] {
        assert!(
            live.iter().any(|ev| ev.event.topic == topic),
            "expected live topic `{topic}` in {ALPHA_TENANT}"
        );
    }

    let guard = state.inner.read().await;
    let beta_guard = beta_state.inner.read().await;
    let alpha_audit = state
        .audit_snapshot_for(&guard, ALPHA_TENANT)
        .expect("alpha audit");
    let beta_after = beta_state
        .audit_snapshot_for(&beta_guard, "org-beta")
        .expect("beta audit");
    let leaked: Vec<_> = beta_after
        .iter()
        .filter(|e| !beta_before_ids.contains(&e.id) || e.kind == "device.enrol_denied")
        .collect();
    assert!(
        leaked.is_empty(),
        "no alpha or unauthenticated entry may enter beta snapshot: {leaked:?}"
    );
    for kind in [
        "device.checkin_refused",
        "device.rotation_denied",
        "device.key_rotated",
        "device.ingest_denied",
        "device.revoked",
        "device.reenrolment_allowed",
    ] {
        assert!(
            alpha_audit.iter().any(|e| e.kind == kind),
            "expected `{kind}` in org-alpha audit"
        );
    }
}
