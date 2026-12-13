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

use crate::auth::{AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig};
use crate::routes;
use crate::store::access_audit::{AccessChannel, AccessRecord};
use crate::store::{AppState, StorageBackend};

#[path = "rpc_contract_hardening_tests.rs"]
mod hardening;

const ALPHA_TOK: &str = "alpha-admin-token";
const ALPHA_TENANT: &str = "org-alpha";
const ALPHA_PRINCIPAL: &str = "admin@alpha.example";
const BETA_TOK: &str = "beta-admin-token";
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
    for (token, principal, tenant) in [
        (ALPHA_TOK, ALPHA_PRINCIPAL, ALPHA_TENANT),
        (BETA_TOK, "admin@beta.example", "org-beta"),
        (SECOND_ADMIN_TOK, "second@default.example", "org-default"),
    ] {
        principal_tokens.insert(
            token.to_owned(),
            PrincipalIdentity {
                principal_id: principal.to_owned(),
                tenant_id: tenant.to_owned(),
                plane: AuthPlane::Console,
                scopes: vec!["*".into()],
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

async fn call(app: &Router, token: &str, path: &str, body: Value, extra: &[(&str, &str)]) -> Reply {
    let mut builder = Request::post(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1");
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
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

    let other_org = call(
        &app,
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
async fn idempotency_key_replays_the_first_response_and_refuses_a_different_payload() {
    let (_state, app) = app();
    let create = json!({"label": "Pilot", "wave": "wave-1", "installProfile": "enforced", "maxUses": 5, "ttlDays": 7});
    let keyed = [
        ("idempotency-key", "create-pilot-key"),
        ("x-grdr-confirm", "confirmed"),
    ];

    let first = call(&app, CONSOLE_TOK, CREATE_KEY, create.clone(), &keyed).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let replay = call(&app, CONSOLE_TOK, CREATE_KEY, create.clone(), &keyed).await;
    assert_eq!(replay.status, StatusCode::OK);
    assert_eq!(replay.body, first.body, "the replay is the first response");
    assert_eq!(replay.headers["idempotent-replay"], "true");

    let config = call(&app, CONSOLE_TOK, CONNECT_CONFIG, json!({}), &[]).await;
    let created_id = first.body["key"]["id"].as_str().unwrap().to_owned();
    let copies = config.body["deploymentKeys"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["label"] == "Pilot")
        .count();
    assert_eq!(copies, 1, "the retry created no second key ({created_id})");

    let changed = json!({"label": "Other", "wave": "wave-1", "installProfile": "enforced", "maxUses": 5, "ttlDays": 7});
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
    state
        .inner
        .write()
        .await
        .user_directory
        .push(crate::store::users::DirectoryUserRecord {
            id: "usr_contract".into(),
            display_name: "Contract User".into(),
            email: "contract@alpha.example".into(),
            department: "Platform".into(),
            idp_source: "scim".into(),
            pseudonym_id: "prn_contract".into(),
        });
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
    let stolen = call(
        &app,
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
        let alpha_audit = state
            .audit_snapshot_for(&guard, ALPHA_TENANT)
            .expect("alpha audit");
        let default_audit = state
            .audit_snapshot_for(&guard, crate::auth::DEFAULT_TENANT)
            .expect("default audit");
        assert!(
            alpha_audit.iter().any(|a| {
                a.kind == "operation.cancelled" && a.org_id.as_deref() == Some(ALPHA_TENANT)
            }),
            "expected operation.cancelled in ALPHA_TENANT audit snapshot"
        );
        assert!(
            !default_audit.iter().any(|a| {
                a.kind == "operation.cancelled" || a.org_id.as_deref() == Some(ALPHA_TENANT)
            }),
            "unexpected operation.cancelled or alpha audit entry in DEFAULT_TENANT"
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
        &app,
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
        ActionClass, ApprovalGrade, ApprovalRequest, ApprovalState, Finding, FindingClass,
        FindingLifecycle, FindingSeverity, GrantScope, Mode,
    };
    use grdr_proto::api::inventory::CheckIntegrationReadinessRequest;
    use grdr_proto::api::policy::{CreateRuleRequest, UpdateRuleModeRequest, UpdateRuleRequest};
    use grdr_proto::api::response::{
        DecideApprovalRequest, SetKillSwitchRequest, UpdateFindingRequest,
    };
    use grdr_proto::common::{KillAction, KillScope, RuleMatch};

    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let app = app_with(state.clone(), 1024 * 1024);
    let mut rx = state.live_tx.subscribe();

    let now = jiff::Timestamp::now();
    let future = jiff::Timestamp::from_second(now.as_second() + 3600).unwrap();
    let integration_id = {
        let mut data = state.inner.write().await;
        let integration_id = data
            .integrations
            .first()
            .map(|i| i.id.clone())
            .expect("demo integration");
        data.approvals.push(ApprovalRequest {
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
            required_grade: ApprovalGrade::G2,
            reason: "secret path read".into(),
            requested_at: now,
            state: ApprovalState::Pending { expires_at: future },
        });
        data.findings.push(Finding {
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
        integration_id
    };

    let default_before_ids: BTreeSet<String> = {
        let guard = state.inner.read().await;
        state
            .audit_snapshot_for(&guard, crate::auth::DEFAULT_TENANT)
            .expect("default audit before")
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
            id: rule_id,
            title: Some("Alpha Net Guard v2".into()),
            ..Default::default()
        })
        .unwrap(),
        &[],
    )
    .await;
    assert_eq!(rule_updated.status, StatusCode::OK, "{}", rule_updated.body);

    let decided = call(
        &app,
        ALPHA_TOK,
        "/grdr.api.response.v1alpha1.ResponseService/DecideApproval",
        serde_json::to_value(DecideApprovalRequest {
            id: "apr-alpha-neg-1".into(),
            approve: true,
            scope: Some(grant_scope_to_proto(GrantScope::Once)),
            note: Some("alpha approved".into()),
            actor: None,
        })
        .unwrap(),
        &[],
    )
    .await;
    assert_eq!(decided.status, StatusCode::OK, "{}", decided.body);

    let finding_updated = call(
        &app,
        ALPHA_TOK,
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
        ALPHA_TOK,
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

    let mut live_events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        live_events.push(ev);
    }
    let bad_tenants: Vec<(&str, &str)> = live_events
        .iter()
        .filter(|ev| ev.tenant != ALPHA_TENANT)
        .map(|ev| (ev.tenant.as_str(), ev.event.topic.as_str()))
        .collect();
    assert!(
        bad_tenants.is_empty(),
        "unexpected non-alpha live events: {bad_tenants:?}"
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
    let alpha_audit = state
        .audit_snapshot_for(&guard, ALPHA_TENANT)
        .expect("alpha audit");
    let default_after = state
        .audit_snapshot_for(&guard, crate::auth::DEFAULT_TENANT)
        .expect("default audit after");
    let leaked_into_default: Vec<_> = default_after
        .into_iter()
        .filter(|a| !default_before_ids.contains(&a.id))
        .collect();
    assert!(
        leaked_into_default.is_empty(),
        "unexpected entries leaked into DEFAULT_TENANT: {leaked_into_default:?}"
    );
    assert!(
        alpha_audit
            .iter()
            .all(|a| a.org_id.as_deref() == Some(ALPHA_TENANT))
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
