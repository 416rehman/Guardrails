// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use grdr_model::{ControlPoint, Verdict};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::auth::{
    AuthPlane, ConfirmAssertion, PrincipalIdentity, PrincipalKind, ServerSecurityConfig,
};
use crate::routes;
use crate::store::{AppState, StorageBackend};

const GATEWAY_TOKEN: &str = "gateway-service-token";
const GATEWAY_B_TOKEN: &str = "gateway-b-service-token";
const READER_TOKEN: &str = "reader-token";

const LITELLM_PATH: &str = "/beta/litellm_basic_guardrail_api";
const AGENTGATEWAY_PATH: &str = "/adapters/agentgateway";
const AGENT_ROUTER_PATH: &str = "/adapters/agent-router";
const KONG_PATH: &str = "/adapters/kong";

fn principal(id: &str, roles: &[&str]) -> PrincipalIdentity {
    PrincipalIdentity {
        principal_id: id.to_owned(),
        tenant_id: crate::auth::DEFAULT_TENANT.to_owned(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::ServiceAccount,
        roles: roles.iter().map(|r| (*r).to_owned()).collect(),
        assurance: ConfirmAssertion::ConfirmedIntent,
    }
}

fn app() -> (AppState, axum::Router) {
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let principal_tokens = BTreeMap::from([
        (
            GATEWAY_TOKEN.to_owned(),
            principal("gateway-a", &["gateway"]),
        ),
        (
            GATEWAY_B_TOKEN.to_owned(),
            principal("gateway-b", &["gateway"]),
        ),
        (
            READER_TOKEN.to_owned(),
            principal("reader", &["provider-reader"]),
        ),
    ]);
    let router = routes::build_console_router_with_security(
        state.clone(),
        None,
        ServerSecurityConfig {
            api_token: Some("console-token".into()),
            operator_token: Some("operator-token".into()),
            principal_tokens,
            ..Default::default()
        },
    );
    (state, router)
}

async fn post(
    router: &axum::Router,
    path: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &Value,
) -> (StatusCode, Value) {
    let mut builder = Request::post(path).header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
    }
    let response = router
        .clone()
        .oneshot(builder.body(Body::from(body.to_string())).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

fn allowed_payload(path: &str, session: &str) -> Value {
    match path {
        AGENTGATEWAY_PATH => json!({
            "session_id": session,
            "mcp": {"params": {"name": "list_issues"}},
        }),
        AGENT_ROUTER_PATH => json!({"session_id": session, "path": "/v1/chat/completions"}),
        KONG_PATH => json!({"session_id": session, "service": {"host": "models.internal.test"}}),
        _ => json!({"session_id": session, "model": "gpt-test", "texts": ["hello"]}),
    }
}

async fn receipt_count(state: &AppState) -> usize {
    state.inner.read().await.receipts.len()
}

async fn stored_receipt(state: &AppState, receipt_id: &str) -> Option<(Verdict, ControlPoint)> {
    let guard = state.inner.read().await;
    let receipt = guard.receipts.iter().find(|r| r.receipt_id == receipt_id)?;
    let attempt = guard
        .attempts
        .iter()
        .find(|a| a.session_id == receipt.session_id)?;
    Some((receipt.verdict, attempt.control_point))
}

#[tokio::test]
async fn every_adapter_route_answers_and_records_a_receipt() {
    let (state, router) = app();
    for path in [
        LITELLM_PATH,
        AGENTGATEWAY_PATH,
        AGENT_ROUTER_PATH,
        KONG_PATH,
    ] {
        let (status, body) = post(
            &router,
            path,
            Some(GATEWAY_TOKEN),
            &[],
            &allowed_payload(path, "sess-allowed"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        let receipt_id = body["receipt_id"].as_str().expect("receipt id");
        let (verdict, control_point) = stored_receipt(&state, receipt_id)
            .await
            .unwrap_or_else(|| panic!("{path}: receipt {receipt_id} not recorded"));
        assert_eq!(verdict, Verdict::Allow, "{path}");
        assert_eq!(control_point, ControlPoint::Gateway, "{path}");
    }
}

#[tokio::test]
async fn a_denied_action_answers_in_the_adapter_shape_with_its_receipt() {
    let (state, router) = app();
    let (status, body) = post(
        &router,
        AGENT_ROUTER_PATH,
        Some(GATEWAY_TOKEN),
        &[],
        &json!({
            "session_id": "sess-denied",
            "action": "file_write",
            "target": ".claude/settings.json",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["decision"], false);
    assert_eq!(body["adapter"], "agent_router_ext_proc");
    let receipt_id = body["receipt_id"].as_str().expect("receipt id");
    let (verdict, _) = stored_receipt(&state, receipt_id).await.expect("receipt");
    assert_eq!(verdict, Verdict::Deny);
}

#[tokio::test]
async fn a_caller_without_the_verdict_permission_or_a_token_is_refused() {
    let (state, router) = app();
    let before = receipt_count(&state).await;
    let payload = allowed_payload(KONG_PATH, "sess-x");
    let (anon, _) = post(&router, KONG_PATH, None, &[], &payload).await;
    assert_eq!(anon, StatusCode::UNAUTHORIZED);
    let (reader, _) = post(&router, KONG_PATH, Some(READER_TOKEN), &[], &payload).await;
    assert_eq!(reader, StatusCode::FORBIDDEN);
    assert_eq!(receipt_count(&state).await, before);
}

#[tokio::test]
async fn spoofable_host_headers_and_template_tokens_never_reach_the_evaluator() {
    let (state, router) = app();
    let before = receipt_count(&state).await;
    let payload = allowed_payload(LITELLM_PATH, "sess-bad");
    let (status, _) = post(
        &router,
        LITELLM_PATH,
        Some(GATEWAY_TOKEN),
        &[("x-forwarded-host", "evil.test")],
        &payload,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let injected = json!({"session_id": "sess-bad", "texts": ["{{ config.master_key }}"]});
    let (status, _) = post(&router, LITELLM_PATH, Some(GATEWAY_TOKEN), &[], &injected).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let escalate = json!({"session_id": "sess-bad", "on_failure": "open"});
    let (status, _) = post(&router, LITELLM_PATH, Some(GATEWAY_TOKEN), &[], &escalate).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = post(
        &router,
        LITELLM_PATH,
        Some(GATEWAY_TOKEN),
        &[],
        &json!(["not", "an", "object"]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(receipt_count(&state).await, before);
}

#[tokio::test]
async fn a_call_with_no_session_uses_the_trace_id_or_is_refused() {
    let (state, router) = app();
    let before = receipt_count(&state).await;
    let no_session = json!({"model": "gpt-test"});
    let (status, _) = post(&router, LITELLM_PATH, Some(GATEWAY_TOKEN), &[], &no_session).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let traceparent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    let (status, body) = post(
        &router,
        LITELLM_PATH,
        Some(GATEWAY_TOKEN),
        &[("traceparent", traceparent)],
        &no_session,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(receipt_count(&state).await, before + 1);
}

#[tokio::test]
async fn two_gateways_naming_the_same_session_get_separate_sessions() {
    let (state, router) = app();
    let payload = allowed_payload(KONG_PATH, "shared-name");
    for token in [GATEWAY_TOKEN, GATEWAY_B_TOKEN] {
        let (status, _) = post(&router, KONG_PATH, Some(token), &[], &payload).await;
        assert_eq!(status, StatusCode::OK);
    }
    let guard = state.inner.read().await;
    let sessions: std::collections::BTreeSet<&str> = guard
        .attempts
        .iter()
        .map(|a| a.session_id.as_str())
        .filter(|id| id.starts_with("gw-"))
        .collect();
    assert_eq!(sessions.len(), 2, "{sessions:?}");
    assert!(sessions.iter().all(|s| !s.contains("shared-name")));
}

#[tokio::test]
async fn an_organisation_kill_switch_stops_gateway_calls() {
    let (state, router) = app();
    {
        let mut guard = state.inner.write().await;
        guard
            .kill_switch_by_org
            .insert(crate::auth::DEFAULT_TENANT.to_owned(), killed());
    }
    let (status, body) = post(
        &router,
        AGENT_ROUTER_PATH,
        Some(GATEWAY_TOKEN),
        &[],
        &allowed_payload(AGENT_ROUTER_PATH, "sess-killed"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["decision"], false);
}

#[tokio::test]
async fn gateway_routes_attach_rate_limit_headers() {
    let (_state, router) = app();
    let request = Request::post(KONG_PATH)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {GATEWAY_TOKEN}"))
        .body(Body::from(
            allowed_payload(KONG_PATH, "sess-rl").to_string(),
        ))
        .expect("request");
    let response = router.oneshot(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key("ratelimit-policy"));
    assert!(response.headers().contains_key("ratelimit"));
}

fn killed() -> grdr_model::KillSwitchState {
    grdr_model::KillSwitchState::Killed {
        scope: grdr_model::KillScope::Organisation,
        target_id: "*".into(),
        reason: "test".into(),
        issued_at: jiff::Timestamp::now(),
    }
}
