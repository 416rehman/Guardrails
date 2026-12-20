// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cloud gateway HTTP handlers (`POST /v1/guard`, AuthZEN v1.0 `/access/v1/evaluation`,
//! LiteLLM `/beta/litellm_basic_guardrail_api`, `agentgateway`, `Agent Router`, `Kong`)
//! and `GET /v1/gateway/assurance`.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use grdr_llm_proto::providers::{SigV4Metadata, parse_sigv4_request, resolve_sigv4_verdict};
use grdr_model::eval::ObligationKind;
use grdr_model::{ActionAttempt, ActionClass, ControlPoint, ProvenanceSource, Verdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_strings::sanitize_untrusted_text;
use uuid::Uuid;

use crate::gateway_adapters::{
    NormalizedGatewayRequest, format_adapter_response, normalize_gateway_payload,
};
use crate::gateway_manifest::{
    GatewayOnFailure, MAX_GATEWAY_BODY_BYTES, bind_gateway_caller, check_forbidden_host_headers,
};
use crate::router::ProxyGatewayState;
use crate::router_http::denial_403;
use crate::sr39::validate_sr39_headers;
use crate::{ProxyDecisionClient, ProxyError, SessionPrincipal};

pub fn build_gateway_router<C: ProxyDecisionClient + 'static>(
    state: Arc<ProxyGatewayState<C>>,
) -> Router {
    mount_gateway_routes(Router::new()).with_state(state)
}

pub(crate) fn mount_gateway_routes<C: ProxyDecisionClient + 'static>(
    router: Router<Arc<ProxyGatewayState<C>>>,
) -> Router<Arc<ProxyGatewayState<C>>> {
    router
        .route("/v1/guard", post(handle_guard_v1::<C>))
        .route(
            "/access/v1/evaluation",
            post(handle_authzen_evaluation::<C>),
        )
        .route(
            "/beta/litellm_basic_guardrail_api",
            post(handle_litellm_guardrail::<C>),
        )
        .route(
            "/v1/adapters/agentgateway",
            post(handle_agentgateway_adapter::<C>),
        )
        .route(
            "/v1/adapters/agent-router",
            post(handle_agent_router_adapter::<C>),
        )
        .route("/v1/adapters/kong", post(handle_kong_adapter::<C>))
        .route("/v1/gateway/assurance", get(handle_gateway_assurance::<C>))
}

async fn handle_guard_v1<C: ProxyDecisionClient + 'static>(
    State(state): State<Arc<ProxyGatewayState<C>>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    evaluate_gateway_endpoint("grdr_guard_v1", state, headers, body).await
}

async fn handle_authzen_evaluation<C: ProxyDecisionClient + 'static>(
    State(state): State<Arc<ProxyGatewayState<C>>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    evaluate_gateway_endpoint("authzen_evaluation_v1", state, headers, body).await
}

async fn handle_litellm_guardrail<C: ProxyDecisionClient + 'static>(
    State(state): State<Arc<ProxyGatewayState<C>>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    evaluate_gateway_endpoint("litellm_generic_guardrail", state, headers, body).await
}

async fn handle_agentgateway_adapter<C: ProxyDecisionClient + 'static>(
    State(state): State<Arc<ProxyGatewayState<C>>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    evaluate_gateway_endpoint("agentgateway_ext_mcp", state, headers, body).await
}

async fn handle_agent_router_adapter<C: ProxyDecisionClient + 'static>(
    State(state): State<Arc<ProxyGatewayState<C>>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    evaluate_gateway_endpoint("agent_router_ext_proc", state, headers, body).await
}

async fn handle_kong_adapter<C: ProxyDecisionClient + 'static>(
    State(state): State<Arc<ProxyGatewayState<C>>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    evaluate_gateway_endpoint("kong_ai_proxy", state, headers, body).await
}

async fn handle_gateway_assurance<C: ProxyDecisionClient + 'static>(
    State(state): State<Arc<ProxyGatewayState<C>>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = validate_sr39_headers(&headers, state.listener_port, false) {
        return denial_403(&err);
    }
    {
        let secret_guard = state.gateway_shared_secret.lock().await;
        let secret_ref = secret_guard.as_ref().map(|z| z.as_str());
        let reg_guard = state.registry.lock().await;
        if let Err(err) = bind_gateway_caller(&headers, &reg_guard, secret_ref) {
            return denial_403(&err);
        }
    }
    let snapshot = state.gateway_assurance.lock().await.snapshot();
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({ "assurance": snapshot })),
    )
        .into_response()
}

async fn evaluate_gateway_endpoint<C: ProxyDecisionClient + 'static>(
    adapter_id: &str,
    state: Arc<ProxyGatewayState<C>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let deployment_fail = state
        .adapter_on_failure
        .lock()
        .await
        .get(adapter_id)
        .copied();
    let default_fail = deployment_fail.unwrap_or_else(|| {
        state
            .gateway_manifest
            .adapters
            .iter()
            .find(|a| a.id == adapter_id)
            .map_or(GatewayOnFailure::Closed, |s| s.default_on_failure)
    });

    if state.is_globally_killed() {
        record_assurance(&state, adapter_id, default_fail, true, false).await;
        return denial_403(&ProxyError::SessionEgressCut("global-kill-switch".into()));
    }
    if let Err(err) = validate_sr39_headers(&headers, state.listener_port, true) {
        return denial_403(&err);
    }
    if let Err(err) = check_forbidden_host_headers(&headers, &state.gateway_manifest) {
        record_assurance(&state, adapter_id, default_fail, true, false).await;
        return denial_403(&err);
    }

    let raw_bytes = match to_bytes(body, MAX_GATEWAY_BODY_BYTES).await {
        Ok(b) if !b.is_empty() => b,
        _ => {
            return denial_403(&ProxyError::Sr39Rejected(
                "gateway payload empty or exceeds bound".into(),
            ));
        }
    };

    let caller = {
        let secret_guard = state.gateway_shared_secret.lock().await;
        let secret_ref = secret_guard.as_ref().map(|z| z.as_str());
        let reg_guard = state.registry.lock().await;
        match bind_gateway_caller(&headers, &reg_guard, secret_ref) {
            Ok(c) => c,
            Err(err) => {
                drop(reg_guard);
                drop(secret_guard);
                record_assurance(&state, adapter_id, default_fail, true, false).await;
                return denial_403(&err);
            }
        }
    };

    let mut req = match normalize_gateway_payload(
        adapter_id,
        &raw_bytes,
        &state.gateway_manifest,
        &caller,
        deployment_fail,
    ) {
        Ok(r) => r,
        Err(err) => {
            record_assurance(&state, adapter_id, default_fail, true, false).await;
            return denial_403(&err);
        }
    };

    evaluate_normalized_gateway_request(state, &headers, &mut req, caller.session_owner.as_ref())
        .await
}

async fn evaluate_normalized_gateway_request<C: ProxyDecisionClient + 'static>(
    state: Arc<ProxyGatewayState<C>>,
    headers: &HeaderMap,
    req: &mut NormalizedGatewayRequest,
    session_owner: Option<&SessionPrincipal>,
) -> Response {
    let adapter_id = req.adapter_id.clone();
    let on_failure = req.on_failure;
    let now = match SystemClock::new().now_wall() {
        Ok(t) => t,
        Err(err) => {
            return denial_403(&ProxyError::Transport(format!("clock unavailable: {err}")));
        }
    };

    let joined_texts = req.inspect_texts.join(" ");
    let mut clipboard_cmd: Option<String> = None;
    {
        let mut ctrl = state.controls.lock().await;
        if let Some(reason) = ctrl.is_session_blocked_by_kill_or_reset(&req.session_id) {
            drop(ctrl);
            record_assurance(&state, &adapter_id, on_failure, true, false).await;
            return denial_403(&ProxyError::PolicyDenied(format!(
                "GRDR-PROXY-0005: gateway egress blocked by {reason}"
            )));
        }
        if let Some(decoy_id) = ctrl.check_honeytokens(&joined_texts).map(str::to_owned) {
            ctrl.record_finding(
                "cred.honeytoken.matched",
                &req.session_id,
                "Decoy honeytoken matched at gateway boundary",
                &decoy_id,
            );
            drop(ctrl);
            record_assurance(&state, &adapter_id, on_failure, true, false).await;
            return block_or_protocol_response(
                &adapter_id,
                Verdict::Deny,
                on_failure,
                false,
                "decoy honeytoken matched",
                "offline-honeytoken",
            );
        }
        if let Some(a2a_method) = &req.a2a_method
            && ctrl.session_has_secret_taint(&req.session_id)
            && is_sensitive_a2a_sink(a2a_method, &state.gateway_manifest)
        {
            ctrl.record_finding(
                "a2a.secret-read-sink-blocked",
                &req.session_id,
                "A2A SendMessage sink blocked for secret-read tainted session",
                a2a_method,
            );
            drop(ctrl);
            record_assurance(&state, &adapter_id, on_failure, true, false).await;
            return block_or_protocol_response(
                &adapter_id,
                Verdict::Deny,
                on_failure,
                false,
                "a2a.secret-read-sink-blocked",
                "offline-a2a-taint",
            );
        }
        if req.requires_cow_snapshot
            && let Err((rule_code, detail)) = ctrl.enforce_cow_snapshot_obligation(
                &[ObligationKind::Snapshot],
                Verdict::Allow,
                &req.session_id,
                std::slice::from_ref(&req.target),
            )
        {
            drop(ctrl);
            record_assurance(&state, &adapter_id, on_failure, true, false).await;
            return block_or_protocol_response(
                &adapter_id,
                Verdict::Deny,
                on_failure,
                false,
                &format!("{rule_code}: {detail}"),
                "offline-cow-unmet",
            );
        }
        if ctrl.is_production_target(&req.target) {
            req.action_class = ActionClass::DataFlow;
            req.target = format!("production-target:{}", req.target);
        }
        let probe = req.command_hint.as_deref().unwrap_or(&joined_texts);
        if let Some(ui_sig) = ctrl.clipboard_write(probe) {
            clipboard_cmd = Some(ui_sig.target);
        }
    }

    if let Some(ui_target) = clipboard_cmd {
        let ui_attempt = ActionAttempt {
            id: format!("att_{}", Uuid::now_v7().simple()),
            session_id: req.session_id.clone(),
            device_id: "dev-gateway".into(),
            device_name: "gateway".into(),
            agent_name: req.agent_name.clone(),
            action_class: ActionClass::UiAct,
            control_point: ControlPoint::Gateway,
            target: ui_target,
            summary: format!("ui.act clipboard-write adapter={}", req.adapter_id),
            timestamp: now,
            provenance: ProvenanceSource::Mediated,
            ..Default::default()
        };
        match state
            .decision_client
            .decide_with_owner(&ui_attempt, session_owner)
            .await
        {
            Ok(ui_rcpt) if ui_rcpt.verdict == Verdict::Allow => {}
            Ok(ui_rcpt) => {
                record_assurance(&state, &adapter_id, on_failure, true, false).await;
                return block_or_protocol_response(
                    &adapter_id,
                    ui_rcpt.verdict,
                    on_failure,
                    false,
                    &ui_rcpt.reason,
                    &ui_rcpt.receipt_id,
                );
            }
            Err(err) => {
                record_assurance(&state, &adapter_id, on_failure, true, false).await;
                return denial_403(&err);
            }
        }
    }

    let sigv4 = match parse_sigv4_pairs_strict(headers) {
        Ok(meta) => meta,
        Err(err) => {
            record_assurance(&state, &adapter_id, on_failure, true, false).await;
            return denial_403(&err);
        }
    };

    let attempt = ActionAttempt {
        id: format!("att_{}", Uuid::now_v7().simple()),
        session_id: req.session_id.clone(),
        device_id: "dev-gateway".into(),
        device_name: "gateway".into(),
        agent_name: req.agent_name.clone(),
        action_class: req.action_class,
        control_point: ControlPoint::Gateway,
        target: req.target.clone(),
        summary: sanitize_untrusted_text(&format!(
            "gateway adapter={} texts={}",
            req.adapter_id,
            req.inspect_texts.len()
        )),
        timestamp: now,
        provenance: ProvenanceSource::Mediated,
        ..Default::default()
    };

    match state
        .decision_client
        .decide_with_owner(&attempt, session_owner)
        .await
    {
        Ok(receipt) => {
            let (mut final_verdict, sig_override) =
                resolve_sigv4_verdict(sigv4.as_ref(), receipt.verdict);
            let mut reason = receipt.reason.clone();
            if let Some(rule) = sig_override {
                final_verdict = Verdict::Deny;
                reason = rule.to_owned();
            }
            if final_verdict == Verdict::Allow
                && (receipt.rule_id.as_deref() == Some("obligation.snapshot")
                    || receipt.reason.contains("obligation:snapshot"))
                && let Err((rule_code, detail)) =
                    state.controls.lock().await.enforce_cow_snapshot_obligation(
                        &[ObligationKind::Snapshot],
                        Verdict::Allow,
                        &attempt.session_id,
                        std::slice::from_ref(&attempt.target),
                    )
            {
                final_verdict = Verdict::Deny;
                reason = format!("{rule_code}: {detail}");
            }
            let blocked = final_verdict != Verdict::Allow;
            record_assurance(&state, &adapter_id, on_failure, blocked, false).await;
            block_or_protocol_response(
                &adapter_id,
                final_verdict,
                on_failure,
                false,
                &reason,
                &receipt.receipt_id,
            )
        }
        Err(err) => {
            if on_failure == GatewayOnFailure::Open {
                tracing::warn!(adapter = %adapter_id, error = %err, "gateway adapter failed open under explicit deployment on_failure=open");
                record_assurance(&state, &adapter_id, on_failure, false, true).await;
                block_or_protocol_response(
                    &adapter_id,
                    Verdict::Allow,
                    GatewayOnFailure::Open,
                    true,
                    "on_failure=open decision outage fallback",
                    "fail-open-fallback",
                )
            } else {
                record_assurance(&state, &adapter_id, on_failure, true, false).await;
                denial_403(&err)
            }
        }
    }
}

fn is_sensitive_a2a_sink(
    method: &str,
    manifest: &crate::gateway_manifest::GatewayAdapterManifest,
) -> bool {
    let lower = method.trim().to_ascii_lowercase();
    manifest.sensitive_sinks.iter().any(|sink| {
        sink.method_names
            .iter()
            .any(|m| m.to_ascii_lowercase() == lower)
    })
}

fn parse_sigv4_pairs_strict(headers: &HeaderMap) -> Result<Option<SigV4Metadata>, ProxyError> {
    let mut pairs = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        let s = v.to_str().map_err(|_| {
            ProxyError::Sr39Rejected("non-ASCII header rejected during SigV4 inspection".into())
        })?;
        pairs.push((k.as_str().to_owned(), s.to_owned()));
    }
    parse_sigv4_request("", &pairs).map_err(|e| ProxyError::Sr39Rejected(e.to_string()))
}

async fn record_assurance<C: ProxyDecisionClient>(
    state: &ProxyGatewayState<C>,
    adapter_id: &str,
    on_failure: GatewayOnFailure,
    blocked: bool,
    failed_open: bool,
) {
    state.gateway_assurance.lock().await.record_outcome(
        adapter_id,
        on_failure,
        blocked,
        failed_open,
    );
}

fn block_or_protocol_response(
    adapter_id: &str,
    verdict: Verdict,
    on_failure: GatewayOnFailure,
    failed_open: bool,
    reason: &str,
    receipt_id: &str,
) -> Response {
    let payload = format_adapter_response(
        adapter_id,
        verdict,
        on_failure,
        failed_open,
        reason,
        receipt_id,
    );
    let status = if verdict == Verdict::Allow
        || matches!(
            adapter_id,
            "authzen_evaluation_v1" | "litellm_generic_guardrail"
        ) {
        StatusCode::OK
    } else {
        StatusCode::FORBIDDEN
    };
    (status, axum::Json(payload)).into_response()
}
