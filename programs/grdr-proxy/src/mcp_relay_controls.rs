// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Runtime egress control enforcement, production target recursive inspection, SigV4 parsing,
//! and bounded response helpers for `McpRelay` (`B5`).

use std::sync::Arc;

use axum::body::Bytes;
use axum::http::{HeaderMap, Method};
use serde_json::Value;
use uuid::Uuid;

use grdr_llm_proto::providers::{SigV4Metadata, parse_sigv4_request};
use grdr_llm_proto::strict_json::{MAX_JSON_DEPTH, parse_strict_json_bytes};
use grdr_mcp_proto::{McpAttemptContext, McpRequest, mcp_call_to_attempt, parse_mcp_request};
use grdr_model::{ActionAttempt, ActionClass, ControlPoint, ProvenanceSource, Verdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_schema::limits::EndpointMcpLimits;
use grdr_strings::sanitize_untrusted_text;

use crate::egress_controls::ProxyRuntimeControls;
use crate::honeytoken::{DecoyScanInput, find_decoy_off_runtime};
use crate::router::{MAX_PROXY_BODY_BYTES, ProxyGatewayState};
use crate::sr39::{RouteUpstream, SessionRegistration};
use crate::{ProxyDecisionClient, ProxyError};

pub(crate) async fn enforce_mcp_runtime_controls<C: ProxyDecisionClient + 'static>(
    state: &Arc<ProxyGatewayState<C>>,
    reg: &SessionRegistration,
    route: &RouteUpstream,
    method: &Method,
    headers: &HeaderMap,
    inspected_body: &Bytes,
) -> Result<(), ProxyError> {
    let mut header_text = String::new();
    for (k, v) in headers {
        if let Ok(vs) = v.to_str() {
            header_text.push_str(k.as_str());
            header_text.push('=');
            header_text.push_str(vs);
            header_text.push('\n');
        }
    }
    let body_text = String::from_utf8_lossy(inspected_body);
    let body_str = body_text.as_ref();
    let matcher = {
        let ctrl = state.controls.lock().await;
        if let Some(reason) = ctrl.is_session_blocked_by_kill_or_reset(&reg.session_id) {
            return Err(ProxyError::PolicyDenied(format!(
                "GRDR-PROXY-0005: McpRelay egress blocked by {reason}"
            )));
        }
        ctrl.honeytoken_matcher()
    };
    let decoy_hit = find_decoy_off_runtime(
        matcher,
        DecoyScanInput {
            headers: header_text,
            target: String::new(),
            payload: inspected_body.clone(),
        },
        &state.mitm_body_budget,
    )
    .await?;
    let ui_signal = {
        let mut ctrl = state.controls.lock().await;
        if let Some(decoy_id) = decoy_hit {
            ctrl.record_finding(
                "cred.honeytoken.matched",
                &reg.session_id,
                "Decoy honeytoken matched at McpRelay boundary",
                &decoy_id,
            );
            return Err(ProxyError::PolicyDenied(format!(
                "GRDR-PROXY-0003: decoy honeytoken `{decoy_id}` detected at McpRelay"
            )));
        }
        ctrl.clipboard_write(body_str)
    };
    if let Some(sig) = ui_signal {
        let now = SystemClock::new()
            .now_wall()
            .map_err(|e| ProxyError::Transport(format!("clock unavailable: {e}")))?;
        let ui_attempt = ActionAttempt {
            id: format!("att_{}", Uuid::now_v7().simple()),
            session_id: reg.session_id.clone(),
            device_id: reg.device_id.clone(),
            device_name: "local-host".into(),
            agent_name: reg.agent_name.clone(),
            action_class: ActionClass::UiAct,
            control_point: ControlPoint::McpBroker,
            target: sig.target,
            summary: format!(
                "ui.act {} method={} host={}",
                sig.rule_id, method, route.host
            ),
            timestamp: now,
            provenance: ProvenanceSource::Mediated,
            ..Default::default()
        };
        let ui_rcpt = state.decide_action(&ui_attempt).await?;
        if ui_rcpt.verdict != Verdict::Allow {
            return Err(ProxyError::PolicyDenied(format!(
                "GRDR-PROXY-0003: McpRelay clipboard-write ui.act denied ({:?})",
                ui_rcpt.verdict
            )));
        }
    }
    Ok(())
}

pub(crate) fn body_targets_production(ctrl: &ProxyRuntimeControls, body: &[u8]) -> bool {
    if body.is_empty() {
        return false;
    }
    let Ok(val) = parse_strict_json_bytes(body, MAX_PROXY_BODY_BYTES, MAX_JSON_DEPTH) else {
        return false;
    };
    json_contains_production_target(ctrl, &val, 0)
}

fn json_contains_production_target(ctrl: &ProxyRuntimeControls, val: &Value, depth: usize) -> bool {
    if depth >= MAX_JSON_DEPTH {
        return false;
    }
    let next = depth.saturating_add(1);
    match val {
        Value::String(s) => ctrl.is_production_target(s),
        Value::Array(arr) => arr
            .iter()
            .any(|el| json_contains_production_target(ctrl, el, next)),
        Value::Object(map) => map
            .values()
            .any(|v| json_contains_production_target(ctrl, v, next)),
        _ => false,
    }
}

pub(crate) fn parse_mcp_sigv4(
    path: &str,
    headers: &HeaderMap,
) -> Result<Option<SigV4Metadata>, ProxyError> {
    let mut pairs = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        let s = v.to_str().map_err(|_| {
            ProxyError::Sr39Rejected("non-ASCII header rejected during McpRelay SigV4 parse".into())
        })?;
        pairs.push((k.as_str().to_owned(), s.to_owned()));
    }
    parse_sigv4_request(path, &pairs).map_err(|e| ProxyError::Sr39Rejected(e.to_string()))
}

pub(crate) fn parse_mcp_post_req(
    method: &Method,
    body: &[u8],
    limits: &EndpointMcpLimits,
) -> Result<Option<McpRequest>, ProxyError> {
    if method != Method::POST || body.is_empty() {
        return Ok(None);
    }
    let body_str = std::str::from_utf8(body).map_err(|_| {
        ProxyError::Sr39Rejected("McpRelay POST payload must be UTF-8 JSON-RPC".into())
    })?;
    parse_mcp_request(body_str, limits.max_frame_bytes, limits.json_max_depth)
        .map(Some)
        .map_err(|e| ProxyError::Sr39Rejected(format!("invalid MCP JSON-RPC: {e}")))
}

pub(crate) fn build_mcp_relay_attempt(
    session_id: &str,
    agent_name: &str,
    route_id: &str,
    method: &Method,
    target_url: &str,
    parsed_req: Option<&McpRequest>,
    facts: &grdr_model::McpAttemptFacts,
) -> Result<ActionAttempt, ProxyError> {
    let now = SystemClock::new()
        .now_wall()
        .map_err(|e| ProxyError::Transport(format!("wall clock unavailable: {e}")))?;
    let canon_route = grdr_model::canonicalize_mcp_server_id(route_id)
        .map_err(|e| ProxyError::Sr39Rejected(format!("invalid MCP route id: {e}")))?;
    if let Some(parsed) = parsed_req {
        let ctx = McpAttemptContext {
            attempt_id: format!("att_{}", Uuid::now_v7().simple()),
            session_id: session_id.to_owned(),
            device_id: "dev-local".into(),
            device_name: "local-host".into(),
            agent_name: agent_name.to_owned(),
            server_name: canon_route,
            timestamp: now,
        };
        let mut attempt = mcp_call_to_attempt(parsed, &ctx)
            .map_err(|e| ProxyError::Sr39Rejected(format!("MCP attempt conversion failed: {e}")))?;
        facts
            .stamp(&mut attempt)
            .map_err(|e| ProxyError::Sr39Rejected(format!("invalid MCP server id: {e}")))?;
        attempt.summary = sanitize_untrusted_text(&attempt.summary);
        return Ok(attempt);
    }
    let action_class = if method == Method::DELETE {
        ActionClass::McpConnect
    } else {
        ActionClass::NetRequest
    };
    let mut attempt = ActionAttempt {
        id: format!("att_{}", Uuid::now_v7().simple()),
        session_id: session_id.to_owned(),
        device_id: "dev-local".into(),
        device_name: "local-host".into(),
        agent_name: agent_name.to_owned(),
        action_class,
        control_point: ControlPoint::McpBroker,
        target: target_url.to_owned(),
        summary: sanitize_untrusted_text(&format!("mcp-relay {method} {canon_route}")),
        timestamp: now,
        provenance: ProvenanceSource::Mediated,
        ..Default::default()
    };
    facts
        .stamp(&mut attempt)
        .map_err(|e| ProxyError::Sr39Rejected(format!("invalid MCP server id: {e}")))?;
    Ok(attempt)
}

pub(crate) async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ProxyError> {
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ProxyError::Transport(e.to_string()))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ProxyError::Transport(
                "McpRelay upstream response exceeds bounded limit".into(),
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub(crate) fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get("authorization")?.to_str().ok()?.trim();
    raw.strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
}
