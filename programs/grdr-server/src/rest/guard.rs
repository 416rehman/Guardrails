// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use grdr_model::proto_conv::{
    proto_to_action_class, proto_to_attempt, proto_to_control_point, proto_to_receipt,
    verdict_to_proto,
};
use grdr_model::{ActionClass, BatchEventsInput, ControlPoint, DecideInput};
use grdr_proto::api::verdict::IngestBatchRequest;
use grdr_proto::common::{ActionClass as ProtoActionClass, CollectionKind};
use grdr_proto::serde_proto::ProtoEnumCodec;
use jiff::Timestamp;
use serde_json::{Value, json};

use crate::auth::AuthContext;
use crate::device_auth::{EndpointRequest, audit_denial};
use crate::fleet_reply::{RequestBinding, sign_checkin_response};
use crate::store::AppState;

use super::super::gitops::api_error_json_response;
use super::authz::{RestPolicy, authorize_rest};
use super::json_scan::{JsonBounds, obj_strict_opt_str, parse_json_bytes};

pub async fn post_guard(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(err) = authorize_rest(&auth, RestPolicy::read("verdict:evaluate")) {
        return api_error_json_response(&err);
    }
    let Ok(Value::Object(obj)) =
        parse_json_bytes(&body, JsonBounds::request(&state.limits.server.rest))
    else {
        return bad_guard_request("Invalid /v1/guard request: expected JSON object");
    };
    let Some(action_val) = obj.get("actionClass").or_else(|| obj.get("action_class")) else {
        return bad_action_class();
    };
    let proto_action = action_val
        .as_i64()
        .and_then(|n| i32::try_from(n).ok())
        .and_then(proto_to_action_class);
    let Some(action_class) = proto_action.or_else(|| parse_action_class(action_val)) else {
        return bad_action_class();
    };
    let agent_name = match obj_strict_opt_str(&obj, "agentName", "agent_name") {
        Ok(Some(name)) => name,
        Ok(None) if proto_action.is_some() => String::new(),
        Ok(None) => return bad_guard_request("Invalid /v1/guard request: missing agent_name"),
        Err(msg) => return bad_guard_request(&msg),
    };
    let target = match obj_strict_opt_str(&obj, "target", "target") {
        Ok(Some(t)) => t,
        Ok(None) if proto_action.is_some() => String::new(),
        Ok(None) => return bad_guard_request("Invalid /v1/guard request: missing target"),
        Err(msg) => return bad_guard_request(&msg),
    };
    let control_point = match obj
        .get("controlPoint")
        .or_else(|| obj.get("control_point"))
        .filter(|v| !v.is_null())
    {
        Some(v) => match parse_control_point(v) {
            Some(cp) => Some(cp),
            None => return bad_guard_request("Invalid /v1/guard request: invalid control_point"),
        },
        None => Some(ControlPoint::Gateway),
    };
    let session_id = match obj_strict_opt_str(&obj, "sessionId", "session_id") {
        Ok(v) => v,
        Err(msg) => return bad_guard_request(&msg),
    };
    let device_id = match obj_strict_opt_str(&obj, "deviceId", "device_id") {
        Ok(v) => v,
        Err(msg) => return bad_guard_request(&msg),
    };
    let device_name = match obj_strict_opt_str(&obj, "deviceName", "device_name") {
        Ok(v) => v,
        Err(msg) => return bad_guard_request(&msg),
    };
    let summary = match obj_strict_opt_str(&obj, "summary", "summary") {
        Ok(v) => v,
        Err(msg) => return bad_guard_request(&msg),
    };

    run_guard(
        &state,
        &auth.principal_id,
        DecideInput {
            session_id,
            device_id,
            device_name,
            agent_name,
            action_class,
            control_point,
            target,
            summary,
        },
    )
    .await
}

pub async fn post_ingest(
    State(state): State<AppState>,
    Extension(endpoint): Extension<Arc<EndpointRequest>>,
    Json(req): Json<IngestBatchRequest>,
) -> Response {
    let binding = RequestBinding::Bound(endpoint.proof.binding.clone());
    let reply = ingest(&state, &endpoint, req).await;
    sign_checkin_response(&state, &binding, reply, Timestamp::now()).await
}

async fn ingest(state: &AppState, endpoint: &EndpointRequest, req: IngestBatchRequest) -> Response {
    let max_events = state.limits.server.rest.max_batch_events;
    if req.attempts.len().saturating_add(req.receipts.len()) > max_events {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "code": "invalid_argument",
                "reason": "BATCH_TOO_LARGE",
                "message": format!("Ingest batch exceeds max_batch_events ({max_events})"),
            })),
        )
            .into_response();
    }
    let mut attempts = Vec::with_capacity(req.attempts.len().min(max_events));
    for a in req.attempts {
        match proto_to_attempt(a) {
            Ok(parsed) => attempts.push(parsed),
            Err(msg) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "code": "invalid_argument",
                        "reason": "INVALID_ATTEMPT",
                        "message": msg,
                    })),
                )
                    .into_response();
            }
        }
    }
    let mut receipts = Vec::with_capacity(req.receipts.len().min(max_events));
    for r in req.receipts {
        match proto_to_receipt(r) {
            Ok(parsed) => receipts.push(parsed),
            Err(msg) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "code": "invalid_argument",
                        "reason": "INVALID_RECEIPT",
                        "message": msg,
                    })),
                )
                    .into_response();
            }
        }
    }
    let result = state
        .ingest_batch(
            endpoint,
            BatchEventsInput {
                device_id: req.device_id,
                attempts,
                receipts,
            },
        )
        .await;
    match audit_denial(state, "device.ingest_denied", endpoint, result).await {
        Ok(res) => {
            state.bump_revision(CollectionKind::Sessions);
            state.bump_revision(CollectionKind::Approvals);
            state.bump_revision(CollectionKind::Findings);
            state.bump_revision(CollectionKind::Incidents);
            state.bump_revision(CollectionKind::Users);
            (
                StatusCode::OK,
                Json(json!({
                    "accepted": res.accepted,
                    "findingsCreated": res.findings_created,
                })),
            )
                .into_response()
        }
        Err(err) => api_error_json_response(&err),
    }
}

async fn run_guard(state: &AppState, principal: &str, input: DecideInput) -> Response {
    match state.evaluate_and_record(input, principal).await {
        Ok(receipt) => {
            let verdict_proto = verdict_to_proto(receipt.verdict);
            let verdict_str = match receipt.verdict {
                grdr_model::Verdict::Allow => "allow",
                grdr_model::Verdict::Modify => "modify",
                grdr_model::Verdict::StepUp | grdr_model::Verdict::Defer => "ask",
                grdr_model::Verdict::Deny => "block",
            };
            (
                StatusCode::OK,
                Json(json!({
                    "receipt": {
                        "id": receipt.receipt_id,
                        "receiptId": receipt.receipt_id,
                        "attemptId": receipt.attempt_id,
                        "sessionId": receipt.session_id,
                        "agentName": receipt.agent_name,
                        "verdict": verdict_str,
                        "verdictProto": format!("{verdict_proto:?}"),
                        "ruleId": receipt.rule_id,
                        "reason": receipt.reason,
                        "timestamp": receipt.decided_at.to_string(),
                    }
                })),
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "code": "invalid_argument",
                "reason": err.code,
                "message": err.message,
            })),
        )
            .into_response(),
    }
}

fn bad_guard_request(message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "code": "invalid_argument",
            "reason": "INVALID_GUARD_REQUEST",
            "message": message,
        })),
    )
        .into_response()
}

fn bad_action_class() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "code": "invalid_argument",
            "reason": "INVALID_ACTION_CLASS",
            "message": "Provide valid action_class string (e.g. exec, file.read, net.request).",
        })),
    )
        .into_response()
}

fn normalize_enum_token(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !matches!(c, '_' | '.' | '-'))
        .collect()
}

fn parse_action_class(val: &Value) -> Option<ActionClass> {
    if let Some(n) = val.as_i64().and_then(|v| i32::try_from(v).ok()) {
        return proto_to_action_class(n);
    }
    ProtoActionClass::from_proto_str(val.as_str()?).and_then(proto_to_action_class)
}

fn parse_control_point(val: &Value) -> Option<ControlPoint> {
    if let Some(n) = val.as_i64().and_then(|v| i32::try_from(v).ok()) {
        return proto_to_control_point(n);
    }
    let normalized = normalize_enum_token(val.as_str()?);
    let key = normalized
        .strip_prefix("controlpoint")
        .unwrap_or(&normalized);
    match key {
        "hook" => Some(ControlPoint::Hook),
        "mcpbroker" => Some(ControlPoint::McpBroker),
        "proxy" => Some(ControlPoint::Proxy),
        "sandbox" => Some(ControlPoint::Sandbox),
        "sensor" => Some(ControlPoint::Sensor),
        "browser" => Some(ControlPoint::Browser),
        "gateway" => Some(ControlPoint::Gateway),
        _ => None,
    }
}
