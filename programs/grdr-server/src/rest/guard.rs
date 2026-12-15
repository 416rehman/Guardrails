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
use grdr_proto::buffa::Enumeration as _;
use grdr_proto::common::{
    ActionClass as ProtoActionClass, CollectionKind, ControlPoint as ProtoControlPoint,
};
use grdr_proto::wire_lookup::{enum_from_json_wire_or_proto, enum_from_wire_or_proto};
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
    if let Err(err) = authorize_rest(&auth, RestPolicy::READ) {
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
        .and_then(|n| proto_to_action_class(n.into()));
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
    body: axum::body::Bytes,
) -> Response {
    let binding = RequestBinding::Bound(endpoint.proof.binding.clone());
    let reply = match super::decode_rest_proto_json::<IngestBatchRequest>(
        &body,
        state.limits.server.rest.json_max_depth,
    ) {
        Ok(req) => ingest(&state, &endpoint, req).await,
        Err(resp) => resp,
    };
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
    let attempts = match req
        .attempts
        .into_iter()
        .map(proto_to_attempt)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(attempts) => attempts,
        Err(msg) => return invalid_event("INVALID_ATTEMPT", msg),
    };
    let receipts = match req
        .receipts
        .into_iter()
        .map(proto_to_receipt)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(receipts) => receipts,
        Err(msg) => return invalid_event("INVALID_RECEIPT", msg),
    };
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

fn invalid_event(reason: &str, message: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "code": "invalid_argument",
            "reason": reason,
            "message": message,
        })),
    )
        .into_response()
}

async fn run_guard(state: &AppState, input: DecideInput) -> Response {
    match state.evaluate_and_record(input).await {
        Ok(receipt) => {
            let verdict_proto = verdict_to_proto(receipt.verdict);
            let verdict_proto_name = verdict_proto.as_known().map_or_else(
                || verdict_proto.to_i32().to_string(),
                |v| v.proto_name().to_owned(),
            );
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
                        "verdictProto": verdict_proto_name,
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

fn parse_action_class(val: &Value) -> Option<ActionClass> {
    enum_from_json_wire_or_proto::<ProtoActionClass>("grdr.common.v1alpha1.ActionClass", val)
        .filter(|&v| v != ProtoActionClass::Unspecified)
        .and_then(|v| proto_to_action_class(v.into()))
}

fn parse_control_point(val: &Value) -> Option<ControlPoint> {
    if let Some(cp) =
        enum_from_json_wire_or_proto::<ProtoControlPoint>("grdr.common.v1alpha1.ControlPoint", val)
            .filter(|&v| v != ProtoControlPoint::Unspecified)
    {
        return proto_to_control_point(cp.into());
    }
    let raw = val.as_str()?.trim();
    let alt = raw.replace('_', "-");
    enum_from_wire_or_proto("grdr.common.v1alpha1.ControlPoint", &alt)
        .and_then(ProtoControlPoint::from_i32)
        .filter(|&v| v != ProtoControlPoint::Unspecified)
        .and_then(|v| proto_to_control_point(v.into()))
}
