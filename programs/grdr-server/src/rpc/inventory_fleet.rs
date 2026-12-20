// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::Request;
use axum::response::Response;
use grdr_model::proto_conv::proto_to_update_report;
use grdr_proto::common::{
    AuditClass, CollectionKind, ConfirmClass, IdempotencyLevel, MethodDescriptor, RateClass,
};
use grdr_wire::device_request::{PENDING_COMMANDS_PATH, REPORT_UPDATE_PATH};
use jiff::Timestamp;

use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};
use crate::device_auth::{EndpointRequest, audit_denial};
use crate::fleet_reply::{RequestBinding, sign_checkin_response};
use crate::rpc::run_rpc_descriptor;
use crate::store::AppState;

static REPORT_UPDATE_DESC: MethodDescriptor = MethodDescriptor {
    service: "grdr.fleet.v1alpha1.FleetService",
    method: "ReportUpdate",
    path: REPORT_UPDATE_PATH,
    idempotency: IdempotencyLevel::Unknown,
    permission: crate::access::perm::DEVICE_SELF_REPORT_UPDATE,
    audit: AuditClass::Mutation,
    rate_class: RateClass::Standard,
    confirm: ConfirmClass::None,
    mcp_exposed: false,
    collection: Some(CollectionKind::Devices),
    non_replayable_secret: false,
};

static PENDING_COMMANDS_DESC: MethodDescriptor = MethodDescriptor {
    service: "grdr.fleet.v1alpha1.FleetService",
    method: "PendingCommands",
    path: PENDING_COMMANDS_PATH,
    idempotency: IdempotencyLevel::NoSideEffects,
    permission: crate::access::perm::DEVICE_SELF_PENDING_COMMANDS,
    audit: AuditClass::Read,
    rate_class: RateClass::Standard,
    confirm: ConfirmClass::None,
    mcp_exposed: false,
    collection: Some(CollectionKind::Devices),
    non_replayable_secret: false,
};

pub async fn report_update(
    State(state): State<AppState>,
    Extension(endpoint): Extension<Arc<EndpointRequest>>,
    request: Request<Body>,
) -> Response {
    let binding = RequestBinding::Bound(endpoint.proof.binding.clone());
    let signing_state = state.clone();
    let server_time = Timestamp::now();
    let reply = run_rpc_descriptor(
        &REPORT_UPDATE_DESC,
        state,
        request,
        move |state, _auth, req: grdr_proto::canonical::fleet::ReportUpdateRequest| async move {
            let model_report = proto_to_update_report(req).map_err(|detail| {
                ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "INVALID_UPDATE_REPORT",
                    detail,
                    "Supply a valid UpdateReport message.",
                )
            })?;
            let resp = audit_denial(
                &state,
                "device.update_report_denied",
                &endpoint,
                state
                    .record_update_report(&endpoint, model_report, server_time)
                    .await,
            )
            .await?;
            Ok((resp, None))
        },
    )
    .await;
    sign_checkin_response(&signing_state, &binding, reply, server_time).await
}

pub async fn pending_commands(
    State(state): State<AppState>,
    Extension(endpoint): Extension<Arc<EndpointRequest>>,
    request: Request<Body>,
) -> Response {
    let binding = RequestBinding::Bound(endpoint.proof.binding.clone());
    let signing_state = state.clone();
    let server_time = Timestamp::now();
    let reply = run_rpc_descriptor(
        &PENDING_COMMANDS_DESC,
        state,
        request,
        move |state, _auth, req: grdr_proto::canonical::fleet::PendingCommandsRequest| async move {
            let resp = audit_denial(
                &state,
                "device.commands_denied",
                &endpoint,
                state
                    .pending_commands_for_device(&endpoint, &req.device_id)
                    .await,
            )
            .await?;
            Ok((resp, None))
        },
    )
    .await;
    sign_checkin_response(&signing_state, &binding, reply, server_time).await
}
