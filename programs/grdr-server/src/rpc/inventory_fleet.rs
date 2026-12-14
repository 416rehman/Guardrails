// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::Request;
use axum::response::Response;
use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_model::proto_conv::proto_to_update_report;
use grdr_proto::api::inventory::{
    DeviceCheckinRequest, DeviceCheckinResponse, EnrolDeviceRequest, EnrolDeviceResponse,
};
use grdr_proto::common::{
    AuditClass, CollectionKind, ConfirmClass, IdempotencyLevel, MethodDescriptor, RateClass,
};
use grdr_wire::checkin_reply::checkin_reply_to_proto;
use grdr_wire::device_request::{
    CHECKIN_PATH, ENROL_DEVICE_PATH, PENDING_COMMANDS_PATH, REPORT_UPDATE_PATH,
};
use jiff::Timestamp;

use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};
use crate::device_auth::{EndpointRequest, audit_denial};
use crate::fleet_reply::{RequestBinding, sign_checkin_response};
use crate::rpc::{run_rpc, run_rpc_descriptor};
use crate::store::AppState;

static REPORT_UPDATE_DESC: MethodDescriptor = MethodDescriptor {
    service: "grdr.fleet.v1alpha1.FleetService",
    method: "ReportUpdate",
    path: REPORT_UPDATE_PATH,
    idempotency: IdempotencyLevel::Unknown,
    scope: "inventory:write",
    alt_scope: None,
    audit: AuditClass::Mutation,
    rate_class: RateClass::Standard,
    confirm: ConfirmClass::None,
    mcp_exposed: false,
    collection: Some(CollectionKind::Devices),
};

static PENDING_COMMANDS_DESC: MethodDescriptor = MethodDescriptor {
    service: "grdr.fleet.v1alpha1.FleetService",
    method: "PendingCommands",
    path: PENDING_COMMANDS_PATH,
    idempotency: IdempotencyLevel::NoSideEffects,
    scope: "inventory:read",
    alt_scope: None,
    audit: AuditClass::Read,
    rate_class: RateClass::Standard,
    confirm: ConfirmClass::None,
    mcp_exposed: false,
    collection: Some(CollectionKind::Devices),
};

pub async fn device_checkin(
    State(state): State<AppState>,
    Extension(endpoint): Extension<Arc<EndpointRequest>>,
    request: Request<Body>,
) -> Response {
    run_device_checkin::<DeviceCheckinRequest, DeviceCheckinResponse>(
        CHECKIN_PATH,
        state,
        endpoint,
        request,
    )
    .await
}

pub async fn enrol_device(
    State(state): State<AppState>,
    Extension(endpoint): Extension<Arc<EndpointRequest>>,
    request: Request<Body>,
) -> Response {
    run_device_checkin::<EnrolDeviceRequest, EnrolDeviceResponse>(
        ENROL_DEVICE_PATH,
        state,
        endpoint,
        request,
    )
    .await
}

async fn run_device_checkin<Req, Resp>(
    path: &'static str,
    state: AppState,
    endpoint: Arc<EndpointRequest>,
    request: Request<Body>,
) -> Response
where
    Req: prost::Message
        + DeserializeOwned
        + Serialize
        + Default
        + Into<DeviceCheckinRequest>
        + Send
        + 'static,
    Resp: prost::Message + Serialize + Default + From<DeviceCheckinResponse> + Send + 'static,
{
    let binding = RequestBinding::Bound(endpoint.proof.binding.clone());
    let signing_state = state.clone();
    let server_time = Timestamp::now();
    let reply = run_rpc(path, state, request, move |state, req: Req| async move {
        let model_req =
            super::inventory_checkin::decode_checkin_request(&state.limits, req.into())?;
        let kind = if endpoint.enrol_token.is_some() {
            "device.enrol_denied"
        } else {
            "device.checkin_denied"
        };
        let res = audit_denial(
            &state,
            kind,
            &endpoint,
            state
                .checkin_device(&endpoint, model_req, server_time)
                .await,
        )
        .await?;
        state.bump_revision(CollectionKind::Devices);
        state.bump_revision(CollectionKind::Agents);
        state.bump_revision(CollectionKind::McpServers);
        state.bump_revision(CollectionKind::Artifacts);
        state.bump_revision(CollectionKind::Users);
        state.bump_revision(CollectionKind::Keys);
        Ok((Resp::from(checkin_reply_to_proto(&res)), None))
    })
    .await;
    sign_checkin_response(&signing_state, &binding, reply, server_time).await
}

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
