// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::Request;
use axum::response::Response;
use grdr_model::proto_conv::proto_to_key;
use grdr_proto::api::inventory::{
    AllowDeviceReenrolmentRequest, AllowDeviceReenrolmentResponse, RetireDeviceRequest,
    RetireDeviceResponse, RevokeDeviceRequest, RevokeDeviceResponse, RotateDeviceKeyRequest,
    RotateDeviceKeyResponse,
};
use grdr_proto::common::CollectionKind;
use grdr_wire::device_request::ROTATE_DEVICE_KEY_PATH;
use jiff::Timestamp;

use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};
use crate::device_auth::{EndpointRequest, audit_denial, require_device_admin_for};
use crate::fleet_reply::{RequestBinding, sign_checkin_response};
use crate::rpc::{run_rpc, run_rpc_ctx};
use crate::store::AppState;
use crate::store::device_credentials::{forbidden, invalid_proof};
use crate::store::device_retirement::{Retirer, normalize_retire_device_ids};

const RETIRE_DEVICE_PATH: &str = "/grdr.api.inventory.v1alpha1.InventoryService/RetireDevice";

fn parse_device_key(
    raw: grdr_proto::common::TrustedKeyInfo,
) -> Result<grdr_model::TrustedKeyInfo, ApiError> {
    proto_to_key(raw).map_err(|msg| {
        ApiError::invalid_argument(
            CODE_API_BAD_REQUEST,
            "INVALID_DEVICE_KEY",
            msg,
            "Provide key purposes within key_purposes limit.",
        )
    })
}

pub async fn rotate_device_key(
    State(state): State<AppState>,
    Extension(endpoint): Extension<Arc<EndpointRequest>>,
    request: Request<Body>,
) -> Response {
    let binding = RequestBinding::Bound(endpoint.proof.binding.clone());
    let signing_state = state.clone();
    let reply = run_rpc(
        ROTATE_DEVICE_KEY_PATH,
        state,
        request,
        move |state, req: RotateDeviceKeyRequest| async move {
            let result = if req.device_id != endpoint.proof.device_id {
                Err(forbidden(
                    "Rotation device ID does not match the credential.",
                ))
            } else if let Some(new_key) = req.new_key.into_option() {
                let parsed = parse_device_key(new_key)?;
                state
                    .rotate_endpoint_key(
                        &endpoint.proof,
                        &parsed,
                        &req.old_key_signature_b64,
                        &req.new_key_signature_b64,
                    )
                    .await
            } else {
                Err(invalid_proof())
            };
            audit_denial(&state, "device.rotation_denied", &endpoint, result).await?;
            let org_id = state
                .org_for_device_or_credential(&endpoint.proof.device_id)
                .await?;
            state
                .audit_org_endpoint(
                    &org_id,
                    "device.key_rotated",
                    &endpoint.proof.device_id,
                    &endpoint.proof.device_id,
                    "Device key rotated.",
                )
                .await?;
            state.bump_revision(CollectionKind::Keys);
            Ok((RotateDeviceKeyResponse::default(), None))
        },
    )
    .await;
    sign_checkin_response(&signing_state, &binding, reply, Timestamp::now()).await
}

pub async fn revoke_device(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDevice",
        state,
        request,
        |state, auth, req: RevokeDeviceRequest| async move {
            require_device_admin_for(&state, &auth, &req.device_id).await?;
            state
                .revoke_endpoint(&auth.tenant_id, &req.device_id)
                .await?;
            state
                .audit_org_endpoint(
                    &auth.tenant_id,
                    "device.revoked",
                    &auth.principal_id,
                    &req.device_id,
                    &auth.with_confirm_note("Device credential revoked."),
                )
                .await?;
            auth.mark_confirm_audit_recorded();
            Ok((RevokeDeviceResponse::default(), None))
        },
    )
    .await
}

pub async fn retire_device(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        RETIRE_DEVICE_PATH,
        state,
        request,
        |state, auth, req: RetireDeviceRequest| async move {
            let device_ids = normalize_retire_device_ids(
                &req.device_ids,
                state.limits.server.enrolment.retire_batch_max,
            )?;
            for id in &device_ids {
                require_device_admin_for(&state, &auth, id).await?;
            }
            let retired = state
                .retire_devices(&auth.tenant_id, &device_ids, &Retirer::Member(&auth))
                .await?;
            state.bump_revision(CollectionKind::Devices);
            Ok((
                RetireDeviceResponse {
                    retired_device_ids: retired,
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn allow_device_reenrolment(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/AllowDeviceReenrolment",
        state,
        request,
        |state, auth, req: AllowDeviceReenrolmentRequest| async move {
            require_device_admin_for(&state, &auth, &req.device_id).await?;
            let raw_key = req
                .replacement_key
                .into_option()
                .ok_or_else(invalid_proof)?;
            let replacement = parse_device_key(raw_key)?;
            state
                .allow_endpoint_reenrolment(&auth.tenant_id, &req.device_id, &replacement)
                .await?;
            state
                .audit_org_endpoint(
                    &auth.tenant_id,
                    "device.reenrolment_allowed",
                    &auth.principal_id,
                    &req.device_id,
                    &auth.with_confirm_note("Replacement device key authorized."),
                )
                .await?;
            auth.mark_confirm_audit_recorded();
            Ok((AllowDeviceReenrolmentResponse::default(), None))
        },
    )
    .await
}
