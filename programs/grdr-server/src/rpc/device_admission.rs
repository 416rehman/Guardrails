// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The console's admission queue: devices that joined with a key that needs approval, the
//! approval that admits one, and the release that returns a device to standalone.

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use grdr_proto::api::inventory::{
    ApproveDeviceAdmissionRequest, ApproveDeviceAdmissionResponse, DeviceAdmission,
    ListDeviceAdmissionsRequest, ListDeviceAdmissionsResponse, ReleaseDeviceRequest,
    ReleaseDeviceResponse,
};
use grdr_proto::common::CollectionKind;

use crate::device_auth::{require_device_administrator, require_tenant_console};
use crate::rpc::run_rpc_ctx;
use crate::store::AppState;
use crate::store::device_admission::WaitingDevice;

fn to_proto(device: WaitingDevice) -> DeviceAdmission {
    DeviceAdmission {
        device_id: device.device_id,
        hostname: device.hostname,
        deployment_key_id: device.deployment_key_id,
        deployment_key_label: device.deployment_key_label,
        os: device.os,
        ..Default::default()
    }
}

pub async fn list_device_admissions(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/ListDeviceAdmissions",
        state,
        request,
        |state, auth, _req: ListDeviceAdmissionsRequest| async move {
            require_tenant_console(&auth)?;
            let admissions = state
                .waiting_devices(&auth.tenant_id)
                .await?
                .into_iter()
                .map(to_proto)
                .collect();
            Ok((
                ListDeviceAdmissionsResponse {
                    admissions,
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn approve_device_admission(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/ApproveDeviceAdmission",
        state,
        request,
        |state, auth, req: ApproveDeviceAdmissionRequest| async move {
            require_device_administrator(&auth)?;
            let admitted = state
                .approve_device_admission_as(&auth, &req.device_id)
                .await?;
            state.bump_revision(CollectionKind::Devices);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                ApproveDeviceAdmissionResponse {
                    admission: Some(to_proto(admitted)).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn release_device(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/ReleaseDevice",
        state,
        request,
        |state, auth, req: ReleaseDeviceRequest| async move {
            require_device_administrator(&auth)?;
            state.release_device_as(&auth, &req.device_id).await?;
            state.bump_revision(CollectionKind::Devices);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((ReleaseDeviceResponse::default(), None))
        },
    )
    .await
}
