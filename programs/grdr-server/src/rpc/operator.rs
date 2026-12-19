// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Request, header};
use axum::response::Response;

use grdr_model::proto_conv::key_to_proto;
use grdr_proto::common::CollectionKind;
use grdr_proto::operator::{
    ApplyConfigRevisionRequest, ApplyConfigRevisionResponse, ApproveServerCertificateSwitchRequest,
    ApproveServerCertificateSwitchResponse, GetDeploymentHealthRequest,
    GetDeploymentHealthResponse, GetOperatorStateRequest, GetServerCertificateRotationRequest,
    GetServerCertificateRotationResponse, ListDeploymentKeysRequest, ListDeploymentKeysResponse,
    ResetTargetBreakerRequest, ResetTargetBreakerResponse, RollbackConfigRevisionRequest,
    RollbackConfigRevisionResponse, RunBackupDrillRequest, RunBackupDrillResponse,
    RunUpgradePreflightRequest, ServerCertificateRotation, StageConfigRevisionRequest,
    StageConfigRevisionResponse, UnconfirmedDevice,
};

use crate::aip::pagination::OrderSpec;
use crate::bff::OperatorBrowser;
use crate::connect_error::ApiError;
use crate::rpc::{CollectionPageSpec, PageParams, page_collection_at, run_rpc, run_rpc_ctx};
use crate::store::kv::etag_mismatch;
use crate::store::tls_pins::RotationProgress;
use crate::store::{AppState, OperatorView};

const UNCONFIRMED_SORT: &[&str] = &["reported_at", "device_id"];
const UNCONFIRMED_DEFAULT_ORDER: OrderSpec = OrderSpec {
    field: "reported_at",
    desc: false,
};

fn extract_if_match(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let Some(raw_val) = headers.get(header::IF_MATCH) else {
        return Ok(None);
    };
    let raw = raw_val
        .to_str()
        .map_err(|_| etag_mismatch("If-Match does not match the resource's current etag."))?;
    Ok(Some(raw.to_owned()))
}

pub async fn get_deployment_health(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc(
        "/grdr.operator.v1alpha1.OperatorService/GetDeploymentHealth",
        state,
        request,
        |state, _req: GetDeploymentHealthRequest| async move {
            Ok((
                GetDeploymentHealthResponse {
                    health: Some(super::overview::deployment_health(&state)).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn list_deployment_keys(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/ListDeploymentKeys",
        state,
        request,
        |state, auth, _req: ListDeploymentKeysRequest| async move {
            let rev = state.operator_revisions.meta_for(
                CollectionKind::Keys,
                &auth.tenant_id,
                0,
                "operator-keys",
            );
            let keys = state.trusted_keys().iter().map(key_to_proto).collect();
            Ok((
                ListDeploymentKeysResponse {
                    keys,
                    revision: Some(rev.clone()).into(),
                    ..Default::default()
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn get_operator_state(State(state): State<AppState>, request: Request<Body>) -> Response {
    let view = if request.extensions().get::<OperatorBrowser>().is_some() {
        OperatorView::Configuration
    } else {
        OperatorView::LegacyAdministration
    };
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/GetOperatorState",
        state,
        request,
        move |state, auth, _req: GetOperatorStateRequest| async move {
            let (out, rev) = state.get_operator_state(view, &auth.tenant_id).await?;
            Ok((out, Some(rev)))
        },
    )
    .await
}

pub async fn stage_config_revision(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    let headers = request.headers().clone();
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        state,
        request,
        move |state, auth, req: StageConfigRevisionRequest| async move {
            let if_match = extract_if_match(&headers)?;
            let (revision, etag) = state
                .stage_config_revision(req, &auth, if_match.as_deref())
                .await?;
            Ok((
                StageConfigRevisionResponse {
                    revision: Some(revision).into(),
                    ..Default::default()
                },
                Some(etag),
            ))
        },
    )
    .await
}

pub async fn apply_config_revision(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    let headers = request.headers().clone();
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
        state,
        request,
        move |state, auth, req: ApplyConfigRevisionRequest| async move {
            let if_match = extract_if_match(&headers)?;
            let (cfg, rev, etag) = state
                .apply_config_revision(&req.revision_id, &auth, if_match.as_deref())
                .await?;
            Ok((
                ApplyConfigRevisionResponse {
                    runtime_config: Some(cfg).into(),
                    applied_revision: Some(rev).into(),
                    ..Default::default()
                },
                Some(etag),
            ))
        },
    )
    .await
}

pub async fn rollback_config_revision(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    let headers = request.headers().clone();
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/RollbackConfigRevision",
        state,
        request,
        move |state, auth, req: RollbackConfigRevisionRequest| async move {
            let if_match = extract_if_match(&headers)?;
            let (cfg, rev, etag) = state
                .rollback_config_revision(
                    req.target_revision_id.as_deref(),
                    &req.reason,
                    &auth,
                    if_match.as_deref(),
                )
                .await?;
            Ok((
                RollbackConfigRevisionResponse {
                    runtime_config: Some(cfg).into(),
                    rolled_back_revision: Some(rev).into(),
                    ..Default::default()
                },
                Some(etag),
            ))
        },
    )
    .await
}

pub async fn run_upgrade_preflight(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    let headers = request.headers().clone();
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/RunUpgradePreflight",
        state,
        request,
        move |state, auth, req: RunUpgradePreflightRequest| async move {
            let if_match = extract_if_match(&headers)?;
            let (out, etag) = state
                .run_upgrade_preflight(&req.target_version, &auth, if_match.as_deref())
                .await?;
            Ok((out, Some(etag)))
        },
    )
    .await
}

pub async fn reset_target_breaker(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    let headers = request.headers().clone();
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/ResetTargetBreaker",
        state,
        request,
        move |state, auth, req: ResetTargetBreakerRequest| async move {
            let if_match = extract_if_match(&headers)?;
            let (target, etag) = state
                .reset_target_breaker(&req.target_id, &auth, if_match.as_deref())
                .await?;
            Ok((
                ResetTargetBreakerResponse {
                    target: Some(target).into(),
                    ..Default::default()
                },
                Some(etag),
            ))
        },
    )
    .await
}

pub async fn run_backup_drill(State(state): State<AppState>, request: Request<Body>) -> Response {
    let headers = request.headers().clone();
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
        state,
        request,
        move |state, auth, req: RunBackupDrillRequest| async move {
            let if_match = extract_if_match(&headers)?;
            let (drill, etag) = state
                .run_backup_drill(&req.kind, req.note.as_deref(), &auth, if_match.as_deref())
                .await?;
            Ok((
                RunBackupDrillResponse {
                    drill: Some(drill).into(),
                    ..Default::default()
                },
                Some(etag),
            ))
        },
    )
    .await
}

pub async fn get_server_certificate_rotation(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/GetServerCertificateRotation",
        state,
        request,
        |state, auth, req: GetServerCertificateRotationRequest| async move {
            let (progress, rev) = state.server_certificate_rotation_revision(&auth.tenant_id)?;
            let rotation = rotation_to_proto(&progress);
            let page = page_collection_at(
                &state,
                &auth,
                rev.high_water_mark,
                progress.unconfirmed,
                PageParams {
                    page_size: req.page_size,
                    page_token: &req.page_token,
                    filter: "",
                    order_by: "",
                },
                CollectionPageSpec {
                    collection: CollectionKind::OperatorState,
                    method: "GetServerCertificateRotation",
                    allowed_filters: &[],
                    allowed_sort: UNCONFIRMED_SORT,
                    default_order: UNCONFIRMED_DEFAULT_ORDER,
                },
            )?;
            Ok((
                GetServerCertificateRotationResponse {
                    rotation: Some(rotation).into(),
                    unconfirmed_devices: page
                        .items
                        .into_iter()
                        .map(|device| UnconfirmedDevice {
                            device_id: device.device_id,
                            reported_at: device
                                .reported_at
                                .map(|at| at.to_string())
                                .unwrap_or_default(),
                            ..Default::default()
                        })
                        .collect(),
                    page_info: Some(page.page_info).into(),
                    ..Default::default()
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn approve_server_certificate_switch(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    let headers = request.headers().clone();
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/ApproveServerCertificateSwitch",
        state,
        request,
        move |state, auth, req: ApproveServerCertificateSwitchRequest| async move {
            let if_match = extract_if_match(&headers)?;
            let (progress, revision) = state
                .approve_server_certificate_switch(&req.next_pin, &auth, if_match.as_deref())
                .await?;
            Ok((
                ApproveServerCertificateSwitchResponse {
                    rotation: Some(rotation_to_proto(&progress)).into(),
                    ..Default::default()
                },
                Some(revision),
            ))
        },
    )
    .await
}

fn rotation_to_proto(progress: &RotationProgress) -> ServerCertificateRotation {
    ServerCertificateRotation {
        serving_pin: progress.serving_pin.clone().unwrap_or_default(),
        next_pin: progress.next_pin.clone().unwrap_or_default(),
        pinning_devices: progress.pinning_devices,
        confirmed_devices: progress.confirmed_devices,
        required_devices: progress.required_devices,
        switch_approved: progress.switch_approved,
        unreported_devices: progress.unreported_devices,
        ..Default::default()
    }
}
