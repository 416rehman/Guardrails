// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;

use grdr_model::proto_conv::key_to_proto;
use grdr_proto::api::operator::{
    ApplyConfigRevisionRequest, ApplyConfigRevisionResponse, ApproveServerCertificateSwitchRequest,
    ApproveServerCertificateSwitchResponse, GetDeploymentHealthRequest,
    GetDeploymentHealthResponse, GetOperatorStateRequest, GetServerCertificateRotationRequest,
    GetServerCertificateRotationResponse, ListDeploymentKeysRequest, ListDeploymentKeysResponse,
    ResetTargetBreakerRequest, ResetTargetBreakerResponse, RollbackConfigRevisionRequest,
    RollbackConfigRevisionResponse, RunBackupDrillRequest, RunBackupDrillResponse,
    RunUpgradePreflightRequest, ServerCertificateRotation, StageConfigRevisionRequest,
    StageConfigRevisionResponse, UnconfirmedDevice,
};
use grdr_proto::common::CollectionKind;

use crate::aip::pagination::OrderSpec;
use crate::bff::OperatorBrowser;
use crate::rpc::{
    CollectionPageSpec, PageParams, page_collection_ctx, revision_for_ctx, run_rpc, run_rpc_ctx,
};
use crate::store::tls_pins::RotationProgress;

const UNCONFIRMED_SORT: &[&str] = &["reported_at", "device_id"];
const UNCONFIRMED_DEFAULT_ORDER: OrderSpec = OrderSpec {
    field: "reported_at",
    desc: false,
};
use crate::store::{AppState, OperatorView};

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
                    health: Some(super::overview::deployment_health(&state)),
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
            let rev = revision_for_ctx(&state, &auth, CollectionKind::Keys, "keys");
            let keys = state.trusted_keys().iter().map(key_to_proto).collect();
            Ok((
                ListDeploymentKeysResponse {
                    keys,
                    revision: Some(rev.clone()),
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
            let rev = revision_for_ctx(&state, &auth, CollectionKind::OperatorState, "operator");
            let mut out = state.get_operator_state(view).await?;
            out.revision = Some(rev.clone());
            Ok((out, Some(rev)))
        },
    )
    .await
}

pub async fn stage_config_revision(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        state,
        request,
        |state, auth, req: StageConfigRevisionRequest| async move {
            let revision = state.stage_config_revision(req, &auth).await?;
            state.bump_revision(CollectionKind::OperatorState);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                StageConfigRevisionResponse {
                    revision: Some(revision),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn apply_config_revision(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
        state,
        request,
        |state, auth, req: ApplyConfigRevisionRequest| async move {
            let (cfg, rev) = state.apply_config_revision(&req.revision_id, &auth).await?;
            state.bump_revision(CollectionKind::OperatorState);
            state.bump_revision(CollectionKind::ComplianceWorkspace);
            state.bump_revision(CollectionKind::PrivacyConfig);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                ApplyConfigRevisionResponse {
                    runtime_config: Some(cfg),
                    applied_revision: Some(rev),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn rollback_config_revision(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/RollbackConfigRevision",
        state,
        request,
        |state, auth, req: RollbackConfigRevisionRequest| async move {
            let (cfg, rev) = state
                .rollback_config_revision(req.target_revision_id.as_deref(), &req.reason, &auth)
                .await?;
            state.bump_revision(CollectionKind::OperatorState);
            state.bump_revision(CollectionKind::ComplianceWorkspace);
            state.bump_revision(CollectionKind::PrivacyConfig);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                RollbackConfigRevisionResponse {
                    runtime_config: Some(cfg),
                    rolled_back_revision: Some(rev),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn run_upgrade_preflight(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/RunUpgradePreflight",
        state,
        request,
        |state, auth, req: RunUpgradePreflightRequest| async move {
            let out = state
                .run_upgrade_preflight(&req.target_version, &auth)
                .await?;
            state.bump_revision(CollectionKind::OperatorState);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((out, None))
        },
    )
    .await
}

pub async fn reset_target_breaker(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/ResetTargetBreaker",
        state,
        request,
        |state, auth, req: ResetTargetBreakerRequest| async move {
            let target = state.reset_target_breaker(&req.target_id, &auth).await?;
            state.bump_revision(CollectionKind::OperatorState);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                ResetTargetBreakerResponse {
                    target: Some(target),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn run_backup_drill(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
        state,
        request,
        |state, auth, req: RunBackupDrillRequest| async move {
            let drill = state
                .run_backup_drill(&req.kind, req.note.as_deref(), &auth)
                .await?;
            state.bump_revision(CollectionKind::OperatorState);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((RunBackupDrillResponse { drill: Some(drill) }, None))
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
            let progress = state.server_certificate_rotation()?;
            let rotation = rotation_to_proto(&progress);
            let (page, rev) = page_collection_ctx(
                &state,
                &auth,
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
                    rotation: Some(rotation),
                    unconfirmed_devices: page
                        .items
                        .into_iter()
                        .map(|device| UnconfirmedDevice {
                            device_id: device.device_id,
                            reported_at: device
                                .reported_at
                                .map(|at| at.to_string())
                                .unwrap_or_default(),
                        })
                        .collect(),
                    page_info: Some(page.page_info),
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
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/ApproveServerCertificateSwitch",
        state,
        request,
        |state, auth, req: ApproveServerCertificateSwitchRequest| async move {
            let progress = state
                .approve_server_certificate_switch(&req.next_pin, &auth)
                .await?;
            state.bump_revision(CollectionKind::OperatorState);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                ApproveServerCertificateSwitchResponse {
                    rotation: Some(rotation_to_proto(&progress)),
                },
                None,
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
    }
}
