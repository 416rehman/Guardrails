// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Request, header};
use axum::response::Response;

use grdr_model::proto_conv::key_to_proto;
use grdr_proto::api::operator::{
    ApplyConfigRevisionRequest, ApplyConfigRevisionResponse, GetDeploymentHealthRequest,
    GetDeploymentHealthResponse, GetOperatorStateRequest, ListDeploymentKeysRequest,
    ListDeploymentKeysResponse, ResetTargetBreakerRequest, ResetTargetBreakerResponse,
    RollbackConfigRevisionRequest, RollbackConfigRevisionResponse, RunBackupDrillRequest,
    RunBackupDrillResponse, RunUpgradePreflightRequest, StageConfigRevisionRequest,
    StageConfigRevisionResponse,
};
use grdr_proto::common::CollectionKind;

use crate::bff::OperatorBrowser;
use crate::connect_error::ApiError;
use crate::rpc::{run_rpc, run_rpc_ctx};
use crate::store::kv::etag_mismatch;
use crate::store::{AppState, OperatorView};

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
            let rev = state.operator_revisions.meta_for(
                CollectionKind::Keys,
                &auth.tenant_id,
                "operator-keys",
            );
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
            let revision = state
                .stage_config_revision(req, &auth, if_match.as_deref())
                .await?;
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
    let headers = request.headers().clone();
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
        state,
        request,
        move |state, auth, req: ApplyConfigRevisionRequest| async move {
            let if_match = extract_if_match(&headers)?;
            let (cfg, rev) = state
                .apply_config_revision(&req.revision_id, &auth, if_match.as_deref())
                .await?;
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
    let headers = request.headers().clone();
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/RollbackConfigRevision",
        state,
        request,
        move |state, auth, req: RollbackConfigRevisionRequest| async move {
            let if_match = extract_if_match(&headers)?;
            let (cfg, rev) = state
                .rollback_config_revision(
                    req.target_revision_id.as_deref(),
                    &req.reason,
                    &auth,
                    if_match.as_deref(),
                )
                .await?;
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
    let headers = request.headers().clone();
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/RunUpgradePreflight",
        state,
        request,
        move |state, auth, req: RunUpgradePreflightRequest| async move {
            let if_match = extract_if_match(&headers)?;
            let out = state
                .run_upgrade_preflight(&req.target_version, &auth, if_match.as_deref())
                .await?;
            Ok((out, None))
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
            let target = state
                .reset_target_breaker(&req.target_id, &auth, if_match.as_deref())
                .await?;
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
    let headers = request.headers().clone();
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
        state,
        request,
        move |state, auth, req: RunBackupDrillRequest| async move {
            let if_match = extract_if_match(&headers)?;
            let drill = state
                .run_backup_drill(&req.kind, req.note.as_deref(), &auth, if_match.as_deref())
                .await?;
            Ok((RunBackupDrillResponse { drill: Some(drill) }, None))
        },
    )
    .await
}
