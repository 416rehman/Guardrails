// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use axum::{Extension, Router, middleware};

use super::{gitops, rest};
use crate::auth::{self, AuthLayerState, ServerSecurityConfig, require_dedicated_operator_auth};
use crate::cors::{BrowserOrigins, apply_cors};
use crate::rpc;
use crate::startup::attach_static_dir;
use crate::store::AppState;

#[cfg(test)]
pub fn build_operator_router_with_security(
    state: AppState,
    operator_web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
) -> Router {
    try_build_operator_router_with_security(state, operator_web_dir, security)
        .unwrap_or_else(crate::http_routes::fail_closed_router)
}

pub(crate) fn try_build_operator_router_with_security(
    state: AppState,
    operator_web_dir: Option<PathBuf>,
    mut security: ServerSecurityConfig,
) -> Result<Router, crate::http_routes::RouteTableError> {
    security.console_launch = None;
    let origins = BrowserOrigins::new(&security.operator_cors_origins, &state.limits.server.rest)?;
    let auth_state = AuthLayerState::new(security.clone(), state.clone());

    let operator_routes = Router::new()
        .route(
            "/grdr.operator.v1alpha1.OperatorService/GetDeploymentHealth",
            get(rpc::operator::get_deployment_health).post(rpc::operator::get_deployment_health),
        )
        .route(
            "/grdr.operator.v1alpha1.OperatorService/ListDeploymentKeys",
            get(rpc::operator::list_deployment_keys).post(rpc::operator::list_deployment_keys),
        )
        .route(
            "/grdr.operator.v1alpha1.OperatorService/GetOperatorState",
            get(rpc::operator::get_operator_state).post(rpc::operator::get_operator_state),
        )
        .route(
            "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
            post(rpc::operator::stage_config_revision),
        )
        .route(
            "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
            post(rpc::operator::apply_config_revision),
        )
        .route(
            "/grdr.operator.v1alpha1.OperatorService/RollbackConfigRevision",
            post(rpc::operator::rollback_config_revision),
        )
        .route(
            "/grdr.operator.v1alpha1.OperatorService/RunUpgradePreflight",
            post(rpc::operator::run_upgrade_preflight),
        )
        .route(
            "/grdr.operator.v1alpha1.OperatorService/ResetTargetBreaker",
            post(rpc::operator::reset_target_breaker),
        )
        .route(
            "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
            post(rpc::operator::run_backup_drill),
        )
        .route(
            "/grdr.operator.v1alpha1.OperatorPlaneService/ListOperatorAudit",
            get(rpc::operator_audit::list_operator_audit)
                .post(rpc::operator_audit::list_operator_audit),
        )
        .route(
            "/grdr.operator.v1alpha1.OperatorService/GetServerCertificateRotation",
            get(rpc::operator::get_server_certificate_rotation)
                .post(rpc::operator::get_server_certificate_rotation),
        )
        .route(
            "/grdr.operator.v1alpha1.OperatorService/ApproveServerCertificateSwitch",
            post(rpc::operator::approve_server_certificate_switch),
        )
        .merge(rpc::support_access::operator_routes())
        .merge(crate::listeners::try_operator_metrics_routes()?)
        .route_layer(middleware::from_fn_with_state(
            auth_state.clone(),
            require_dedicated_operator_auth,
        ));

    let op_gitops = gitops::GitopsStore::new(&state);
    let op_idempotency =
        rest::idempotency::IdempotencyCache::new(state.operator_kv.clone(), state.limits.clone());
    let op_limiter = rest::rate_limit::TenantRateLimiter::new(
        rest::rate_limit::RateLimitConfig::from_limits(&state.limits),
    );

    let op_rpc_contract = rpc::RpcContract::new_operator(&state);

    let api = Router::new()
        .merge(operator_routes)
        .merge(rest::operator_v1_router(auth_state))
        .with_state(state)
        .layer(Extension(op_rpc_contract))
        .layer(Extension(op_idempotency))
        .layer(Extension(op_limiter))
        .layer(Extension(op_gitops))
        .layer(DefaultBodyLimit::max(security.max_body_bytes))
        .layer(middleware::from_fn_with_state(origins, apply_cors));

    let api = if let Some(bff) = security.bff {
        api.merge(bff.try_router(auth::AuthPlane::Operator)?)
    } else {
        api
    };
    Ok(attach_static_dir(api, operator_web_dir))
}
