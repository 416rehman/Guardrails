// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Operator-plane router wiring (`D-70`).

use std::path::PathBuf;

use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use axum::{Extension, Router, middleware};

use crate::auth::{self, AuthLayerState, ServerSecurityConfig, require_dedicated_operator_auth};
use crate::cors::{BrowserOrigins, apply_cors};
use crate::routes::{gitops, rest};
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
    let mut op_state = (*state.operator_plane).clone();
    op_state.limits = state.limits.clone();
    let op_auth_state = AuthLayerState::for_operator(security.clone(), op_state.clone());

    let organisation_routes = Router::new()
        .route(
            "/grdr.operator.v1alpha1.OrganisationService/CreateOrganisation",
            post(rpc::operator_organisation::create),
        )
        .route(
            "/grdr.operator.v1alpha1.OrganisationService/GetOrganisation",
            get(rpc::operator_organisation::get).post(rpc::operator_organisation::get),
        )
        .route(
            "/grdr.operator.v1alpha1.OrganisationService/ListOrganisations",
            get(rpc::operator_organisation::list).post(rpc::operator_organisation::list),
        )
        .route(
            "/grdr.operator.v1alpha1.OrganisationService/SuspendOrganisation",
            post(rpc::operator_organisation::suspend),
        )
        .route(
            "/grdr.operator.v1alpha1.OrganisationService/ResumeOrganisation",
            post(rpc::operator_organisation::resume),
        )
        .route(
            "/grdr.operator.v1alpha1.OrganisationService/DeleteOrganisation",
            post(rpc::operator_organisation::delete),
        )
        .route(
            "/grdr.operator.v1alpha1.OrganisationService/CancelOrganisationDeletion",
            post(rpc::operator_organisation::cancel_deletion),
        )
        .layer(middleware::from_fn_with_state(
            op_auth_state.clone(),
            auth::require_dedicated_operator_auth,
        ));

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
        .layer(middleware::from_fn_with_state(
            op_auth_state.clone(),
            require_dedicated_operator_auth,
        ))
        .merge(organisation_routes)
        .with_state(op_state.clone());

    let live = crate::store::LiveAppState::from_app(&state);

    // The serving certificate is server-wide, but its switch counts confirmations from the
    // devices enrolled in the live primary organisation's store.
    let certificate_routes = Router::new()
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
        .layer(middleware::from_fn_with_state(
            op_auth_state.clone(),
            require_dedicated_operator_auth,
        ))
        .with_state(live.clone());

    let op_gitops = gitops::GitopsStore::new(&state);
    let op_idempotency =
        rest::idempotency::IdempotencyCache::new(op_state.kv.clone(), op_state.limits.clone());
    let op_limiter = rest::rate_limit::TenantRateLimiter::new(
        rest::rate_limit::RateLimitConfig::from_limits(&op_state.limits),
    );
    let op_rpc_contract = rpc::RpcContract::for_operator(&op_state);
    let gitops_op_routes = rest::operator_v1_router(op_auth_state, live)
        .layer(Extension(op_idempotency))
        .layer(Extension(op_limiter))
        .layer(Extension(op_gitops));

    let api = Router::new()
        .merge(operator_routes)
        .merge(certificate_routes)
        .merge(gitops_op_routes)
        .layer(Extension(op_rpc_contract))
        .layer(DefaultBodyLimit::max(security.max_body_bytes))
        .layer(middleware::from_fn_with_state(origins, apply_cors));

    let api = if let Some(bff) = security.bff {
        api.merge(bff.try_router(auth::AuthPlane::Operator)?)
    } else {
        api
    };
    Ok(attach_static_dir(api, operator_web_dir))
}
