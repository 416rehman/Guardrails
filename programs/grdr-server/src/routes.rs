// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "gitops/mod.rs"]
pub mod gitops;
#[path = "mcp_server/mod.rs"]
pub mod mcp_server;
#[path = "rest/mod.rs"]
pub mod rest;

use std::path::PathBuf;

use crate::auth::{
    self, AuthLayerState, ServerSecurityConfig, require_console_auth,
    require_dedicated_operator_auth,
};
use crate::cors::{BrowserOrigins, OriginGate, apply_cors};
use crate::device_auth::require_device_proof;
use crate::rpc;
use crate::startup::attach_static_dir;
use crate::store::AppState;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use axum::{Extension, Router, middleware};
use grdr_wire::device_request::{
    CHECKIN_PATH, ENROL_DEVICE_PATH, INGEST_PATH, PENDING_COMMANDS_PATH, REPORT_UPDATE_PATH,
    ROTATE_DEVICE_KEY_PATH,
};
use grdr_wire::enrolment_file::ENROLMENT_VERIFY_PATH;

const WEBHOOK_SEAL_DOMAIN: &str = "grdr.webhook.signing.key.v1";
pub const CONSOLE_OVERVIEW_PATH: &str = "/grdr.api.overview.v1alpha1.OverviewService/GetOverview";

#[cfg(test)]
pub fn build_router(state: AppState, web_dir: Option<PathBuf>) -> Router {
    build_console_router_with_security(
        state,
        web_dir,
        ServerSecurityConfig {
            api_token: Some("test-console-token".into()),
            operator_token: Some("test-operator-token".into()),
            enroll_token: Some("test-enroll-token".into()),
            ..Default::default()
        },
    )
}

#[cfg(test)]
pub fn build_router_with_security(
    state: AppState,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
) -> Router {
    build_console_router_with_security(state, web_dir, security)
}

#[cfg(test)]
pub fn build_console_router_with_security(
    state: AppState,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
) -> Router {
    let fed_state = crate::federation::FederationState::from_app(state.clone());
    build_console_router_with_federation(state, web_dir, security, fed_state)
}

#[cfg(test)]
pub fn build_console_router_with_federation(
    state: AppState,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
    fed_state: crate::federation::FederationState,
) -> Router {
    try_build_console_router_with_federation(state, web_dir, security, fed_state)
        .unwrap_or_else(crate::http_routes::fail_closed_router)
}

#[cfg(test)]
pub(crate) fn try_build_console_router_with_federation(
    state: AppState,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
    fed_state: crate::federation::FederationState,
) -> Result<Router, crate::http_routes::RouteTableError> {
    try_build_console_router_with_cell_guard(state, web_dir, security, fed_state, None)
}

pub(crate) fn try_build_console_router_with_cell_guard(
    state: AppState,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
    fed_state: crate::federation::FederationState,
    cell_guard: Option<crate::router::CellGuard>,
) -> Result<Router, crate::http_routes::RouteTableError> {
    let origins = BrowserOrigins::new(&security.allowed_origins, &state.limits.server.rest)?;
    let gate = OriginGate::new(origins.clone(), fed_state.clone(), security.bff.clone());
    let auth_state = AuthLayerState::new(security.clone(), state.clone());
    let mut fed_state = fed_state;
    fed_state.trusted_proxies = auth_state.trusted_proxies.clone();

    let public_routes = Router::new().route(
        "/grdr.api.overview.v1alpha1.OverviewService/GetHealth",
        get(rpc::overview::get_health).post(rpc::overview::get_health),
    );

    let device_routes = Router::new()
        .route(ENROL_DEVICE_PATH, post(rpc::inventory::enrol_device))
        .route(
            ROTATE_DEVICE_KEY_PATH,
            post(rpc::device_keys::rotate_device_key),
        )
        .merge(rest::device_v1_router())
        .route(CHECKIN_PATH, post(rpc::inventory::device_checkin))
        .route(INGEST_PATH, post(rpc::verdict::ingest_batch))
        .route(REPORT_UPDATE_PATH, post(rpc::inventory::report_update))
        .route(
            PENDING_COMMANDS_PATH,
            post(rpc::inventory::pending_commands),
        );
    let device_routes = match &cell_guard {
        Some(guard) => guard.wrap_route_layer(device_routes),
        None => device_routes,
    }
    .route_layer(middleware::from_fn_with_state(
        auth_state.clone(),
        require_device_proof,
    ));

    let rate_limiter = rest::rate_limit::TenantRateLimiter::new(
        rest::rate_limit::RateLimitConfig::from_limits(&state.limits),
    );
    let verify_limiter = rest::rate_limit::TenantRateLimiter::new(
        rest::rate_limit::RateLimitConfig::from_limits(&state.limits),
    );
    let verify_state = crate::enrolment_verify::EnrolmentVerifyState {
        app: state.clone(),
        limiter: verify_limiter,
        rate_per_min_per_ip: state.limits.server.enrolment.verify_rate_per_min_per_ip,
        window_secs: i64::try_from(state.limits.server.rest.rate_limit_window_secs)
            .unwrap_or(i64::MAX),
        trusted_proxies: auth_state.trusted_proxies.clone(),
    };
    let enrolment_verify = Router::new()
        .route(
            ENROLMENT_VERIFY_PATH,
            post(crate::enrolment_verify::verify_enrolment_credential),
        )
        .with_state(verify_state);

    let console_routes = Router::new()
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDevice",
            post(rpc::device_keys::revoke_device),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/ListDeviceAdmissions",
            post(rpc::device_admission::list_device_admissions),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/ApproveDeviceAdmission",
            post(rpc::device_admission::approve_device_admission),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/ReleaseDevice",
            post(rpc::device_admission::release_device),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/ListSuppressedAddresses",
            post(rpc::suppressed_addresses::list_suppressed_addresses),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/DeleteSuppressedAddress",
            post(rpc::suppressed_addresses::delete_suppressed_address),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/AllowDeviceReenrolment",
            post(rpc::device_keys::allow_device_reenrolment),
        )
        .route(
            CONSOLE_OVERVIEW_PATH,
            get(rpc::overview::get_overview).post(rpc::overview::get_overview),
        )
        .route(
            "/grdr.api.overview.v1alpha1.OverviewService/ListKeys",
            get(rpc::overview::list_keys).post(rpc::overview::list_keys),
        )
        .route(
            "/grdr.api.overview.v1alpha1.OverviewService/ExportOcsf",
            get(rpc::overview::export_ocsf).post(rpc::overview::export_ocsf),
        )
        .route(
            "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl",
            get(rpc::overview::export_audit_jsonl).post(rpc::overview::export_audit_jsonl),
        )
        .route(
            "/grdr.api.overview.v1alpha1.OverviewService/IssueLiveTicket",
            post(rpc::overview::issue_live_ticket),
        )
        .route(
            "/grdr.api.overview.v1alpha1.OverviewService/LiveEvents",
            get(rpc::overview::live_stream),
        )
        .route(
            "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate",
            post(rpc::verdict::evaluate),
        )
        .route(
            "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateDryRun",
            post(rpc::verdict::evaluate_dry_run),
        )
        .route(
            "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateBrowser",
            post(rpc::verdict::evaluate_browser),
        )
        .merge(rpc::policy_org_intel::policy_routes())
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/ListRuleTunables",
            get(rpc::tunables::list_rule_tunables).post(rpc::tunables::list_rule_tunables),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/SetRuleTunable",
            post(rpc::tunables::set_rule_tunable)
                .route_layer(middleware::from_fn(gitops::enforce_gitops_lock_middleware)),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
            get(rpc::inventory::list_devices).post(rpc::inventory::list_devices),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/ListAgents",
            get(rpc::inventory::list_agents).post(rpc::inventory::list_agents),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/ListMcpServers",
            get(rpc::inventory::list_mcp_servers).post(rpc::inventory::list_mcp_servers),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/ListArtifacts",
            get(rpc::inventory::list_artifacts).post(rpc::inventory::list_artifacts),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/GetInventorySummary",
            get(rpc::inventory::get_inventory_summary).post(rpc::inventory::get_inventory_summary),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/GetConnectConfig",
            get(rpc::inventory::get_connect_config).post(rpc::inventory::get_connect_config),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/CreateDeploymentKey",
            post(rpc::inventory::create_deployment_key),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDeploymentKey",
            post(rpc::inventory::revoke_deployment_key),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/RenderMdmConfig",
            get(rpc::inventory::render_mdm_config).post(rpc::inventory::render_mdm_config),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/ListIntegrations",
            get(rpc::inventory::list_integrations).post(rpc::inventory::list_integrations),
        )
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/CheckIntegrationReadiness",
            post(rpc::inventory::check_integration_readiness),
        )
        .route(
            "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
            get(rpc::activity::list_sessions).post(rpc::activity::list_sessions),
        )
        .route(
            "/grdr.api.activity.v1alpha1.SessionService/GetSession",
            get(rpc::activity::get_session).post(rpc::activity::get_session),
        )
        .route(
            "/grdr.api.activity.v1alpha1.SessionService/GetQuerySchema",
            get(rpc::activity::get_query_schema).post(rpc::activity::get_query_schema),
        )
        .route(
            "/grdr.api.activity.v1alpha1.SessionService/GetQueryEntities",
            get(rpc::activity::get_query_entities).post(rpc::activity::get_query_entities),
        )
        .route(
            "/grdr.api.activity.v1alpha1.SessionService/GetQueryUserIntent",
            get(rpc::activity::get_query_user_intent).post(rpc::activity::get_query_user_intent),
        )
        .route(
            "/grdr.api.activity.v1alpha1.SessionService/SampleQuery",
            get(rpc::activity::sample_query).post(rpc::activity::sample_query),
        )
        .merge(rpc::tenancy_routes::routes())
        .route(
            "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
            get(rpc::response::list_approvals).post(rpc::response::list_approvals),
        )
        .route(
            "/grdr.api.response.v1alpha1.ResponseService/DecideApproval",
            post(rpc::response::decide_approval),
        )
        .route(
            "/grdr.api.response.v1alpha1.ResponseService/ListFindings",
            get(rpc::response::list_findings).post(rpc::response::list_findings),
        )
        .route(
            "/grdr.api.response.v1alpha1.ResponseService/UpdateFinding",
            post(rpc::response::update_finding),
        )
        .route(
            "/grdr.api.response.v1alpha1.ResponseService/ListIncidents",
            get(rpc::response::list_incidents).post(rpc::response::list_incidents),
        )
        .route(
            "/grdr.api.response.v1alpha1.ResponseService/GetKillSwitch",
            get(rpc::response::get_kill_switch).post(rpc::response::get_kill_switch),
        )
        .route(
            "/grdr.api.response.v1alpha1.ResponseService/SetKillSwitch",
            post(rpc::response::set_kill_switch),
        )
        .route(
            "/grdr.api.response.v1alpha1.ResponseService/ListSuppressions",
            get(rpc::suppressions::list_suppressions).post(rpc::suppressions::list_suppressions),
        )
        .route(
            "/grdr.api.response.v1alpha1.ResponseService/CreateSuppression",
            post(rpc::suppressions::create_suppression),
        )
        .route(
            "/grdr.api.response.v1alpha1.ResponseService/RenewSuppression",
            post(rpc::suppressions::renew_suppression),
        )
        .route(
            "/grdr.api.response.v1alpha1.ResponseService/DeleteSuppression",
            post(rpc::suppressions::delete_suppression),
        )
        .route(
            "/grdr.api.response.v1alpha1.ResponseService/ListAuditEvents",
            get(rpc::response::list_audit_events).post(rpc::response::list_audit_events),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/ExplainReceipt",
            get(rpc::surfaces::explain_receipt).post(rpc::surfaces::explain_receipt),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/ListReviewQueue",
            get(rpc::surfaces::list_review_queue).post(rpc::surfaces::list_review_queue),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
            post(rpc::surfaces::decide_review_cluster),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/GetComplianceWorkspace",
            get(rpc::surfaces::get_compliance_workspace)
                .post(rpc::surfaces::get_compliance_workspace),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy",
            post(rpc::surfaces::update_compliance_policy),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/CreateLegalHold",
            post(rpc::surfaces::create_legal_hold),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveLegalHold",
            post(rpc::surfaces::approve_legal_hold),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/ExportComplianceArtifact",
            post(rpc::surfaces::export_compliance_artifact),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/PushGrcEvidence",
            post(rpc::surfaces::push_grc_evidence),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/RequestReidentification",
            post(rpc::surfaces::request_reidentification),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveReidentification",
            post(rpc::surfaces::approve_reidentification),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/CompleteFirstRun",
            post(rpc::surfaces::complete_first_run),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/GetProviderWorkspace",
            get(rpc::surfaces::get_provider_workspace).post(rpc::surfaces::get_provider_workspace),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/SwitchProviderOrg",
            post(rpc::surfaces::switch_provider_org),
        )
        .route(
            "/grdr.api.surfaces.v1alpha1.SurfaceService/AdvanceProviderRing",
            post(rpc::surfaces::advance_provider_ring),
        )
        .merge(rpc::activity_reads::routes())
        .merge(rpc::support_access::console_routes())
        .merge(rpc::operations::routes());
    let console_routes = match &cell_guard {
        Some(guard) => guard.wrap_route_layer(console_routes),
        None => console_routes,
    }
    .route_layer(middleware::from_fn_with_state(
        auth_state.clone(),
        require_console_auth,
    ));

    let gitops_store = gitops::GitopsStore::new(&state);
    let idempotency_cache =
        rest::idempotency::IdempotencyCache::new(state.kv.clone(), state.limits.clone());
    let webhook_store = rest::WebhookStore::new(
        state.kv.clone(),
        state.limits.clone(),
        state.signing_key.derive_aead_key(WEBHOOK_SEAL_DOMAIN),
    );
    let mcp_proposals = mcp_server::McpProposalStore::new(state.kv.clone(), state.limits.clone());
    let rpc_contract = rpc::RpcContract::new(&state);
    let launch = security.console_launch.clone();
    let bff = security.bff.clone();
    let fed_protected = crate::federation::try_protected_routes(fed_state.clone())?.route_layer(
        middleware::from_fn_with_state(state.clone(), rest::authz::rest_confirm_middleware),
    );
    let fed_protected = match &cell_guard {
        Some(guard) => guard.wrap_route_layer(fed_protected),
        None => fed_protected,
    }
    .route_layer(middleware::from_fn_with_state(
        auth_state.clone(),
        require_console_auth,
    ))
    .layer(middleware::from_fn(
        crate::federation::scim_error_envelope_middleware,
    ));

    let gateway_routes = Router::new()
        .merge(
            crate::gateway::try_routes()?.route_layer(middleware::from_fn_with_state(
                (state.clone(), rest::rate_limit::TrafficClass::Interactive),
                rest::rate_limit::rate_limit_for_class,
            )),
        )
        .merge(
            crate::otlp_relay::try_routes()?.route_layer(middleware::from_fn_with_state(
                (state.clone(), rest::rate_limit::TrafficClass::Ingest),
                rest::rate_limit::rate_limit_for_class,
            )),
        )
        .route_layer(middleware::from_fn_with_state(
            auth_state.clone(),
            require_console_auth,
        ));

    let browser_routes = Router::new()
        .merge(public_routes)
        .merge(console_routes)
        .merge(rest::public_v1_router())
        .merge(rest::v1_router_with_guard(auth_state.clone(), cell_guard));

    let api = Router::new()
        .merge(gate.guard(browser_routes))
        .merge(enrolment_verify)
        .merge(device_routes)
        .merge(crate::vpa::try_routes()?)
        .merge(crate::chat::try_routes()?)
        .merge(gateway_routes)
        .merge(mcp_server::try_mcp_public_router()?)
        .merge(mcp_server::try_mcp_router(
            security.clone(),
            fed_state.clone(),
        )?)
        .with_state(state)
        .merge(crate::federation::try_public_routes(fed_state.clone())?)
        .merge(crate::federation::device_enrolment_routes(
            fed_state.clone(),
        ))
        .merge(fed_protected)
        .layer(Extension(fed_state))
        .layer(Extension(gitops_store))
        .layer(Extension(idempotency_cache))
        .layer(Extension(rate_limiter))
        .layer(Extension(rpc_contract))
        .layer(Extension(webhook_store))
        .layer(Extension(mcp_proposals))
        .layer(Extension(security.clone()))
        .layer(DefaultBodyLimit::max(security.max_body_bytes))
        .layer(middleware::from_fn_with_state(origins, apply_cors));

    let api = if let Some(launch) = launch {
        api.merge(launch.try_router()?)
    } else {
        api
    };
    let api = if let Some(bff) = bff {
        api.merge(bff.try_router(auth::AuthPlane::Console)?)
    } else {
        api
    };
    Ok(attach_static_dir(api, web_dir))
}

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

pub use crate::startup::has_web_index;
