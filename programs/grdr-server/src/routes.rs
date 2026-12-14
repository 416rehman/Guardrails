// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "gitops/mod.rs"]
pub mod gitops;
#[path = "mcp_server/mod.rs"]
pub mod mcp_server;
#[path = "rest/mod.rs"]
pub mod rest;
#[path = "tenant_dispatch.rs"]
mod tenant_dispatch;
#[path = "tenant_open.rs"]
mod tenant_open;

use std::path::PathBuf;

use crate::auth::{
    self, AuthLayerState, ServerSecurityConfig, require_console_auth,
    require_dedicated_operator_auth,
};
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

pub(crate) use tenant_dispatch::build_tenant_listener;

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

pub fn build_console_router_with_federation(
    state: AppState,
    web_dir: Option<PathBuf>,
    security: ServerSecurityConfig,
    fed_state: crate::federation::FederationState,
) -> Router {
    let cors = auth::build_cors_layer(&security);
    let auth_state = AuthLayerState::new(security.clone(), state.clone());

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
        )
        .layer(middleware::from_fn_with_state(
            auth_state.clone(),
            require_device_proof,
        ));

    let rate_limiter = rest::rate_limit::TenantRateLimiter::new(
        rest::rate_limit::RateLimitConfig::from_limits(&state.limits),
    );
    let verify_limiter = rest::rate_limit::TenantRateLimiter::new(
        rest::rate_limit::RateLimitConfig::from_limits(&state.limits),
    );
    let verify_state = auth::EnrolmentVerifyState {
        expected: security.enroll_token.clone(),
        limiter: verify_limiter,
        rate_per_min_per_ip: state.limits.server.enrolment.verify_rate_per_min_per_ip,
        window_secs: i64::try_from(state.limits.server.rest.rate_limit_window_secs)
            .unwrap_or(i64::MAX),
    };
    let enrolment_verify = Router::new()
        .route(
            ENROLMENT_VERIFY_PATH,
            post(auth::verify_enrolment_credential),
        )
        .with_state(verify_state);

    let console_routes = Router::new()
        .route(
            "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDevice",
            post(rpc::device_keys::revoke_device),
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
            "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateBrowser",
            post(rpc::verdict::evaluate_browser),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/ListPacks",
            get(rpc::policy::list_packs).post(rpc::policy::list_packs),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/CreateRule",
            post(rpc::policy::create_rule)
                .route_layer(middleware::from_fn(gitops::enforce_gitops_lock_middleware)),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/UpdateRule",
            post(rpc::policy::update_rule)
                .route_layer(middleware::from_fn(gitops::enforce_gitops_lock_middleware)),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/DeleteRule",
            post(rpc::policy::delete_rule)
                .route_layer(middleware::from_fn(gitops::enforce_gitops_lock_middleware)),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/UpdateRuleMode",
            post(rpc::policy::update_rule_mode)
                .route_layer(middleware::from_fn(gitops::enforce_gitops_lock_middleware)),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/ReplayRule",
            get(rpc::policy::replay_rule).post(rpc::policy::replay_rule),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/ListBrowserPolicies",
            get(rpc::policy::list_browser_policies).post(rpc::policy::list_browser_policies),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/UpdateBrowserPolicy",
            post(rpc::policy::update_browser_policy)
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
        .route(
            "/grdr.api.tenancy.v1alpha1.UserService/ListUsers",
            get(rpc::tenancy::list_users).post(rpc::tenancy::list_users),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.UserService/GetUser",
            get(rpc::tenancy::get_user).post(rpc::tenancy::get_user),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.UserService/GetPrivacyConfig",
            get(rpc::tenancy::get_privacy_config).post(rpc::tenancy::get_privacy_config),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.UserService/UpdatePrivacyConfig",
            post(rpc::tenancy::update_privacy_config),
        )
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
        .merge(rpc::operations::routes())
        .layer(middleware::from_fn_with_state(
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
    let fed_protected = crate::federation::protected_routes(fed_state.clone()).layer(
        middleware::from_fn_with_state(auth_state.clone(), require_console_auth),
    );

    let api = Router::new()
        .merge(public_routes)
        .merge(enrolment_verify)
        .merge(device_routes)
        .merge(console_routes)
        .merge(crate::vpa::routes())
        .merge(crate::chat::routes())
        .merge(rest::public_v1_router())
        .merge(rest::v1_router(auth_state.clone()))
        .merge(mcp_server::mcp_public_router())
        .merge(mcp_server::mcp_router(security.clone(), fed_state.clone()))
        .with_state(state)
        .merge(crate::federation::public_routes(fed_state.clone()))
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
        .layer(cors);

    let api = if let Some(launch) = launch {
        api.merge(launch.router())
    } else {
        api
    };
    let api = if let Some(bff) = bff {
        api.merge(bff.router(auth::AuthPlane::Console))
    } else {
        api
    };
    attach_static_dir(api, web_dir)
}

pub fn build_operator_router_with_security(
    state: AppState,
    operator_web_dir: Option<PathBuf>,
    mut security: ServerSecurityConfig,
) -> Router {
    security.console_launch = None;
    let cors = auth::build_operator_cors_layer(&security);
    let mut op_state = (*state.operator_plane).clone();
    op_state.limits = state.limits.clone();
    let op_auth_state = AuthLayerState::for_operator(security.clone(), op_state.clone());

    let organisation_routes = Router::new()
        .route(
            grdr_proto::api::operator_organisation::CREATE,
            post(rpc::operator_organisation::create),
        )
        .route(
            grdr_proto::api::operator_organisation::GET,
            get(rpc::operator_organisation::get).post(rpc::operator_organisation::get),
        )
        .route(
            grdr_proto::api::operator_organisation::LIST,
            get(rpc::operator_organisation::list).post(rpc::operator_organisation::list),
        )
        .route(
            grdr_proto::api::operator_organisation::SUSPEND,
            post(rpc::operator_organisation::suspend),
        )
        .route(
            grdr_proto::api::operator_organisation::RESUME,
            post(rpc::operator_organisation::resume),
        )
        .route(
            grdr_proto::api::operator_organisation::DELETE,
            post(rpc::operator_organisation::delete),
        )
        .route(
            grdr_proto::api::operator_organisation::CANCEL_DELETION,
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

    // The serving certificate is server-wide, but its switch counts confirmations from the
    // devices enrolled in the bootstrap organisation's shared store.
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
        .with_state(state.clone());

    let op_gitops = gitops::GitopsStore::new(&state);
    let op_idempotency =
        rest::idempotency::IdempotencyCache::new(op_state.kv.clone(), op_state.limits.clone());
    let op_limiter = rest::rate_limit::TenantRateLimiter::new(
        rest::rate_limit::RateLimitConfig::from_limits(&op_state.limits),
    );
    let op_rpc_contract = rpc::RpcContract::for_operator(&op_state);
    let gitops_op_routes = rest::operator_v1_router(op_auth_state, state.clone())
        .with_state(state)
        .layer(Extension(op_idempotency))
        .layer(Extension(op_limiter))
        .layer(Extension(op_gitops));

    let api = Router::new()
        .merge(operator_routes)
        .merge(certificate_routes)
        .merge(gitops_op_routes)
        .layer(Extension(op_rpc_contract))
        .layer(DefaultBodyLimit::max(security.max_body_bytes))
        .layer(cors);

    let api = if let Some(bff) = security.bff {
        api.merge(bff.router(auth::AuthPlane::Operator))
    } else {
        api
    };
    attach_static_dir(api, operator_web_dir)
}

pub use crate::startup::has_web_index;
