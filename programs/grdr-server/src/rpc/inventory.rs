// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::Request;
use axum::response::Response;
use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_model::proto_conv::{
    agent_to_proto, artifact_to_proto, connect_config_to_proto, deployment_key_to_proto,
    device_to_proto, integration_to_proto, mcp_to_proto, mdm_render_to_proto, proto_to_mdm_format,
    proto_to_update_report,
};
use grdr_model::{
    CreateDeploymentKeyRequest as ModelCreateKeyReq, MdmRenderRequest as ModelMdmReq,
};
use grdr_proto::api::inventory::{
    AgentInventoryItem, CheckIntegrationReadinessRequest, CheckIntegrationReadinessResponse,
    CreateDeploymentKeyRequest, CreateDeploymentKeyResponse, DeviceCheckinRequest,
    DeviceCheckinResponse, EnrolDeviceRequest, EnrolDeviceResponse, GetConnectConfigRequest,
    ListAgentsRequest, ListAgentsResponse, ListArtifactsRequest, ListArtifactsResponse,
    ListDevicesRequest, ListDevicesResponse, ListIntegrationsRequest, ListIntegrationsResponse,
    ListMcpServersRequest, ListMcpServersResponse, McpInventoryItem, RenderMdmConfigRequest,
    RevokeDeploymentKeyRequest, RevokeDeploymentKeyResponse,
};
use grdr_proto::common::{
    AuditClass, CollectionKind, ConfirmClass, IdempotencyLevel, MethodDescriptor, RateClass,
};
use grdr_wire::checkin_reply::checkin_reply_to_proto;
use grdr_wire::device_request::{
    CHECKIN_PATH, ENROL_DEVICE_PATH, PENDING_COMMANDS_PATH, REPORT_UPDATE_PATH,
};
use jiff::Timestamp;

use crate::aip::collections::{
    AGENT_DEFAULT_ORDER, AGENT_FILTERS, AGENT_SORT, ARTIFACT_DEFAULT_ORDER, ARTIFACT_FILTERS,
    ARTIFACT_SORT, DEVICE_DEFAULT_ORDER, DEVICE_FILTERS, DEVICE_SORT, MCP_DEFAULT_ORDER,
    MCP_FILTERS, MCP_SORT,
};
use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};
use crate::device_auth::{
    EndpointRequest, audit_denial, require_device_administrator, require_tenant_console,
};
use crate::fleet_reply::{RequestBinding, sign_checkin_response};
use crate::rpc::{
    CollectionPageSpec, PageParams, page_collection_bound, page_collection_ctx,
    privacy_page_binding, revision_for_ctx, run_rpc, run_rpc_ctx, run_rpc_descriptor_prost,
};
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

pub async fn list_devices(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
        state,
        request,
        |state, auth, req: ListDevicesRequest| async move {
            require_tenant_console(&auth)?;
            let (devices, identity_mode) = state
                .devices_for_filtered(&auth.tenant_id, &req.filter)
                .await?;
            let (paged, rev) = page_collection_bound(
                &state,
                &auth,
                devices,
                PageParams {
                    page_size: req.page_size,
                    page_token: &req.page_token,
                    filter: &req.filter,
                    order_by: &req.order_by,
                },
                CollectionPageSpec {
                    collection: CollectionKind::Devices,
                    method: "ListDevices",
                    allowed_filters: DEVICE_FILTERS,
                    allowed_sort: DEVICE_SORT,
                    default_order: DEVICE_DEFAULT_ORDER,
                },
                privacy_page_binding(identity_mode),
            )?;
            Ok((
                ListDevicesResponse {
                    devices: paged.items.iter().map(device_to_proto).collect(),
                    page_info: Some(paged.page_info).into(),
                    revision: Some(rev.clone()).into(),
                    ..Default::default()
                },
                Some(rev),
            ))
        },
    )
    .await
}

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
        |req| req,
        |resp| resp,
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
        enrol_to_checkin_request,
        checkin_to_enrol_response,
    )
    .await
}

fn enrol_to_checkin_request(req: EnrolDeviceRequest) -> DeviceCheckinRequest {
    DeviceCheckinRequest {
        device_id: req.device_id,
        hostname: req.hostname,
        os: req.os,
        arch: req.arch,
        install_profile: req.install_profile,
        daemon_version: req.daemon_version,
        hook_effective: req.hook_effective,
        agents: req.agents,
        mcp_servers: req.mcp_servers,
        artifacts: req.artifacts,
        user_id: req.user_id,
        user_display: req.user_display,
        device_public_key: req.device_public_key,
        last_refusal: req.last_refusal,
        server_tls: req.server_tls,
        ..Default::default()
    }
}

fn checkin_to_enrol_response(resp: DeviceCheckinResponse) -> EnrolDeviceResponse {
    EnrolDeviceResponse {
        device: resp.device,
        packs: resp.packs,
        grants: resp.grants,
        kill_switch: resp.kill_switch,
        server_time: resp.server_time,
        trusted_keys: resp.trusted_keys,
        tls_pins: resp.tls_pins,
        ..Default::default()
    }
}

async fn run_device_checkin<Req, Resp>(
    path: &'static str,
    state: AppState,
    endpoint: Arc<EndpointRequest>,
    request: Request<Body>,
    to_checkin_req: impl FnOnce(Req) -> DeviceCheckinRequest + Send + 'static,
    from_checkin_resp: impl FnOnce(DeviceCheckinResponse) -> Resp + Send + 'static,
) -> Response
where
    Req: grdr_proto::buffa::Message
        + grdr_proto::buffa::MessageName
        + DeserializeOwned
        + Serialize
        + Default
        + Send
        + 'static,
    Resp: grdr_proto::buffa::Message + Serialize + Default + Send + 'static,
{
    let binding = RequestBinding::Bound(endpoint.proof.binding.clone());
    let signing_state = state.clone();
    let server_time = Timestamp::now();
    let reply = run_rpc(path, state, request, move |state, req: Req| async move {
        let model_req =
            super::inventory_checkin::decode_checkin_request(&state.limits, to_checkin_req(req))?;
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
        Ok((from_checkin_resp(checkin_reply_to_proto(&res)), None))
    })
    .await;
    sign_checkin_response(&signing_state, &binding, reply, server_time).await
}

pub async fn list_agents(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/ListAgents",
        state,
        request,
        |state, auth, req: ListAgentsRequest| async move {
            require_tenant_console(&auth)?;
            let rows = state.agents_for(&auth.tenant_id).await;
            let (paged, rev) = page_collection_ctx(
                &state,
                &auth,
                rows,
                PageParams {
                    page_size: req.page_size,
                    page_token: &req.page_token,
                    filter: &req.filter,
                    order_by: &req.order_by,
                },
                CollectionPageSpec {
                    collection: CollectionKind::Agents,
                    method: "ListAgents",
                    allowed_filters: AGENT_FILTERS,
                    allowed_sort: AGENT_SORT,
                    default_order: AGENT_DEFAULT_ORDER,
                },
            )?;
            Ok((
                ListAgentsResponse {
                    items: paged
                        .items
                        .into_iter()
                        .map(|r| AgentInventoryItem {
                            device_id: r.device_id,
                            device_name: r.device_name,
                            agent: Some(agent_to_proto(&r.agent)).into(),
                            ..Default::default()
                        })
                        .collect(),
                    page_info: Some(paged.page_info).into(),
                    revision: Some(rev.clone()).into(),
                    ..Default::default()
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn list_mcp_servers(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/ListMcpServers",
        state,
        request,
        |state, auth, req: ListMcpServersRequest| async move {
            require_tenant_console(&auth)?;
            let rows = state.mcp_servers_for(&auth.tenant_id).await;
            let (paged, rev) = page_collection_ctx(
                &state,
                &auth,
                rows,
                PageParams {
                    page_size: req.page_size,
                    page_token: &req.page_token,
                    filter: &req.filter,
                    order_by: &req.order_by,
                },
                CollectionPageSpec {
                    collection: CollectionKind::McpServers,
                    method: "ListMcpServers",
                    allowed_filters: MCP_FILTERS,
                    allowed_sort: MCP_SORT,
                    default_order: MCP_DEFAULT_ORDER,
                },
            )?;
            Ok((
                ListMcpServersResponse {
                    items: paged
                        .items
                        .into_iter()
                        .map(|r| McpInventoryItem {
                            device_id: r.device_id,
                            device_name: r.device_name,
                            server: Some(mcp_to_proto(&r.server)).into(),
                            ..Default::default()
                        })
                        .collect(),
                    page_info: Some(paged.page_info).into(),
                    revision: Some(rev.clone()).into(),
                    ..Default::default()
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn list_artifacts(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/ListArtifacts",
        state,
        request,
        |state, auth, req: ListArtifactsRequest| async move {
            require_tenant_console(&auth)?;
            let (artifacts, identity_mode) = state
                .artifacts_for_filtered(&auth.tenant_id, &req.filter)
                .await?;
            let (paged, rev) = page_collection_bound(
                &state,
                &auth,
                artifacts,
                PageParams {
                    page_size: req.page_size,
                    page_token: &req.page_token,
                    filter: &req.filter,
                    order_by: &req.order_by,
                },
                CollectionPageSpec {
                    collection: CollectionKind::Artifacts,
                    method: "ListArtifacts",
                    allowed_filters: ARTIFACT_FILTERS,
                    allowed_sort: ARTIFACT_SORT,
                    default_order: ARTIFACT_DEFAULT_ORDER,
                },
                privacy_page_binding(identity_mode),
            )?;
            Ok((
                ListArtifactsResponse {
                    artifacts: paged.items.iter().map(artifact_to_proto).collect(),
                    page_info: Some(paged.page_info).into(),
                    revision: Some(rev.clone()).into(),
                    ..Default::default()
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn get_connect_config(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/GetConnectConfig",
        state,
        request,
        |state, auth, _req: GetConnectConfigRequest| async move {
            require_tenant_console(&auth)?;
            let rev = revision_for_ctx(
                &state,
                &auth,
                CollectionKind::ConnectConfig,
                "connect_config",
            );
            let cfg = state.connect_config(&auth.tenant_id).await?;
            Ok((connect_config_to_proto(&cfg, Some(rev.clone())), Some(rev)))
        },
    )
    .await
}

pub async fn create_deployment_key(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/CreateDeploymentKey",
        state,
        request,
        |state, auth, req: CreateDeploymentKeyRequest| async move {
            require_device_administrator(&auth)?;
            let out = state
                .create_deployment_key(ModelCreateKeyReq {
                    label: req.label,
                    wave: req.wave,
                    install_profile: req.install_profile,
                    max_uses: req.max_uses,
                    ttl_days: req.ttl_days,
                })
                .await?;
            state.bump_revision(CollectionKind::ConnectConfig);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                CreateDeploymentKeyResponse {
                    key: Some(deployment_key_to_proto(&out.key)).into(),
                    plaintext_token: out.plaintext_token,
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn revoke_deployment_key(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDeploymentKey",
        state,
        request,
        |state, auth, req: RevokeDeploymentKeyRequest| async move {
            require_device_administrator(&auth)?;
            let key = state.revoke_deployment_key(&req.id).await?;
            state.bump_revision(CollectionKind::ConnectConfig);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                RevokeDeploymentKeyResponse {
                    key: Some(deployment_key_to_proto(&key)).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn render_mdm_config(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/RenderMdmConfig",
        state,
        request,
        |state, auth, req: RenderMdmConfigRequest| async move {
            require_tenant_console(&auth)?;
            let format = proto_to_mdm_format(req.format).ok_or_else(|| {
                ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "INVALID_MDM_FORMAT",
                    "Missing or unsupported MDM format.",
                    "Supply a valid MdmFormat enum value.",
                )
            })?;
            let rendered = state
                .render_mdm_config(ModelMdmReq {
                    format,
                    deployment_key_id: req.deployment_key_id,
                    include_browser_extension: req.include_browser_extension,
                    update_authority: req.update_authority,
                })
                .await?;
            Ok((mdm_render_to_proto(&rendered), None))
        },
    )
    .await
}

pub async fn list_integrations(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/ListIntegrations",
        state,
        request,
        |state, auth, _req: ListIntegrationsRequest| async move {
            let rev = revision_for_ctx(&state, &auth, CollectionKind::Integrations, "integrations");
            let integrations = state
                .list_integrations(&auth.tenant_id)
                .await
                .iter()
                .map(integration_to_proto)
                .collect();
            Ok((
                ListIntegrationsResponse {
                    integrations,
                    revision: Some(rev.clone()).into(),
                    ..Default::default()
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn check_integration_readiness(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/CheckIntegrationReadiness",
        state,
        request,
        |state, auth, req: CheckIntegrationReadinessRequest| async move {
            let entry = state
                .check_integration_readiness(&auth.tenant_id, &req.id)
                .await?;
            state.bump_revision(CollectionKind::Integrations);
            state.bump_revision(CollectionKind::ConnectConfig);
            Ok((
                CheckIntegrationReadinessResponse {
                    integration: Some(integration_to_proto(&entry)).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn report_update(
    State(state): State<AppState>,
    Extension(endpoint): Extension<Arc<EndpointRequest>>,
    request: Request<Body>,
) -> Response {
    let binding = RequestBinding::Bound(endpoint.proof.binding.clone());
    let signing_state = state.clone();
    let server_time = Timestamp::now();
    let reply = run_rpc_descriptor_prost(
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
    let reply = run_rpc_descriptor_prost(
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
