// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::Request;
use axum::response::Response;
use jiff::Timestamp;
use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_model::proto_conv::{
    capped_collect, proto_to_agent, proto_to_artifact, proto_to_key, proto_to_mcp,
    proto_to_refusal, proto_to_requested_install_profile, proto_to_spki_pins,
};
use grdr_model::{
    DeviceCheckinRequest as ModelCheckinReq, InstallProfile, InventoryDelta, ServerTlsReport,
    is_valid_sha256_hex,
};
use grdr_proto::api::inventory::{
    DeviceCheckinRequest, DeviceCheckinResponse, EnrolDeviceRequest, EnrolDeviceResponse,
};
use grdr_proto::common::CollectionKind;
use grdr_schema::limits::LimitsConfig;
use grdr_wire::checkin_reply::checkin_reply_to_proto;
use grdr_wire::device_request::{CHECKIN_PATH, ENROL_DEVICE_PATH};

use crate::confirm::ConfirmRequestTarget;
use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};
use crate::device_auth::{EndpointRequest, audit_denial};
use crate::fleet_reply::{RequestBinding, sign_checkin_response};
use crate::rpc::run_rpc;
use crate::store::AppState;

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
        enrolment: resp.enrolment,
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
        + ConfirmRequestTarget
        + Default
        + Send
        + 'static,
    Resp: grdr_proto::buffa::Message + Serialize + Default + Send + 'static,
{
    let binding = RequestBinding::Bound(endpoint.proof.binding.clone());
    let signing_state = state.clone();
    let server_time = Timestamp::now();
    let reply = run_rpc(path, state, request, move |state, req: Req| async move {
        let model_req = decode_checkin_request(&state.limits, to_checkin_req(req))?;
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

pub(crate) fn decode_checkin_request(
    limits: &LimitsConfig,
    req: DeviceCheckinRequest,
) -> Result<ModelCheckinReq, ApiError> {
    let item_limits = &limits.model.max_repeated_items;
    let agents = capped_collect(
        req.agents,
        item_limits.device_agents,
        "device.agents",
        proto_to_agent,
    )
    .map_err(|msg| {
        bad_checkin_field(
            "INVALID_AGENT",
            msg,
            "Provide valid RFC 3339 timestamps within device_agents limit.",
        )
    })?;
    let artifacts = capped_collect(
        req.artifacts,
        item_limits.device_artifacts,
        "device.artifacts",
        proto_to_artifact,
    )
    .map_err(|msg| {
        bad_checkin_field(
            "INVALID_ARTIFACT",
            msg,
            "Provide valid RFC 3339 timestamps within device_artifacts limit.",
        )
    })?;
    let mcp_servers = capped_collect(
        req.mcp_servers,
        item_limits.device_mcp_servers,
        "device.mcp_servers",
        proto_to_mcp,
    )
    .map_err(|msg| {
        bad_checkin_field(
            "INVALID_MCP_SERVER",
            msg,
            "Provide fewer entries within device_mcp_servers limit.",
        )
    })?;
    let max_field_len = limits.endpoint.discovery.max_rel_path_len;
    if mcp_servers.iter().any(|server| {
        server.name.len() > max_field_len
            || server.name.chars().any(char::is_control)
            || server.config_path.len() > max_field_len
            || server.config_path.chars().any(char::is_control)
    }) {
        return Err(bad_checkin_field(
            "INVALID_MCP_SERVER",
            "mcp_server name or config_path exceeds max_rel_path_len or contains control characters"
                .to_owned(),
            "Provide bounded control-free MCP server names and config paths.",
        ));
    }
    let inventory_delta = req
        .inventory_delta
        .into_option()
        .map(|delta| decode_inventory_delta(limits, delta))
        .transpose()?;
    let device_public_key = req
        .device_public_key
        .into_option()
        .map(parse_enrol_key)
        .transpose()?;
    let last_refusal = req
        .last_refusal
        .into_option()
        .map(proto_to_refusal)
        .transpose()
        .map_err(|msg| {
            bad_checkin_field(
                "INVALID_REFUSAL",
                msg,
                "Provide an RFC 3339 refused_at timestamp.",
            )
        })?;
    let server_tls = req
        .server_tls
        .into_option()
        .map(|report| {
            proto_to_spki_pins(report.accepted_pins).map(|accepted_pins| ServerTlsReport {
                pinning: report.pinning,
                accepted_pins,
            })
        })
        .transpose()
        .map_err(|msg| {
            bad_checkin_field(
                "INVALID_TLS_PIN",
                msg,
                "Report SHA-256 hex pins within the server_tls_pins limit.",
            )
        })?;
    let install_profile = proto_to_requested_install_profile(req.install_profile)
        .map_err(|err| {
            bad_checkin_field(
                "INVALID_INSTALL_PROFILE",
                err.message,
                "Use user or protected.",
            )
        })?
        .unwrap_or(InstallProfile::User);
    Ok(ModelCheckinReq {
        device_id: req.device_id,
        hostname: req.hostname,
        os: req.os,
        arch: req.arch,
        install_profile,
        daemon_version: req.daemon_version,
        hook_effective: req.hook_effective,
        agents,
        mcp_servers,
        artifacts,
        user_id: req.user_id,
        user_display: req.user_display,
        device_public_key,
        last_refusal,
        server_tls,
        leaving: req.leaving,
        inventory_delta,
    })
}

fn decode_inventory_delta(
    limits: &LimitsConfig,
    delta: grdr_proto::api::inventory::InventoryDelta,
) -> Result<InventoryDelta, ApiError> {
    let item_limits = &limits.model.max_repeated_items;
    let cap = item_limits
        .device_agents
        .saturating_add(item_limits.device_mcp_servers)
        .saturating_add(item_limits.device_artifacts);
    if u64::try_from(delta.removed_item_keys.len()).map_or(true, |len| len > cap) {
        return Err(bad_checkin_field(
            "INVALID_INVENTORY_DELTA",
            "inventory_delta.removed_item_keys exceeds the device inventory limits".to_owned(),
            "Report fewer removed items, or send the full inventory.",
        ));
    }
    if !is_valid_sha256_hex(&delta.inventory_digest) {
        return Err(bad_checkin_field(
            "INVALID_INVENTORY_DELTA",
            "inventory_delta.inventory_digest must be a 64-character lower-case hex SHA-256 digest"
                .to_owned(),
            "Send a valid SHA-256 hex digest, or send the full inventory.",
        ));
    }
    let max_key_len = limits
        .endpoint
        .discovery
        .max_rel_path_len
        .saturating_mul(2)
        .saturating_add(128);
    if delta
        .removed_item_keys
        .iter()
        .any(|key| key.is_empty() || key.len() > max_key_len || key.chars().any(char::is_control))
    {
        return Err(bad_checkin_field(
            "INVALID_INVENTORY_DELTA",
            "inventory_delta.removed_item_keys contains an empty, oversized, or invalid key"
                .to_owned(),
            "Report valid bounded item keys, or send the full inventory.",
        ));
    }
    Ok(InventoryDelta {
        removed_item_keys: delta.removed_item_keys,
        inventory_digest: delta.inventory_digest,
    })
}

pub(crate) fn parse_enrol_key(
    raw: grdr_proto::common::TrustedKeyInfo,
) -> Result<grdr_model::TrustedKeyInfo, ApiError> {
    proto_to_key(raw).map_err(|msg| {
        bad_checkin_field(
            "INVALID_DEVICE_KEY",
            msg,
            "Provide key purposes within key_purposes limit.",
        )
    })
}

fn bad_checkin_field(reason: &'static str, msg: String, fix: &'static str) -> ApiError {
    ApiError::invalid_argument(CODE_API_BAD_REQUEST, reason, msg, fix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_inventory_delta_validates_digest_and_removed_keys() {
        let limits = grdr_schema::limits::embedded_limits().expect("embedded limits");
        let valid_digest = "a".repeat(64);
        assert!(
            decode_inventory_delta(
                limits,
                grdr_proto::api::inventory::InventoryDelta {
                    removed_item_keys: vec!["5:agent;1:a;".to_owned()],
                    inventory_digest: valid_digest.clone(),
                    ..Default::default()
                },
            )
            .is_ok()
        );
        for bad_digest in ["", "A".repeat(64).as_str(), "xyz"] {
            assert!(
                decode_inventory_delta(
                    limits,
                    grdr_proto::api::inventory::InventoryDelta {
                        removed_item_keys: Vec::new(),
                        inventory_digest: bad_digest.to_owned(),
                        ..Default::default()
                    },
                )
                .is_err()
            );
        }
        for bad_key in [
            "".to_owned(),
            "bad\nkey".to_owned(),
            "k".repeat(limits.endpoint.discovery.max_rel_path_len * 2 + 200),
        ] {
            assert!(
                decode_inventory_delta(
                    limits,
                    grdr_proto::api::inventory::InventoryDelta {
                        removed_item_keys: vec![bad_key],
                        inventory_digest: valid_digest.clone(),
                        ..Default::default()
                    },
                )
                .is_err()
            );
        }
        let mut req = DeviceCheckinRequest {
            mcp_servers: vec![grdr_proto::common::McpServerEntry {
                name: "x".repeat(limits.endpoint.discovery.max_rel_path_len + 1),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(decode_checkin_request(limits, req.clone()).is_err());
        req.mcp_servers[0].name = "bad\nname".to_owned();
        assert!(decode_checkin_request(limits, req).is_err());
    }
}
