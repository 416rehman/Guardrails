// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::proto_conv::{
    capped_collect, proto_to_agent, proto_to_artifact, proto_to_install_profile, proto_to_key,
    proto_to_mcp, proto_to_refusal, proto_to_spki_pins,
};
use grdr_model::{DeviceCheckinRequest as ModelCheckinReq, ServerTlsReport};
use grdr_proto::api::inventory::DeviceCheckinRequest;
use grdr_schema::limits::LimitsConfig;

use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};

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
        |s| Ok(proto_to_mcp(s)),
    )
    .map_err(|msg| {
        bad_checkin_field(
            "INVALID_MCP_SERVER",
            msg,
            "Provide fewer entries within device_mcp_servers limit.",
        )
    })?;
    let device_public_key = req.device_public_key.map(parse_enrol_key).transpose()?;
    let last_refusal = req
        .last_refusal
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
    Ok(ModelCheckinReq {
        device_id: req.device_id,
        hostname: req.hostname,
        os: req.os,
        arch: req.arch,
        install_profile: proto_to_install_profile(req.install_profile),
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
