// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use super::inventory::{
    DeploymentKey, DeviceCheckinRequest, DeviceCheckinResponse, EnrolDeviceRequest,
    EnrolDeviceResponse, InstallerSpec, IntegrationEntry, OtlpFanoutConfig,
};
use crate::common::{ConfigOption, RevisionMeta, mdm_format_serde};

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetConnectConfigRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetConnectConfigResponse {
    #[prost(string, tag = "1")]
    #[serde(alias = "server_origin")]
    pub server_origin: String,
    #[prost(message, repeated, tag = "2")]
    pub installers: Vec<InstallerSpec>,
    #[prost(message, repeated, tag = "3")]
    #[serde(alias = "deployment_keys")]
    pub deployment_keys: Vec<DeploymentKey>,
    #[prost(message, optional, tag = "4")]
    pub otlp: Option<OtlpFanoutConfig>,
    #[prost(message, repeated, tag = "5")]
    pub integrations: Vec<IntegrationEntry>,
    #[prost(message, optional, tag = "6")]
    pub revision: Option<RevisionMeta>,
    #[prost(message, repeated, tag = "7")]
    #[serde(alias = "deployment_key_profile_options")]
    pub deployment_key_profile_options: Vec<ConfigOption>,
    #[prost(string, tag = "8")]
    #[serde(alias = "default_key_profile")]
    pub default_key_profile: String,
    #[prost(string, tag = "9")]
    #[serde(alias = "default_key_wave")]
    pub default_key_wave: String,
    #[prost(uint32, tag = "10")]
    #[serde(alias = "default_key_max_uses")]
    pub default_key_max_uses: u32,
    #[prost(uint32, tag = "11")]
    #[serde(alias = "default_key_ttl_days")]
    pub default_key_ttl_days: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateDeploymentKeyRequest {
    #[prost(string, tag = "1")]
    pub label: String,
    #[prost(string, tag = "2")]
    pub wave: String,
    #[prost(string, tag = "3")]
    #[serde(alias = "install_profile")]
    pub install_profile: String,
    #[prost(uint32, tag = "4")]
    #[serde(alias = "max_uses")]
    pub max_uses: u32,
    #[prost(uint32, tag = "5")]
    #[serde(alias = "ttl_days")]
    pub ttl_days: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateDeploymentKeyResponse {
    #[prost(message, optional, tag = "1")]
    pub key: Option<DeploymentKey>,
    #[prost(string, tag = "2")]
    #[serde(alias = "plaintext_token")]
    pub plaintext_token: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RevokeDeploymentKeyRequest {
    #[prost(string, tag = "1")]
    pub id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RevokeDeploymentKeyResponse {
    #[prost(message, optional, tag = "1")]
    pub key: Option<DeploymentKey>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RenderMdmConfigRequest {
    #[prost(enumeration = "crate::common::MdmFormat", tag = "1")]
    #[serde(with = "mdm_format_serde")]
    pub format: i32,
    #[prost(string, optional, tag = "2")]
    #[serde(alias = "deployment_key_id")]
    pub deployment_key_id: Option<String>,
    #[prost(bool, tag = "3")]
    #[serde(alias = "include_browser_extension")]
    pub include_browser_extension: bool,
    #[prost(string, tag = "4")]
    #[serde(alias = "update_authority")]
    pub update_authority: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RenderMdmConfigResponse {
    #[prost(enumeration = "crate::common::MdmFormat", tag = "1")]
    #[serde(with = "mdm_format_serde")]
    pub format: i32,
    #[prost(string, tag = "2")]
    pub filename: String,
    #[prost(string, tag = "3")]
    #[serde(alias = "content_type")]
    pub content_type: String,
    #[prost(string, tag = "4")]
    pub payload: String,
    #[prost(string, repeated, tag = "5")]
    #[serde(alias = "deployment_notes")]
    pub deployment_notes: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListIntegrationsRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListIntegrationsResponse {
    #[prost(message, repeated, tag = "1")]
    pub integrations: Vec<IntegrationEntry>,
    #[prost(message, optional, tag = "2")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CheckIntegrationReadinessRequest {
    #[prost(string, tag = "1")]
    pub id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CheckIntegrationReadinessResponse {
    #[prost(message, optional, tag = "1")]
    pub integration: Option<IntegrationEntry>,
}

impl From<EnrolDeviceRequest> for DeviceCheckinRequest {
    fn from(req: EnrolDeviceRequest) -> Self {
        Self {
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
        }
    }
}

impl From<DeviceCheckinResponse> for EnrolDeviceResponse {
    fn from(resp: DeviceCheckinResponse) -> Self {
        Self {
            device: resp.device,
            packs: resp.packs,
            grants: resp.grants,
            kill_switch: resp.kill_switch,
            server_time: resp.server_time,
            trusted_keys: resp.trusted_keys,
            tls_pins: resp.tls_pins,
        }
    }
}
