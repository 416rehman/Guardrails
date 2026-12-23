// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::api::inventory::{DeploymentKey, InstallerSpec, IntegrationEntry, OtlpFanoutConfig};
use crate::common::{ConfigOption, RevisionMeta, install_profile_serde, mdm_format_serde};

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetInventorySummaryRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AgentKindCount {
    #[prost(string, tag = "1")]
    pub kind: String,
    #[prost(uint64, tag = "2")]
    pub count: u64,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetInventorySummaryResponse {
    #[prost(uint64, tag = "1")]
    #[serde(alias = "device_count")]
    pub device_count: u64,
    #[prost(uint64, tag = "2")]
    #[serde(alias = "online_device_count")]
    pub online_device_count: u64,
    #[prost(uint64, tag = "3")]
    #[serde(alias = "agent_count")]
    pub agent_count: u64,
    #[prost(uint64, tag = "4")]
    #[serde(alias = "agent_discovery_only_count")]
    pub agent_discovery_only_count: u64,
    #[prost(uint64, tag = "5")]
    #[serde(alias = "agent_hook_count")]
    pub agent_hook_count: u64,
    #[prost(uint64, tag = "6")]
    #[serde(alias = "agent_sandboxed_count")]
    pub agent_sandboxed_count: u64,
    #[prost(uint64, tag = "7")]
    #[serde(alias = "mcp_server_count")]
    pub mcp_server_count: u64,
    #[prost(uint64, tag = "8")]
    #[serde(alias = "mcp_pinned_count")]
    pub mcp_pinned_count: u64,
    #[prost(uint64, tag = "9")]
    #[serde(alias = "mcp_stdio_count")]
    pub mcp_stdio_count: u64,
    #[prost(uint64, tag = "10")]
    #[serde(alias = "artifact_count")]
    pub artifact_count: u64,
    #[prost(uint64, tag = "11")]
    #[serde(alias = "artifact_flagged_count")]
    pub artifact_flagged_count: u64,
    #[prost(uint64, tag = "12")]
    #[serde(alias = "artifact_pinned_count")]
    pub artifact_pinned_count: u64,
    #[prost(message, repeated, tag = "13")]
    #[serde(alias = "agent_kinds")]
    pub agent_kinds: Vec<AgentKindCount>,
    #[prost(message, optional, tag = "14")]
    pub revision: Option<RevisionMeta>,
}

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
    #[prost(uint32, tag = "4")]
    #[serde(alias = "max_uses")]
    pub max_uses: u32,
    #[prost(uint32, tag = "5")]
    #[serde(alias = "ttl_days")]
    pub ttl_days: u32,
    #[prost(bool, tag = "6")]
    #[serde(alias = "requires_approval")]
    pub requires_approval: bool,
    #[prost(string, repeated, tag = "7")]
    pub readers: Vec<String>,
    #[prost(enumeration = "crate::common::InstallProfile", tag = "8")]
    #[serde(with = "install_profile_serde", alias = "install_profile")]
    pub install_profile: i32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[prost(skip_debug)]
#[serde(rename_all = "camelCase")]
pub struct CreateDeploymentKeyResponse {
    #[prost(message, optional, tag = "1")]
    #[serde(default)]
    pub key: Option<DeploymentKey>,
    #[prost(string, tag = "2")]
    #[serde(default, alias = "plaintext_token")]
    pub plaintext_token: String,
}

impl std::fmt::Debug for CreateDeploymentKeyResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateDeploymentKeyResponse")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl Drop for CreateDeploymentKeyResponse {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.plaintext_token);
    }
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
    #[prost(string, tag = "5")]
    #[serde(alias = "enrolment_key")]
    pub enrolment_key: String,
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
pub struct DeviceAdmission {
    #[prost(string, tag = "1")]
    #[serde(alias = "device_id")]
    pub device_id: String,
    #[prost(string, tag = "2")]
    pub hostname: String,
    #[prost(string, tag = "3")]
    #[serde(alias = "deployment_key_id")]
    pub deployment_key_id: String,
    #[prost(string, tag = "4")]
    #[serde(alias = "deployment_key_label")]
    pub deployment_key_label: String,
    #[prost(string, tag = "5")]
    pub os: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListDeviceAdmissionsRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListDeviceAdmissionsResponse {
    #[prost(message, repeated, tag = "1")]
    pub admissions: Vec<DeviceAdmission>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ApproveDeviceAdmissionRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "device_id")]
    pub device_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ApproveDeviceAdmissionResponse {
    #[prost(message, optional, tag = "1")]
    pub admission: Option<DeviceAdmission>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ReleaseDeviceRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "device_id")]
    pub device_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ReleaseDeviceResponse {}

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

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SuppressedAddress {
    #[prost(string, tag = "1")]
    pub address: String,
    #[prost(string, tag = "2")]
    pub reason: String,
    #[prost(string, tag = "3")]
    #[serde(alias = "suppressed_at")]
    pub suppressed_at: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListSuppressedAddressesRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListSuppressedAddressesResponse {
    #[prost(message, repeated, tag = "1")]
    pub addresses: Vec<SuppressedAddress>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeleteSuppressedAddressRequest {
    #[prost(string, tag = "1")]
    pub address: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeleteSuppressedAddressResponse {}
