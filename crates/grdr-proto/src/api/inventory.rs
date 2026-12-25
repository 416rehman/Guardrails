// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

pub use crate::api::inventory_connect::*;
use crate::common::{
    ArtifactEntry, CheckinRefusal, Device, DiscoveredAgent, Grant, KillSwitchState, McpServerEntry,
    PageInfo, PolicyPack, RevisionMeta, TrustedKeyInfo, deployment_key_status_serde,
    install_profile_serde, integration_category_serde, integration_health_state_serde,
};

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct InstallerSpec {
    #[prost(string, tag = "1")]
    pub platform: String,
    #[prost(string, tag = "2")]
    pub label: String,
    #[prost(string, tag = "3")]
    pub version: String,
    #[prost(string, tag = "4")]
    pub command: String,
    #[prost(string, tag = "5")]
    pub sha256: String,
    #[prost(string, tag = "6")]
    #[serde(alias = "doctor_command")]
    pub doctor_command: String,
    #[prost(string, tag = "7")]
    pub notes: String,
}

// grdr:allow-s4 prost enumeration wire representation uses i32 backed by DeploymentKeyStatus codec
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeploymentKey {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub label: String,
    #[prost(string, tag = "3")]
    #[serde(alias = "token_preview")]
    pub token_preview: String,
    #[prost(string, tag = "5")]
    pub wave: String,
    #[prost(uint32, tag = "6")]
    #[serde(alias = "max_uses")]
    pub max_uses: u32,
    #[prost(uint32, tag = "7")]
    #[serde(alias = "used_count")]
    pub used_count: u32,
    #[prost(enumeration = "crate::common::DeploymentKeyStatus", tag = "8")]
    #[serde(with = "deployment_key_status_serde")]
    pub status: i32,
    #[prost(string, tag = "9")]
    #[serde(alias = "created_at")]
    pub created_at: String,
    #[prost(string, tag = "10")]
    #[serde(alias = "expires_at")]
    pub expires_at: String,
    #[prost(string, tag = "11")]
    #[serde(alias = "created_by")]
    pub created_by: String,
    #[prost(bool, tag = "12")]
    #[serde(alias = "requires_approval")]
    pub requires_approval: bool,
    #[prost(string, repeated, tag = "13")]
    pub readers: Vec<String>,
    #[prost(enumeration = "crate::common::InstallProfile", tag = "14")]
    #[serde(with = "install_profile_serde", alias = "install_profile")]
    pub install_profile: i32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OtlpFanoutConfig {
    #[prost(bool, tag = "1")]
    pub enabled: bool,
    #[prost(uint32, tag = "2")]
    #[serde(alias = "grpc_port")]
    pub grpc_port: u32,
    #[prost(uint32, tag = "3")]
    #[serde(alias = "http_port")]
    pub http_port: u32,
    #[prost(string, tag = "4")]
    #[serde(alias = "bind_address")]
    pub bind_address: String,
    #[prost(string, repeated, tag = "5")]
    #[serde(alias = "downstream_targets")]
    pub downstream_targets: Vec<String>,
    #[prost(bool, tag = "6")]
    #[serde(alias = "loopback_only")]
    pub loopback_only: bool,
    #[prost(uint64, tag = "7")]
    #[serde(alias = "accepted_spans_24h")]
    pub accepted_spans_24h: u64,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ReadinessCheck {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(bool, tag = "2")]
    pub passed: bool,
    #[prost(string, tag = "3")]
    pub detail: String,
}

// grdr:allow-s4 prost enumeration wire representation uses i32 backed by IntegrationHealthState codec
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IntegrationEntry {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub provider: String,
    #[prost(enumeration = "crate::common::IntegrationCategory", tag = "4")]
    #[serde(with = "integration_category_serde")]
    pub category: i32,
    #[prost(enumeration = "crate::common::IntegrationHealthState", tag = "5")]
    #[serde(with = "integration_health_state_serde")]
    pub state: i32,
    #[prost(uint32, tag = "6")]
    #[serde(alias = "synced_users")]
    pub synced_users: u32,
    #[prost(string, optional, tag = "7")]
    #[serde(alias = "last_sync_at")]
    pub last_sync_at: Option<String>,
    #[prost(uint32, optional, tag = "8")]
    #[serde(alias = "credential_expires_in_days")]
    pub credential_expires_in_days: Option<u32>,
    #[prost(string, tag = "9")]
    pub detail: String,
    #[prost(message, repeated, tag = "10")]
    #[serde(alias = "readiness_checks")]
    pub readiness_checks: Vec<ReadinessCheck>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListDevicesRequest {
    #[prost(uint32, tag = "1")]
    #[serde(alias = "page_size")]
    pub page_size: u32,
    #[prost(string, tag = "2")]
    #[serde(alias = "page_token")]
    pub page_token: String,
    #[prost(string, tag = "3")]
    pub filter: String,
    #[prost(string, tag = "4")]
    #[serde(alias = "order_by")]
    pub order_by: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListDevicesResponse {
    #[prost(message, repeated, tag = "1")]
    pub devices: Vec<Device>,
    #[prost(message, optional, tag = "2")]
    #[serde(alias = "page_info")]
    pub page_info: Option<PageInfo>,
    #[prost(message, optional, tag = "3")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EnrolDeviceRequest {
    #[prost(string, optional, tag = "1")]
    #[serde(alias = "device_id")]
    pub device_id: Option<String>,
    #[prost(string, tag = "2")]
    pub hostname: String,
    #[prost(string, tag = "3")]
    pub os: String,
    #[prost(string, tag = "4")]
    pub arch: String,
    #[prost(enumeration = "crate::common::InstallProfile", tag = "5")]
    #[serde(with = "install_profile_serde", alias = "install_profile")]
    pub install_profile: i32,
    #[prost(string, tag = "6")]
    #[serde(alias = "daemon_version")]
    pub daemon_version: String,
    #[prost(bool, tag = "7")]
    #[serde(alias = "hook_effective")]
    pub hook_effective: bool,
    #[prost(message, repeated, tag = "8")]
    pub agents: Vec<DiscoveredAgent>,
    #[prost(message, repeated, tag = "9")]
    #[serde(alias = "mcp_servers")]
    pub mcp_servers: Vec<McpServerEntry>,
    #[prost(message, repeated, tag = "10")]
    pub artifacts: Vec<ArtifactEntry>,
    #[prost(string, optional, tag = "11")]
    #[serde(alias = "user_id")]
    pub user_id: Option<String>,
    #[prost(string, optional, tag = "12")]
    #[serde(alias = "user_display")]
    pub user_display: Option<String>,
    #[prost(message, optional, tag = "13")]
    #[serde(alias = "device_public_key")]
    pub device_public_key: Option<TrustedKeyInfo>,
    #[prost(message, optional, tag = "14")]
    #[serde(alias = "last_refusal")]
    pub last_refusal: Option<CheckinRefusal>,
    #[prost(message, optional, tag = "15")]
    #[serde(alias = "server_tls")]
    pub server_tls: Option<ServerTlsReport>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EnrolDeviceResponse {
    #[prost(message, optional, tag = "1")]
    pub device: Option<Device>,
    #[prost(message, repeated, tag = "2")]
    pub packs: Vec<PolicyPack>,
    #[prost(message, repeated, tag = "3")]
    pub grants: Vec<Grant>,
    #[prost(message, optional, tag = "4")]
    #[serde(alias = "kill_switch")]
    pub kill_switch: Option<KillSwitchState>,
    #[prost(string, tag = "5")]
    #[serde(alias = "server_time")]
    pub server_time: String,
    #[prost(message, repeated, tag = "6")]
    #[serde(alias = "trusted_keys")]
    pub trusted_keys: Vec<TrustedKeyInfo>,
    #[prost(string, repeated, tag = "7")]
    #[serde(alias = "tls_pins")]
    pub tls_pins: Vec<String>,
    #[prost(message, optional, tag = "8")]
    pub enrolment: Option<DeviceEnrolment>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeviceCheckinRequest {
    #[prost(string, optional, tag = "1")]
    #[serde(alias = "device_id")]
    pub device_id: Option<String>,
    #[prost(string, tag = "2")]
    pub hostname: String,
    #[prost(string, tag = "3")]
    pub os: String,
    #[prost(string, tag = "4")]
    pub arch: String,
    #[prost(enumeration = "crate::common::InstallProfile", tag = "5")]
    #[serde(with = "install_profile_serde", alias = "install_profile")]
    pub install_profile: i32,
    #[prost(string, tag = "6")]
    #[serde(alias = "daemon_version")]
    pub daemon_version: String,
    #[prost(bool, tag = "7")]
    #[serde(alias = "hook_effective")]
    pub hook_effective: bool,
    #[prost(message, repeated, tag = "8")]
    pub agents: Vec<DiscoveredAgent>,
    #[prost(message, repeated, tag = "9")]
    #[serde(alias = "mcp_servers")]
    pub mcp_servers: Vec<McpServerEntry>,
    #[prost(message, repeated, tag = "10")]
    pub artifacts: Vec<ArtifactEntry>,
    #[prost(string, optional, tag = "11")]
    #[serde(alias = "user_id")]
    pub user_id: Option<String>,
    #[prost(string, optional, tag = "12")]
    #[serde(alias = "user_display")]
    pub user_display: Option<String>,
    #[prost(message, optional, tag = "13")]
    #[serde(alias = "device_public_key")]
    pub device_public_key: Option<TrustedKeyInfo>,
    #[prost(message, optional, tag = "14")]
    #[serde(alias = "last_refusal")]
    pub last_refusal: Option<CheckinRefusal>,
    #[prost(message, optional, tag = "15")]
    #[serde(alias = "server_tls")]
    pub server_tls: Option<ServerTlsReport>,
    #[prost(bool, tag = "16")]
    pub leaving: bool,
    #[prost(message, optional, tag = "17")]
    #[serde(alias = "inventory_delta")]
    pub inventory_delta: Option<InventoryDelta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct InventoryDelta {
    #[prost(string, repeated, tag = "1")]
    #[serde(alias = "removed_item_keys")]
    pub removed_item_keys: Vec<String>,
    #[prost(string, tag = "2")]
    #[serde(alias = "inventory_digest")]
    pub inventory_digest: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ServerTlsReport {
    #[prost(bool, tag = "1")]
    pub pinning: bool,
    #[prost(string, repeated, tag = "2")]
    #[serde(alias = "accepted_pins")]
    pub accepted_pins: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeviceEnrolment {
    #[prost(string, tag = "1")]
    #[serde(alias = "org_id")]
    pub org_id: String,
    #[prost(string, tag = "2")]
    pub admission: String,
    #[prost(string, repeated, tag = "3")]
    pub readers: Vec<String>,
    #[prost(string, repeated, tag = "4")]
    #[serde(alias = "locked_rules")]
    pub locked_rules: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RotateDeviceKeyRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "device_id")]
    pub device_id: String,
    #[prost(message, optional, tag = "2")]
    #[serde(alias = "new_key")]
    pub new_key: Option<TrustedKeyInfo>,
    #[prost(string, tag = "3")]
    #[serde(alias = "old_key_signature_b64")]
    pub old_key_signature_b64: String,
    #[prost(string, tag = "4")]
    #[serde(alias = "new_key_signature_b64")]
    pub new_key_signature_b64: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RotateDeviceKeyResponse {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RevokeDeviceRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "device_id")]
    pub device_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RevokeDeviceResponse {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RetireDeviceRequest {
    #[prost(string, repeated, tag = "1")]
    #[serde(alias = "device_ids")]
    pub device_ids: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RetireDeviceResponse {
    #[prost(string, repeated, tag = "1")]
    #[serde(alias = "retired_device_ids")]
    pub retired_device_ids: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AllowDeviceReenrolmentRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "device_id")]
    pub device_id: String,
    #[prost(message, optional, tag = "2")]
    #[serde(alias = "replacement_key")]
    pub replacement_key: Option<TrustedKeyInfo>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AllowDeviceReenrolmentResponse {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FleetKeyRotation {
    #[prost(string, tag = "1")]
    #[serde(alias = "deployment_id")]
    pub deployment_id: String,
    #[prost(string, tag = "2")]
    #[serde(alias = "old_key_id")]
    pub old_key_id: String,
    #[prost(string, tag = "3")]
    #[serde(alias = "new_key_id")]
    pub new_key_id: String,
    #[prost(string, tag = "4")]
    #[serde(alias = "new_public_key")]
    pub new_public_key: String,
    #[prost(string, tag = "5")]
    #[serde(alias = "not_before")]
    pub not_before: String,
    #[prost(string, tag = "6")]
    pub expires: String,
    #[prost(string, tag = "7")]
    pub signature: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeviceCheckinResponse {
    #[prost(message, optional, tag = "1")]
    pub device: Option<Device>,
    #[prost(message, repeated, tag = "2")]
    pub packs: Vec<PolicyPack>,
    #[prost(message, repeated, tag = "3")]
    pub grants: Vec<Grant>,
    #[prost(message, optional, tag = "4")]
    #[serde(alias = "kill_switch")]
    pub kill_switch: Option<KillSwitchState>,
    #[prost(string, tag = "5")]
    #[serde(alias = "server_time")]
    pub server_time: String,
    #[prost(message, repeated, tag = "6")]
    #[serde(alias = "trusted_keys")]
    pub trusted_keys: Vec<TrustedKeyInfo>,
    #[prost(string, repeated, tag = "7")]
    #[serde(alias = "tls_pins")]
    pub tls_pins: Vec<String>,
    #[prost(message, optional, tag = "8")]
    pub enrolment: Option<DeviceEnrolment>,
    #[prost(message, repeated, tag = "9")]
    #[serde(alias = "org_intel_packs")]
    pub org_intel_packs: Vec<crate::common::SignedOrgIntelPack>,
    #[prost(message, optional, tag = "10")]
    #[serde(alias = "fleet_key_rotation")]
    pub fleet_key_rotation: Option<FleetKeyRotation>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AgentInventoryItem {
    #[prost(string, tag = "1")]
    #[serde(alias = "device_id")]
    pub device_id: String,
    #[prost(string, tag = "2")]
    #[serde(alias = "device_name")]
    pub device_name: String,
    #[prost(message, optional, tag = "3")]
    pub agent: Option<DiscoveredAgent>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListAgentsRequest {
    #[prost(uint32, tag = "1")]
    #[serde(alias = "page_size")]
    pub page_size: u32,
    #[prost(string, tag = "2")]
    #[serde(alias = "page_token")]
    pub page_token: String,
    #[prost(string, tag = "3")]
    pub filter: String,
    #[prost(string, tag = "4")]
    #[serde(alias = "order_by")]
    pub order_by: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListAgentsResponse {
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<AgentInventoryItem>,
    #[prost(message, optional, tag = "2")]
    #[serde(alias = "page_info")]
    pub page_info: Option<PageInfo>,
    #[prost(message, optional, tag = "3")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct McpInventoryItem {
    #[prost(string, tag = "1")]
    #[serde(alias = "device_id")]
    pub device_id: String,
    #[prost(string, tag = "2")]
    #[serde(alias = "device_name")]
    pub device_name: String,
    #[prost(message, optional, tag = "3")]
    pub server: Option<McpServerEntry>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListMcpServersRequest {
    #[prost(uint32, tag = "1")]
    #[serde(alias = "page_size")]
    pub page_size: u32,
    #[prost(string, tag = "2")]
    #[serde(alias = "page_token")]
    pub page_token: String,
    #[prost(string, tag = "3")]
    pub filter: String,
    #[prost(string, tag = "4")]
    #[serde(alias = "order_by")]
    pub order_by: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListMcpServersResponse {
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<McpInventoryItem>,
    #[prost(message, optional, tag = "2")]
    #[serde(alias = "page_info")]
    pub page_info: Option<PageInfo>,
    #[prost(message, optional, tag = "3")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListArtifactsRequest {
    #[prost(uint32, tag = "1")]
    #[serde(alias = "page_size")]
    pub page_size: u32,
    #[prost(string, tag = "2")]
    #[serde(alias = "page_token")]
    pub page_token: String,
    #[prost(string, tag = "3")]
    pub filter: String,
    #[prost(string, tag = "4")]
    #[serde(alias = "order_by")]
    pub order_by: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListArtifactsResponse {
    #[prost(message, repeated, tag = "1")]
    pub artifacts: Vec<ArtifactEntry>,
    #[prost(message, optional, tag = "2")]
    #[serde(alias = "page_info")]
    pub page_info: Option<PageInfo>,
    #[prost(message, optional, tag = "3")]
    pub revision: Option<RevisionMeta>,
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
            leaving: false,
            inventory_delta: None,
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
            enrolment: resp.enrolment,
        }
    }
}
