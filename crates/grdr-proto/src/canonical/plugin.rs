// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Canonical wire codecs for `grdr.plugin.v1alpha1`.

use serde::{Deserialize, Serialize};

use crate::canonical::common_types::{ProtoDuration, ProtoTimestamp};
use crate::canonical::telemetry::export::ExportRecord;
use crate::proto_enum_codec;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum PluginCredentialKind {
    Unspecified = 0,
    OAuthAccessToken = 1,
    AwsStsSession = 2,
    KafkaSaslOAuthBearer = 3,
    EntraToken = 4,
}
proto_enum_codec!(PluginCredentialKind, plugin_credential_kind_serde, [
    PluginCredentialKind::Unspecified => "PLUGIN_CREDENTIAL_KIND_UNSPECIFIED",
    PluginCredentialKind::OAuthAccessToken => "PLUGIN_CREDENTIAL_KIND_OAUTH_ACCESS_TOKEN" | "oauth_access_token",
    PluginCredentialKind::AwsStsSession => "PLUGIN_CREDENTIAL_KIND_AWS_STS_SESSION" | "aws_sts_session",
    PluginCredentialKind::KafkaSaslOAuthBearer => "PLUGIN_CREDENTIAL_KIND_KAFKA_SASL_OAUTHBEARER" | "kafka_sasl_oauthbearer",
    PluginCredentialKind::EntraToken => "PLUGIN_CREDENTIAL_KIND_ENTRA_TOKEN" | "entra_token",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum PluginHealthState {
    Unspecified = 0,
    Healthy = 1,
    Degraded = 2,
    Lagging = 3,
    Failing = 4,
    Paused = 5,
    Misconfigured = 6,
    AtRisk = 7,
}
proto_enum_codec!(PluginHealthState, plugin_health_state_serde, [
    PluginHealthState::Unspecified => "PLUGIN_HEALTH_STATE_UNSPECIFIED",
    PluginHealthState::Healthy => "PLUGIN_HEALTH_STATE_HEALTHY" | "healthy",
    PluginHealthState::Degraded => "PLUGIN_HEALTH_STATE_DEGRADED" | "degraded",
    PluginHealthState::Lagging => "PLUGIN_HEALTH_STATE_LAGGING" | "lagging",
    PluginHealthState::Failing => "PLUGIN_HEALTH_STATE_FAILING" | "failing",
    PluginHealthState::Paused => "PLUGIN_HEALTH_STATE_PAUSED" | "paused",
    PluginHealthState::Misconfigured => "PLUGIN_HEALTH_STATE_MISCONFIGURED" | "misconfigured",
    PluginHealthState::AtRisk => "PLUGIN_HEALTH_STATE_AT_RISK" | "at_risk",
]);

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ConfigEntry {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DescribeRequest {
    #[prost(string, tag = "1")]
    pub host_version: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DescribeResponse {
    #[prost(string, tag = "1")]
    pub plugin_id: String,
    #[prost(string, tag = "2")]
    pub version: String,
    #[prost(string, repeated, tag = "3")]
    pub capabilities: Vec<String>,
    #[prost(int32, repeated, tag = "4")]
    #[serde(with = "plugin_credential_kind_serde::vec")]
    pub supported_credentials: Vec<i32>,
    #[prost(string, repeated, tag = "5")]
    pub allowed_egress_hosts: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ConfigureRequest {
    #[prost(string, tag = "1")]
    pub instance_id: String,
    #[prost(string, tag = "2")]
    pub organisation_id: String,
    #[prost(message, repeated, tag = "3")]
    pub settings: Vec<ConfigEntry>,
    #[prost(string, tag = "4")]
    pub capture_ceiling: String,
}

// grdr:allow-s4 prost wire i32 for PluginHealthState enum
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ConfigureResponse {
    #[prost(bool, tag = "1")]
    pub accepted: bool,
    #[prost(string, tag = "2")]
    pub message: String,
    #[prost(int32, tag = "3")]
    #[serde(with = "plugin_health_state_serde")]
    pub state: i32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[prost(skip_debug)]
#[serde(rename_all = "camelCase", default)]
pub struct CredentialRequest {
    #[prost(string, tag = "1")]
    pub credential_id: String,
    #[prost(int32, tag = "2")]
    #[serde(with = "plugin_credential_kind_serde")]
    pub kind: i32,
    #[prost(string, tag = "3")]
    pub bearer_token: String,
    #[prost(string, optional, tag = "4")]
    pub access_key_id: Option<String>,
    #[prost(string, optional, tag = "5")]
    pub secret_access_key: Option<String>,
    #[prost(string, optional, tag = "6")]
    pub session_token: Option<String>,
    #[prost(message, optional, tag = "7")]
    pub expires_at: Option<ProtoTimestamp>,
    #[prost(message, repeated, tag = "8")]
    pub metadata: Vec<ConfigEntry>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CredentialResponse {
    #[prost(bool, tag = "1")]
    pub accepted: bool,
    #[prost(message, optional, tag = "2")]
    pub expires_at: Option<ProtoTimestamp>,
    #[prost(string, tag = "3")]
    pub message: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeliveryItem {
    #[prost(string, tag = "1")]
    pub dedup_key: String,
    #[prost(string, tag = "2")]
    pub stream: String,
    #[prost(string, tag = "3")]
    pub record_id: String,
    #[prost(uint64, tag = "4")]
    pub revision: u64,
    #[prost(message, optional, tag = "5")]
    pub emitted_at: Option<ProtoTimestamp>,
    #[prost(bytes = "vec", tag = "6")]
    pub payload_json: Vec<u8>,
    #[prost(message, optional, tag = "7")]
    pub export_record: Option<ExportRecord>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeliverRequest {
    #[prost(string, tag = "1")]
    pub instance_id: String,
    #[prost(string, tag = "2")]
    pub organisation_id: String,
    #[prost(message, repeated, tag = "3")]
    pub items: Vec<DeliveryItem>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeliverResponse {
    #[prost(uint32, tag = "1")]
    pub accepted_count: u32,
    #[prost(uint32, tag = "2")]
    pub rejected_count: u32,
    #[prost(string, repeated, tag = "3")]
    pub rejected_keys: Vec<String>,
    #[prost(bool, tag = "4")]
    pub retryable: bool,
    #[prost(string, tag = "5")]
    pub error_message: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PollRequest {
    #[prost(string, tag = "1")]
    pub instance_id: String,
    #[prost(string, tag = "2")]
    pub organisation_id: String,
    #[prost(string, tag = "3")]
    pub cursor: String,
    #[prost(uint32, tag = "4")]
    pub max_events: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PolledEvent {
    #[prost(string, tag = "1")]
    pub event_id: String,
    #[prost(string, tag = "2")]
    pub source_kind: String,
    #[prost(message, optional, tag = "3")]
    pub observed_at: Option<ProtoTimestamp>,
    #[prost(bytes = "vec", tag = "4")]
    pub payload_json: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PollResponse {
    #[prost(message, repeated, tag = "1")]
    pub events: Vec<PolledEvent>,
    #[prost(string, tag = "2")]
    pub next_cursor: String,
    #[prost(bool, tag = "3")]
    pub has_more: bool,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ActRequest {
    #[prost(string, tag = "1")]
    pub instance_id: String,
    #[prost(string, tag = "2")]
    pub organisation_id: String,
    #[prost(string, tag = "3")]
    pub action_kind: String,
    #[prost(string, tag = "4")]
    pub target_ref: String,
    #[prost(message, repeated, tag = "5")]
    pub parameters: Vec<ConfigEntry>,
    #[prost(string, tag = "6")]
    pub idempotency_key: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ActResponse {
    #[prost(bool, tag = "1")]
    pub succeeded: bool,
    #[prost(string, tag = "2")]
    pub external_action_id: String,
    #[prost(string, tag = "3")]
    pub summary: String,
    #[prost(bool, tag = "4")]
    pub retryable: bool,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HealthRequest {
    #[prost(string, tag = "1")]
    pub instance_id: String,
}

// grdr:allow-s4 prost wire i32 for PluginHealthState enum
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HealthResponse {
    #[prost(int32, tag = "1")]
    #[serde(with = "plugin_health_state_serde")]
    pub state: i32,
    #[prost(string, tag = "2")]
    pub detail: String,
    #[prost(message, optional, tag = "3")]
    pub uptime: Option<ProtoDuration>,
    #[prost(uint64, tag = "4")]
    pub delivered_total: u64,
    #[prost(uint64, tag = "5")]
    pub error_total: u64,
}

impl core::fmt::Debug for CredentialRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CredentialRequest")
            .field("credential_id", &self.credential_id)
            .field("kind", &self.kind)
            .field(
                "bearer_token",
                &if self.bearer_token.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field(
                "access_key_id",
                &self.access_key_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "secret_access_key",
                &self.secret_access_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at", &self.expires_at)
            .field("metadata", &self.metadata)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::CredentialRequest;

    #[test]
    fn credential_request_debug_redacts_secrets() {
        let req = CredentialRequest {
            credential_id: "cred_123".to_owned(),
            kind: 1,
            bearer_token: "super-secret-bearer".to_owned(),
            access_key_id: Some("AKIAEXAMPLE123".to_owned()),
            secret_access_key: Some("secret-key-xyz".to_owned()),
            session_token: Some("session-tok-abc".to_owned()),
            expires_at: None,
            metadata: Vec::new(),
        };
        let dbg = format!("{req:?}");
        assert!(dbg.contains("cred_123"));
        assert!(!dbg.contains("super-secret-bearer"));
        assert!(!dbg.contains("AKIAEXAMPLE123"));
        assert!(!dbg.contains("secret-key-xyz"));
        assert!(!dbg.contains("session-tok-abc"));
    }
}
