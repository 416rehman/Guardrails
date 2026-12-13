// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Mirrored `grdr.event.v1alpha1` source and detail records reused by `grdr.kit.v1alpha1`.
//!
//! `grdr.event.v1alpha1.Action`, `Envelope`, and `Event` are intentionally excluded because they
//! reference policy decisions, findings, and assurance records (`ADR-0058`).

use serde::{Deserialize, Serialize};

use crate::common::{
    ExecutableRef, PathRef, channel_kind_serde, control_point_serde, provenance_kind_serde,
};

/// Mirror of `grdr.event.v1alpha1.Source`.
// grdr:allow-s4 prost enum wire tags require i32 fields for ControlPoint/ChannelKind/ProvenanceKind
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Source {
    /// Control point emitting the observation.
    #[prost(int32, tag = "1")]
    #[serde(with = "control_point_serde")]
    pub control_point: i32,
    /// Acquisition channel inside the control point.
    #[prost(int32, tag = "3")]
    #[serde(with = "channel_kind_serde")]
    pub channel: i32,
    /// Custom channel label when channel is `CHANNEL_KIND_OTHER`.
    #[prost(string, optional, tag = "4")]
    pub channel_other: Option<String>,
    /// Trust provenance of this observation.
    #[prost(int32, tag = "5")]
    #[serde(with = "provenance_kind_serde")]
    pub provenance: i32,
    /// Guardrails kit or collector component name.
    #[prost(string, tag = "6")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub component: String,
    /// Adapter dialect identifier when translated from host signals.
    #[prost(string, optional, tag = "7")]
    pub adapter: Option<String>,
    /// Observed agent harness version string.
    #[prost(string, optional, tag = "8")]
    pub agent_version: Option<String>,
}

/// Mirror of `grdr.event.v1alpha1.ExecAction`.
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ExecAction {
    /// Target binary reference.
    #[prost(message, optional, tag = "1")]
    pub executable: Option<ExecutableRef>,
    /// Deterministic command risk tags emitted by normalisers.
    #[prost(string, repeated, tag = "2")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub command_classes: Vec<String>,
    /// Argument vector length.
    #[prost(uint32, tag = "3")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub argv_count: u32,
    /// HMAC digest over normalised argv tokens.
    #[prost(string, tag = "4")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub argv_digest: String,
    /// Working directory reference.
    #[prost(message, optional, tag = "5")]
    pub cwd: Option<PathRef>,
    /// Exit code when phase is `ACTION_PHASE_OUTCOME`.
    #[prost(int32, optional, tag = "6")]
    pub exit_code: Option<i32>,
    /// Redacted argv array safe at `redacted_arguments` or higher.
    #[prost(string, repeated, tag = "7")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub argv_redacted: Vec<String>,
    /// Raw shell command line gated by `full_content`.
    #[prost(string, optional, tag = "8")]
    pub command_line: Option<String>,
}

/// Mirror of `grdr.event.v1alpha1.FileAction`.
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct FileAction {
    /// Normalised path reference.
    #[prost(message, optional, tag = "1")]
    pub path: Option<PathRef>,
    /// Target size in bytes when observed.
    #[prost(uint64, optional, tag = "2")]
    pub byte_count: Option<u64>,
    /// Digest of content read or written.
    #[prost(string, optional, tag = "3")]
    pub content_digest: Option<String>,
    /// Protected path rule class hit if any.
    #[prost(string, optional, tag = "4")]
    pub protected_category: Option<String>,
}

/// Mirror of `grdr.event.v1alpha1.NetAction`.
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct NetAction {
    /// Remote hostname or SNI domain.
    #[prost(string, tag = "1")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub host: String,
    /// Destination TCP/UDP port.
    #[prost(uint32, tag = "2")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub port: u32,
    /// Transport scheme or protocol (`https`, `tls`, `ssh`, `dns`).
    #[prost(string, tag = "3")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub protocol: String,
    /// HTTP method when applicable.
    #[prost(string, optional, tag = "4")]
    pub method: Option<String>,
    /// Host reputation or vendor classification tag.
    #[prost(string, optional, tag = "5")]
    pub destination_class: Option<String>,
    /// Redacted URL path and query string gated by capture policy.
    #[prost(string, optional, tag = "6")]
    pub request_target: Option<String>,
}

/// Mirror of `grdr.event.v1alpha1.McpAction`.
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct McpAction {
    /// Target MCP server identifier.
    #[prost(string, tag = "1")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub mcp_id: String,
    /// Invoked MCP method or tool name.
    #[prost(string, tag = "2")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub tool_name: String,
    /// SHA-256 digest of the pinned or observed tool manifest.
    #[prost(string, tag = "3")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub manifest_digest: String,
    /// Derived write capability indicator.
    #[prost(bool, tag = "4")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub write_capable: bool,
    /// Redacted JSON-RPC arguments gated by capture policy.
    #[prost(string, optional, tag = "5")]
    pub arguments_preview: Option<String>,
}

/// Mirror of `grdr.event.v1alpha1.CredAction`.
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct CredAction {
    /// Stable pseudonymised credential reference (`crd_...`).
    #[prost(string, tag = "1")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub credential_ref: String,
    /// Credential sensitivity tier.
    #[prost(string, tag = "2")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub credential_class: String,
    /// Active broker lease identifier when applicable.
    #[prost(string, tag = "3")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub lease_id: String,
    /// True when kernel peer identity verified the requesting caller.
    #[prost(bool, tag = "4")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub peer_verified: bool,
    /// Granted scope classes bound to this lease.
    #[prost(string, repeated, tag = "5")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub scope_classes: Vec<String>,
}
