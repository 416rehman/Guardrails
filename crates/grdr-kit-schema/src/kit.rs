// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Mirrored `grdr.kit.v1alpha1` envelope, identity, payloads, and `KitEvent` container.

use serde::{Deserialize, Serialize};

use crate::common::{
    ActionOutcome, ActionPhase, CaptureLevel, ControlPoint, ExecutableRef, PathRef, Redaction,
    action_outcome_serde, action_phase_serde, capture_level_serde, channel_kind_serde,
    control_point_serde, gap_reason_serde,
};
use crate::event_details::{CredAction, ExecAction, FileAction, McpAction, NetAction, Source};
use crate::kit_enums::{
    AgentDiscoveryKind, AgentRemovalReason, CredentialClass, FileAccessOperation, KitHealthKind,
    KitSourceDegradationReason, KitSourceStatus, McpMethod, NetworkEgressKind, SecretStoreKind,
    SessionEndReason, SessionStartReason, agent_discovery_kind_serde, agent_removal_reason_serde,
    credential_class_serde, file_access_operation_serde, kit_health_kind_serde,
    kit_source_degradation_reason_serde, kit_source_status_serde, mcp_method_serde,
    network_egress_kind_serde, secret_store_kind_serde, session_end_reason_serde,
    session_start_reason_serde,
};
use crate::serde_time::ProtoTimestamp;

/// Shared telemetry kit event header omitting tenant, lane, epoch, integrity chain, and verdict fields.
// grdr:allow-s4 prost enum wire representation backed by CaptureLevel codec
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct KitEnvelope {
    /// Unique event identifier (`evt_...`).
    #[prost(string, tag = "1")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub event_id: String,
    /// Published schema revision number (`D-71`).
    #[prost(uint32, tag = "2")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub schema_rev: u32,
    /// Guardrails telemetry kit semantic version string.
    #[prost(string, tag = "3")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub kit_version: String,
    /// Vendor-keyed HMAC-SHA256 pseudonym identifying the endpoint host.
    #[prost(string, tag = "4")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub host_pseudonym: String,
    /// UTC wall-clock observation timestamp.
    #[prost(message, optional, tag = "5")]
    pub observed_time: Option<ProtoTimestamp>,
    /// Endpoint monotonic clock reading in nanoseconds.
    #[prost(uint64, tag = "6")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub monotonic_ns: u64,
    /// Monotonic per-stream sequence number.
    #[prost(uint64, tag = "7")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub seq: u64,
    /// Originating control point, channel, and provenance.
    #[prost(message, optional, tag = "8")]
    pub source: Option<Source>,
    /// Effective P8 capture ceiling applied before queuing this event.
    #[prost(enumeration = "CaptureLevel", tag = "9")]
    #[serde(with = "capture_level_serde")]
    pub capture_level: i32,
    /// Explicit redaction metadata recording withheld classes and field paths.
    #[prost(message, optional, tag = "10")]
    pub redaction: Option<Redaction>,
}

/// Agent, session-lineage, and OS process identity attached to every `KitEvent`.
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct KitIdentity {
    /// Catalogued or vendor-declared agent type identifier (`agt_...`).
    #[prost(string, tag = "1")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub agent_type_id: String,
    /// Concrete observed agent instance identifier (`agi_...`).
    #[prost(string, tag = "2")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub agent_instance_id: String,
    /// Nested session identifier stack ordered root-to-leaf (`ses_...`).
    #[prost(string, repeated, tag = "3")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub session_stack: Vec<String>,
    /// Active harness tool call identifier when inside a tool call (`tc_...`).
    #[prost(string, optional, tag = "4")]
    pub tool_call_id: Option<String>,
    /// Operating system process identifier when observed.
    #[prost(uint32, optional, tag = "5")]
    pub pid: Option<u32>,
    /// Operating system parent process identifier when observed.
    #[prost(uint32, optional, tag = "6")]
    pub parent_pid: Option<u32>,
    /// Normalised executable binary reference when observed.
    #[prost(message, optional, tag = "7")]
    pub executable: Option<ExecutableRef>,
    /// Vendor-keyed HMAC-SHA256 pseudonym of the initiating user, if observed.
    #[prost(string, optional, tag = "8")]
    pub user_pseudonym: Option<String>,
}

/// Emitted when an AI coding agent appears on the host.
// grdr:allow-s4 prost enum wire representation backed by AgentDiscoveryKind codec
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct AgentDetected {
    /// Canonical catalogue or vendor-declared agent slug.
    #[prost(string, tag = "1")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub agent_slug: String,
    /// Observed semantic version string when available.
    #[prost(string, optional, tag = "2")]
    pub agent_version: Option<String>,
    /// Discovery channel that detected the agent.
    #[prost(enumeration = "AgentDiscoveryKind", tag = "3")]
    #[serde(with = "agent_discovery_kind_serde")]
    pub discovery_kind: i32,
    /// True when matched from a vendor-supplied `AgentDeclaration`.
    #[prost(bool, tag = "4")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub vendor_declared: bool,
    /// Normalised installation or configuration path reference.
    #[prost(message, optional, tag = "5")]
    pub install_path: Option<PathRef>,
}

/// Emitted when a monitored agent instance exits or disappears from active discovery.
// grdr:allow-s4 prost enum wire representation backed by AgentRemovalReason codec
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct AgentRemoved {
    /// Canonical catalogue or vendor-declared agent slug.
    #[prost(string, tag = "1")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub agent_slug: String,
    /// Typed reason explaining why the agent instance was removed.
    #[prost(enumeration = "AgentRemovalReason", tag = "2")]
    #[serde(with = "agent_removal_reason_serde")]
    pub reason: i32,
    /// Process exit code when removed due to process exit.
    #[prost(int32, optional, tag = "3")]
    pub exit_code: Option<i32>,
}

/// Emitted when an agent execution session starts.
// grdr:allow-s4 prost enum wire representation backed by SessionStartReason codec
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct SessionStarted {
    /// Unique session identifier (`ses_...`).
    #[prost(string, tag = "1")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub session_id: String,
    /// Parent session identifier when spawned as a subagent.
    #[prost(string, optional, tag = "2")]
    pub parent_session_id: Option<String>,
    /// Typed start mechanism classification.
    #[prost(enumeration = "SessionStartReason", tag = "3")]
    #[serde(with = "session_start_reason_serde")]
    pub reason: i32,
    /// Normalised workspace directory path reference.
    #[prost(message, optional, tag = "4")]
    pub workspace: Option<PathRef>,
    /// Active model identifier configured for the session when reported.
    #[prost(string, optional, tag = "5")]
    pub model: Option<String>,
}

/// Emitted when an agent execution session completes or terminates.
// grdr:allow-s4 prost enum wire representation backed by SessionEndReason codec
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct SessionEnded {
    /// Unique session identifier (`ses_...`).
    #[prost(string, tag = "1")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub session_id: String,
    /// Typed reason explaining how the session ended.
    #[prost(enumeration = "SessionEndReason", tag = "2")]
    #[serde(with = "session_end_reason_serde")]
    pub reason: i32,
    /// Elapsed session duration in milliseconds when measured.
    #[prost(uint64, tag = "3")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub duration_ms: u64,
    /// Backing process exit code when ended by process exit.
    #[prost(int32, optional, tag = "4")]
    pub exit_code: Option<i32>,
}

/// Emitted when a user or harness turn submits a prompt.
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct PromptSubmitted {
    /// Vendor-keyed HMAC-SHA256 digest of the canonical prompt body.
    #[prost(string, tag = "1")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub prompt_digest: String,
    /// Prompt byte length prior to any capture redaction.
    #[prost(uint64, tag = "2")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub byte_size: u64,
    /// Requested or active model identifier.
    #[prost(string, tag = "3")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub model: String,
    /// Destination model provider host classification when observed.
    #[prost(string, optional, tag = "4")]
    pub provider_host: Option<String>,
    /// Observed input token count when reported.
    #[prost(uint64, optional, tag = "5")]
    pub input_tokens: Option<u64>,
    /// Observed output token count when reported.
    #[prost(uint64, optional, tag = "6")]
    pub output_tokens: Option<u64>,
    /// Prompt text withheld below `redacted_content` capture level.
    #[prost(string, optional, tag = "7")]
    pub prompt_text: Option<String>,
}

/// Emitted for harness tool execution intents and process execution outcomes.
// grdr:allow-s4 prost enum wire representation backed by ActionPhase/ActionOutcome codecs
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ToolCall {
    /// Pre-execution intent or post-execution outcome phase.
    #[prost(enumeration = "ActionPhase", tag = "1")]
    #[serde(with = "action_phase_serde")]
    pub phase: i32,
    /// Observed execution outcome when known.
    #[prost(enumeration = "ActionOutcome", tag = "2")]
    #[serde(with = "action_outcome_serde")]
    pub outcome: i32,
    /// Harness-native tool name.
    #[prost(string, tag = "3")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub tool_name: String,
    /// Tool call elapsed duration in milliseconds when phase is `outcome`.
    #[prost(uint64, optional, tag = "4")]
    pub duration_ms: Option<u64>,
    /// Reused process execution detail without decision identifiers.
    #[prost(message, optional, tag = "5")]
    pub exec: Option<ExecAction>,
    /// Redacted structured harness tool arguments withheld at `metadata` capture level.
    #[prost(string, optional, tag = "6")]
    pub arguments_redacted: Option<String>,
}

/// Emitted for Model Context Protocol server calls observed across kit control points.
// grdr:allow-s4 prost enum wire representation backed by ActionPhase/ActionOutcome/McpMethod/ControlPoint codecs
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct McpCall {
    /// Pre-execution intent or post-execution outcome phase.
    #[prost(enumeration = "ActionPhase", tag = "1")]
    #[serde(with = "action_phase_serde")]
    pub phase: i32,
    /// Observed MCP call outcome.
    #[prost(enumeration = "ActionOutcome", tag = "2")]
    #[serde(with = "action_outcome_serde")]
    pub outcome: i32,
    /// Typed JSON-RPC 2.0 MCP method invoked.
    #[prost(enumeration = "McpMethod", tag = "3")]
    #[serde(with = "mcp_method_serde")]
    pub method: i32,
    /// Control point boundary where this MCP exchange was observed.
    #[prost(enumeration = "ControlPoint", tag = "4")]
    #[serde(with = "control_point_serde")]
    pub observed_by: i32,
    /// True when a pinned or discovered tool manifest matched this call.
    #[prost(bool, tag = "5")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub manifest_seen: bool,
    /// Canonical SHA-256 digest identifying the MCP server and tool tuple.
    #[prost(string, tag = "6")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub canonical_tool_digest: String,
    /// Number of top-level argument fields provided in the MCP request.
    #[prost(uint32, tag = "7")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub argument_count: u32,
    /// Structural top-level argument key names.
    #[prost(string, repeated, tag = "8")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub argument_keys: Vec<String>,
    /// Reused MCP server, tool, and redacted argument preview detail.
    #[prost(message, optional, tag = "9")]
    pub mcp: Option<McpAction>,
}

/// Emitted for filesystem reads, writes, creations, deletions, renames, or permission changes.
// grdr:allow-s4 prost enum wire representation backed by ActionPhase/ActionOutcome/FileAccessOperation codecs
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct FileAccess {
    /// Pre-execution intent or post-execution outcome phase.
    #[prost(enumeration = "ActionPhase", tag = "1")]
    #[serde(with = "action_phase_serde")]
    pub phase: i32,
    /// Observed filesystem outcome.
    #[prost(enumeration = "ActionOutcome", tag = "2")]
    #[serde(with = "action_outcome_serde")]
    pub outcome: i32,
    /// Typed filesystem operation kind.
    #[prost(enumeration = "FileAccessOperation", tag = "3")]
    #[serde(with = "file_access_operation_serde")]
    pub operation: i32,
    /// Reused normalised path and content digest detail.
    #[prost(message, optional, tag = "4")]
    pub file: Option<FileAction>,
}

/// Emitted when an agent accesses a matched secret locator without exposing secret values.
// grdr:allow-s4 prost enum wire representation backed by ActionPhase/ActionOutcome/CredentialClass/SecretStoreKind codecs
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct SecretAccess {
    /// Pre-execution intent or post-execution outcome phase.
    #[prost(enumeration = "ActionPhase", tag = "1")]
    #[serde(with = "action_phase_serde")]
    pub phase: i32,
    /// Observed secret access outcome.
    #[prost(enumeration = "ActionOutcome", tag = "2")]
    #[serde(with = "action_outcome_serde")]
    pub outcome: i32,
    /// Stable locator rule identifier matching the accessed secret location.
    #[prost(string, tag = "3")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub locator_id: String,
    /// Sensitivity tier of the accessed credential.
    #[prost(enumeration = "CredentialClass", tag = "4")]
    #[serde(with = "credential_class_serde")]
    pub credential_class: i32,
    /// Storage format kind hosting the matched secret.
    #[prost(enumeration = "SecretStoreKind", tag = "5")]
    #[serde(with = "secret_store_kind_serde")]
    pub store_kind: i32,
    /// Reused pseudonymised credential reference metadata.
    #[prost(message, optional, tag = "6")]
    pub cred: Option<CredAction>,
}

/// Emitted for outbound socket connections, DNS queries, HTTP requests, or LLM API egress.
// grdr:allow-s4 prost enum wire representation backed by ActionPhase/ActionOutcome/NetworkEgressKind codecs
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct NetworkEgress {
    /// Pre-execution intent or post-execution outcome phase.
    #[prost(enumeration = "ActionPhase", tag = "1")]
    #[serde(with = "action_phase_serde")]
    pub phase: i32,
    /// Observed network egress outcome.
    #[prost(enumeration = "ActionOutcome", tag = "2")]
    #[serde(with = "action_outcome_serde")]
    pub outcome: i32,
    /// Typed network egress operation kind.
    #[prost(enumeration = "NetworkEgressKind", tag = "3")]
    #[serde(with = "network_egress_kind_serde")]
    pub kind: i32,
    /// Reused destination host, port, protocol, and redacted URL detail.
    #[prost(message, optional, tag = "4")]
    pub net: Option<NetAction>,
    /// Total bytes transmitted outbound when measured.
    #[prost(uint64, optional, tag = "5")]
    pub bytes_sent: Option<u64>,
    /// Total bytes received inbound when measured.
    #[prost(uint64, optional, tag = "6")]
    pub bytes_received: Option<u64>,
}

/// Per-source collector health state and dropped-sequence range record.
// grdr:allow-s4 prost enum wire representation backed by ControlPoint/ChannelKind/KitSourceStatus/KitSourceDegradationReason/GapReason codecs
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct KitSourceGap {
    /// Affected control point.
    #[prost(enumeration = "ControlPoint", tag = "1")]
    #[serde(with = "control_point_serde")]
    pub control_point: i32,
    /// Affected acquisition channel inside the control point.
    #[prost(int32, tag = "2")]
    #[serde(with = "channel_kind_serde")]
    pub channel: i32,
    /// Custom channel name when channel is `CHANNEL_KIND_OTHER`.
    #[prost(string, optional, tag = "3")]
    pub channel_other: Option<String>,
    /// Availability state reported by this source.
    #[prost(enumeration = "KitSourceStatus", tag = "4")]
    #[serde(with = "kit_source_status_serde")]
    pub status: i32,
    /// Structured reason for degradation or unavailability.
    #[prost(enumeration = "KitSourceDegradationReason", tag = "5")]
    #[serde(with = "kit_source_degradation_reason_serde")]
    pub status_reason: i32,
    /// Standardised telemetry loss category when sequence gaps occurred.
    #[prost(int32, tag = "6")]
    #[serde(with = "gap_reason_serde")]
    pub gap_reason: i32,
    /// Custom gap reason when `gap_reason` is `GAP_REASON_OTHER`.
    #[prost(string, optional, tag = "7")]
    pub gap_reason_other: Option<String>,
    /// Number of dropped events attributed to this source in the window.
    #[prost(uint64, tag = "8")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub drop_count: u64,
    /// Inclusive first missing sequence number in this source gap window.
    #[prost(uint64, optional, tag = "9")]
    pub first_dropped_seq: Option<u64>,
    /// Inclusive last missing sequence number in this source gap window.
    #[prost(uint64, optional, tag = "10")]
    pub last_dropped_seq: Option<u64>,
    /// Start timestamp of the degradation or drop window.
    #[prost(message, optional, tag = "11")]
    pub window_start: Option<ProtoTimestamp>,
    /// End timestamp of the degradation or drop window.
    #[prost(message, optional, tag = "12")]
    pub window_end: Option<ProtoTimestamp>,
}

/// Emitted periodically and on source state transitions or per-subscriber drop recovery.
// grdr:allow-s4 prost enum wire representation backed by KitHealthKind codec
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct KitHealth {
    /// Typed health condition summary kind.
    #[prost(enumeration = "KitHealthKind", tag = "1")]
    #[serde(with = "kit_health_kind_serde")]
    pub kind: i32,
    /// Total dropped event count across this subscriber or reported window.
    #[prost(uint64, tag = "2")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub total_drop_count: u64,
    /// Inclusive first dropped stream sequence number across the overflow window.
    #[prost(uint64, optional, tag = "3")]
    pub first_dropped_seq: Option<u64>,
    /// Inclusive last dropped stream sequence number across the overflow window.
    #[prost(uint64, optional, tag = "4")]
    pub last_dropped_seq: Option<u64>,
    /// Start timestamp of the reported health or drop window.
    #[prost(message, optional, tag = "5")]
    pub window_start: Option<ProtoTimestamp>,
    /// End timestamp of the reported health or drop window.
    #[prost(message, optional, tag = "6")]
    pub window_end: Option<ProtoTimestamp>,
    /// Per-source availability and drop breakdown.
    #[prost(message, repeated, tag = "7")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub source_gaps: Vec<KitSourceGap>,
}

/// Typed `KitEvent.payload` oneof variants.
pub mod kit_event {
    use super::*;

    /// Discriminated observation or health payload inside a [`KitEvent`].
    #[derive(Clone, PartialEq, Eq, prost::Oneof)]
    pub enum Payload {
        /// AI coding agent installation or live process discovered on the endpoint.
        #[prost(message, tag = "3")]
        AgentDetected(AgentDetected),
        /// Monitored agent exited, expired, or disappeared from discovery.
        #[prost(message, tag = "4")]
        AgentRemoved(AgentRemoved),
        /// Agent execution session opened.
        #[prost(message, tag = "5")]
        SessionStarted(SessionStarted),
        /// Agent execution session closed or terminated.
        #[prost(message, tag = "6")]
        SessionEnded(SessionEnded),
        /// Prompt submitted by a user or harness turn toward a model endpoint.
        #[prost(message, tag = "7")]
        PromptSubmitted(PromptSubmitted),
        /// Harness tool invocation or process execution activity.
        #[prost(message, tag = "8")]
        ToolCall(ToolCall),
        /// Model Context Protocol server method invocation or tool call.
        #[prost(message, tag = "9")]
        McpCall(McpCall),
        /// Filesystem read, write, create, delete, rename, or permission change.
        #[prost(message, tag = "10")]
        FileAccess(FileAccess),
        /// Secret locator access metadata without exposing secret values.
        #[prost(message, tag = "11")]
        SecretAccess(SecretAccess),
        /// Outbound network socket, DNS lookup, HTTP request, or LLM API egress.
        #[prost(message, tag = "12")]
        NetworkEgress(NetworkEgress),
        /// Telemetry source availability gap or subscriber queue overflow accounting record.
        #[prost(message, tag = "13")]
        KitHealth(KitHealth),
    }
}

/// Top-level output-only telemetry kit event (`grdr.kit.v1alpha1.KitEvent`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct KitEvent {
    /// Verdict-free header envelope with host pseudonym, clock, source, capture level, and redaction.
    #[prost(message, optional, tag = "1")]
    pub envelope: Option<KitEnvelope>,
    /// Attributed agent, session stack, and OS process identity.
    #[prost(message, optional, tag = "2")]
    pub identity: Option<KitIdentity>,
    /// Typed observation or kit health payload.
    #[prost(
        oneof = "kit_event::Payload",
        tags = "3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13"
    )]
    pub payload: Option<kit_event::Payload>,
}
