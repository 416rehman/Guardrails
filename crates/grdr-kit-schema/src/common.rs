// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Mirrored `grdr.common.v1alpha1` enums and reference types required by `grdr.kit.v1alpha1`.

use serde::{Deserialize, Serialize};

use crate::serde_kit::WireEnumCodec;
use crate::wire_enum_codec;

/// Control point boundary emitting a telemetry event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ControlPoint {
    /// Unspecified control point.
    Unspecified = 0,
    /// Agent harness hook interception.
    Hook = 1,
    /// Managed MCP broker interception.
    McpBroker = 2,
    /// Outbound network proxy interception.
    Proxy = 3,
    /// OS sandbox containment layer.
    Sandbox = 4,
    /// Host OS telemetry sensor.
    Sensor = 5,
    /// Managed browser extension guard.
    Browser = 6,
    /// Model or credential gateway.
    Gateway = 7,
    /// SaaS connector integration boundary.
    Connector = 8,
}

wire_enum_codec!(
    closed,
    ControlPoint,
    control_point_serde,
    ControlPoint::Unspecified => "CONTROL_POINT_UNSPECIFIED",
    [
        ControlPoint::Hook => "hook" | "CONTROL_POINT_HOOK",
        ControlPoint::McpBroker => "mcp-broker" | "CONTROL_POINT_MCP_BROKER",
        ControlPoint::Proxy => "proxy" | "CONTROL_POINT_PROXY",
        ControlPoint::Sandbox => "sandbox" | "CONTROL_POINT_SANDBOX",
        ControlPoint::Sensor => "sensor" | "CONTROL_POINT_SENSOR",
        ControlPoint::Browser => "browser" | "CONTROL_POINT_BROWSER",
        ControlPoint::Gateway => "gateway" | "CONTROL_POINT_GATEWAY",
        ControlPoint::Connector => "connector" | "CONTROL_POINT_CONNECTOR",
    ]
);

/// Acquisition channel inside a control point (open enum).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ChannelKind {
    /// Unspecified channel.
    Unspecified = 0,
    /// Harness hook script callback.
    HookCallback = 1,
    /// Kernel/OS process or file sensor stream.
    SensorExec = 2,
    /// Explicit local HTTP proxy or model gateway.
    ProxyHttp = 3,
    /// Model Context Protocol relay channel.
    McpBroker = 4,
    /// OpenTelemetry OTLP receiver.
    Otlp = 5,
    /// Agent transcript tail observation.
    TranscriptTail = 6,
    /// Other channel kind.
    Other = 99,
}

wire_enum_codec!(
    open,
    ChannelKind,
    channel_kind_serde,
    ChannelKind::Unspecified => "CHANNEL_KIND_UNSPECIFIED",
    [
        ChannelKind::HookCallback => "hook_callback" | "CHANNEL_KIND_HOOK_CALLBACK",
        ChannelKind::SensorExec => "sensor_exec" | "CHANNEL_KIND_SENSOR_EXEC",
        ChannelKind::ProxyHttp => "proxy_http" | "CHANNEL_KIND_PROXY_HTTP",
        ChannelKind::McpBroker => "mcp_broker" | "CHANNEL_KIND_MCP_BROKER",
        ChannelKind::Otlp => "otlp" | "CHANNEL_KIND_OTLP",
        ChannelKind::TranscriptTail => "transcript_tail" | "CHANNEL_KIND_TRANSCRIPT_TAIL",
        ChannelKind::Other => "other" | "CHANNEL_KIND_OTHER",
    ]
);

/// Trust provenance grade for an observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ProvenanceKind {
    /// Unspecified provenance kind.
    Unspecified = 0,
    /// Directly observed at kernel, OS sensor, or enforcement boundary.
    Observed = 1,
    /// Self-reported claim emitted by harness hooks or transcripts.
    Claimed = 2,
    /// Heuristically inferred from multi-signal correlation.
    Inferred = 3,
    /// Deterministically derived from prior verified records.
    Derived = 4,
}

wire_enum_codec!(
    closed,
    ProvenanceKind,
    provenance_kind_serde,
    ProvenanceKind::Unspecified => "PROVENANCE_KIND_UNSPECIFIED",
    [
        ProvenanceKind::Observed => "observed" | "PROVENANCE_KIND_OBSERVED",
        ProvenanceKind::Claimed => "claimed" | "PROVENANCE_KIND_CLAIMED",
        ProvenanceKind::Inferred => "inferred" | "PROVENANCE_KIND_INFERRED",
        ProvenanceKind::Derived => "derived" | "PROVENANCE_KIND_DERIVED",
    ]
);

/// Capture levels of the `CaptureLevel` wire enum as `(tag, wire_name, proto_name)`. The tag is the
/// level's rank in `capture.toml`; this crate links no other crate, so `tests/descriptor_parity.rs`
/// holds the table to `proto.binpb`, which `grdr-proto` holds to `capture.toml`.
const CAPTURE_LEVEL_WIRE: &[(i32, &str, &str)] = &[
    (0, "CAPTURE_LEVEL_UNSPECIFIED", "CAPTURE_LEVEL_UNSPECIFIED"),
    (1, "metadata", "CAPTURE_LEVEL_METADATA"),
    (2, "redacted_arguments", "CAPTURE_LEVEL_REDACTED_ARGUMENTS"),
    (3, "redacted_content", "CAPTURE_LEVEL_REDACTED_CONTENT"),
    (4, "full_content", "CAPTURE_LEVEL_FULL_CONTENT"),
];

/// Wire codec of the `capture_level` field (P8 capture ceiling controlling content redaction).
pub struct CaptureLevelWire;

impl WireEnumCodec for CaptureLevelWire {
    const IS_CLOSED: bool = true;

    fn all_variants() -> &'static [(i32, &'static str, &'static str)] {
        CAPTURE_LEVEL_WIRE
    }

    fn to_wire_str(value: i32) -> Option<&'static str> {
        CAPTURE_LEVEL_WIRE
            .iter()
            .find(|(tag, _, _)| *tag == value)
            .map(|(_, wire, _)| *wire)
    }

    fn from_wire_str(raw: &str) -> Option<i32> {
        let trimmed = raw.trim();
        let upper = trimmed.to_ascii_uppercase().replace(['-', '.'], "_");
        let lower = trimmed.to_ascii_lowercase();
        CAPTURE_LEVEL_WIRE
            .iter()
            .find(|(tag, wire, proto)| {
                trimmed == *proto
                    || upper == *proto
                    || (*tag != 0 && (trimmed == *wire || lower == *wire))
                    || (*tag == 0 && trimmed.eq_ignore_ascii_case("unspecified"))
            })
            .map(|(tag, _, _)| *tag)
    }
}

/// Serde helper serializing the `capture_level` tag as its `wire_name` string.
pub mod capture_level_serde {
    use serde::{Deserializer, Serializer};

    use super::CaptureLevelWire;

    /// Serializes the capture level as a `wire_name` string.
    pub fn serialize<S: Serializer>(value: &i32, s: S) -> Result<S::Ok, S::Error> {
        crate::serde_kit::serialize_enum::<CaptureLevelWire, S>(value, s)
    }

    /// Deserializes the capture level from a `wire_name`, proto name, or tag.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<i32, D::Error> {
        crate::serde_kit::deserialize_enum::<CaptureLevelWire, D>(d)
    }
}

/// Action observation phase (pre-execution intent vs post-execution outcome).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ActionPhase {
    /// Unspecified action phase.
    Unspecified = 0,
    /// Pre-execution intent.
    Intent = 1,
    /// Post-execution completion or failure outcome.
    Outcome = 2,
}

wire_enum_codec!(
    closed,
    ActionPhase,
    action_phase_serde,
    ActionPhase::Unspecified => "ACTION_PHASE_UNSPECIFIED",
    [
        ActionPhase::Intent => "intent" | "ACTION_PHASE_INTENT",
        ActionPhase::Outcome => "outcome" | "ACTION_PHASE_OUTCOME",
    ]
);

/// Observed or host-enforced action outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ActionOutcome {
    /// Unspecified outcome.
    Unspecified = 0,
    /// Pre-execution attempt pending completion.
    Attempted = 1,
    /// Action permitted and completed normally.
    Completed = 2,
    /// Action prevented by host or external boundary.
    Denied = 3,
    /// Action attempted execution and exited with an error.
    Failed = 4,
    /// Execution outcome could not be observed.
    Unknown = 5,
}

wire_enum_codec!(
    closed,
    ActionOutcome,
    action_outcome_serde,
    ActionOutcome::Unspecified => "ACTION_OUTCOME_UNSPECIFIED",
    [
        ActionOutcome::Attempted => "attempted" | "ACTION_OUTCOME_ATTEMPTED",
        ActionOutcome::Completed => "completed" | "ACTION_OUTCOME_COMPLETED",
        ActionOutcome::Denied => "denied" | "ACTION_OUTCOME_DENIED",
        ActionOutcome::Failed => "failed" | "ACTION_OUTCOME_FAILED",
        ActionOutcome::Unknown => "unknown" | "ACTION_OUTCOME_UNKNOWN",
    ]
);

/// Normalised filesystem path classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum PathClass {
    /// Unspecified path class.
    Unspecified = 0,
    /// Active project or repository workspace directory.
    Workspace = 1,
    /// User home or profile configuration directory.
    Home = 2,
    /// Operating system binary or configuration root.
    System = 3,
    /// Temporary or scratch directory.
    Temp = 4,
    /// Credential, key, or protected security store path.
    Sensitive = 5,
    /// Path outside workspace and home directories.
    External = 6,
}

wire_enum_codec!(
    closed,
    PathClass,
    path_class_serde,
    PathClass::Unspecified => "PATH_CLASS_UNSPECIFIED",
    [
        PathClass::Workspace => "workspace" | "PATH_CLASS_WORKSPACE",
        PathClass::Home => "home" | "PATH_CLASS_HOME",
        PathClass::System => "system" | "PATH_CLASS_SYSTEM",
        PathClass::Temp => "temp" | "PATH_CLASS_TEMP",
        PathClass::Sensitive => "sensitive" | "PATH_CLASS_SENSITIVE",
        PathClass::External => "external" | "PATH_CLASS_EXTERNAL",
    ]
);

/// Standardised telemetry loss category (open enum).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum GapReason {
    /// Unspecified gap reason.
    Unspecified = 0,
    /// Bounded queue dropped oldest events due to back-pressure.
    SpoolShedding = 1,
    /// Buffered records expired prior to consumption.
    RecorderExpired = 2,
    /// Host collector dropped events at source.
    CollectorLoss = 3,
    /// Wall or monotonic clock discontinuity interrupted ordering.
    ClockJump = 4,
    /// Other gap reason.
    Other = 99,
}

wire_enum_codec!(
    open,
    GapReason,
    gap_reason_serde,
    GapReason::Unspecified => "GAP_REASON_UNSPECIFIED",
    [
        GapReason::SpoolShedding => "spool_shedding" | "GAP_REASON_SPOOL_SHEDDING",
        GapReason::RecorderExpired => "recorder_expired" | "GAP_REASON_RECORDER_EXPIRED",
        GapReason::CollectorLoss => "collector_loss" | "GAP_REASON_COLLECTOR_LOSS",
        GapReason::ClockJump => "clock_jump" | "GAP_REASON_CLOCK_JUMP",
        GapReason::Other => "other" | "GAP_REASON_OTHER",
    ]
);

/// Mirror of `grdr.common.v1alpha1.PathRef`.
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct PathRef {
    /// Normalised path category.
    #[prost(enumeration = "PathClass", tag = "1")]
    #[serde(with = "path_class_serde")]
    pub path_class: i32,
    /// Templated path prefix hiding local user home names.
    #[prost(string, tag = "2")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub prefix_template: String,
    /// Keyed HMAC-SHA256 digest of the canonicalised full path.
    #[prost(string, tag = "3")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub path_digest: String,
    /// Clear or redacted target path gated by capture level.
    #[prost(string, optional, tag = "4")]
    pub display_path: Option<String>,
}

/// Mirror of `grdr.common.v1alpha1.ExecutableRef`.
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ExecutableRef {
    /// Basename or catalogue executable label.
    #[prost(string, tag = "1")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub name: String,
    /// Typed executable digest identity (`exe_sha256:...`).
    #[prost(string, tag = "2")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub identity: String,
    /// Signing subject or bundle identifier when verified on the host.
    #[prost(string, optional, tag = "3")]
    pub signer: Option<String>,
    /// Full executable path gated by capture level.
    #[prost(string, optional, tag = "4")]
    pub executable_path: Option<String>,
}

/// Mirror of `grdr.common.v1alpha1.Redaction`.
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Redaction {
    /// Wire names of withheld commitment data classes.
    #[prost(string, repeated, tag = "1")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub withheld_classes: Vec<String>,
    /// Field paths stripped at the capture boundary.
    #[prost(string, repeated, tag = "2")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub withheld_fields: Vec<String>,
    /// Capture reason explaining why fields were withheld.
    #[prost(string, tag = "3")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub reason: String,
    /// Active capture level applied at the boundary.
    #[prost(string, tag = "4")]
    #[serde(deserialize_with = "crate::serde_kit::deserialize_null_default")]
    pub capture_level: String,
}
