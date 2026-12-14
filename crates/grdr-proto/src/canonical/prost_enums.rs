// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Temporary prost enum codecs and `PageInfo` twin used solely by `src/canonical/` until #938.

use serde::{Deserialize, Serialize};

use crate::proto_enum_codec;
use crate::proto_enum_codec_from_table;

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProstPageInfo {
    #[prost(string, tag = "1")]
    #[serde(alias = "next_page_token")]
    pub next_page_token: String,
    #[prost(string, tag = "2")]
    #[serde(alias = "prev_page_token")]
    pub prev_page_token: String,
    #[prost(uint64, tag = "3")]
    #[serde(alias = "total_size_estimate")]
    pub total_size_estimate: u64,
    #[prost(bool, tag = "4")]
    #[serde(alias = "has_more")]
    pub has_more: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum DataClass {
    Unspecified = 0,
    Identifier = 1,
    Structural = 2,
    Derived = 3,
    Content = 4,
}
proto_enum_codec!(DataClass, data_class_serde, [
    DataClass::Unspecified => "DATA_CLASS_UNSPECIFIED",
    DataClass::Identifier => "DATA_CLASS_IDENTIFIER" | "identifier",
    DataClass::Structural => "DATA_CLASS_STRUCTURAL" | "structural",
    DataClass::Derived => "DATA_CLASS_DERIVED" | "derived",
    DataClass::Content => "DATA_CLASS_CONTENT" | "content",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum Mode {
    Unspecified = 0,
    Off = 1,
    Watch = 2,
    Ask = 3,
    Block = 4,
}
proto_enum_codec!(Mode, mode_serde, [
    Mode::Unspecified => "MODE_UNSPECIFIED",
    Mode::Off => "MODE_OFF" | "off",
    Mode::Watch => "MODE_WATCH" | "watch",
    Mode::Ask => "MODE_ASK" | "ask",
    Mode::Block => "MODE_BLOCK" | "block",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum Verdict {
    Unspecified = 0,
    Allow = 1,
    Modify = 2,
    StepUp = 3,
    Defer = 4,
    Deny = 5,
}
proto_enum_codec!(Verdict, verdict_serde, [
    Verdict::Unspecified => "VERDICT_UNSPECIFIED",
    Verdict::Allow => "VERDICT_ALLOW" | "allow",
    Verdict::Modify => "VERDICT_MODIFY" | "modify",
    Verdict::StepUp => "VERDICT_STEP_UP" | "step_up",
    Verdict::Defer => "VERDICT_DEFER" | "defer",
    Verdict::Deny => "VERDICT_DENY" | "deny",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ActionClass {
    Unspecified = 0,
    Exec = 1,
    FileRead = 2,
    FileWrite = 3,
    FileDelete = 4,
    NetConnect = 5,
    NetRequest = 6,
    LlmRequest = 7,
    McpConnect = 8,
    McpCall = 9,
    CredUse = 10,
    AgentSpawn = 11,
    ConfigChange = 12,
    Elevate = 13,
    UiAct = 14,
    DataFlow = 15,
}
proto_enum_codec_from_table!(
    ActionClass,
    action_class_serde,
    crate::common::enum_tables::ACTION_CLASS_VALUES,
    aliases: [
        "file_read" => ActionClass::FileRead,
        "file_write" => ActionClass::FileWrite,
        "file_delete" => ActionClass::FileDelete,
        "net_connect" => ActionClass::NetConnect,
        "net_request" => ActionClass::NetRequest,
        "llm_request" => ActionClass::LlmRequest,
        "mcp_connect" => ActionClass::McpConnect,
        "mcp_call" => ActionClass::McpCall,
        "cred_use" => ActionClass::CredUse,
        "agent_spawn" => ActionClass::AgentSpawn,
        "config_change" => ActionClass::ConfigChange,
        "ui_act" => ActionClass::UiAct,
        "data_flow" => ActionClass::DataFlow,
    ]
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ControlPoint {
    Unspecified = 0,
    Hook = 1,
    McpBroker = 2,
    Proxy = 3,
    Sandbox = 4,
    Sensor = 5,
    Browser = 6,
    Gateway = 7,
    Connector = 8,
}
proto_enum_codec_from_table!(
    ControlPoint,
    control_point_serde,
    crate::common::enum_tables::CONTROL_POINT_VALUES,
    aliases: ["mcp-broker" => ControlPoint::McpBroker]
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum Visibility {
    Unspecified = 0,
    None = 1,
    Claimed = 2,
    Observed = 3,
    CrossChecked = 4,
}
proto_enum_codec!(Visibility, visibility_serde, [
    Visibility::Unspecified => "VISIBILITY_UNSPECIFIED",
    Visibility::None => "VISIBILITY_NONE" | "none",
    Visibility::Claimed => "VISIBILITY_CLAIMED" | "claimed",
    Visibility::Observed => "VISIBILITY_OBSERVED" | "observed",
    Visibility::CrossChecked => "VISIBILITY_CROSS_CHECKED" | "cross_checked",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ControlStrength {
    Unspecified = 0,
    None = 1,
    Request = 2,
    ScopedBoundary = 3,
    MandatoryBoundary = 4,
}
proto_enum_codec!(ControlStrength, control_strength_serde, [
    ControlStrength::Unspecified => "CONTROL_STRENGTH_UNSPECIFIED",
    ControlStrength::None => "CONTROL_STRENGTH_NONE" | "none",
    ControlStrength::Request => "CONTROL_STRENGTH_REQUEST" | "request",
    ControlStrength::ScopedBoundary => "CONTROL_STRENGTH_SCOPED_BOUNDARY" | "scoped-boundary" | "scoped_boundary",
    ControlStrength::MandatoryBoundary => "CONTROL_STRENGTH_MANDATORY_BOUNDARY" | "mandatory-boundary" | "mandatory_boundary",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum OnFailure {
    Unspecified = 0,
    Open = 1,
    Closed = 2,
}
proto_enum_codec!(OnFailure, on_failure_serde, [
    OnFailure::Unspecified => "ON_FAILURE_UNSPECIFIED",
    OnFailure::Open => "ON_FAILURE_OPEN" | "open",
    OnFailure::Closed => "ON_FAILURE_CLOSED" | "closed",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum TamperGrade {
    Unspecified = 0,
    User = 1,
    Admin = 2,
    Platform = 3,
}
proto_enum_codec!(TamperGrade, tamper_grade_serde, [
    TamperGrade::Unspecified => "TAMPER_GRADE_UNSPECIFIED",
    TamperGrade::User => "TAMPER_GRADE_USER" | "user",
    TamperGrade::Admin => "TAMPER_GRADE_ADMIN" | "admin",
    TamperGrade::Platform => "TAMPER_GRADE_PLATFORM" | "platform",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum AssuranceLevel {
    Unspecified = 0,
    Al0 = 1,
    Al1 = 2,
    Al2 = 3,
    Al3 = 4,
    Al4 = 5,
}
proto_enum_codec_from_table!(
    AssuranceLevel,
    assurance_level_serde,
    crate::common::enum_tables::ASSURANCE_LEVEL_VALUES
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum InstallProfile {
    Unspecified = 0,
    User = 1,
    Protected = 2,
}
proto_enum_codec_from_table!(
    InstallProfile,
    install_profile_serde,
    crate::common::enum_tables::INSTALL_PROFILE_VALUES
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ApprovalGrade {
    Unspecified = 0,
    G0 = 1,
    G1 = 2,
    G2 = 3,
    G3 = 4,
}
proto_enum_codec_from_table!(
    ApprovalGrade,
    approval_grade_serde,
    crate::common::enum_tables::APPROVAL_GRADE_VALUES
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum GrantScope {
    Unspecified = 0,
    Once = 1,
    Session = 2,
    OneHour = 3,
}
proto_enum_codec!(GrantScope, grant_scope_serde, [
    GrantScope::Unspecified => "GRANT_SCOPE_UNSPECIFIED",
    GrantScope::Once => "GRANT_SCOPE_ONCE" | "once",
    GrantScope::Session => "GRANT_SCOPE_SESSION" | "session",
    GrantScope::OneHour => "GRANT_SCOPE_ONE_HOUR" | "one_hour",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum KillScope {
    Unspecified = 0,
    Session = 1,
    Device = 2,
    Organisation = 3,
}
proto_enum_codec!(KillScope, kill_scope_serde, [
    KillScope::Unspecified => "KILL_SCOPE_UNSPECIFIED",
    KillScope::Session => "KILL_SCOPE_SESSION" | "session",
    KillScope::Device => "KILL_SCOPE_DEVICE" | "device",
    KillScope::Organisation => "KILL_SCOPE_ORGANISATION" | "organisation",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum KillAction {
    Unspecified = 0,
    Freeze = 1,
    Kill = 2,
    Release = 3,
}
proto_enum_codec!(KillAction, kill_action_serde, [
    KillAction::Unspecified => "KILL_ACTION_UNSPECIFIED",
    KillAction::Freeze => "KILL_ACTION_FREEZE" | "freeze",
    KillAction::Kill => "KILL_ACTION_KILL" | "kill",
    KillAction::Release => "KILL_ACTION_RELEASE" | "release",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum FindingClass {
    Unspecified = 0,
    Threat = 1,
    PolicyViolation = 2,
    Overeager = 3,
    Tamper = 4,
    CoverageGap = 5,
    Other = 99,
}
proto_enum_codec_from_table!(
    FindingClass,
    finding_class_serde,
    crate::common::enum_tables::FINDING_CLASS_VALUES
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum FindingSeverity {
    Unspecified = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}
proto_enum_codec_from_table!(
    FindingSeverity,
    finding_severity_serde,
    crate::common::enum_tables::FINDING_SEVERITY_VALUES
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum FindingLifecycle {
    Unspecified = 0,
    Open = 1,
    Acknowledged = 2,
    Contained = 3,
    Resolved = 4,
}
proto_enum_codec_from_table!(
    FindingLifecycle,
    finding_lifecycle_serde,
    crate::common::enum_tables::FINDING_LIFECYCLE_VALUES
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum SessionLabel {
    Unspecified = 0,
    CredentialAccessed = 1,
    UntrustedWebFetched = 2,
    RepeatedDenials = 3,
    TaintedExfilRisk = 4,
}
proto_enum_codec!(SessionLabel, session_label_serde, [
    SessionLabel::Unspecified => "SESSION_LABEL_UNSPECIFIED",
    SessionLabel::CredentialAccessed => "SESSION_LABEL_CREDENTIAL_ACCESSED" | "credential_accessed",
    SessionLabel::UntrustedWebFetched => "SESSION_LABEL_UNTRUSTED_WEB_FETCHED" | "untrusted_web_fetched",
    SessionLabel::RepeatedDenials => "SESSION_LABEL_REPEATED_DENIALS" | "repeated_denials",
    SessionLabel::TaintedExfilRisk => "SESSION_LABEL_TAINTED_EXFIL_RISK" | "tainted_exfil_risk",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ArtifactKind {
    Unspecified = 0,
    Skill = 1,
    Rule = 2,
    Plugin = 3,
    Command = 4,
    Subagent = 5,
    Other = 99,
}
proto_enum_codec_from_table!(
    ArtifactKind,
    artifact_kind_serde,
    crate::common::enum_tables::ARTIFACT_KIND_VALUES
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ArtifactScope {
    Unspecified = 0,
    User = 1,
    Workspace = 2,
    Managed = 3,
}
proto_enum_codec_from_table!(
    ArtifactScope,
    artifact_scope_serde,
    crate::common::enum_tables::ARTIFACT_SCOPE_VALUES
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum IdentityMode {
    Unspecified = 0,
    Named = 1,
    Pseudonymous = 2,
}
proto_enum_codec!(IdentityMode, identity_mode_serde, [
    IdentityMode::Unspecified => "IDENTITY_MODE_UNSPECIFIED",
    IdentityMode::Named => "IDENTITY_MODE_NAMED" | "named",
    IdentityMode::Pseudonymous => "IDENTITY_MODE_PSEUDONYMOUS" | "pseudonymous",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum Disposition {
    Unspecified = 0,
    ConfirmedAgent = 1,
    KnownVariant = 2,
    LlmClient = 3,
    NotAi = 4,
    Snoozed = 5,
}
proto_enum_codec!(Disposition, disposition_serde, [
    Disposition::Unspecified => "DISPOSITION_UNSPECIFIED",
    Disposition::ConfirmedAgent => "DISPOSITION_CONFIRMED_AGENT" | "confirmed_agent",
    Disposition::KnownVariant => "DISPOSITION_KNOWN_VARIANT" | "known_variant",
    Disposition::LlmClient => "DISPOSITION_LLM_CLIENT" | "llm_client",
    Disposition::NotAi => "DISPOSITION_NOT_AI" | "not_ai",
    Disposition::Snoozed => "DISPOSITION_SNOOZED" | "snoozed",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum EvidenceKind {
    Unspecified = 0,
    SpanText = 1,
    ArtifactDigest = 2,
    ReceiptRef = 3,
    ProcessLineage = 4,
    Other = 99,
}
proto_enum_codec!(EvidenceKind, evidence_kind_serde, [
    EvidenceKind::Unspecified => "EVIDENCE_KIND_UNSPECIFIED",
    EvidenceKind::SpanText => "EVIDENCE_KIND_SPAN_TEXT" | "span_text",
    EvidenceKind::ArtifactDigest => "EVIDENCE_KIND_ARTIFACT_DIGEST" | "artifact_digest",
    EvidenceKind::ReceiptRef => "EVIDENCE_KIND_RECEIPT_REF" | "receipt_ref",
    EvidenceKind::ProcessLineage => "EVIDENCE_KIND_PROCESS_LINEAGE" | "process_lineage",
    EvidenceKind::Other => "EVIDENCE_KIND_OTHER" | "other",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ChannelKind {
    Unspecified = 0,
    HookCallback = 1,
    SensorExec = 2,
    ProxyHttp = 3,
    McpBroker = 4,
    Otlp = 5,
    TranscriptTail = 6,
    Other = 99,
}
proto_enum_codec!(ChannelKind, channel_kind_serde, [
    ChannelKind::Unspecified => "CHANNEL_KIND_UNSPECIFIED",
    ChannelKind::HookCallback => "CHANNEL_KIND_HOOK_CALLBACK" | "hook_callback",
    ChannelKind::SensorExec => "CHANNEL_KIND_SENSOR_EXEC" | "sensor_exec",
    ChannelKind::ProxyHttp => "CHANNEL_KIND_PROXY_HTTP" | "proxy_http",
    ChannelKind::McpBroker => "CHANNEL_KIND_MCP_BROKER" | "mcp_broker",
    ChannelKind::Otlp => "CHANNEL_KIND_OTLP" | "otlp",
    ChannelKind::TranscriptTail => "CHANNEL_KIND_TRANSCRIPT_TAIL" | "transcript_tail",
    ChannelKind::Other => "CHANNEL_KIND_OTHER" | "other",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum AttributionEvidenceKind {
    Unspecified = 0,
    SessionContainer = 1,
    HookCorrelation = 2,
    DeclaredOnly = 3,
    Lineage = 4,
    HumanEntry = 5,
    SystemPrincipal = 6,
    Influenced = 7,
    ExecTag = 8,
    Other = 99,
}
proto_enum_codec!(AttributionEvidenceKind, attribution_evidence_kind_serde, [
    AttributionEvidenceKind::Unspecified => "ATTRIBUTION_EVIDENCE_KIND_UNSPECIFIED",
    AttributionEvidenceKind::SessionContainer => "ATTRIBUTION_EVIDENCE_KIND_SESSION_CONTAINER" | "session_container",
    AttributionEvidenceKind::HookCorrelation => "ATTRIBUTION_EVIDENCE_KIND_HOOK_CORRELATION" | "hook_correlation",
    AttributionEvidenceKind::DeclaredOnly => "ATTRIBUTION_EVIDENCE_KIND_DECLARED_ONLY" | "declared_only",
    AttributionEvidenceKind::Lineage => "ATTRIBUTION_EVIDENCE_KIND_LINEAGE" | "lineage",
    AttributionEvidenceKind::HumanEntry => "ATTRIBUTION_EVIDENCE_KIND_HUMAN_ENTRY" | "human_entry",
    AttributionEvidenceKind::SystemPrincipal => "ATTRIBUTION_EVIDENCE_KIND_SYSTEM_PRINCIPAL" | "system_principal",
    AttributionEvidenceKind::Influenced => "ATTRIBUTION_EVIDENCE_KIND_INFLUENCED" | "influenced",
    AttributionEvidenceKind::ExecTag => "ATTRIBUTION_EVIDENCE_KIND_EXEC_TAG" | "exec_tag",
    AttributionEvidenceKind::Other => "ATTRIBUTION_EVIDENCE_KIND_OTHER" | "other",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum HashAlgorithm {
    Unspecified = 0,
    Sha256 = 1,
    HmacSha256 = 2,
    Other = 99,
}
proto_enum_codec!(HashAlgorithm, hash_algorithm_serde, [
    HashAlgorithm::Unspecified => "HASH_ALGORITHM_UNSPECIFIED",
    HashAlgorithm::Sha256 => "HASH_ALGORITHM_SHA256" | "sha256",
    HashAlgorithm::HmacSha256 => "HASH_ALGORITHM_HMAC_SHA256" | "hmac_sha256",
    HashAlgorithm::Other => "HASH_ALGORITHM_OTHER" | "other",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ExportDialect {
    Unspecified = 0,
    NativeJson = 1,
    Ocsf19 = 2,
    Otlp = 3,
    Syslog = 4,
    Hec = 5,
    Other = 99,
}
proto_enum_codec!(ExportDialect, export_dialect_serde, [
    ExportDialect::Unspecified => "EXPORT_DIALECT_UNSPECIFIED",
    ExportDialect::NativeJson => "EXPORT_DIALECT_NATIVE_JSON" | "native_json",
    ExportDialect::Ocsf19 => "EXPORT_DIALECT_OCSF_1_9" | "ocsf_1_9",
    ExportDialect::Otlp => "EXPORT_DIALECT_OTLP" | "otlp",
    ExportDialect::Syslog => "EXPORT_DIALECT_SYSLOG" | "syslog",
    ExportDialect::Hec => "EXPORT_DIALECT_HEC" | "hec",
    ExportDialect::Other => "EXPORT_DIALECT_OTHER" | "other",
]);
