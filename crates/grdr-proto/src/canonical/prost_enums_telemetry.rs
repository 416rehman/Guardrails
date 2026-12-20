// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Temporary prost enum codecs for telemetry and identity types until #938.

use crate::proto_enum_codec;
use crate::proto_enum_codec_from_table;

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
