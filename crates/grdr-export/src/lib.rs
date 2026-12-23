// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

pub mod codecs;
pub mod containers;
pub mod mapping;
pub mod ocsf;
mod ocsf_facts;
pub mod redaction;
pub mod replay;
mod scrub;
pub mod signatures;
pub mod sinks;
pub mod syslog;
pub mod webhook_sink;

#[cfg(test)]
mod export_tests;
#[cfg(test)]
mod kit_golden_tests;
#[cfg(test)]
mod ocsf_schema_check;
#[cfg(test)]
mod ocsf_tests;

use std::sync::Mutex;

use grdr_crypto::{SigningKeypair, sha256_hex, verify_bytes};
use grdr_egress::EgressError;
use grdr_model::DecisionReceipt;
use grdr_schema::mapping::MappingError;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub use codecs::{
    ElasticBulkItemError, OtlpPartialSuccessReport, StreamExportEnvelope, build_stream_envelope,
    encode_otlp_logs_protobuf, format_agent365_otlp_payload, format_chronicle_udm_batch,
    format_elastic_bulk_ndjson, format_otlp_logs_json, format_sentinel_logs_ingestion,
    format_splunk_hec_payload, parse_elastic_bulk_errors, parse_otlp_partial_success,
    validate_chronicle_url,
};
pub use containers::{
    SplunkAppPackage, compress_ndjson_zstd_frame, format_object_storage_key,
    format_security_lake_object_key, generate_splunk_cim_knowledge_objects,
    write_ocsf13_parquet_object,
};
pub use grdr_model::secret_markers;
pub use grdr_model::{SecretMarkerError, SecretMarkerPack, SecretSpans, default_secret_markers};
pub use grdr_schema::mapping::{
    MappingManifest, OcsfActivity, OcsfClass, OcsfRoute, OcsfTables, VerdictOutcome,
};
pub use mapping::{
    MappingSchemaRef, downconvert_ocsf19_to_13, embedded_mapping_manifests, find_mapping_manifest,
    map_receipt_with_manifest, native_manifest, ocsf_manifest,
};
pub use ocsf::{ExportPerson, ExportedAction, ExportedAudit, OcsfContext, OcsfSubject, map_ocsf};
pub use redaction::{
    BrandExportIdentity, RedactionPolicy, cedar_rule_max_chars, embedded_brand_identity,
    export_field_max_chars, metadata_redaction_placeholder, redact_untrusted_text,
    redact_untrusted_text_with, strip_control_and_bidi, strip_control_and_bidi_multiline,
};
pub use replay::{
    LakeReplayBatch, LakeReplayPlan, deliver_syslog_rfc5425, format_syslog_message,
    replay_lake_records,
};
pub use scrub::sanitize_native_record;
pub use signatures::{
    AwsSigV4Credentials, DEFAULT_WEBHOOK_TOLERANCE_SECS, StandardWebhookHeaders,
    WebhookSigningScheme, sign_aws_sigv4_put, sign_standard_webhook_ed25519,
    sign_standard_webhook_hmac, verify_standard_webhook_ed25519, verify_standard_webhook_hmac,
};
pub use sinks::{
    HttpExportConfig, OtlpWireFormat, deliver_agent365_otlp, deliver_chronicle_udm,
    deliver_elastic_bulk, deliver_http_post, deliver_otlp_http, deliver_s3_sigv4_put,
    deliver_splunk_hec, deliver_webhook_ed25519, deliver_webhook_hmac,
};
pub use syslog::{
    ParsedSyslogEvent, format_cef_line, format_leef_line, format_rfc5424_syslog,
    frame_rfc6587_octet, parse_cef_line, parse_leef_line,
};
pub use webhook_sink::LiveWebhookSink;

const EXPORT_DOMAIN: &str = "export_bundle";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExportError {
    #[error("GRDR-EXP-0001: failed serializing export record: {0}")]
    Serialization(String),
    #[error("GRDR-EXP-0002: failed signing export bundle: {0}")]
    SigningFailed(String),
    #[error("GRDR-EXP-0003: export bundle signature verification failed")]
    VerificationFailed,
    #[error("GRDR-EXP-0004: export sink unavailable: {0}")]
    SinkUnavailable(String),
    #[error("GRDR-EXP-0005: transient export transport failure: {0}")]
    Transient(String),
    #[error("GRDR-EXP-0006: secret marker list rejected: {0}")]
    SecretMarkers(String),
    #[error("GRDR-EXP-0007: export mapping rejected: {0}")]
    Mapping(String),
}

impl From<MappingError> for ExportError {
    fn from(err: MappingError) -> Self {
        Self::Mapping(err.to_string())
    }
}

impl From<SecretMarkerError> for ExportError {
    fn from(err: SecretMarkerError) -> Self {
        Self::SecretMarkers(err.0)
    }
}

impl From<EgressError> for ExportError {
    fn from(err: EgressError) -> Self {
        match err {
            EgressError::Transient(_) => Self::Transient(err.to_string()),
            EgressError::InvalidRequest(_) => Self::Serialization(err.to_string()),
            EgressError::Denied(_)
            | EgressError::ResponseRejected(_)
            | EgressError::Settings(_) => Self::SinkUnavailable(err.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Ocsf19Jsonl,
    AuditJsonl,
    CefSyslog,
    SplunkHec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportRecord {
    pub receipt_id: String,
    pub format: ExportFormat,
    pub line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedExportBundle {
    pub bundle_id: String,
    pub format: ExportFormat,
    pub record_count: usize,
    pub created_at: Timestamp,
    pub records_jsonl: String,
    pub payload_sha256: String,
    pub key_id: String,
    pub signature: String,
}

pub trait ExportSink {
    fn sink_name(&self) -> &'static str;
    fn emit_bundle(&mut self, bundle: &SignedExportBundle) -> Result<(), ExportError>;
}

#[derive(Debug, Default)]
pub struct MemoryExportSink {
    bundles: Mutex<Vec<SignedExportBundle>>,
}

impl MemoryExportSink {
    #[must_use]
    pub fn drain_bundles(&self) -> Vec<SignedExportBundle> {
        match self.bundles.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(_) => Vec::new(),
        }
    }
}

impl ExportSink for MemoryExportSink {
    fn sink_name(&self) -> &'static str {
        "memory-export-sink"
    }

    fn emit_bundle(&mut self, bundle: &SignedExportBundle) -> Result<(), ExportError> {
        let mut guard = self
            .bundles
            .lock()
            .map_err(|_| ExportError::SinkUnavailable("memory sink lock poisoned".into()))?;
        guard.push(bundle.clone());
        Ok(())
    }
}

/// Writes a decision on its own as an OCSF event, for the library formats that carry receipts
/// without their attempts.
pub fn receipt_to_ocsf19(
    receipt: &DecisionReceipt,
    policy: RedactionPolicy,
) -> Result<Value, ExportError> {
    let ctx = OcsfContext {
        brand: embedded_brand_identity(),
        product_version: env!("CARGO_PKG_VERSION"),
        redaction: policy,
    };
    map_ocsf(&OcsfSubject::Decision(receipt), &ctx)
}

pub fn format_receipt(
    receipt: &DecisionReceipt,
    format: ExportFormat,
    policy: RedactionPolicy,
) -> Result<String, ExportError> {
    let identity = embedded_brand_identity();
    match format {
        ExportFormat::Ocsf19Jsonl => {
            let val = receipt_to_ocsf19(receipt, policy)?;
            serde_json::to_string(&val).map_err(|e| ExportError::Serialization(e.to_string()))
        }
        ExportFormat::AuditJsonl => {
            let mut clean = receipt.clone();
            clean.target = redact_untrusted_text(&receipt.target, policy);
            clean.reason = redact_untrusted_text(&receipt.reason, policy);
            clean.next_step = redact_untrusted_text(&receipt.next_step, policy);
            serde_json::to_string(&clean).map_err(|e| ExportError::Serialization(e.to_string()))
        }
        ExportFormat::CefSyslog => Ok(format_cef_line(receipt, policy, identity)),
        ExportFormat::SplunkHec => {
            let ocsf = receipt_to_ocsf19(receipt, policy)?;
            let sourcetype = find_mapping_manifest("ocsf", Some("1.9"))
                .map(|m| m.default_sourcetype.as_str())
                .unwrap_or("guardrails:ocsf:1.9");
            let event = json!({
                "time": receipt.decided_at.as_second(),
                "source": format!("{}:adr", identity.namespace),
                "sourcetype": sourcetype,
                "event": ocsf,
            });
            serde_json::to_string(&event).map_err(|e| ExportError::Serialization(e.to_string()))
        }
    }
}

pub fn format_batch(
    receipts: &[DecisionReceipt],
    format: ExportFormat,
    policy: RedactionPolicy,
) -> Result<Vec<String>, ExportError> {
    let mut lines = Vec::with_capacity(receipts.len());
    for r in receipts {
        lines.push(format_receipt(r, format, policy)?);
    }
    Ok(lines)
}

pub fn sign_export_bundle(
    bundle_id: impl Into<String>,
    receipts: &[DecisionReceipt],
    format: ExportFormat,
    policy: RedactionPolicy,
    keypair: &SigningKeypair,
    created_at: Timestamp,
) -> Result<SignedExportBundle, ExportError> {
    let lines = format_batch(receipts, format, policy)?;
    let records_jsonl = lines.join("\n");
    let payload_sha256 = sha256_hex(records_jsonl.as_bytes());
    let signature = keypair.sign_bytes(EXPORT_DOMAIN, records_jsonl.as_bytes());

    Ok(SignedExportBundle {
        bundle_id: bundle_id.into(),
        format,
        record_count: receipts.len(),
        created_at,
        records_jsonl,
        payload_sha256,
        key_id: keypair.key_id().to_owned(),
        signature,
    })
}

pub fn verify_export_bundle(
    bundle: &SignedExportBundle,
    public_key_b64: &str,
) -> Result<(), ExportError> {
    let actual_hash = sha256_hex(bundle.records_jsonl.as_bytes());
    if actual_hash != bundle.payload_sha256 {
        return Err(ExportError::VerificationFailed);
    }
    verify_bytes(
        public_key_b64,
        EXPORT_DOMAIN,
        bundle.records_jsonl.as_bytes(),
        &bundle.signature,
    )
    .map_err(|_| ExportError::VerificationFailed)
}
