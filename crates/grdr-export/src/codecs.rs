// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{DecisionReceipt, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ExportError;
use crate::mapping::{MappingSchemaRef, find_mapping_manifest, map_receipt_with_manifest};
use crate::redaction::{RedactionPolicy, embedded_brand_identity};

const AGENT365_MAX_BODY_BYTES: usize = 1_048_576;
const LEGACY_CHRONICLE_HOST_FRAGMENT: &str = "malachiteingestion";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamExportEnvelope {
    pub grdr_export: String,
    pub stream: String,
    pub record_id: String,
    pub revision: u64,
    pub dedup_key: String,
    pub emitted_at: String,
    pub organisation: String,
    pub replay: bool,
    pub schema: MappingSchemaRef,
    pub record: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpPartialSuccessReport {
    pub rejected_log_records: u64,
    pub error_message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElasticBulkItemError {
    pub item_id: String,
    pub http_status: u16,
    pub reason: String,
}

#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_stream_envelope(
    stream: &str,
    record_id: &str,
    revision: u64,
    organisation: &str,
    replay: bool,
    schema: MappingSchemaRef,
    record: Value,
    emitted_at: &str,
) -> StreamExportEnvelope {
    StreamExportEnvelope {
        grdr_export: "1".to_owned(),
        stream: stream.to_owned(),
        record_id: record_id.to_owned(),
        revision,
        dedup_key: format!("{stream}:{record_id}:{revision}"),
        emitted_at: emitted_at.to_owned(),
        organisation: organisation.to_owned(),
        replay,
        schema,
        record,
    }
}

pub fn format_splunk_hec_payload(
    envelopes: &[StreamExportEnvelope],
    index: &str,
) -> Result<String, ExportError> {
    let sourcetype = find_mapping_manifest("ocsf", Some("1.9"))
        .map(|m| m.default_sourcetype.as_str())
        .unwrap_or("guardrails:ocsf:1.9");
    let ns = &embedded_brand_identity().namespace;
    let mut lines = Vec::with_capacity(envelopes.len());
    for env in envelopes {
        let sec = env
            .record
            .get("time")
            .and_then(Value::as_i64)
            .map(|ms| ms / 1000)
            .unwrap_or(0);
        let obj = json!({
            "time": sec,
            "source": format!("{ns}:adr"),
            "sourcetype": sourcetype,
            "index": index,
            "fields": {
                "grdr_dedup_key": env.dedup_key,
                "grdr_stream": env.stream,
                "grdr_revision": env.revision,
                "grdr_organisation": env.organisation,
            },
            "event": env.record,
        });
        lines.push(
            serde_json::to_string(&obj).map_err(|e| ExportError::Serialization(e.to_string()))?,
        );
    }
    Ok(lines.join("\n"))
}

pub fn format_elastic_bulk_ndjson(
    index_name: &str,
    receipts: &[DecisionReceipt],
    policy: RedactionPolicy,
) -> Result<String, ExportError> {
    let manifest = find_mapping_manifest("ecs", None).ok_or_else(|| {
        ExportError::Serialization("missing declarative ECS mapping manifest".to_owned())
    })?;
    let mut out = String::new();
    for receipt in receipts {
        let doc = map_receipt_with_manifest(receipt, manifest, policy);
        let action = json!({
            "index": {
                "_index": index_name,
                "_id": receipt.receipt_id,
            }
        });
        let action_line = serde_json::to_string(&action)
            .map_err(|e| ExportError::Serialization(e.to_string()))?;
        let doc_line =
            serde_json::to_string(&doc).map_err(|e| ExportError::Serialization(e.to_string()))?;
        out.push_str(&action_line);
        out.push('\n');
        out.push_str(&doc_line);
        out.push('\n');
    }
    Ok(out)
}

pub fn parse_elastic_bulk_errors(body: &str) -> Result<Vec<ElasticBulkItemError>, ExportError> {
    let val: Value =
        serde_json::from_str(body).map_err(|e| ExportError::Serialization(e.to_string()))?;
    let mut dead_letters = Vec::new();
    if let Some(items) = val.get("items").and_then(Value::as_array) {
        for item in items {
            if let Some(idx_obj) = item.get("index").and_then(Value::as_object) {
                let http_status =
                    u16::try_from(idx_obj.get("status").and_then(Value::as_u64).unwrap_or(200))
                        .unwrap_or(500);
                if http_status >= 400 {
                    let item_id = idx_obj
                        .get("_id")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    let reason = idx_obj
                        .get("error")
                        .and_then(|e| e.get("reason"))
                        .and_then(Value::as_str)
                        .unwrap_or("elastic bulk item rejected")
                        .to_owned();
                    dead_letters.push(ElasticBulkItemError {
                        item_id,
                        http_status,
                        reason,
                    });
                }
            }
        }
    }
    Ok(dead_letters)
}

pub fn validate_chronicle_url(raw_url: &str) -> Result<(), ExportError> {
    let parsed = url::Url::parse(raw_url)
        .map_err(|e| ExportError::SinkUnavailable(format!("invalid Chronicle URL: {e}")))?;
    let host = parsed
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default();
    if host.is_empty() {
        return Err(ExportError::SinkUnavailable(
            "Chronicle URL missing host".to_owned(),
        ));
    }
    if host == "malachiteingestion-pa.googleapis.com"
        || host.ends_with(".malachiteingestion-pa.googleapis.com")
        || host
            .split('.')
            .any(|label| label == LEGACY_CHRONICLE_HOST_FRAGMENT)
    {
        return Err(ExportError::SinkUnavailable(
            "legacy Chronicle malachiteingestion endpoint is deprecated; use Chronicle API"
                .to_owned(),
        ));
    }
    Ok(())
}

pub fn format_chronicle_udm_batch(
    receipts: &[DecisionReceipt],
    policy: RedactionPolicy,
) -> Result<Value, ExportError> {
    let manifest = find_mapping_manifest("udm", None).ok_or_else(|| {
        ExportError::Serialization("missing declarative UDM mapping manifest".to_owned())
    })?;
    let mut entries = Vec::with_capacity(receipts.len());
    for r in receipts {
        entries.push(map_receipt_with_manifest(r, manifest, policy));
    }
    Ok(json!({ "entries": entries }))
}

pub fn format_sentinel_logs_ingestion(
    receipts: &[DecisionReceipt],
    policy: RedactionPolicy,
) -> Result<Value, ExportError> {
    let manifest = find_mapping_manifest("asim", None).ok_or_else(|| {
        ExportError::Serialization("missing declarative ASIM mapping manifest".to_owned())
    })?;
    let mut rows = Vec::with_capacity(receipts.len());
    for r in receipts {
        rows.push(map_receipt_with_manifest(r, manifest, policy));
    }
    Ok(Value::Array(rows))
}

#[must_use]
pub fn format_otlp_logs_json(
    envelopes: &[StreamExportEnvelope],
    agent365_app_id: Option<&str>,
) -> Value {
    let ident = embedded_brand_identity();
    let log_records: Vec<Value> = envelopes
        .iter()
        .map(|env| otlp_log_record_json(env, agent365_app_id))
        .collect();

    json!({
        "resourceLogs": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": ident.product_uid } },
                    { "key": "service.namespace", "value": { "stringValue": ident.namespace } },
                ]
            },
            "scopeLogs": [{
                "scope": { "name": "grdr.export", "version": "1.11.1" },
                "logRecords": log_records
            }]
        }]
    })
}

pub fn format_agent365_otlp_payload(
    envelopes: &[StreamExportEnvelope],
    app_id: &str,
) -> Result<String, ExportError> {
    if app_id.trim().is_empty() {
        return Err(ExportError::Serialization(
            "Agent 365 requires non-empty Entra app_id for gen_ai.agent.id".to_owned(),
        ));
    }
    let val = format_otlp_logs_json(envelopes, Some(app_id));
    let encoded =
        serde_json::to_string(&val).map_err(|e| ExportError::Serialization(e.to_string()))?;
    if encoded.len() > AGENT365_MAX_BODY_BYTES {
        return Err(ExportError::Serialization(format!(
            "Agent 365 payload {} bytes exceeds 1 MiB body cap",
            encoded.len()
        )));
    }
    Ok(encoded)
}

#[must_use]
pub fn encode_otlp_logs_protobuf(envelopes: &[StreamExportEnvelope]) -> Vec<u8> {
    let mut scope_logs = Vec::new();
    let mut scope_bytes = Vec::new();
    encode_pb_bytes(1, b"grdr.export", &mut scope_bytes);
    encode_pb_bytes(1, &scope_bytes, &mut scope_logs);

    for env in envelopes {
        let mut record_pb = Vec::new();
        let nanos = env
            .record
            .get("time")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .saturating_mul(1_000_000);
        encode_pb_fixed64(1, u64::try_from(nanos.max(0)).unwrap_or(0), &mut record_pb);
        let mut any_str = Vec::new();
        let body_json = serde_json::to_string(&env.record).unwrap_or_default();
        encode_pb_bytes(1, body_json.as_bytes(), &mut any_str);
        encode_pb_bytes(5, &any_str, &mut record_pb);
        encode_pb_attribute(6, "grdr.dedup_key", &env.dedup_key, &mut record_pb);
        encode_pb_attribute(6, "grdr.stream", &env.stream, &mut record_pb);
        encode_pb_bytes(2, &record_pb, &mut scope_logs);
    }

    let mut resource_logs = Vec::new();
    let mut res_bytes = Vec::new();
    encode_pb_attribute(
        1,
        "service.name",
        &embedded_brand_identity().product_uid,
        &mut res_bytes,
    );
    encode_pb_bytes(1, &res_bytes, &mut resource_logs);
    encode_pb_bytes(2, &scope_logs, &mut resource_logs);

    let mut request = Vec::new();
    encode_pb_bytes(1, &resource_logs, &mut request);
    request
}

pub fn parse_otlp_partial_success(
    body: &str,
) -> Result<Option<OtlpPartialSuccessReport>, ExportError> {
    if body.trim().is_empty() {
        return Ok(None);
    }
    let val: Value =
        serde_json::from_str(body).map_err(|e| ExportError::Serialization(e.to_string()))?;
    let Some(ps) = val.get("partialSuccess") else {
        return Ok(None);
    };
    let rejected = ps
        .get("rejectedLogRecords")
        .or_else(|| ps.get("rejectedSpans"))
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
        .unwrap_or(0);
    let error_message = ps
        .get("errorMessage")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if rejected == 0 && error_message.is_empty() {
        return Ok(None);
    }
    Ok(Some(OtlpPartialSuccessReport {
        rejected_log_records: rejected,
        error_message,
    }))
}

#[must_use]
pub fn verdict_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Allow => "allow",
        Verdict::Modify => "modify",
        Verdict::StepUp => "step_up",
        Verdict::Defer => "defer",
        Verdict::Deny => "deny",
    }
}

fn otlp_log_record_json(env: &StreamExportEnvelope, agent365_app_id: Option<&str>) -> Value {
    let mut attrs = vec![
        json!({ "key": "grdr.dedup_key", "value": { "stringValue": env.dedup_key } }),
        json!({ "key": "grdr.stream", "value": { "stringValue": env.stream } }),
        json!({ "key": "grdr.record_id", "value": { "stringValue": env.record_id } }),
        json!({ "key": "grdr.revision", "value": { "intValue": env.revision.to_string() } }),
    ];
    if let Some(app_id) = agent365_app_id {
        attrs.push(json!({
            "key": "gen_ai.operation.name",
            "value": { "stringValue": agent365_op_name(&env.record) }
        }));
        attrs.push(json!({
            "key": "gen_ai.agent.id",
            "value": { "stringValue": app_id }
        }));
    }
    let nanos = env
        .record
        .get("time")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .saturating_mul(1_000_000)
        .to_string();
    let sev = if matches!(
        env.record.get("severity_id").and_then(Value::as_i64),
        Some(4)
    ) {
        "ERROR"
    } else {
        "INFO"
    };
    json!({
        "timeUnixNano": nanos,
        "severityText": sev,
        "body": { "stringValue": serde_json::to_string(&env.record).unwrap_or_default() },
        "attributes": attrs,
    })
}

fn agent365_op_name(record: &Value) -> &'static str {
    let raw = record
        .get("resources")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|r| r.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match raw {
        "NetRequest" | "Inference" => "chat",
        "ToolCall" | "McpTool" => "execute_tool",
        "Embeddings" => "embeddings",
        _ => "invoke_agent",
    }
}

fn encode_pb_varint(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let byte = u8::try_from(val & 0x7F).unwrap_or(0);
        val >>= 7;
        if val == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn encode_pb_bytes(field_num: u64, data: &[u8], out: &mut Vec<u8>) {
    encode_pb_varint((field_num << 3) | 2, out);
    encode_pb_varint(u64::try_from(data.len()).unwrap_or(0), out);
    out.extend_from_slice(data);
}

fn encode_pb_fixed64(field_num: u64, val: u64, out: &mut Vec<u8>) {
    encode_pb_varint((field_num << 3) | 1, out);
    out.extend_from_slice(&val.to_le_bytes());
}

fn encode_pb_attribute(field_num: u64, key: &str, val: &str, out: &mut Vec<u8>) {
    let mut any_val = Vec::new();
    encode_pb_bytes(1, val.as_bytes(), &mut any_val);
    let mut kv = Vec::new();
    encode_pb_bytes(1, key.as_bytes(), &mut kv);
    encode_pb_bytes(2, &any_val, &mut kv);
    encode_pb_bytes(field_num, &kv, out);
}
