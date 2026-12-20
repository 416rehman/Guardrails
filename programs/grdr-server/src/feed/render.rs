// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::sha256_hex;
use grdr_export::codecs::format_sentinel_logs_ingestion;
use grdr_export::codecs::{StreamExportEnvelope, build_stream_envelope};
use grdr_export::mapping::{
    MappingSchemaRef, find_mapping_manifest, receipt_to_ocsf19_with_identity,
};
use grdr_export::redaction::{
    RedactionPolicy, embedded_brand_identity, export_field_max_chars, redact_untrusted_text,
    strip_control_and_bidi,
};
use grdr_export::{
    format_cef_line, format_chronicle_udm_batch, format_elastic_bulk_ndjson, format_leef_line,
    format_object_storage_key, format_syslog_message,
};
use grdr_integrations::outbox::ExportStream;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{CodedError, DecisionReceipt, FindingSeverity};
use serde_json::Value;
use std::collections::BTreeMap;

use super::alert::notification_for;
use super::email::mail_for;
use super::record::{FeedEvent, FeedRecord};
use crate::store::outbox::dispatch::{OutboxDestinationSpec, OutboxDispatchPayload};
use crate::store::outbox::sink_manifest::{Batching, Codec, FeedPreferences, SinkManifest};
use crate::store::outbox::sink_spec::SinkSettings;

const POLICY: RedactionPolicy = RedactionPolicy::StrictP8;
const TARGET_FIELD: &str = "target";
const OBJECT_HOUR_FORMAT: &str = "%Y%m%d%H";
const OBJECT_EXTENSION: &str = "ndjson.zst";
const OBJECT_RANGE_HEX_CHARS: usize = 16;
const NATIVE_DIALECT: &str = "native";
const NATIVE_VERSION: &str = "1";
const NATIVE_MAPPING_REV: &str = "native@r1";
const SYSLOG_LOCAL0_FACILITY: u8 = 16;
const SYSLOG_NOTICE: u8 = 5;
const SYSLOG_ERROR: u8 = 3;
const SYSLOG_CRITICAL: u8 = 2;
const SYSLOG_WARNING: u8 = 4;
const SYSLOG_FACILITY_STRIDE: u8 = 8;

/// One job for the outbox: what to send and the key that makes re-queuing it harmless.
pub(crate) struct Rendered {
    pub(crate) dedup_key: String,
    pub(crate) payload: OutboxDispatchPayload,
}

/// Turns the records a destination subscribed to into outbox jobs in the shape its sink takes.
pub(crate) fn render_for_destination(
    dest: &OutboxDestinationSpec,
    organisation: &str,
    events: &[&FeedEvent],
    console_base_url: Option<&str>,
    batch_max: usize,
) -> Result<Vec<Rendered>, CodedError> {
    let wanted: Vec<&FeedEvent> = events
        .iter()
        .copied()
        .filter(|e| dest.feed.wants(e.stream, e.severity()))
        .collect();
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let manifest = dest.sink_kind.manifest()?;
    match (
        manifest.feed_preferences,
        &dest.feed.notify,
        &dest.feed.email,
    ) {
        (FeedPreferences::Notify, Some(notify), _) => {
            return Ok(wanted
                .iter()
                .filter_map(|event| {
                    notification_for(event, notify, console_base_url).map(|payload| Rendered {
                        dedup_key: format!("notify:{}", event.dedup_key()),
                        payload,
                    })
                })
                .collect());
        }
        (FeedPreferences::Email, _, Some(prefs)) => {
            return wanted
                .iter()
                .filter_map(|event| {
                    mail_for(event, prefs, console_base_url)
                        .transpose()
                        .map(|mail| {
                            mail.map(|payload| Rendered {
                                dedup_key: format!("mail:{}", event.dedup_key()),
                                payload,
                            })
                        })
                })
                .collect();
        }
        _ => {}
    }
    let mut groups: Vec<Vec<&FeedEvent>> = Vec::new();
    if manifest.batching == Batching::PerStream {
        let mut by_stream: BTreeMap<ExportStream, Vec<&FeedEvent>> = BTreeMap::new();
        for event in wanted {
            by_stream.entry(event.stream).or_default().push(event);
        }
        groups.extend(by_stream.into_values());
    } else {
        groups.push(wanted);
    }
    groups
        .iter()
        .flat_map(|group| group.chunks(batch_max.max(1)))
        .map(|chunk| render_batch(&manifest, &dest.sink_kind.settings, organisation, chunk))
        .collect()
}

fn render_batch(
    manifest: &SinkManifest,
    settings: &SinkSettings,
    organisation: &str,
    batch: &[&FeedEvent],
) -> Result<Rendered, CodedError> {
    let dedup_key = batch_dedup_key(batch);
    let codec = manifest.codec.ok_or_else(|| {
        invalid(format!(
            "A `{}` destination has no batch rendering.",
            manifest.kind
        ))
    })?;
    let payload = match codec {
        Codec::StandardWebhook | Codec::SplunkHec | Codec::OtlpJson | Codec::OtlpProtobuf => {
            OutboxDispatchPayload::ExportEnvelopes {
                envelopes: envelopes(organisation, batch)?,
            }
        }
        Codec::ElasticBulk => {
            let index = settings.index.as_deref().ok_or_else(|| {
                invalid(format!(
                    "A `{}` destination needs the `index` setting.",
                    manifest.kind
                ))
            })?;
            OutboxDispatchPayload::ElasticBulk {
                ndjson_body: format_elastic_bulk_ndjson(index, &receipts(batch), POLICY)
                    .map_err(export_failure)?,
            }
        }
        Codec::ChronicleUdm => OutboxDispatchPayload::JsonBatch {
            body_json: format_chronicle_udm_batch(&receipts(batch), POLICY)
                .map_err(export_failure)?
                .to_string(),
        },
        Codec::SentinelLogs => OutboxDispatchPayload::JsonBatch {
            body_json: format_sentinel_logs_ingestion(&receipts(batch), POLICY)
                .map_err(export_failure)?
                .to_string(),
        },
        Codec::SyslogCef | Codec::SyslogLeef => OutboxDispatchPayload::SyslogLines {
            rfc5424_lines: syslog_lines(codec, organisation, batch)?,
        },
        Codec::ObjectNdjsonZstd => object_batch(organisation, batch, &dedup_key)?,
        Codec::OtlpRelay => {
            return Err(invalid(format!(
                "A `{}` destination has no batch rendering.",
                manifest.kind
            )));
        }
    };
    Ok(Rendered { dedup_key, payload })
}

/// One object per batch. The key is built from the batch's own identity, so a retry writes the
/// same object again instead of a second one.
fn object_batch(
    organisation: &str,
    batch: &[&FeedEvent],
    dedup_key: &str,
) -> Result<OutboxDispatchPayload, CodedError> {
    let first = batch
        .first()
        .ok_or_else(|| invalid("An object batch cannot be empty.".to_owned()))?;
    let mut ndjson = String::new();
    for event in batch {
        let line = serde_json::to_string(&envelope(organisation, event)?)
            .map_err(|e| invalid(format!("A record could not be encoded: {e}")))?;
        ndjson.push_str(&line);
        ndjson.push('\n');
    }
    let digest = sha256_hex(dedup_key.as_bytes());
    let range = format!(
        "{}-{}",
        digest.get(..OBJECT_RANGE_HEX_CHARS).unwrap_or(&digest),
        batch.len()
    );
    let object_key = format_object_storage_key(
        organisation,
        first.stream.as_str(),
        &first.occurred_at.strftime(OBJECT_HOUR_FORMAT).to_string(),
        None,
        &range,
        OBJECT_EXTENSION,
    )
    .map_err(export_failure)?;
    Ok(OutboxDispatchPayload::ObjectBatch { object_key, ndjson })
}

fn batch_dedup_key(batch: &[&FeedEvent]) -> String {
    let first = batch.first().map(|e| e.dedup_key()).unwrap_or_default();
    format!("feed:{first}+{}", batch.len())
}

fn receipts(batch: &[&FeedEvent]) -> Vec<DecisionReceipt> {
    batch
        .iter()
        .filter_map(|event| match &event.record {
            FeedRecord::Decision(receipt) => Some(receipt.clone()),
            _ => None,
        })
        .collect()
}

fn envelopes(
    organisation: &str,
    batch: &[&FeedEvent],
) -> Result<Vec<StreamExportEnvelope>, CodedError> {
    batch
        .iter()
        .map(|event| envelope(organisation, event))
        .collect()
}

pub(crate) fn envelope(
    organisation: &str,
    event: &FeedEvent,
) -> Result<StreamExportEnvelope, CodedError> {
    let (schema, record) = record_json(&event.record)?;
    Ok(build_stream_envelope(
        event.stream.as_str(),
        &event.record_id,
        event.revision,
        organisation,
        false,
        schema,
        record,
        &event.occurred_at.to_string(),
    ))
}

fn record_json(record: &FeedRecord) -> Result<(MappingSchemaRef, Value), CodedError> {
    match record {
        FeedRecord::Decision(receipt) => {
            let schema = find_mapping_manifest("ocsf", Some("1.9"))
                .map(|m| m.schema_ref())
                .ok_or_else(|| invalid("The OCSF 1.9 mapping manifest is missing.".to_owned()))?;
            Ok((
                schema,
                receipt_to_ocsf19_with_identity(receipt, POLICY, embedded_brand_identity()),
            ))
        }
        FeedRecord::Finding(finding) => native(finding),
        FeedRecord::Approval { request, .. } => native(request),
        FeedRecord::Audit(entry) => native(entry),
    }
}

fn native<T: serde::Serialize>(record: &T) -> Result<(MappingSchemaRef, Value), CodedError> {
    let mut value = serde_json::to_value(record)
        .map_err(|e| invalid(format!("A record could not be encoded for export: {e}")))?;
    sanitize_strings(&mut value, export_field_max_chars());
    Ok((
        MappingSchemaRef {
            dialect: NATIVE_DIALECT.to_owned(),
            version: NATIVE_VERSION.to_owned(),
            mapping_rev: NATIVE_MAPPING_REV.to_owned(),
        },
        value,
    ))
}

/// Text in a record may come from an agent. Control and bidirectional characters never leave,
/// and the action target, which is what the agent touched, leaves only as a digest (P8).
fn sanitize_strings(value: &mut Value, max_chars: usize) {
    match value {
        Value::String(text) => *text = strip_control_and_bidi(text, max_chars),
        Value::Array(items) => items
            .iter_mut()
            .for_each(|v| sanitize_strings(v, max_chars)),
        Value::Object(fields) => {
            for (name, field) in fields.iter_mut() {
                match field {
                    Value::String(text) if name == TARGET_FIELD => {
                        *text = redact_untrusted_text(text, POLICY);
                    }
                    other => sanitize_strings(other, max_chars),
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn syslog_lines(
    codec: Codec,
    organisation: &str,
    batch: &[&FeedEvent],
) -> Result<Vec<String>, CodedError> {
    batch
        .iter()
        .map(|event| {
            let body = match &event.record {
                FeedRecord::Decision(receipt) if codec == Codec::SyslogLeef => {
                    format_leef_line(receipt, POLICY, embedded_brand_identity())
                }
                FeedRecord::Decision(receipt) => {
                    format_cef_line(receipt, POLICY, embedded_brand_identity())
                }
                _ => serde_json::to_string(&envelope(organisation, event)?)
                    .map_err(|e| invalid(format!("A record could not be encoded: {e}")))?,
            };
            Ok(format_syslog_message(
                &body,
                syslog_priority(event.severity()),
                "",
                &event.occurred_at.to_string(),
                &event.dedup_key(),
            ))
        })
        .collect()
}

fn syslog_priority(severity: Option<FindingSeverity>) -> u8 {
    let level = match severity {
        Some(FindingSeverity::Critical) => SYSLOG_CRITICAL,
        Some(FindingSeverity::High) => SYSLOG_ERROR,
        Some(FindingSeverity::Medium) => SYSLOG_WARNING,
        Some(FindingSeverity::Low) | None => SYSLOG_NOTICE,
    };
    SYSLOG_LOCAL0_FACILITY
        .saturating_mul(SYSLOG_FACILITY_STRIDE)
        .saturating_add(level)
}

fn export_failure(err: grdr_export::ExportError) -> CodedError {
    invalid(err.to_string())
}

fn invalid(message: String) -> CodedError {
    CodedError::new(
        CODE_INVALID_INPUT,
        message,
        "Check the destination's sink kind and the mapping manifests.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syslog_priority_combines_facility_and_severity() {
        assert_eq!(syslog_priority(Some(FindingSeverity::Critical)), 130);
        assert_eq!(syslog_priority(None), 133);
    }
}
