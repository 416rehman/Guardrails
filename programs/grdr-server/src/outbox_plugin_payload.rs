// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Host-side `capture_ceiling` clamping, cache-key digests, and canonical `ExportRecord`
//! construction for out-of-process gRPC plugin dispatches.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use grdr_crypto::sha256_hex;
use grdr_egress::EgressPolicy;
use grdr_export::codecs::StreamExportEnvelope;
use grdr_export::redaction::{
    RedactionPolicy, export_field_max_chars, redact_untrusted_text, strip_control_and_bidi,
};
use grdr_integrations::adapter::AdapterDeliveryItem;
use grdr_integrations::manifest::{CaptureCeiling, SecretRef};
use grdr_integrations::plugin_grpc::sanitize_plugin_text;
use grdr_proto::canonical::common_types::ProtoTimestamp;
use grdr_proto::canonical::governance::{
    decision::{DecisionRecord, Receipt},
    finding::{Finding, Incident},
};
use grdr_proto::canonical::telemetry::export::{ExportCursor, ExportRecord, export_record};
use grdr_proto::canonical::telemetry_action::Action;
use grdr_proto::common::ExportDialect;
use grdr_schema::limits::load_embedded_limits;
use grdr_schema::registry::REGISTERED_FIELDS;
use grdr_schema::{ContentKind, DataClass};
use jiff::Timestamp;
use serde_json::{Value, json};

use super::deliver::DispatchError;
use super::dispatch::{OutboxDestinationSpec, OutboxDispatchPayload};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FieldCeilingClass {
    Structural = 0,
    Derived = 1,
    Identifier = 2,
    Argument = 3,
    Body = 4,
}

static REGISTRY_FIELD_CLASSES: LazyLock<BTreeMap<&'static str, FieldCeilingClass>> =
    LazyLock::new(|| {
        let mut map: BTreeMap<&'static str, FieldCeilingClass> = BTreeMap::new();
        for spec in REGISTERED_FIELDS {
            let class = match (spec.data_class, spec.content_kind) {
                (DataClass::Content, Some(ContentKind::Argument)) => FieldCeilingClass::Argument,
                (DataClass::Content, Some(ContentKind::Body) | None) => FieldCeilingClass::Body,
                (DataClass::Identifier, _) => FieldCeilingClass::Identifier,
                (DataClass::Derived, _) => FieldCeilingClass::Derived,
                (DataClass::Structural, _) => FieldCeilingClass::Structural,
            };
            map.entry(spec.field)
                .and_modify(|existing| {
                    if class > *existing {
                        *existing = class;
                    }
                })
                .or_insert(class);
        }
        map
    });

pub(super) fn sanitize_error_text(raw: &str) -> String {
    let max_chars = load_embedded_limits()
        .map(|l| l.server.integrations.plugin_error_max_chars)
        .unwrap_or(256)
        .max(32);
    sanitize_plugin_text(raw, max_chars)
}

pub(super) fn build_host_cache_digest(
    dest: &OutboxDestinationSpec,
    secret_refs: &[&SecretRef],
    org_secrets: &BTreeMap<String, String>,
    egress: &EgressPolicy,
) -> String {
    let mut secret_parts = Vec::with_capacity(secret_refs.len());
    for sref in secret_refs {
        let val_hash = org_secrets
            .get(&sref.key)
            .map(|val| sha256_hex(val.as_bytes()));
        secret_parts.push(json!([sref.store, sref.key, val_hash]));
    }
    let ranges: Vec<String> = egress
        .allowed_internal_ranges()
        .iter()
        .map(ToString::to_string)
        .collect();
    let mut custom_ca_sha256s: Vec<String> =
        egress.custom_tls_roots_der().map(sha256_hex).collect();
    custom_ca_sha256s.sort();
    let payload = json!({
        "route": dest.route_fingerprint(),
        "secrets": secret_parts,
        "egress": {
            "hosts": egress.host_constraints(),
            "blocked": egress.host_constraints_blocked(),
            "ranges": ranges,
            "timeout_ms": egress.request_timeout().as_millis(),
            "smtp_timeout_ms": egress.smtp_timeout().as_millis(),
            "max_bytes": egress.max_response_bytes(),
            "custom_ca_sha256s": custom_ca_sha256s,
        }
    });
    sha256_hex(payload.to_string().as_bytes())
}

pub(super) fn build_delivery_items(
    dispatch: &OutboxDispatchPayload,
    dest: &OutboxDestinationSpec,
    now: Timestamp,
) -> Result<Vec<AdapterDeliveryItem>, DispatchError> {
    let ceiling = dest
        .sink_kind
        .settings
        .plugin
        .as_ref()
        .map_or(CaptureCeiling::Metadata, |p| p.capture_ceiling);
    let max_chars = export_field_max_chars();
    match dispatch {
        OutboxDispatchPayload::ExportEnvelopes { envelopes } => envelopes
            .iter()
            .map(|env| build_envelope_item(env, &dest.destination_id, ceiling, max_chars, now))
            .collect(),
        OutboxDispatchPayload::GrcEnvelope(env) => {
            let mut val = serde_json::to_value(env).map_err(DispatchError::from)?;
            if let Some(map) = val.as_object_mut() {
                let envelope_keys = ["dedup_key", "organization_id", "collected_at"];
                let keys: Vec<String> = map.keys().cloned().collect();
                for key in keys {
                    if envelope_keys.contains(&key.as_str()) {
                        if let Some(Value::String(text)) = map.get_mut(&key) {
                            *text = strip_control_and_bidi(text, max_chars);
                        }
                    } else if let Some(entry) = map.get_mut(&key) {
                        clamp_value_to_ceiling(entry, ceiling, max_chars);
                    }
                }
            }
            let bytes = serde_json::to_vec(&val).map_err(DispatchError::from)?;
            Ok(vec![AdapterDeliveryItem {
                dedup_key: env.dedup_key.clone(),
                stream: "grc".to_owned(),
                record_id: env.dedup_key.clone(),
                revision: 1,
                emitted_at: env.collected_at,
                payload_json: bytes,
                export_record: None,
            }])
        }
        _ => Err(DispatchError::Permanent(
            "unsupported outbox payload for grpc_plugin destination".to_owned(),
        )),
    }
}

fn build_envelope_item(
    env: &StreamExportEnvelope,
    dest_id: &str,
    ceiling: CaptureCeiling,
    max_chars: usize,
    now: Timestamp,
) -> Result<AdapterDeliveryItem, DispatchError> {
    let mut clamped_env = env.clone();
    clamp_value_to_ceiling(&mut clamped_env.record, ceiling, max_chars);
    let emitted_at = clamped_env.emitted_at.parse::<Timestamp>().unwrap_or(now);
    let export_record = Some(build_proto_export_record(
        &clamped_env,
        dest_id,
        ceiling,
        emitted_at,
    ));
    let bytes = serde_json::to_vec(&clamped_env).map_err(DispatchError::from)?;
    Ok(AdapterDeliveryItem {
        dedup_key: clamped_env.dedup_key,
        stream: clamped_env.stream,
        record_id: clamped_env.record_id,
        revision: clamped_env.revision,
        emitted_at,
        payload_json: bytes,
        export_record,
    })
}

fn build_proto_export_record(
    env: &StreamExportEnvelope,
    dest_id: &str,
    ceiling: CaptureCeiling,
    emitted_at: Timestamp,
) -> ExportRecord {
    let ts = ProtoTimestamp {
        seconds: emitted_at.as_second(),
        nanos: emitted_at.subsec_nanosecond(),
    };
    let dialect = match env.schema.dialect.as_str() {
        "ocsf" | "ocsf_1_9" => ExportDialect::Ocsf19 as i32,
        "native" | "native_json" | "grdr" => ExportDialect::NativeJson as i32,
        "otlp" => ExportDialect::Otlp as i32,
        "syslog" => ExportDialect::Syslog as i32,
        "hec" => ExportDialect::Hec as i32,
        _ => ExportDialect::Other as i32,
    };
    let dialect_other = if dialect == ExportDialect::Other as i32 {
        Some(env.schema.dialect.clone())
    } else {
        None
    };
    let item = parse_typed_export_item(&env.stream, &env.record);
    ExportRecord {
        export_id: env.dedup_key.clone(),
        cursor: Some(ExportCursor {
            destination_id: dest_id.to_owned(),
            stream_offset: format!("{}:{}", env.stream, env.record_id),
            revision: env.revision,
        }),
        dialect,
        dialect_other,
        emitted_at: Some(ts),
        capture_ceiling: ceiling.as_str().to_owned(),
        item,
    }
}

fn parse_typed_export_item(stream: &str, record: &Value) -> Option<export_record::Item> {
    match stream {
        "finding" => serde_json::from_value::<Finding>(record.clone())
            .ok()
            .map(export_record::Item::Finding),
        "incident" => serde_json::from_value::<Incident>(record.clone())
            .ok()
            .map(export_record::Item::Incident),
        "decision" => serde_json::from_value::<DecisionRecord>(record.clone())
            .ok()
            .map(Box::new)
            .map(export_record::Item::Decision),
        "receipt" => serde_json::from_value::<Receipt>(record.clone())
            .ok()
            .map(export_record::Item::Receipt),
        "action" | "events" => serde_json::from_value::<Action>(record.clone())
            .ok()
            .map(export_record::Item::Action),
        _ => None,
    }
}

/// Applies a strict structural allowlist derived from `grdr_schema::registry::REGISTERED_FIELDS`.
/// Unknown fields and disallowed classes are removed under `Metadata` and `RedactedArguments`.
fn clamp_value_to_ceiling(val: &mut Value, ceiling: CaptureCeiling, max_chars: usize) {
    match val {
        Value::Object(map) => {
            if ceiling == CaptureCeiling::Content {
                for entry in map.values_mut() {
                    clamp_value_to_ceiling(entry, ceiling, max_chars);
                }
                return;
            }
            let classes = &*REGISTRY_FIELD_CLASSES;
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                let class = classes.get(key.as_str()).copied();
                match (ceiling, class) {
                    (
                        CaptureCeiling::Metadata | CaptureCeiling::RedactedArguments,
                        Some(FieldCeilingClass::Structural | FieldCeilingClass::Derived),
                    ) => {
                        if let Some(entry) = map.get_mut(&key) {
                            clamp_value_to_ceiling(entry, ceiling, max_chars);
                        }
                    }
                    (CaptureCeiling::RedactedArguments, Some(FieldCeilingClass::Argument)) => {
                        if let Some(entry) = map.get_mut(&key) {
                            *entry = redact_entry(entry, RedactionPolicy::StrictP8);
                        }
                    }
                    _ => {
                        map.remove(&key);
                    }
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                clamp_value_to_ceiling(item, ceiling, max_chars);
            }
        }
        Value::String(text) => {
            *text = strip_control_and_bidi(text, max_chars);
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn redact_entry(entry: &Value, policy: RedactionPolicy) -> Value {
    let raw = match entry {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    Value::String(redact_untrusted_text(&raw, policy))
}
