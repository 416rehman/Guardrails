// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! OpenTelemetry OTLP v1.11.1 protobuf decoder and recursive sanitizer (`P14`, `R-68`).

use grdr_crypto::encode_lower_hex;
use prost::Message;
use serde_json::{Map, Value, json};

use crate::ProxyError;
use crate::otlp::{OtlpSignalKind, OtlpWireFormat};
use crate::otlp_json::decode_otlp_json;
pub use crate::otlp_redact::{
    DecodedOtlpSignal, OtlpSecretPatternsManifest, otlp_secret_patterns, redact_otlp_text,
};
use crate::otlp_redact::{
    OtlpExtractAcc, check_otlp_depth, finalize_decoded, matches_any_ci, push_summary,
    record_attr_for_acc, redact_otlp_attr_key, scrub_wire_bytes_value, try_otlp_secret_patterns,
};
use crate::otlp_wire::{
    AnyValue, Exemplar, ExportLogsServiceRequest, ExportMetricsServiceRequest,
    ExportTraceServiceRequest, InstrumentationScope, KeyValue, Metric, Resource, any_value,
    flatten_wire_any_value,
};

pub fn parse_otlp_payload(
    signal: OtlpSignalKind,
    format: OtlpWireFormat,
    body: &[u8],
) -> Result<DecodedOtlpSignal, ProxyError> {
    let cfg = try_otlp_secret_patterns()?;
    match format {
        OtlpWireFormat::Json => decode_otlp_json(signal, body, cfg),
        OtlpWireFormat::Protobuf => decode_otlp_protobuf(signal, body, cfg),
    }
}

fn decode_otlp_protobuf(
    signal: OtlpSignalKind,
    body: &[u8],
    cfg: &OtlpSecretPatternsManifest,
) -> Result<DecodedOtlpSignal, ProxyError> {
    let mut acc = OtlpExtractAcc::new(cfg);
    let sanitized_json = match signal {
        OtlpSignalKind::Traces => decode_wire_traces(body, cfg, &mut acc)?,
        OtlpSignalKind::Logs => decode_wire_logs(body, cfg, &mut acc)?,
        OtlpSignalKind::Metrics => decode_wire_metrics(body, cfg, &mut acc)?,
    };
    if acc.summary_parts.is_empty() {
        acc.summary_parts
            .push(format!("protobuf-signal bytes={}", body.len()));
    }
    Ok(finalize_decoded(
        OtlpWireFormat::Protobuf,
        signal,
        sanitized_json,
        acc,
    ))
}

fn decode_wire_traces(
    body: &[u8],
    cfg: &OtlpSecretPatternsManifest,
    acc: &mut OtlpExtractAcc<'_>,
) -> Result<Value, ProxyError> {
    let msg = ExportTraceServiceRequest::decode(body)
        .map_err(|e| ProxyError::Sr39Rejected(format!("invalid OTLP trace protobuf: {e}")))?;
    let mut rs_json = Vec::with_capacity(msg.resource_spans.len());
    for rs in &msg.resource_spans {
        let r_attrs = collect_wire_resource(rs.resource.as_ref(), acc)?;
        let mut ss_json = Vec::with_capacity(rs.scope_spans.len());
        for ss in &rs.scope_spans {
            let scope_val = collect_wire_scope(ss.scope.as_ref(), acc)?;
            let mut spans_json = Vec::with_capacity(ss.spans.len());
            for sp in &ss.spans {
                acc.bump_record_count()?;
                let clean_name = redact_otlp_text(&sp.name, cfg);
                push_summary(acc, &clean_name);
                let s_attrs = collect_wire_attrs(&sp.attributes, acc)?;
                let mut events_json = Vec::with_capacity(sp.events.len());
                for ev in &sp.events {
                    let ev_name = redact_otlp_text(&ev.name, cfg);
                    push_summary(acc, &ev_name);
                    let ev_attrs = collect_wire_attrs(&ev.attributes, acc)?;
                    events_json.push(json!({
                        "name": ev_name,
                        "attributes": ev_attrs,
                    }));
                }
                let mut links_json = Vec::with_capacity(sp.links.len());
                for link in &sp.links {
                    let link_attrs = collect_wire_attrs(&link.attributes, acc)?;
                    links_json.push(json!({
                        "traceId": encode_lower_hex(&link.trace_id),
                        "spanId": encode_lower_hex(&link.span_id),
                        "attributes": link_attrs,
                    }));
                }
                let mut span_obj = Map::new();
                if !sp.trace_id.is_empty() {
                    span_obj.insert(
                        "traceId".into(),
                        Value::String(encode_lower_hex(&sp.trace_id)),
                    );
                }
                if !sp.span_id.is_empty() {
                    span_obj.insert(
                        "spanId".into(),
                        Value::String(encode_lower_hex(&sp.span_id)),
                    );
                }
                span_obj.insert("name".into(), Value::String(clean_name));
                span_obj.insert("attributes".into(), Value::Array(s_attrs));
                if !events_json.is_empty() {
                    span_obj.insert("events".into(), Value::Array(events_json));
                }
                if !links_json.is_empty() {
                    span_obj.insert("links".into(), Value::Array(links_json));
                }
                spans_json.push(Value::Object(span_obj));
            }
            let mut ss_obj = Map::new();
            if let Some(sc) = scope_val {
                ss_obj.insert("scope".into(), sc);
            }
            ss_obj.insert("spans".into(), Value::Array(spans_json));
            ss_json.push(Value::Object(ss_obj));
        }
        let mut rs_obj = Map::new();
        rs_obj.insert("resource".into(), json!({ "attributes": r_attrs }));
        rs_obj.insert("scopeSpans".into(), Value::Array(ss_json));
        if !rs.schema_url.is_empty() {
            rs_obj.insert(
                "schemaUrl".into(),
                Value::String(redact_otlp_text(&rs.schema_url, cfg)),
            );
        }
        rs_json.push(Value::Object(rs_obj));
    }
    Ok(json!({ "resourceSpans": rs_json }))
}

fn decode_wire_logs(
    body: &[u8],
    cfg: &OtlpSecretPatternsManifest,
    acc: &mut OtlpExtractAcc<'_>,
) -> Result<Value, ProxyError> {
    let msg = ExportLogsServiceRequest::decode(body)
        .map_err(|e| ProxyError::Sr39Rejected(format!("invalid OTLP logs protobuf: {e}")))?;
    let mut rl_json = Vec::with_capacity(msg.resource_logs.len());
    for rl in &msg.resource_logs {
        let r_attrs = collect_wire_resource(rl.resource.as_ref(), acc)?;
        let mut sl_json = Vec::with_capacity(rl.scope_logs.len());
        for sl in &rl.scope_logs {
            let scope_val = collect_wire_scope(sl.scope.as_ref(), acc)?;
            let mut recs_json = Vec::with_capacity(sl.log_records.len());
            for rec in &sl.log_records {
                acc.bump_record_count()?;
                let clean_severity = redact_otlp_text(&rec.severity_text, cfg);
                let body_val = match rec.body.as_ref() {
                    Some(b) => {
                        let raw_flat = flatten_wire_any_value(b, 0)?;
                        let clean_flat = redact_otlp_text(&raw_flat, cfg);
                        push_summary(acc, &clean_flat);
                        sanitize_wire_any_value(b, None, acc, 0)?
                    }
                    None => json!({ "stringValue": "" }),
                };
                let l_attrs = collect_wire_attrs(&rec.attributes, acc)?;
                let mut rec_obj = Map::new();
                if !clean_severity.is_empty() {
                    rec_obj.insert("severityText".into(), Value::String(clean_severity));
                }
                rec_obj.insert("body".into(), body_val);
                rec_obj.insert("attributes".into(), Value::Array(l_attrs));
                recs_json.push(Value::Object(rec_obj));
            }
            let mut sl_obj = Map::new();
            if let Some(sc) = scope_val {
                sl_obj.insert("scope".into(), sc);
            }
            sl_obj.insert("logRecords".into(), Value::Array(recs_json));
            sl_json.push(Value::Object(sl_obj));
        }
        let mut rl_obj = Map::new();
        rl_obj.insert("resource".into(), json!({ "attributes": r_attrs }));
        rl_obj.insert("scopeLogs".into(), Value::Array(sl_json));
        if !rl.schema_url.is_empty() {
            rl_obj.insert(
                "schemaUrl".into(),
                Value::String(redact_otlp_text(&rl.schema_url, cfg)),
            );
        }
        rl_json.push(Value::Object(rl_obj));
    }
    Ok(json!({ "resourceLogs": rl_json }))
}

fn decode_wire_metrics(
    body: &[u8],
    cfg: &OtlpSecretPatternsManifest,
    acc: &mut OtlpExtractAcc<'_>,
) -> Result<Value, ProxyError> {
    let msg = ExportMetricsServiceRequest::decode(body)
        .map_err(|e| ProxyError::Sr39Rejected(format!("invalid OTLP metrics protobuf: {e}")))?;
    let mut rm_json = Vec::with_capacity(msg.resource_metrics.len());
    for rm in &msg.resource_metrics {
        let r_attrs = collect_wire_resource(rm.resource.as_ref(), acc)?;
        let mut sm_json = Vec::with_capacity(rm.scope_metrics.len());
        for sm in &rm.scope_metrics {
            let scope_val = collect_wire_scope(sm.scope.as_ref(), acc)?;
            let mut metrics_json = Vec::with_capacity(sm.metrics.len());
            for m in &sm.metrics {
                acc.bump_record_count()?;
                metrics_json.push(sanitize_wire_metric(m, cfg, acc)?);
            }
            let mut sm_obj = Map::new();
            if let Some(sc) = scope_val {
                sm_obj.insert("scope".into(), sc);
            }
            sm_obj.insert("metrics".into(), Value::Array(metrics_json));
            sm_json.push(Value::Object(sm_obj));
        }
        let mut rm_obj = Map::new();
        rm_obj.insert("resource".into(), json!({ "attributes": r_attrs }));
        rm_obj.insert("scopeMetrics".into(), Value::Array(sm_json));
        if !rm.schema_url.is_empty() {
            rm_obj.insert(
                "schemaUrl".into(),
                Value::String(redact_otlp_text(&rm.schema_url, cfg)),
            );
        }
        rm_json.push(Value::Object(rm_obj));
    }
    Ok(json!({ "resourceMetrics": rm_json }))
}

fn sanitize_wire_metric(
    m: &Metric,
    cfg: &OtlpSecretPatternsManifest,
    acc: &mut OtlpExtractAcc<'_>,
) -> Result<Value, ProxyError> {
    let clean_name = redact_otlp_text(&m.name, cfg);
    push_summary(acc, &clean_name);
    let mut obj = Map::new();
    obj.insert("name".into(), Value::String(clean_name));
    if !m.description.is_empty() {
        obj.insert(
            "description".into(),
            Value::String(redact_otlp_text(&m.description, cfg)),
        );
    }
    if !m.unit.is_empty() {
        obj.insert("unit".into(), Value::String(redact_otlp_text(&m.unit, cfg)));
    }
    if let Some(g) = &m.gauge {
        obj.insert(
            "gauge".into(),
            sanitize_wire_number_points(&g.data_points, acc)?,
        );
    }
    if let Some(s) = &m.sum {
        obj.insert(
            "sum".into(),
            sanitize_wire_number_points(&s.data_points, acc)?,
        );
    }
    if let Some(h) = &m.histogram {
        let mut pts = Vec::with_capacity(h.data_points.len());
        for dp in &h.data_points {
            pts.push(sanitize_wire_dp(&dp.attributes, &dp.exemplars, acc)?);
        }
        obj.insert("histogram".into(), json!({ "dataPoints": pts }));
    }
    if let Some(eh) = &m.exponential_histogram {
        let mut pts = Vec::with_capacity(eh.data_points.len());
        for dp in &eh.data_points {
            pts.push(sanitize_wire_dp(&dp.attributes, &dp.exemplars, acc)?);
        }
        obj.insert("exponentialHistogram".into(), json!({ "dataPoints": pts }));
    }
    if let Some(sum) = &m.summary {
        let mut pts = Vec::with_capacity(sum.data_points.len());
        for dp in &sum.data_points {
            pts.push(sanitize_wire_dp(&dp.attributes, &[], acc)?);
        }
        obj.insert("summary".into(), json!({ "dataPoints": pts }));
    }
    Ok(Value::Object(obj))
}

fn sanitize_wire_number_points(
    points: &[crate::otlp_wire::MetricNumberPoint],
    acc: &mut OtlpExtractAcc<'_>,
) -> Result<Value, ProxyError> {
    let mut pts = Vec::with_capacity(points.len());
    for dp in points {
        pts.push(sanitize_wire_dp(&dp.attributes, &dp.exemplars, acc)?);
    }
    Ok(json!({ "dataPoints": pts }))
}

fn sanitize_wire_dp(
    attrs: &[KeyValue],
    exemplars: &[Exemplar],
    acc: &mut OtlpExtractAcc<'_>,
) -> Result<Value, ProxyError> {
    let clean_attrs = collect_wire_attrs(attrs, acc)?;
    let mut obj = Map::new();
    obj.insert("attributes".into(), Value::Array(clean_attrs));
    if !exemplars.is_empty() {
        let mut ex_out = Vec::with_capacity(exemplars.len());
        for ex in exemplars {
            let clean_f = collect_wire_attrs(&ex.filtered_attributes, acc)?;
            ex_out.push(json!({ "filteredAttributes": clean_f }));
        }
        obj.insert("exemplars".into(), Value::Array(ex_out));
    }
    Ok(Value::Object(obj))
}

fn collect_wire_resource(
    res: Option<&Resource>,
    acc: &mut OtlpExtractAcc<'_>,
) -> Result<Vec<Value>, ProxyError> {
    match res {
        Some(r) => collect_wire_attrs(&r.attributes, acc),
        None => Ok(Vec::new()),
    }
}

fn collect_wire_scope(
    scope: Option<&InstrumentationScope>,
    acc: &mut OtlpExtractAcc<'_>,
) -> Result<Option<Value>, ProxyError> {
    let Some(sc) = scope else {
        return Ok(None);
    };
    let mut obj = Map::new();
    if !sc.name.is_empty() {
        let clean_name = redact_otlp_text(&sc.name, acc.cfg);
        push_summary(acc, &clean_name);
        obj.insert("name".into(), Value::String(clean_name));
    }
    if !sc.version.is_empty() {
        obj.insert(
            "version".into(),
            Value::String(redact_otlp_text(&sc.version, acc.cfg)),
        );
    }
    obj.insert(
        "attributes".into(),
        Value::Array(collect_wire_attrs(&sc.attributes, acc)?),
    );
    Ok(Some(Value::Object(obj)))
}

fn collect_wire_attrs(
    attrs: &[KeyValue],
    acc: &mut OtlpExtractAcc<'_>,
) -> Result<Vec<Value>, ProxyError> {
    let mut out = Vec::with_capacity(attrs.len());
    for kv in attrs {
        acc.bump_attr_count()?;
        let raw = match kv.value.as_ref() {
            Some(v) => flatten_wire_any_value(v, 0)?,
            None => String::new(),
        };
        record_attr_for_acc(&kv.key, &raw, acc);
        let clean_key = redact_otlp_attr_key(&kv.key, acc.cfg);
        let clean_val = match kv.value.as_ref() {
            Some(v) => sanitize_wire_any_value(v, Some(&kv.key), acc, 0)?,
            None => Value::Null,
        };
        out.push(json!({ "key": clean_key, "value": clean_val }));
    }
    Ok(out)
}

fn sanitize_wire_any_value(
    val: &AnyValue,
    parent_key: Option<&str>,
    acc: &mut OtlpExtractAcc<'_>,
    depth: usize,
) -> Result<Value, ProxyError> {
    check_otlp_depth(depth)?;
    let is_secret_key = parent_key.is_some_and(|k| matches_any_ci(&acc.cfg.secret_key_names, k));
    let next_depth = depth.saturating_add(1);
    let out = match &val.value {
        Some(any_value::Value::StringValue(s)) => {
            let scrubbed = if is_secret_key {
                acc.cfg.redacted_marker.clone()
            } else {
                redact_otlp_text(s, acc.cfg)
            };
            json!({ "stringValue": scrubbed })
        }
        Some(any_value::Value::BoolValue(b)) => json!({ "boolValue": b }),
        Some(any_value::Value::IntValue(i)) => json!({ "intValue": i }),
        Some(any_value::Value::DoubleValue(d)) => json!({ "doubleValue": d }),
        Some(any_value::Value::BytesValue(bytes)) => {
            let (out_val, summary_preview) = scrub_wire_bytes_value(bytes, is_secret_key, acc.cfg);
            if !summary_preview.is_empty() && summary_preview != String::from_utf8_lossy(bytes) {
                push_summary(acc, &summary_preview);
            }
            json!({ "bytesValue": out_val })
        }
        Some(any_value::Value::ArrayValue(arr)) => {
            let mut items = Vec::with_capacity(arr.values.len());
            for el in &arr.values {
                items.push(sanitize_wire_any_value(el, parent_key, acc, next_depth)?);
            }
            json!({ "arrayValue": { "values": items } })
        }
        Some(any_value::Value::KvlistValue(kv_list)) => {
            let mut items = Vec::with_capacity(kv_list.values.len());
            for entry in &kv_list.values {
                acc.bump_attr_count()?;
                let raw = match entry.value.as_ref() {
                    Some(v) => flatten_wire_any_value(v, next_depth)?,
                    None => String::new(),
                };
                record_attr_for_acc(&entry.key, &raw, acc);
                let clean_key = redact_otlp_attr_key(&entry.key, acc.cfg);
                let clean_val = match entry.value.as_ref() {
                    Some(v) => sanitize_wire_any_value(v, Some(&entry.key), acc, next_depth)?,
                    None => Value::Null,
                };
                items.push(json!({ "key": clean_key, "value": clean_val }));
            }
            json!({ "kvlistValue": { "values": items } })
        }
        None => Value::Null,
    };
    Ok(out)
}
