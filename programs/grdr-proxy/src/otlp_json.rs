// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! OpenTelemetry OTLP v1.11.1 HTTP/JSON decoder, sanitizer, and `partialSuccess` parser.

use grdr_llm_proto::strict_json::{MAX_JSON_DEPTH, parse_strict_json_bytes};
use grdr_strings::sanitize_untrusted_text;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::ProxyError;
use crate::otlp::{MAX_OTLP_BODY_BYTES, OtlpSignalKind, OtlpWireFormat};
use crate::otlp_json_val::{
    flatten_json_any_value, sanitize_generic_json_value, sanitize_json_any_value,
    sanitize_json_attrs,
};
use crate::otlp_redact::{
    DecodedOtlpSignal, OtlpExtractAcc, OtlpSecretPatternsManifest, check_otlp_depth,
    finalize_decoded, push_summary, redact_otlp_text,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpPartialSuccessReport {
    pub rejected_items: u64,
    pub error_message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OtlpExportOutcome {
    Accepted,
    PartialSuccessNonRetryable(OtlpPartialSuccessReport),
}

#[must_use]
pub fn parse_otlp_partial_success(body: &[u8]) -> OtlpExportOutcome {
    let Ok(val) = parse_strict_json_bytes(body, MAX_OTLP_BODY_BYTES, MAX_JSON_DEPTH) else {
        return OtlpExportOutcome::Accepted;
    };
    let Some(ps) = val
        .get("partialSuccess")
        .or_else(|| val.get("partial_success"))
        .and_then(Value::as_object)
    else {
        return OtlpExportOutcome::Accepted;
    };
    let rejected = [
        "rejectedSpans",
        "rejected_spans",
        "rejectedLogRecords",
        "rejected_log_records",
        "rejectedDataPoints",
        "rejected_data_points",
    ]
    .iter()
    .filter_map(|k| ps.get(*k).and_then(Value::as_u64))
    .sum::<u64>();
    let err_msg = ps
        .get("errorMessage")
        .or_else(|| ps.get("error_message"))
        .and_then(Value::as_str)
        .map(sanitize_untrusted_text)
        .unwrap_or_default();
    if rejected > 0 || !err_msg.is_empty() {
        OtlpExportOutcome::PartialSuccessNonRetryable(OtlpPartialSuccessReport {
            rejected_items: rejected,
            error_message: err_msg,
        })
    } else {
        OtlpExportOutcome::Accepted
    }
}

pub(crate) fn decode_otlp_json(
    signal: OtlpSignalKind,
    body: &[u8],
    cfg: &OtlpSecretPatternsManifest,
) -> Result<DecodedOtlpSignal, ProxyError> {
    let val = parse_strict_json_bytes(body, MAX_OTLP_BODY_BYTES, MAX_JSON_DEPTH)
        .map_err(|e| ProxyError::Sr39Rejected(format!("invalid OTLP JSON: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(ProxyError::Sr39Rejected(
            "OTLP JSON root must be an object".into(),
        ));
    };
    let expected_keys: (&str, &str) = match signal {
        OtlpSignalKind::Traces => ("resourceSpans", "resource_spans"),
        OtlpSignalKind::Logs => ("resourceLogs", "resource_logs"),
        OtlpSignalKind::Metrics => ("resourceMetrics", "resource_metrics"),
    };
    let Some(items) = obj
        .get(expected_keys.0)
        .or_else(|| obj.get(expected_keys.1))
        .and_then(Value::as_array)
    else {
        return Err(ProxyError::Sr39Rejected(format!(
            "OTLP JSON for `{}` must contain standard `{}` array",
            signal.as_str(),
            expected_keys.0
        )));
    };

    let mut acc = OtlpExtractAcc::new(cfg);
    let mut sanitized_items = Vec::with_capacity(items.len());
    for entry in items {
        sanitized_items.push(sanitize_json_resource_entry(signal, entry, &mut acc, 0)?);
    }

    let mut root_out = Map::new();
    root_out.insert(expected_keys.0.to_owned(), Value::Array(sanitized_items));

    Ok(finalize_decoded(
        OtlpWireFormat::Json,
        signal,
        Value::Object(root_out),
        acc,
    ))
}

fn sanitize_json_resource_entry(
    signal: OtlpSignalKind,
    entry: &Value,
    acc: &mut OtlpExtractAcc<'_>,
    depth: usize,
) -> Result<Value, ProxyError> {
    check_otlp_depth(depth)?;
    let Some(obj) = entry.as_object() else {
        return Ok(Value::Null);
    };
    let mut out = Map::new();
    if let Some(res) = obj.get("resource") {
        out.insert(
            "resource".into(),
            sanitize_json_resource_or_scope(res, acc, depth)?,
        );
    }
    copy_clean_schema_url(obj, &mut out, acc.cfg);
    let scopes_key = match signal {
        OtlpSignalKind::Traces => ("scopeSpans", "scope_spans"),
        OtlpSignalKind::Logs => ("scopeLogs", "scope_logs"),
        OtlpSignalKind::Metrics => ("scopeMetrics", "scope_metrics"),
    };
    if let Some(scopes) = obj
        .get(scopes_key.0)
        .or_else(|| obj.get(scopes_key.1))
        .and_then(Value::as_array)
    {
        let mut cleaned_scopes = Vec::with_capacity(scopes.len());
        for sc in scopes {
            cleaned_scopes.push(sanitize_json_scope_entry(
                signal,
                sc,
                acc,
                depth.saturating_add(1),
            )?);
        }
        out.insert(scopes_key.0.into(), Value::Array(cleaned_scopes));
    }
    Ok(Value::Object(out))
}

fn sanitize_json_scope_entry(
    signal: OtlpSignalKind,
    scope_entry: &Value,
    acc: &mut OtlpExtractAcc<'_>,
    depth: usize,
) -> Result<Value, ProxyError> {
    check_otlp_depth(depth)?;
    let Some(obj) = scope_entry.as_object() else {
        return Ok(Value::Null);
    };
    let mut out = Map::new();
    if let Some(sc) = obj.get("scope") {
        out.insert(
            "scope".into(),
            sanitize_json_resource_or_scope(sc, acc, depth)?,
        );
    }
    copy_clean_schema_url(obj, &mut out, acc.cfg);
    let records_key = match signal {
        OtlpSignalKind::Traces => ("spans", "spans"),
        OtlpSignalKind::Logs => ("logRecords", "log_records"),
        OtlpSignalKind::Metrics => ("metrics", "metrics"),
    };
    if let Some(records) = obj
        .get(records_key.0)
        .or_else(|| obj.get(records_key.1))
        .and_then(Value::as_array)
    {
        let mut cleaned_recs = Vec::with_capacity(records.len());
        for rec in records {
            cleaned_recs.push(sanitize_json_record(rec, acc, depth.saturating_add(1))?);
        }
        out.insert(records_key.0.into(), Value::Array(cleaned_recs));
    }
    Ok(Value::Object(out))
}

fn copy_clean_schema_url(
    obj: &Map<String, Value>,
    out: &mut Map<String, Value>,
    cfg: &OtlpSecretPatternsManifest,
) {
    if let Some(s) = obj
        .get("schemaUrl")
        .or_else(|| obj.get("schema_url"))
        .and_then(Value::as_str)
    {
        out.insert("schemaUrl".into(), Value::String(redact_otlp_text(s, cfg)));
    }
}

fn sanitize_json_resource_or_scope(
    val: &Value,
    acc: &mut OtlpExtractAcc<'_>,
    depth: usize,
) -> Result<Value, ProxyError> {
    check_otlp_depth(depth)?;
    let Some(obj) = val.as_object() else {
        return Ok(Value::Null);
    };
    let mut out = Map::new();
    for (k, v) in obj {
        match k.as_str() {
            "attributes" => {
                out.insert(k.clone(), sanitize_json_attrs(v, acc, depth)?);
            }
            "name" | "version" => {
                let scrubbed = redact_otlp_text(v.as_str().unwrap_or(""), acc.cfg);
                if k == "name" {
                    push_summary(acc, &scrubbed);
                }
                out.insert(k.clone(), Value::String(scrubbed));
            }
            _ => {
                out.insert(
                    k.clone(),
                    sanitize_generic_json_value(v, acc, depth.saturating_add(1))?,
                );
            }
        }
    }
    Ok(Value::Object(out))
}

fn sanitize_json_record(
    rec: &Value,
    acc: &mut OtlpExtractAcc<'_>,
    depth: usize,
) -> Result<Value, ProxyError> {
    check_otlp_depth(depth)?;
    acc.bump_record_count()?;
    let Some(obj) = rec.as_object() else {
        return Ok(Value::Null);
    };
    let mut out = Map::new();
    for (k, v) in obj {
        match k.as_str() {
            "attributes" | "filteredAttributes" | "filtered_attributes" => {
                out.insert(k.clone(), sanitize_json_attrs(v, acc, depth)?);
            }
            "body" => {
                let raw_text = flatten_json_any_value(v, 0)?;
                push_summary(acc, &redact_otlp_text(&raw_text, acc.cfg));
                out.insert(k.clone(), sanitize_json_any_value(v, None, acc, depth)?);
            }
            "name" | "description" | "unit" | "severityText" | "severity_text" => {
                let scrubbed = redact_otlp_text(v.as_str().unwrap_or(""), acc.cfg);
                if k == "name" {
                    push_summary(acc, &scrubbed);
                }
                out.insert(k.clone(), Value::String(scrubbed));
            }
            "events" | "links" => {
                out.insert(k.clone(), sanitize_json_subrecords(v, acc, depth)?);
            }
            "gauge"
            | "sum"
            | "histogram"
            | "exponentialHistogram"
            | "exponential_histogram"
            | "summary" => {
                out.insert(k.clone(), sanitize_json_metric_container(v, acc, depth)?);
            }
            _ => {
                out.insert(
                    k.clone(),
                    sanitize_generic_json_value(v, acc, depth.saturating_add(1))?,
                );
            }
        }
    }
    Ok(Value::Object(out))
}

fn sanitize_json_subrecords(
    val: &Value,
    acc: &mut OtlpExtractAcc<'_>,
    depth: usize,
) -> Result<Value, ProxyError> {
    let Some(arr) = val.as_array() else {
        return Ok(Value::Array(Vec::new()));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(sanitize_json_attr_holder(
            item,
            acc,
            depth.saturating_add(1),
        )?);
    }
    Ok(Value::Array(out))
}

fn sanitize_json_metric_container(
    container: &Value,
    acc: &mut OtlpExtractAcc<'_>,
    depth: usize,
) -> Result<Value, ProxyError> {
    let Some(obj) = container.as_object() else {
        return sanitize_generic_json_value(container, acc, depth.saturating_add(1));
    };
    let mut out = Map::new();
    for (k, v) in obj {
        if (k == "dataPoints" || k == "data_points")
            && let Some(dp_arr) = v.as_array()
        {
            let mut clean_pts = Vec::with_capacity(dp_arr.len());
            for dp in dp_arr {
                clean_pts.push(sanitize_json_attr_holder(dp, acc, depth.saturating_add(1))?);
            }
            out.insert(k.clone(), Value::Array(clean_pts));
        } else {
            out.insert(
                k.clone(),
                sanitize_generic_json_value(v, acc, depth.saturating_add(1))?,
            );
        }
    }
    Ok(Value::Object(out))
}

fn sanitize_json_attr_holder(
    val: &Value,
    acc: &mut OtlpExtractAcc<'_>,
    depth: usize,
) -> Result<Value, ProxyError> {
    check_otlp_depth(depth)?;
    let Some(obj) = val.as_object() else {
        return Ok(Value::Null);
    };
    let mut out = Map::new();
    for (k, v) in obj {
        match k.as_str() {
            "attributes" | "filteredAttributes" | "filtered_attributes" => {
                out.insert(k.clone(), sanitize_json_attrs(v, acc, depth)?);
            }
            "name" => {
                let scrubbed = redact_otlp_text(v.as_str().unwrap_or(""), acc.cfg);
                push_summary(acc, &scrubbed);
                out.insert(k.clone(), Value::String(scrubbed));
            }
            "exemplars" => {
                out.insert(k.clone(), sanitize_json_subrecords(v, acc, depth)?);
            }
            _ => {
                out.insert(
                    k.clone(),
                    sanitize_generic_json_value(v, acc, depth.saturating_add(1))?,
                );
            }
        }
    }
    Ok(Value::Object(out))
}
