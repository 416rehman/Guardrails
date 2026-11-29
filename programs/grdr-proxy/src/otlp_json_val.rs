// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Recursive OTLP v1.11.1 JSON `KeyValue` and `AnyValue` sanitization helpers.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::{Map, Value, json};

use crate::ProxyError;
use crate::otlp_redact::{
    MAX_OTLP_DEPTH, OtlpExtractAcc, check_otlp_depth, matches_any_ci, record_attr_for_acc,
    redact_otlp_attr_key, redact_otlp_text, scrub_json_bytes_value,
};

pub(crate) fn sanitize_json_attrs(
    attrs: &Value,
    acc: &mut OtlpExtractAcc<'_>,
    depth: usize,
) -> Result<Value, ProxyError> {
    check_otlp_depth(depth)?;
    let Some(arr) = attrs.as_array() else {
        return Ok(Value::Array(Vec::new()));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        acc.bump_attr_count()?;
        let Some(obj) = item.as_object() else {
            continue;
        };
        let raw_key = obj.get("key").and_then(Value::as_str).unwrap_or("");
        let raw_val = match obj.get("value") {
            Some(v) => flatten_json_any_value(v, 0)?,
            None => String::new(),
        };
        record_attr_for_acc(raw_key, &raw_val, acc);
        let clean_key = redact_otlp_attr_key(raw_key, acc.cfg);
        let cleaned_val = match obj.get("value") {
            Some(v) => sanitize_json_any_value(v, Some(raw_key), acc, depth)?,
            None => Value::Null,
        };
        out.push(json!({ "key": clean_key, "value": cleaned_val }));
    }
    Ok(Value::Array(out))
}

pub(crate) fn sanitize_json_any_value(
    val: &Value,
    parent_key: Option<&str>,
    acc: &mut OtlpExtractAcc<'_>,
    depth: usize,
) -> Result<Value, ProxyError> {
    check_otlp_depth(depth)?;
    let Some(obj) = val.as_object() else {
        return Ok(Value::Null);
    };
    let is_secret_key = parent_key.is_some_and(|k| matches_any_ci(&acc.cfg.secret_key_names, k));
    let next_depth = depth.saturating_add(1);
    let mut out = Map::new();
    for (k, v) in obj {
        match k.as_str() {
            "stringValue" | "string_value" => {
                let s = v.as_str().unwrap_or("");
                let scrubbed = if is_secret_key {
                    acc.cfg.redacted_marker.clone()
                } else {
                    redact_otlp_text(s, acc.cfg)
                };
                out.insert(k.clone(), Value::String(scrubbed));
            }
            "bytesValue" | "bytes_value" => {
                let raw_s = v.as_str().unwrap_or("");
                out.insert(
                    k.clone(),
                    Value::String(scrub_json_bytes_value(raw_s, is_secret_key, acc.cfg)),
                );
            }
            "arrayValue" | "array_value" => {
                let items = v
                    .get("values")
                    .and_then(Value::as_array)
                    .map(|a| a.as_slice())
                    .unwrap_or(&[]);
                let mut arr_vals = Vec::with_capacity(items.len());
                for el in items {
                    arr_vals.push(sanitize_json_any_value(el, parent_key, acc, next_depth)?);
                }
                out.insert(k.clone(), json!({ "values": arr_vals }));
            }
            "kvlistValue" | "kvlist_value" => {
                let items = v
                    .get("values")
                    .and_then(Value::as_array)
                    .map(|a| a.as_slice())
                    .unwrap_or(&[]);
                let mut kv_vals = Vec::with_capacity(items.len());
                for entry in items {
                    acc.bump_attr_count()?;
                    let Some(eo) = entry.as_object() else {
                        continue;
                    };
                    let raw_k = eo.get("key").and_then(Value::as_str).unwrap_or("");
                    let raw_v = match eo.get("value") {
                        Some(sub) => flatten_json_any_value(sub, next_depth)?,
                        None => String::new(),
                    };
                    record_attr_for_acc(raw_k, &raw_v, acc);
                    let clean_v = match eo.get("value") {
                        Some(sub) => sanitize_json_any_value(sub, Some(raw_k), acc, next_depth)?,
                        None => Value::Null,
                    };
                    kv_vals.push(
                        json!({ "key": redact_otlp_attr_key(raw_k, acc.cfg), "value": clean_v }),
                    );
                }
                out.insert(k.clone(), json!({ "values": kv_vals }));
            }
            _ => {
                out.insert(k.clone(), sanitize_generic_json_value(v, acc, next_depth)?);
            }
        }
    }
    Ok(Value::Object(out))
}

pub(crate) fn sanitize_generic_json_value(
    val: &Value,
    acc: &mut OtlpExtractAcc<'_>,
    depth: usize,
) -> Result<Value, ProxyError> {
    if depth > MAX_OTLP_DEPTH {
        return Err(ProxyError::Sr39Rejected(format!(
            "OTLP JSON depth {depth} exceeds maximum {MAX_OTLP_DEPTH}"
        )));
    }
    let next_depth = depth.saturating_add(1);
    match val {
        Value::String(s) => Ok(Value::String(redact_otlp_text(s, acc.cfg))),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for el in items {
                out.push(sanitize_generic_json_value(el, acc, next_depth)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let clean_v = if matches_any_ci(&acc.cfg.secret_key_names, k) {
                    Value::String(acc.cfg.redacted_marker.clone())
                } else {
                    sanitize_generic_json_value(v, acc, next_depth)?
                };
                out.insert(redact_otlp_attr_key(k, acc.cfg), clean_v);
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

pub(crate) fn flatten_json_any_value(val: &Value, depth: usize) -> Result<String, ProxyError> {
    check_otlp_depth(depth)?;
    let Some(obj) = val.as_object() else {
        return Ok(val.as_str().unwrap_or("").to_owned());
    };
    if let Some(s) = obj
        .get("stringValue")
        .or_else(|| obj.get("string_value"))
        .and_then(Value::as_str)
    {
        return Ok(s.to_owned());
    }
    if let Some(b) = obj
        .get("bytesValue")
        .or_else(|| obj.get("bytes_value"))
        .and_then(Value::as_str)
    {
        return Ok(match BASE64_STANDARD.decode(b) {
            Ok(decoded) => String::from_utf8_lossy(&decoded).into_owned(),
            Err(_) => b.to_owned(),
        });
    }
    if let Some(b) = obj
        .get("boolValue")
        .or_else(|| obj.get("bool_value"))
        .and_then(Value::as_bool)
    {
        return Ok(b.to_string());
    }
    if let Some(i) = obj.get("intValue").or_else(|| obj.get("int_value")) {
        return Ok(i
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| i.to_string()));
    }
    if let Some(d) = obj.get("doubleValue").or_else(|| obj.get("double_value")) {
        return Ok(d.to_string());
    }
    let next_depth = depth.saturating_add(1);
    if let Some(arr) = obj
        .get("arrayValue")
        .or_else(|| obj.get("array_value"))
        .and_then(|a| a.get("values"))
        .and_then(Value::as_array)
    {
        let mut parts = Vec::with_capacity(arr.len().min(64));
        for el in arr.iter().take(64) {
            parts.push(flatten_json_any_value(el, next_depth)?);
        }
        return Ok(parts.join(","));
    }
    if let Some(kv) = obj
        .get("kvlistValue")
        .or_else(|| obj.get("kvlist_value"))
        .and_then(|a| a.get("values"))
        .and_then(Value::as_array)
    {
        let mut parts = Vec::with_capacity(kv.len().min(64));
        for entry in kv.iter().take(64) {
            let k = entry.get("key").and_then(Value::as_str).unwrap_or("");
            let v = match entry.get("value") {
                Some(sub) => flatten_json_any_value(sub, next_depth)?,
                None => String::new(),
            };
            parts.push(format!("{k}={v}"));
        }
        return Ok(parts.join(";"));
    }
    Ok(String::new())
}
