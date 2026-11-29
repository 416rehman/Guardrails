// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::LlmRequestMeta;
use crate::compression::{decompress_bounded, parse_content_encoding_header};
use crate::error::ProtoError;
use crate::schema::{
    GENERIC_PROVIDER_ID, ProviderProtocolKind, ProviderSchemaRegistry, ProviderSchemaSpec,
    SseFormatKind,
};
use crate::sigv4::percent_decode_ascii;
pub use crate::sigv4::{
    SigV4Metadata, SigV4PayloadHashKind, ensure_sigv4_headers_unmodified, parse_sigv4_headers,
    parse_sigv4_request, resolve_sigv4_verdict,
};
use crate::strict_json::{MAX_TOOL_CALLS, parse_strict_json_bytes};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamDeliveryKind {
    Unary,
    Streaming,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmRequestInspection {
    pub provider_id: String,
    pub provider_label: String,
    pub protocol_kind: ProviderProtocolKind,
    pub sse_format: SseFormatKind,
    pub meta: LlmRequestMeta,
    pub delivery: StreamDeliveryKind,
    pub system_prompt_bytes: usize,
    pub sigv4: Option<SigV4Metadata>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LlmParseOutcome {
    Resolved(Box<LlmRequestInspection>),
    Unresolved { reason: String },
    Malformed { code: &'static str, reason: String },
}

pub fn inspect_llm_http_request(
    registry: &ProviderSchemaRegistry,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    raw_body: &[u8],
) -> Result<LlmRequestInspection, ProtoError> {
    let limits = registry.limits();
    let encodings = match find_header_ci(headers, "content-encoding") {
        Some(hdr) => parse_content_encoding_header(hdr)?,
        None => Vec::new(),
    };
    let decoded = decompress_bounded(
        raw_body,
        &encodings,
        limits.max_request_bytes,
        limits.max_decompression_ratio,
    )?;
    let sigv4 = parse_sigv4_request(path, headers)?;
    let val = parse_strict_json_bytes(&decoded, limits.max_request_bytes, limits.max_json_depth)?;
    let obj = val
        .as_object()
        .ok_or_else(|| ProtoError::Parse("LLM request body must be a JSON object".to_string()))?;
    let spec = registry.match_request(host, path, Some(obj));
    let provider_id = spec.map_or_else(|| GENERIC_PROVIDER_ID.to_string(), |s| s.id.clone());
    let provider_label = spec.map_or_else(
        || GENERIC_PROVIDER_ID.to_string(),
        |s| s.display_label().to_string(),
    );
    let protocol_kind = spec.map_or(ProviderProtocolKind::LlmHttp, |s| s.protocol_kind);
    let sse_format = spec.map_or(SseFormatKind::StandardSse, ProviderSchemaSpec::sse_format);
    let mut warnings = Vec::new();
    if let Some(sv4) = &sigv4
        && sv4.payload_hash_kind == SigV4PayloadHashKind::UnsignedPayload
    {
        warnings.push("sigv4.unsigned-payload".to_string());
    }
    if let Some(s) = spec
        && s.requires_sigv4
        && sigv4.is_none()
    {
        warnings.push("sigv4.missing-auth".to_string());
    }
    let meta = extract_meta_from_object(spec, host, path, obj, limits.max_tool_calls)?;
    let delivery = detect_stream_flag(path, spec, obj);
    let system_prompt_bytes = measure_system_prompt_bytes(spec, obj);
    Ok(LlmRequestInspection {
        provider_id,
        provider_label,
        protocol_kind,
        sse_format,
        meta,
        delivery,
        system_prompt_bytes,
        sigv4,
        warnings,
    })
}

pub(crate) fn extract_meta_from_object(
    spec: Option<&ProviderSchemaSpec>,
    host: &str,
    path: &str,
    obj: &Map<String, Value>,
    max_tools: usize,
) -> Result<LlmRequestMeta, ProtoError> {
    let provider_label = spec.map(|s| s.id.clone()).unwrap_or_else(|| {
        if host.is_empty() {
            "unknown".to_string()
        } else {
            host.to_string()
        }
    });
    let model = extract_model(spec, path, obj);
    let tool_names = extract_tool_names(spec, obj, max_tools)?;
    let message_count = extract_message_count(spec, obj);
    let has_system_prompt = measure_system_prompt_bytes(spec, obj) > 0;
    Ok(LlmRequestMeta {
        provider: provider_label,
        model,
        tool_names,
        message_count,
        has_system_prompt,
    })
}

fn extract_model(
    spec: Option<&ProviderSchemaSpec>,
    path: &str,
    obj: &Map<String, Value>,
) -> Option<String> {
    if let Some(s) = spec {
        for key in &s.model_keys {
            if let Some(m) = obj.get(key.as_str()).and_then(Value::as_str) {
                return Some(m.to_string());
            }
        }
        return extract_path_model(path, &s.path_model_extractors);
    }
    obj.get("model").and_then(Value::as_str).map(str::to_string)
}

fn extract_path_model(
    path: &str,
    extractors: &[crate::schema::PathModelExtractorSpec],
) -> Option<String> {
    let clean = path.split('?').next().unwrap_or(path);
    for ext in extractors {
        let Some(idx) = clean.find(ext.prefix.as_str()) else {
            continue;
        };
        let Some(after) = clean.get(idx.saturating_add(ext.prefix.len())..) else {
            continue;
        };
        let mut slice = after;
        for delim in &ext.suffix_delimiters {
            if let Some((head, _)) = slice.split_once(delim.as_str()) {
                slice = head;
            }
        }
        let decoded = percent_decode_ascii(slice);
        if !decoded.is_empty() {
            return Some(decoded);
        }
    }
    None
}

fn extract_tool_names(
    spec: Option<&ProviderSchemaSpec>,
    obj: &Map<String, Value>,
    max_tools: usize,
) -> Result<Vec<String>, ProtoError> {
    let mut names = Vec::new();
    let cap = max_tools.min(MAX_TOOL_CALLS);
    let array_keys: Vec<&str> = match spec {
        Some(s) => s.tool_array_keys.iter().map(String::as_str).collect(),
        None => vec!["tools", "functions"],
    };
    for arr_path in array_keys {
        let Some(arr) = resolve_dot_value(obj, arr_path).and_then(Value::as_array) else {
            continue;
        };
        if names.len().saturating_add(arr.len()) > cap {
            return Err(ProtoError::PayloadTooLarge);
        }
        collect_tool_names_from_array(arr, spec, &mut names);
    }
    Ok(names)
}

fn collect_tool_names_from_array(
    arr: &[Value],
    spec: Option<&ProviderSchemaSpec>,
    out: &mut Vec<String>,
) {
    let default_paths = ["name".to_string(), "function.name".to_string()];
    let paths: &[String] = match spec {
        Some(s) => &s.tool_name_paths,
        None => &default_paths,
    };
    for item in arr {
        let before = out.len();
        for path in paths {
            collect_strings_along_path(item, path, out);
            if out.len() > before {
                break;
            }
        }
    }
}

fn collect_strings_along_path(val: &Value, path: &str, out: &mut Vec<String>) {
    let mut current: Vec<&Value> = vec![val];
    for seg in path.split('.') {
        let (key, expand_array) = match seg.strip_suffix("[*]") {
            Some(k) => (k, true),
            None => (seg, false),
        };
        let mut next = Vec::new();
        for node in current {
            let Some(child) = (if key.is_empty() {
                Some(node)
            } else {
                node.get(key)
            }) else {
                continue;
            };
            if expand_array {
                if let Some(arr) = child.as_array() {
                    next.extend(arr.iter());
                }
            } else {
                next.push(child);
            }
        }
        current = next;
    }
    for leaf in current {
        if let Some(s) = leaf.as_str()
            && !s.trim().is_empty()
        {
            out.push(s.to_string());
        }
    }
}

fn extract_message_count(spec: Option<&ProviderSchemaSpec>, obj: &Map<String, Value>) -> usize {
    let keys: Vec<&str> = match spec {
        Some(s) => s.message_array_keys.iter().map(String::as_str).collect(),
        None => vec!["messages", "input", "contents"],
    };
    for key in keys {
        if let Some(v) = resolve_dot_value(obj, key) {
            return match v {
                Value::Array(arr) => arr.len(),
                Value::String(_) => 1,
                Value::Object(_) => 1,
                _ => 0,
            };
        }
    }
    if obj.get("prompt").is_some() || obj.get("inputText").is_some() {
        return 1;
    }
    0
}

fn measure_system_prompt_bytes(
    spec: Option<&ProviderSchemaSpec>,
    obj: &Map<String, Value>,
) -> usize {
    let keys: Vec<&str> = match spec {
        Some(s) => s.system_keys.iter().map(String::as_str).collect(),
        None => vec!["system", "instructions", "systemInstruction"],
    };
    let mut bytes = 0usize;
    for key in keys {
        if let Some(v) = obj.get(key) {
            bytes = bytes.saturating_add(v.to_string().len());
        }
    }
    if let Some(msgs) = obj.get("messages").and_then(Value::as_array) {
        for msg in msgs {
            if msg.get("role").and_then(Value::as_str) == Some("system") {
                bytes = bytes.saturating_add(msg.to_string().len());
            }
        }
    }
    bytes
}

fn detect_stream_flag(
    path: &str,
    spec: Option<&ProviderSchemaSpec>,
    obj: &Map<String, Value>,
) -> StreamDeliveryKind {
    if let Some(s) = spec {
        for key in &s.stream_keys {
            if obj.get(key.as_str()).and_then(Value::as_bool) == Some(true) {
                return StreamDeliveryKind::Streaming;
            }
        }
        if s.stream_path_hints
            .iter()
            .any(|hint| !hint.is_empty() && path.contains(hint.as_str()))
        {
            return StreamDeliveryKind::Streaming;
        }
    } else if obj.get("stream").and_then(Value::as_bool) == Some(true) {
        return StreamDeliveryKind::Streaming;
    }
    StreamDeliveryKind::Unary
}

fn resolve_dot_value<'a>(obj: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    let mut parts = path.split('.');
    let first = parts.next()?;
    let mut cur = obj.get(first)?;
    for seg in parts {
        cur = cur.get(seg)?;
    }
    Some(cur)
}

fn find_header_ci<'a>(headers: &'a [(String, String)], target: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}
