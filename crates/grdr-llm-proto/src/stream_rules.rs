// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Declarative JSON path and SSE delta extraction engine driven by `providers.json`.

use serde_json::Value;

use crate::error::ProtoError;
use crate::schema::{ConditionalPathExtractor, SseExtractionRules, SseToolArrayExtractor};
use crate::stream::{LlmStreamDelta, StreamedToolCall};
use crate::strict_json::{MAX_JSON_DEPTH, MAX_TOOL_CALLS};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathSegment<'a> {
    Key(&'a str),
    KeyExpandArray(&'a str),
}

pub(crate) fn apply_sse_extraction_rules(
    provider_id: &str,
    rules: Option<&SseExtractionRules>,
    event_hint: Option<String>,
    val: &Value,
) -> Result<LlmStreamDelta, ProtoError> {
    let event_type = resolve_event_type(rules, event_hint, val);
    let Some(rules) = rules else {
        let mut delta = empty_rule_delta(provider_id, event_type, false);
        extract_generic_sse_tool_calls(val, 0, &mut delta.tool_calls)?;
        return Ok(delta);
    };

    let mut delta = empty_rule_delta(provider_id, event_type.clone(), false);
    delta.text_delta = collect_conditional_text(&rules.text_extractors, event_type.as_deref(), val);
    collect_single_tool_calls(rules, event_type.as_deref(), val, &mut delta.tool_calls)?;
    collect_array_tool_calls(rules, val, &mut delta.tool_calls)?;
    delta.stop_reason =
        extract_conditional_first_str(&rules.stop_extractors, event_type.as_deref(), val);
    delta.input_tokens = extract_first_u64(val, &rules.usage_input_paths);
    delta.output_tokens = extract_first_u64(val, &rules.usage_output_paths);
    delta.finished = delta.stop_reason.is_some()
        || event_type
            .as_deref()
            .is_some_and(|ev| rules.done_event_types.iter().any(|done| done == ev));
    Ok(delta)
}

pub(crate) fn collect_values_at_path<'a>(root: &'a Value, path: &str) -> Vec<&'a Value> {
    let mut current: Vec<&'a Value> = vec![root];
    for raw_seg in path.split('.') {
        if raw_seg.is_empty() {
            continue;
        }
        let seg = parse_path_segment(raw_seg);
        let mut next: Vec<&'a Value> = Vec::new();
        for item in current {
            advance_segment(item, seg, &mut next);
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    current
}

fn parse_path_segment(raw: &str) -> PathSegment<'_> {
    if let Some(key) = raw.strip_suffix("[]") {
        PathSegment::KeyExpandArray(key)
    } else if let Some(key) = raw.strip_suffix("[*]") {
        PathSegment::KeyExpandArray(key)
    } else {
        PathSegment::Key(raw)
    }
}

fn advance_segment<'a>(item: &'a Value, seg: PathSegment<'_>, out: &mut Vec<&'a Value>) {
    match seg {
        PathSegment::Key(key) => {
            if let Some(obj) = item.as_object() {
                if let Some(child) = obj.get(key) {
                    out.push(child);
                }
            } else if let Some(arr) = item.as_array()
                && let Ok(idx) = key.parse::<usize>()
                && let Some(child) = arr.get(idx)
            {
                out.push(child);
            }
        }
        PathSegment::KeyExpandArray(key) => {
            let target = if key.is_empty() {
                Some(item)
            } else {
                item.get(key)
            };
            if let Some(Value::Array(arr)) = target {
                out.extend(arr.iter());
            }
        }
    }
}

fn resolve_event_type(
    rules: Option<&SseExtractionRules>,
    event_hint: Option<String>,
    val: &Value,
) -> Option<String> {
    let payload_type = rules
        .and_then(|r| r.event_type_key.as_deref())
        .and_then(|key| extract_first_string(val, key));
    payload_type.or(event_hint)
}

fn empty_rule_delta(
    provider_id: &str,
    event_type: Option<String>,
    finished: bool,
) -> LlmStreamDelta {
    LlmStreamDelta {
        provider_id: provider_id.to_string(),
        event_type,
        text_delta: String::new(),
        tool_calls: Vec::new(),
        stop_reason: None,
        input_tokens: None,
        output_tokens: None,
        finished,
    }
}

fn event_matches_prefix(event_type: Option<&str>, prefix: Option<&str>) -> bool {
    match prefix {
        None => true,
        Some(req) => event_type.is_some_and(|ev| ev.starts_with(req)),
    }
}

fn collect_conditional_text(
    extractors: &[ConditionalPathExtractor],
    event_type: Option<&str>,
    val: &Value,
) -> String {
    let mut text = String::new();
    for ext in extractors {
        if !event_matches_prefix(event_type, ext.when_event_type_prefix.as_deref()) {
            continue;
        }
        for hit in collect_values_at_path(val, &ext.path) {
            if let Some(s) = hit.as_str() {
                text.push_str(s);
            }
        }
    }
    text
}

fn extract_conditional_first_str(
    extractors: &[ConditionalPathExtractor],
    event_type: Option<&str>,
    val: &Value,
) -> Option<String> {
    for ext in extractors {
        if !event_matches_prefix(event_type, ext.when_event_type_prefix.as_deref()) {
            continue;
        }
        if let Some(found) = extract_first_string(val, &ext.path) {
            return Some(found);
        }
    }
    None
}

fn collect_single_tool_calls(
    rules: &SseExtractionRules,
    event_type: Option<&str>,
    val: &Value,
    out: &mut Vec<StreamedToolCall>,
) -> Result<(), ProtoError> {
    for ext in &rules.tool_call_extractors {
        if !event_matches_prefix(event_type, ext.when_event_type_prefix.as_deref()) {
            continue;
        }
        if let Some(filter) = &ext.require_kv
            && extract_first_string(val, &filter.path).as_deref() != Some(filter.equals.as_str())
        {
            continue;
        }
        let call_id = extract_any_string(val, &ext.id_paths);
        let name = extract_any_string(val, &ext.name_paths);
        let arguments_delta = extract_any_args_string(val, &ext.args_paths).unwrap_or_default();
        if call_id.is_none() && name.is_none() && arguments_delta.is_empty() {
            continue;
        }
        if out.len() >= MAX_TOOL_CALLS {
            return Err(ProtoError::PayloadTooLarge);
        }
        let index = extract_first_usize(val, &ext.index_paths).unwrap_or(0);
        out.push(StreamedToolCall {
            index,
            call_id,
            name,
            arguments_delta,
        });
    }
    Ok(())
}

fn collect_array_tool_calls(
    rules: &SseExtractionRules,
    val: &Value,
    out: &mut Vec<StreamedToolCall>,
) -> Result<(), ProtoError> {
    for ext in &rules.tool_array_extractors {
        for (pos, resolved) in collect_values_at_path(val, &ext.array_path)
            .into_iter()
            .enumerate()
        {
            if let Value::Array(items) = resolved {
                for (sub_pos, entry) in items.iter().enumerate() {
                    push_tool_array_entry(ext, sub_pos, entry, out)?;
                }
            } else {
                push_tool_array_entry(ext, pos, resolved, out)?;
            }
        }
    }
    Ok(())
}

fn push_tool_array_entry(
    ext: &SseToolArrayExtractor,
    pos: usize,
    entry: &Value,
    out: &mut Vec<StreamedToolCall>,
) -> Result<(), ProtoError> {
    if let Some(req_key) = &ext.require_object_at
        && !matches!(entry.get(req_key), Some(Value::Object(_)))
    {
        return Ok(());
    }
    let call_id = extract_any_string(entry, &ext.id_paths);
    let name = extract_any_string(entry, &ext.name_paths);
    let arguments_delta = extract_any_args_string(entry, &ext.args_paths).unwrap_or_default();
    if call_id.is_none() && name.is_none() && arguments_delta.is_empty() {
        return Ok(());
    }
    if out.len() >= MAX_TOOL_CALLS {
        return Err(ProtoError::PayloadTooLarge);
    }
    let index = extract_first_usize(entry, &ext.index_paths).unwrap_or(pos);
    out.push(StreamedToolCall {
        index,
        call_id,
        name,
        arguments_delta,
    });
    Ok(())
}

fn extract_first_string(root: &Value, path: &str) -> Option<String> {
    collect_values_at_path(root, path)
        .into_iter()
        .find_map(|v| v.as_str().map(str::to_string))
}

fn extract_any_string(root: &Value, paths: &[String]) -> Option<String> {
    paths.iter().find_map(|p| extract_first_string(root, p))
}

fn extract_any_args_string(root: &Value, paths: &[String]) -> Option<String> {
    for p in paths {
        for v in collect_values_at_path(root, p) {
            match v {
                Value::String(s) => return Some(s.clone()),
                Value::Object(_) | Value::Array(_) => {
                    if let Ok(encoded) = serde_json::to_string(v) {
                        return Some(encoded);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn extract_first_u64(root: &Value, paths: &[String]) -> Option<u64> {
    paths.iter().find_map(|p| {
        collect_values_at_path(root, p)
            .into_iter()
            .find_map(Value::as_u64)
    })
}

fn extract_first_usize(root: &Value, paths: &[String]) -> Option<usize> {
    extract_first_u64(root, paths).and_then(|v| usize::try_from(v).ok())
}

fn extract_generic_sse_tool_calls(
    val: &Value,
    depth: usize,
    out: &mut Vec<StreamedToolCall>,
) -> Result<(), ProtoError> {
    if depth > MAX_JSON_DEPTH {
        return Err(ProtoError::DepthLimitExceeded);
    }
    match val {
        Value::Object(map) => {
            if let Some(Value::Array(calls)) = map.get("tool_calls") {
                for (pos, call) in calls.iter().enumerate() {
                    push_generic_tool_obj(call, pos, out)?;
                }
            }
            if let Some(tu) = map.get("toolUse").or_else(|| map.get("functionCall")) {
                push_generic_tool_obj(tu, out.len(), out)?;
            }
            if matches!(
                map.get("type").and_then(Value::as_str),
                Some("tool_use" | "function_call")
            ) && let Some(name) = map.get("name").and_then(Value::as_str)
            {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    if out.len() >= MAX_TOOL_CALLS {
                        return Err(ProtoError::PayloadTooLarge);
                    }
                    let call_id = map
                        .get("id")
                        .or_else(|| map.get("call_id"))
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    out.push(StreamedToolCall {
                        index: out.len(),
                        call_id,
                        name: Some(trimmed.to_owned()),
                        arguments_delta: String::new(),
                    });
                }
            }
            let next_depth = depth.saturating_add(1);
            for child in map.values() {
                extract_generic_sse_tool_calls(child, next_depth, out)?;
            }
        }
        Value::Array(arr) => {
            let next_depth = depth.saturating_add(1);
            for item in arr {
                extract_generic_sse_tool_calls(item, next_depth, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn push_generic_tool_obj(
    val: &Value,
    pos: usize,
    out: &mut Vec<StreamedToolCall>,
) -> Result<(), ProtoError> {
    let Some(obj) = val.as_object() else {
        return Ok(());
    };
    let direct = obj.get("name").and_then(Value::as_str);
    let nested = obj
        .get("function")
        .and_then(Value::as_object)
        .and_then(|f| f.get("name"))
        .and_then(Value::as_str);
    let Some(raw_name) = direct.or(nested) else {
        return Ok(());
    };
    let trimmed = raw_name.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if out.len() >= MAX_TOOL_CALLS {
        return Err(ProtoError::PayloadTooLarge);
    }
    let call_id = obj
        .get("id")
        .or_else(|| obj.get("call_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let index = obj
        .get("index")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(pos);
    out.push(StreamedToolCall {
        index,
        call_id,
        name: Some(trimmed.to_owned()),
        arguments_delta: String::new(),
    });
    Ok(())
}
