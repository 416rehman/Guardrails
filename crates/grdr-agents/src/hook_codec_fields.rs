// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Hook payload field extraction and cross-scope conflict checks aligned with `grdr-hook`.

use std::borrow::Cow;

use serde_json::{Map, Value};

use grdr_model::ActionClass;

use crate::hook_codec::classify_action;
use crate::hook_dialects::HookDialectTable;

pub(crate) struct ExtractedHookFields {
    pub(crate) event: Option<String>,
    pub(crate) tool: Option<String>,
    pub(crate) mcp_servers: Vec<String>,
    pub(crate) commands: Vec<String>,
    pub(crate) file_paths: Vec<String>,
    pub(crate) urls: Vec<String>,
    pub(crate) prompts: Vec<String>,
    pub(crate) cwd: Option<String>,
}

struct SlotValues {
    values: Vec<String>,
    conflict: bool,
}

pub(crate) fn field_keys<'a>(
    table: &'a HookDialectTable,
    slot: &str,
    root_scope: bool,
) -> &'a [String] {
    table
        .fields
        .get(slot)
        .map(|k| {
            if root_scope {
                k.root.as_slice()
            } else {
                k.tool_input.as_slice()
            }
        })
        .unwrap_or(&[])
}

pub(crate) fn first_string_for_keys(
    obj: &Map<String, Value>,
    keys: &[String],
    trim_val: bool,
) -> Option<String> {
    for key in keys {
        if let Some(val) = obj.get(key.as_str()).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(if trim_val {
                    trimmed.to_owned()
                } else {
                    val.to_owned()
                });
            }
        }
    }
    None
}

fn parse_obj_or_string(val: &Value) -> Result<Option<Cow<'_, Map<String, Value>>>, String> {
    if let Some(obj) = val.as_object() {
        return Ok(Some(Cow::Borrowed(obj)));
    }
    if let Some(raw_str) = val.as_str()
        && raw_str.trim_start().starts_with('{')
    {
        return match serde_json::from_str::<Value>(raw_str) {
            Ok(Value::Object(parsed)) => Ok(Some(Cow::Owned(parsed))),
            _ => Err("GRDR-AGENTS-0002: malformed stringified tool_input JSON".to_owned()),
        };
    }
    Ok(None)
}

struct ObjExtraction<'a> {
    obj: Option<Cow<'a, Map<String, Value>>>,
    conflict: bool,
}

fn extract_obj_for_keys<'a>(
    obj: &'a Map<String, Value>,
    keys: &[String],
) -> Result<ObjExtraction<'a>, String> {
    let mut found = None;
    let mut count = 0usize;
    for key in keys {
        let Some(val) = obj.get(key.as_str()) else {
            continue;
        };
        count = count.saturating_add(1);
        if found.is_none() {
            found = parse_obj_or_string(val)?;
        }
    }
    Ok(ObjExtraction {
        obj: found,
        conflict: count > 1,
    })
}

fn collect_slot_in_obj(
    obj: &Map<String, Value>,
    keys: &[String],
    trim: bool,
) -> (usize, Vec<String>) {
    let mut count = 0usize;
    let mut vals = Vec::new();
    for key in keys {
        let Some(val) = obj.get(key.as_str()) else {
            continue;
        };
        count = count.saturating_add(1);
        if let Some(text) = val.as_str() {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                vals.push(if trim {
                    trimmed.to_owned()
                } else {
                    text.to_owned()
                });
            }
        }
    }
    (count, vals)
}

fn extract_slot(
    root_obj: &Map<String, Value>,
    input_obj: Option<&Map<String, Value>>,
    params_obj: Option<&Map<String, Value>>,
    table: &HookDialectTable,
    slot: &str,
) -> SlotValues {
    let in_keys = field_keys(table, slot, false);
    let (in_count, in_vals) =
        input_obj.map_or((0, Vec::new()), |o| collect_slot_in_obj(o, in_keys, false));
    let (pa_count, pa_vals) =
        params_obj.map_or((0, Vec::new()), |o| collect_slot_in_obj(o, in_keys, false));
    let mut values = Vec::new();
    for val in in_vals.into_iter().chain(pa_vals) {
        if !values.contains(&val) {
            values.push(val);
        }
    }
    if values.is_empty() {
        values = collect_slot_in_obj(root_obj, field_keys(table, slot, true), false).1;
    }
    SlotValues {
        values,
        conflict: in_count > 1 || pa_count > 1 || (in_count > 0 && pa_count > 0),
    }
}

pub(crate) fn extract_fields(
    root_obj: &Map<String, Value>,
    table: &HookDialectTable,
) -> Result<ExtractedHookFields, String> {
    let input_ext = extract_obj_for_keys(root_obj, field_keys(table, "tool_input", true))?;
    if input_ext.conflict {
        return Err(
            "GRDR-AGENTS-0002: ambiguous hook payload: two keys give the tool input".into(),
        );
    }
    let input_ref = input_ext.obj.as_deref();
    let params_ext = match input_ref {
        Some(obj) => extract_obj_for_keys(obj, field_keys(table, "tool_input", false))?,
        None => ObjExtraction {
            obj: None,
            conflict: false,
        },
    };
    let params_ref = params_ext.obj.as_deref();
    let params_alias_conflict = params_ext.conflict;
    let event =
        first_string_for_keys(root_obj, field_keys(table, "event", true), true).or_else(|| {
            first_string_for_keys(root_obj, field_keys(table, "fallback_event", true), true)
        });
    let tool_keys = field_keys(table, "tool", false);
    let root_tool = first_string_for_keys(root_obj, field_keys(table, "tool", true), true);
    let (in_tool_n, in_tools) =
        input_ref.map_or((0, Vec::new()), |o| collect_slot_in_obj(o, tool_keys, true));
    let (pa_tool_n, pa_tools) =
        params_ref.map_or((0, Vec::new()), |o| collect_slot_in_obj(o, tool_keys, true));
    if root_tool.is_none() && (in_tool_n > 1 || (in_tools.is_empty() && pa_tool_n > 1)) {
        return Err("GRDR-AGENTS-0002: ambiguous hook payload: two keys give the tool name".into());
    }
    let tool = root_tool
        .clone()
        .or_else(|| in_tools.first().cloned())
        .or_else(|| pa_tools.first().cloned());

    let mcp_server = extract_slot(root_obj, input_ref, params_ref, table, "mcp_server");
    let command = extract_slot(root_obj, input_ref, params_ref, table, "command");
    let file_path = extract_slot(root_obj, input_ref, params_ref, table, "file_path");
    let mut url = extract_slot(root_obj, input_ref, params_ref, table, "url");
    if url.values.is_empty() {
        let query = input_ref
            .into_iter()
            .chain(params_ref)
            .find_map(|obj| obj.get("query").and_then(Value::as_str))
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned);
        if let Some(q) = query {
            url.values.push(q);
        }
    }
    let cwd = extract_slot(root_obj, input_ref, params_ref, table, "cwd");
    let prompt = extract_slot(root_obj, input_ref, params_ref, table, "prompt");

    let action_class = classify_action(
        table,
        tool.as_deref().unwrap_or(""),
        event.as_deref().unwrap_or(""),
        !url.values.is_empty(),
    );
    if !matches!(action_class, ActionClass::McpCall | ActionClass::McpConnect) {
        let nested_tool_clash = root_tool.is_none()
            && (pa_tool_n > 1
                || matches!((in_tools.first(), pa_tools.first()), (Some(a), Some(b)) if a != b));
        if nested_tool_clash {
            return Err(
                "GRDR-AGENTS-0002: ambiguous hook payload: two keys give the tool name".into(),
            );
        }
        if params_alias_conflict {
            return Err(
                "GRDR-AGENTS-0002: ambiguous hook payload: two keys give the tool input".into(),
            );
        }
        for (label, slot) in [
            ("MCP server", &mcp_server),
            ("command", &command),
            ("file path", &file_path),
            ("url", &url),
            ("working directory", &cwd),
            ("prompt", &prompt),
        ] {
            if slot.conflict {
                return Err(format!(
                    "GRDR-AGENTS-0002: ambiguous hook payload: two keys give the {label}"
                ));
            }
        }
    }
    Ok(ExtractedHookFields {
        event,
        tool,
        mcp_servers: mcp_server.values,
        commands: command.values,
        file_paths: file_path.values,
        urls: url.values,
        prompts: prompt.values,
        cwd: cwd.values.into_iter().next(),
    })
}
