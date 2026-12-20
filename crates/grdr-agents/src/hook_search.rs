// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Search-tool field extraction from raw hook JSON into structured `ActionAttempt.attributes`.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::hook_codec::{MAX_HOOK_STDIN_BYTES, class_list, extract_fields};
use crate::hook_dialects::HookDialectTable;

pub(crate) fn strings_for_keys(obj: &Map<String, Value>, keys: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for key in keys {
        match obj.get(key.as_str()) {
            Some(Value::String(val)) if !val.trim().is_empty() => out.push(val.clone()),
            Some(Value::Array(items)) => {
                for item in items {
                    if let Some(val) = item.as_str()
                        && !val.trim().is_empty()
                    {
                        out.push(val.to_owned());
                    }
                }
            }
            _ => {}
        }
    }
    out
}

pub(crate) fn bool_for_keys(obj: &Map<String, Value>, keys: &[String]) -> bool {
    keys.iter().any(|key| match obj.get(key.as_str()) {
        Some(Value::Bool(v)) => *v,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    })
}

/// Returns true when `tool_name` matches a catalogue `read_exact` search/list tool.
pub fn is_search_tool(tool_name: &str) -> bool {
    HookDialectTable::embedded().is_ok_and(|table| is_search_tool_name(table, tool_name))
}

pub(crate) fn is_search_tool_name(table: &HookDialectTable, tool_name: &str) -> bool {
    let lower = tool_name.trim().to_ascii_lowercase();
    !lower.is_empty()
        && class_list(table, "read_exact")
            .iter()
            .any(|item| item == &lower)
}

pub(crate) fn build_search_attributes(
    table: &HookDialectTable,
    tool_raw: &str,
    search_globs: &[String],
    search_excludes: &[String],
    search_hidden: bool,
) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    if !tool_raw.trim().is_empty() {
        attrs.insert("tool.name".into(), tool_raw.to_owned());
    }
    if is_search_tool_name(table, tool_raw)
        || !search_globs.is_empty()
        || !search_excludes.is_empty()
        || search_hidden
    {
        attrs.insert("search.tool".into(), "true".into());
        if !search_globs.is_empty()
            && let Ok(json) = serde_json::to_string(search_globs)
        {
            attrs.insert("search.globs".into(), json);
        }
        if !search_excludes.is_empty()
            && let Ok(json) = serde_json::to_string(search_excludes)
        {
            attrs.insert("search.excludes".into(), json);
        }
        if search_hidden {
            attrs.insert("search.hidden".into(), "true".into());
        }
    }
    attrs
}

/// Extracts structured search-tool attributes (`search.tool`, `search.globs`, `search.excludes`,
/// `search.hidden`, `tool.name`) from a raw hook JSON sample.
pub fn extract_search_attributes(tool_name: &str, raw: &[u8]) -> BTreeMap<String, String> {
    let Ok(table) = HookDialectTable::embedded() else {
        return BTreeMap::new();
    };
    if raw.len() > MAX_HOOK_STDIN_BYTES {
        return BTreeMap::new();
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        return BTreeMap::new();
    };
    let clean_raw = text.trim_start_matches('\u{FEFF}');
    let Ok(Value::Object(root_obj)) = serde_json::from_str::<Value>(clean_raw) else {
        let mut attrs = BTreeMap::new();
        if is_search_tool_name(table, tool_name) {
            attrs.insert("tool.name".into(), tool_name.to_owned());
            attrs.insert("search.tool".into(), "true".into());
        }
        return attrs;
    };
    let fields = extract_fields(&root_obj, table);
    let effective_tool = fields
        .tool
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(tool_name);
    build_search_attributes(
        table,
        effective_tool,
        &fields.search_globs,
        &fields.search_excludes,
        fields.search_hidden,
    )
}
