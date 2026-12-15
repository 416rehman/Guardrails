// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Parses an agent manifest's optional `hook.format` block and required `observe_response`.

use std::collections::BTreeMap;

use serde_json::Value;

use grdr_core::detect::yaml::YamlValue;
use grdr_model::CodedError;

use crate::catalogue::{HookFormat, ObserveResponse};
use crate::catalogue_parse::{cat_err, clean_str_list, opt_clean_str};
use crate::hook_dialects::HookResponseFormat;

pub const FORBIDDEN_OBSERVE_TOKENS: [&str; 7] = [
    "allow",
    "deny",
    "block",
    "ask",
    "permissiondecision",
    "continue",
    "decision",
];

pub(crate) fn parse_hook_format(
    hook_map: &BTreeMap<String, YamlValue>,
    id: &str,
) -> Result<Option<HookFormat>, CodedError> {
    let Some(raw) = opt_clean_str(hook_map, "response_format", "GRDR-AGENTS-0004")? else {
        let stray = [
            "modify_field",
            "default_event",
            "event_hints",
            "tool_hints",
            "observe_response",
        ]
        .into_iter()
        .find(|key| hook_map.contains_key(*key));
        return match stray {
            Some(key) => Err(cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` sets hook.{key} without hook.response_format"),
            )),
            None => Ok(None),
        };
    };
    let response_format = HookResponseFormat::from_id(&raw).ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` names unknown hook.response_format `{raw}`"),
        )
    })?;
    let default_event =
        opt_clean_str(hook_map, "default_event", "GRDR-AGENTS-0004")?.ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` sets hook.response_format without hook.default_event"),
            )
        })?;
    let observe_response = parse_observe_response(hook_map, id, response_format)?;
    Ok(Some(HookFormat {
        response_format,
        observe_response,
        modify_field: opt_clean_str(hook_map, "modify_field", "GRDR-AGENTS-0004")?
            .unwrap_or_default(),
        default_event,
        event_hints: clean_str_list(hook_map, "event_hints", "GRDR-AGENTS-0004")?,
        tool_hints: clean_str_list(hook_map, "tool_hints", "GRDR-AGENTS-0004")?,
    }))
}

fn parse_observe_response(
    hook_map: &BTreeMap<String, YamlValue>,
    id: &str,
    response_format: HookResponseFormat,
) -> Result<ObserveResponse, CodedError> {
    let map = hook_map
        .get("observe_response")
        .and_then(YamlValue::as_map)
        .ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` sets hook.response_format without hook.observe_response"),
            )
        })?;
    let stdout_val = map.get("stdout").ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` hook.observe_response missing `stdout`"),
        )
    })?;
    let stdout = stdout_val.as_str().ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` hook.observe_response.stdout must be a string"),
        )
    })?;
    if stdout.chars().any(char::is_control) {
        return Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` hook.observe_response.stdout contains control character"),
        ));
    }
    if let Some(forbidden) = find_forbidden_observe_token(stdout) {
        return Err(verdict_token_err(id, forbidden));
    }
    if response_format.expects_json_stdout() && !stdout.is_empty() {
        let parsed = serde_json::from_str::<Value>(stdout).map_err(|err| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` hook.observe_response.stdout is not valid JSON: {err}"),
            )
        })?;
        if !parsed.is_object() {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` hook.observe_response.stdout must be a JSON object"),
            ));
        }
        if let Some(forbidden) = find_forbidden_in_json(&parsed) {
            return Err(verdict_token_err(id, forbidden));
        }
    }
    let exit_raw = map
        .get("exit_code")
        .and_then(YamlValue::as_i64)
        .ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` hook.observe_response missing integer `exit_code`"),
            )
        })?;
    if exit_raw != 0 {
        return Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` hook.observe_response.exit_code must be 0"),
        ));
    }
    Ok(ObserveResponse {
        stdout: stdout.to_owned(),
        exit_code: 0,
    })
}

fn verdict_token_err(id: &str, forbidden: &str) -> CodedError {
    cat_err(
        "GRDR-AGENTS-0004",
        format!("agent `{id}` hook.observe_response.stdout contains verdict token `{forbidden}`"),
    )
}

fn find_forbidden_observe_token(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    FORBIDDEN_OBSERVE_TOKENS
        .iter()
        .copied()
        .find(|token| lower.contains(*token))
}

fn find_forbidden_in_json(value: &Value) -> Option<&'static str> {
    match value {
        Value::String(text) => find_forbidden_observe_token(text),
        Value::Array(items) => items.iter().find_map(find_forbidden_in_json),
        Value::Object(map) => map.iter().find_map(|(key, val)| {
            find_forbidden_observe_token(key).or_else(|| find_forbidden_in_json(val))
        }),
        Value::Null | Value::Bool(_) | Value::Number(_) => None,
    }
}
