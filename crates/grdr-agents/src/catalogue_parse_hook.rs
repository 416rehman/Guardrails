// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Parses an agent manifest's optional `hook.format` block and required `observe_response`.

use std::collections::BTreeMap;

use grdr_core::detect::yaml::YamlValue;
use grdr_model::CodedError;

use crate::catalogue::{HookFormat, ObserveResponse};
use crate::catalogue_parse::{cat_err, clean_str_list, opt_clean_str};
use crate::hook_dialects::HookResponseFormat;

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
    let observe_response = parse_observe_response(hook_map, id)?;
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
    let exit_raw = map
        .get("exit_code")
        .and_then(YamlValue::as_i64)
        .ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` hook.observe_response missing integer `exit_code`"),
            )
        })?;
    let exit_code = i32::try_from(exit_raw)
        .ok()
        .filter(|code| (0..=255).contains(code))
        .ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` hook.observe_response.exit_code must be within 0..=255"),
            )
        })?;
    Ok(ObserveResponse {
        stdout: stdout.to_owned(),
        exit_code,
    })
}
