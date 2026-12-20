// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Parsing of the `hook` block fields that say how an agent loads a hook and how it is answered.

use std::collections::BTreeMap;

use grdr_discover::yaml::YamlValue;
use grdr_model::CodedError;

use crate::catalogue::{HookFormat, HookInstallLayout, embedded_hook_script};
use crate::catalogue_parse::{cat_err, clean_str_list, opt_clean_str, opt_str};
use crate::hook_dialects::{BlockSignal, HookResponseFormat};

pub(crate) fn parse_install_layout(
    hook_map: &BTreeMap<String, YamlValue>,
    id: &str,
) -> Result<HookInstallLayout, CodedError> {
    match opt_str(hook_map, "install_layout").as_str() {
        "json-file" | "" => Ok(HookInstallLayout::JsonFile),
        "per-event-executable" => Ok(HookInstallLayout::PerEventExecutable),
        "plugin-module" => Ok(HookInstallLayout::PluginModule),
        other => Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("unknown hook.install_layout `{other}` in `{id}`"),
        )),
    }
}

/// The script a whole-file layout writes: it must exist and say where the hook command goes.
pub(crate) fn parse_hook_script(
    hook_map: &BTreeMap<String, YamlValue>,
    layout: HookInstallLayout,
    id: &str,
) -> Result<Option<String>, CodedError> {
    let name = opt_clean_str(hook_map, "script", "GRDR-AGENTS-0004")?;
    let (Some(name), false) = (&name, layout == HookInstallLayout::JsonFile) else {
        return match name {
            Some(_) => Err(cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` sets hook.script but installs a JSON file"),
            )),
            None if layout == HookInstallLayout::JsonFile => Ok(None),
            None => Err(cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` needs hook.script for its install_layout"),
            )),
        };
    };
    let text = embedded_hook_script(name).ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` names unknown hook.script `{name}`"),
        )
    })?;
    if !crate::install_layout::script_valid_for_layout(layout, text) {
        return Err(cat_err(
            "GRDR-AGENTS-0004",
            format!(
                "hook.script `{name}` of `{id}` is missing the ownership marker or required placeholders"
            ),
        ));
    }
    Ok(Some(name.clone()))
}

/// Every event the agent can report: the installed ones, then the observed ones.
pub(crate) fn all_registered_events(installed: &[String], observed: Vec<String>) -> Vec<String> {
    let mut all = installed.to_vec();
    all.extend(observed.into_iter().filter(|ev| !installed.contains(ev)));
    all
}

pub(crate) fn parse_hook_format(
    hook_map: &BTreeMap<String, YamlValue>,
    layout: HookInstallLayout,
    id: &str,
) -> Result<Option<HookFormat>, CodedError> {
    let Some(raw) = opt_clean_str(hook_map, "response_format", "GRDR-AGENTS-0004")? else {
        let stray = [
            "block_signal",
            "modify_field",
            "default_event",
            "event_hints",
            "tool_hints",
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
    let block_signal = match opt_clean_str(hook_map, "block_signal", "GRDR-AGENTS-0004")? {
        None => BlockSignal::default(),
        Some(raw) => BlockSignal::from_id(&raw).ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` names unknown hook.block_signal `{raw}`"),
            )
        })?,
    };
    if layout == HookInstallLayout::PluginModule && block_signal == BlockSignal::Reply {
        return Err(cat_err(
            "GRDR-AGENTS-0004",
            format!(
                "agent `{id}` cannot use hook.block_signal `reply` with hook.install_layout `plugin-module`"
            ),
        ));
    }
    let default_event =
        opt_clean_str(hook_map, "default_event", "GRDR-AGENTS-0004")?.ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` sets hook.response_format without hook.default_event"),
            )
        })?;
    Ok(Some(HookFormat {
        response_format,
        block_signal,
        modify_field: opt_clean_str(hook_map, "modify_field", "GRDR-AGENTS-0004")?
            .unwrap_or_default(),
        default_event,
        event_hints: clean_str_list(hook_map, "event_hints", "GRDR-AGENTS-0004")?,
        tool_hints: clean_str_list(hook_map, "tool_hints", "GRDR-AGENTS-0004")?,
    }))
}
