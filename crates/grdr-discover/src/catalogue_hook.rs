// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Parsing and layout validation for `hook.install_layout`, `hook.script`, and `hook.all_events`.

use std::collections::BTreeMap;

use grdr_model::CodedError;

use crate::catalogue::{HookInstallLayout, embedded_hook_script};
use crate::catalogue_parse::{cat_err, opt_clean_str, opt_str};
use crate::yaml::YamlValue;

pub const ARGV_SHELL_PLACEHOLDER: &str = "{argv_shell}";
pub const ARGV_JSON_PLACEHOLDER: &str = "{argv_json}";
pub const EVENT_JSON_PLACEHOLDER: &str = "{event_json}";
pub const TIMEOUT_MS_PLACEHOLDER: &str = "{timeout_ms}";
pub const MANAGED_MARKER_SH: &str = "# grdr-managed-hook";
pub const MANAGED_MARKER_JS: &str = "// grdr-managed-hook";

/// Whether a script carries the ownership marker and every placeholder its layout requires.
#[must_use]
pub fn script_valid_for_layout(layout: HookInstallLayout, text: &str) -> bool {
    if !has_managed_marker(text) {
        return false;
    }
    match layout {
        HookInstallLayout::PerEventExecutable => {
            text.contains(ARGV_SHELL_PLACEHOLDER) && !text.contains("{command}")
        }
        HookInstallLayout::PluginModule => {
            text.contains(ARGV_JSON_PLACEHOLDER)
                && text.contains(EVENT_JSON_PLACEHOLDER)
                && text.contains(TIMEOUT_MS_PLACEHOLDER)
        }
        HookInstallLayout::JsonFile => false,
    }
}

/// Whether a script carries the Guardrails managed-hook marker line.
#[must_use]
pub fn has_managed_marker(text: &str) -> bool {
    text.lines()
        .any(|line| matches!(line.trim(), MANAGED_MARKER_SH | MANAGED_MARKER_JS))
}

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

/// Validates a whole-file layout script exists and holds the marker and placeholders it needs.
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
    if !script_valid_for_layout(layout, text) {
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
