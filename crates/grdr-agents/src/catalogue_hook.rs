// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Parsing of the `hook` block fields that say how an agent loads a hook and how it is answered.

use std::collections::BTreeMap;

use grdr_discover::yaml::YamlValue;
use grdr_model::CodedError;

use crate::catalogue::{HookInstallLayout, embedded_hook_script};
use crate::catalogue_parse::{cat_err, opt_clean_str, opt_str};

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
