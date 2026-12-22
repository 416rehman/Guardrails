// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Matcher and event-binding checks for installed hook configuration entries.

use serde_json::Value;

use crate::catalogue::{AgentManifest, HookEntryStyle};
use crate::install_entries::format_hook_command;
use crate::parse::{
    discovery_json_max_depth, json_value_contains_hook_command_with_depth, runs_hook_command,
};

const COMMAND_KEYS: [&str; 3] = ["command", "cmd", "script"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HookEntryAudit {
    pub(crate) installed: bool,
    pub(crate) stale_matcher: bool,
    pub(crate) outdated_events: Vec<String>,
}

pub(crate) fn expected_matcher_for(manifest: &AgentManifest) -> Option<&str> {
    match manifest.hook.entry_style {
        HookEntryStyle::MatcherHooks | HookEntryStyle::TomlHook => {
            Some(manifest.hook.matcher.as_deref().unwrap_or(".*"))
        }
        HookEntryStyle::CommandItem | HookEntryStyle::None => None,
    }
}

pub(crate) fn entry_matcher_matches(item: &Value, expected_matcher: Option<&str>) -> bool {
    let Some(expected) = expected_matcher else {
        return true;
    };
    item.get("matcher").and_then(Value::as_str) == Some(expected)
}

fn command_has_expected_binding(
    val: &Value,
    hook_command: &str,
    manifest: &AgentManifest,
    event_key: &str,
) -> bool {
    let Some(text) = val.as_str() else {
        return false;
    };
    let expected = format_hook_command(manifest, hook_command, event_key);
    let expected_tokens: Vec<&str> = expected.split_whitespace().collect();
    let actual_tokens: Vec<&str> = text.split_whitespace().collect();
    let Some(flag_tokens) = expected_tokens.get(1..) else {
        return false;
    };
    actual_tokens.len() >= expected_tokens.len() && actual_tokens.ends_with(flag_tokens)
}

fn our_commands_have_binding(
    item: &Value,
    hook_command: &str,
    manifest: &AgentManifest,
    event_key: &str,
) -> bool {
    match item {
        Value::Object(map) => map.iter().all(|(key, val)| {
            if COMMAND_KEYS.contains(&key.as_str()) && runs_hook_command(val, hook_command) {
                command_has_expected_binding(val, hook_command, manifest, event_key)
            } else {
                our_commands_have_binding(val, hook_command, manifest, event_key)
            }
        }),
        Value::Array(items) => items
            .iter()
            .all(|val| our_commands_have_binding(val, hook_command, manifest, event_key)),
        _ => true,
    }
}

pub(crate) fn audit_installed_entries(
    root: &Value,
    manifest: &AgentManifest,
    root_key: &str,
    hook_command: &str,
) -> Result<HookEntryAudit, String> {
    let mut audit = HookEntryAudit::default();
    let Some(hooks_obj) = root.get(root_key).and_then(Value::as_object) else {
        return Ok(audit);
    };
    let max_depth = discovery_json_max_depth().map_err(|e| e.to_string())?;
    let expected_matcher = expected_matcher_for(manifest);
    for event_key in &manifest.hook.events {
        let Some(items) = hooks_obj.get(event_key.as_str()).and_then(Value::as_array) else {
            audit.outdated_events.push(event_key.clone());
            continue;
        };
        let ours: Vec<&Value> = items
            .iter()
            .filter(|item| {
                json_value_contains_hook_command_with_depth(item, hook_command, max_depth)
            })
            .collect();
        if ours.is_empty() {
            audit.outdated_events.push(event_key.clone());
            continue;
        }
        audit.installed = true;
        let matcher_stale = ours
            .iter()
            .any(|item| !entry_matcher_matches(item, expected_matcher));
        let binding_stale = ours
            .iter()
            .any(|item| !our_commands_have_binding(item, hook_command, manifest, event_key));
        if matcher_stale {
            audit.stale_matcher = true;
        }
        if matcher_stale || binding_stale {
            audit.outdated_events.push(event_key.clone());
        }
    }
    Ok(audit)
}
