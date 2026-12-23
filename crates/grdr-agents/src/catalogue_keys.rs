// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The fields a catalogue agent entry may hold, so a misspelt field fails to load instead of
//! falling back to a default.

use std::collections::BTreeMap;

use grdr_discover::yaml::YamlValue;
use grdr_model::CodedError;

use crate::catalogue_model_cred::{MODEL_CREDENTIAL_KEYS, VENDOR_LOGIN_KEYS};
use crate::catalogue_parse::cat_err;

pub const CATALOGUE_SCHEMA: &str = "grdr.catalogue/v1alpha1";

const TOP_KEYS: [&str; 18] = [
    "schema",
    "id",
    "aliases",
    "name",
    "vendor",
    "kind",
    "catalogue_tier",
    "support_tier",
    "icon",
    "macos_sandbox",
    "model_credential",
    "surfaces",
    "declared_action_classes",
    "containment_default",
    "adapter",
    "routes",
    "hook",
    "attribution",
];
const ICON_KEYS: [&str; 3] = ["simple_icon", "lucide", "tone"];
const MACOS_SANDBOX_KEYS: [&str; 2] = ["native_sandbox", "delegation_mode"];
const ROUTES_KEYS: [&str; 16] = [
    "binaries",
    "windows_exes",
    "wsl_harnesses",
    "cmdline_markers",
    "npm",
    "pypi",
    "vscode_extensions",
    "state_dirs",
    "config_paths",
    "admin_config_paths",
    "mcp_config_paths",
    "mcp_config_key",
    "env_markers",
    "net",
    "artifacts",
    "autonomy_flags",
];
const ADMIN_KEYS: [&str; 3] = ["macos", "linux", "windows"];
const ARTIFACT_KEYS: [&str; 8] = [
    "skills",
    "plugins",
    "rules",
    "commands",
    "subagents",
    "transcripts",
    "plugin_layout",
    "managed_artifacts",
];
const PLUGIN_LAYOUT_KEYS: [&str; 12] = [
    "manifest_file",
    "install_index",
    "marketplace_dirs",
    "marketplace_subdirs",
    "container_dirs",
    "enabled_settings_path",
    "enabled_settings_key",
    "skills_dir",
    "commands_dir",
    "agents_dir",
    "hooks_file",
    "mcp_config_file",
];
const MANAGED_ARTIFACT_KEYS: [&str; 5] = ["skills", "plugins", "rules", "commands", "subagents"];
const HOOK_KEYS: [&str; 24] = [
    "supported",
    "config_rel",
    "config_format",
    "install_layout",
    "script",
    "root_key",
    "version_field",
    "entry_style",
    "matcher",
    "entry_name",
    "events",
    "all_events",
    "payload_session_keys",
    "response_format",
    "block_signal",
    "observe_response",
    "modify_field",
    "default_event",
    "event_hints",
    "tool_hints",
    "timeout_ms",
    "timeout_unit_secs",
    "fail_mode",
    "mdm_ids",
];
const OBSERVE_RESPONSE_KEYS: [&str; 2] = ["stdout", "exit_code"];
const MDM_KEYS: [&str; 2] = ["plist_domain", "registry_subkey"];
const ATTRIBUTION_KEYS: [&str; 4] = [
    "default_scope",
    "min_attribution_grade",
    "exec_tags",
    "hosts",
];
const ATTRIBUTION_HOST_KEYS: [&str; 7] = [
    "surface",
    "shared_host",
    "exclusivity",
    "min_attribution_grade",
    "attribution_scope",
    "scope_by_os",
    "binding_mode",
];

/// Refuses an entry with a wrong schema, an unknown field at any level, or a nested block that is
/// not a map.
pub(crate) fn check_entry_keys(entry: &BTreeMap<String, YamlValue>) -> Result<(), CodedError> {
    let schema = entry
        .get("schema")
        .and_then(YamlValue::as_str)
        .unwrap_or("");
    if schema != CATALOGUE_SCHEMA {
        return Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("catalogue entry schema must be `{CATALOGUE_SCHEMA}`, found `{schema}`"),
        ));
    }
    let id = entry.get("id").and_then(YamlValue::as_str).unwrap_or("?");
    reject_unknown(entry, &TOP_KEYS, id, "")?;
    for (block, keys) in [
        ("icon", &ICON_KEYS[..]),
        ("macos_sandbox", &MACOS_SANDBOX_KEYS[..]),
        ("model_credential", &MODEL_CREDENTIAL_KEYS[..]),
        ("routes", &ROUTES_KEYS[..]),
        ("hook", &HOOK_KEYS[..]),
        ("attribution", &ATTRIBUTION_KEYS[..]),
    ] {
        let Some(map) = nested(entry, block, id)? else {
            continue;
        };
        reject_unknown(map, keys, id, block)?;
        if block == "attribution"
            && let Some(raw_hosts) = map.get("hosts")
        {
            let hosts = raw_hosts.as_seq().ok_or_else(|| {
                cat_err(
                    "GRDR-AGENTS-0004",
                    format!("agent `{id}`: `attribution.hosts` must be a YAML sequence"),
                )
            })?;
            for item in hosts {
                let host_map = item.as_map().ok_or_else(|| {
                    cat_err(
                        "GRDR-AGENTS-0004",
                        format!("agent `{id}`: `attribution.hosts` entry must be a YAML map"),
                    )
                })?;
                reject_unknown(host_map, &ATTRIBUTION_HOST_KEYS, id, "attribution.hosts")?;
            }
        }
        let children: &[(&str, &[&str])] = match block {
            "routes" => &[
                ("admin_config_paths", &ADMIN_KEYS),
                ("artifacts", &ARTIFACT_KEYS),
            ],
            "hook" => &[
                ("mdm_ids", &MDM_KEYS),
                ("observe_response", &OBSERVE_RESPONSE_KEYS),
            ],
            "model_credential" => &[("vendor_login", &VENDOR_LOGIN_KEYS)],
            _ => &[],
        };
        for (child, child_keys) in children {
            if let Some(inner) = nested(map, child, id)? {
                reject_unknown(inner, child_keys, id, &format!("{block}.{child}"))?;
                if block == "routes" && *child == "artifacts" {
                    for (sub, sub_keys) in [
                        ("plugin_layout", &PLUGIN_LAYOUT_KEYS[..]),
                        ("managed_artifacts", &MANAGED_ARTIFACT_KEYS[..]),
                    ] {
                        if let Some(nested_map) = nested(inner, sub, id)? {
                            reject_unknown(
                                nested_map,
                                sub_keys,
                                id,
                                &format!("routes.artifacts.{sub}"),
                            )?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn nested<'a>(
    map: &'a BTreeMap<String, YamlValue>,
    key: &str,
    id: &str,
) -> Result<Option<&'a BTreeMap<String, YamlValue>>, CodedError> {
    match map.get(key) {
        None => Ok(None),
        Some(val) => val.as_map().map(Some).ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}`: `{key}` must be a YAML map"),
            )
        }),
    }
}

fn reject_unknown(
    map: &BTreeMap<String, YamlValue>,
    allowed: &[&str],
    id: &str,
    block: &str,
) -> Result<(), CodedError> {
    match map.keys().find(|k| !allowed.contains(&k.as_str())) {
        None => Ok(()),
        Some(key) => {
            let path = if block.is_empty() {
                key.clone()
            } else {
                format!("{block}.{key}")
            };
            Err(cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` has unknown field `{path}`"),
            ))
        }
    }
}
