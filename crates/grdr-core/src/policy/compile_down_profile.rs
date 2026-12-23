// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Parses the compile-down target profiles an agent or tool declares in
//! `packs/lists/compile-targets.yaml`: the renderer kind and the keys its output uses.

use std::collections::{BTreeMap, BTreeSet};

use grdr_discover::yaml::{YamlValue, parse_yaml};

use super::PolicyError;
use super::compile_down_targets::{
    CompileTargetProfile, DenyTools, ExecRuleLayout, McpDenyLayout, SettingValue,
    TargetRenderFormat, TargetRenderer, TomlLayout,
};

const COMPILE_TARGETS_FORMAT: &str = "grdr.compile-targets.v1";
const DENY_PATH_SEPARATOR: char = '.';
const TOP_LEVEL_KEYS: [&str; 3] = ["format", "pack_id", "targets"];
const TARGET_KEYS: [&str; 16] = [
    "id",
    "format",
    "renderer",
    "default",
    "schema",
    "verdict_token",
    "supports_allow_overrides",
    "supports_exec_rules",
    "settings",
    "deny_path",
    "read_tool",
    "write_tool",
    "exec_tool",
    "net_tool",
    "exec_pattern_suffix",
    "exec_rules",
];
const EXEC_RULES_KEYS: [&str; 4] = ["table", "decision_key", "decision", "pattern_key"];
const MCP_DENY_KEYS: [&str; 2] = ["table", "key"];

type Fields = BTreeMap<String, YamlValue>;

/// Parses CM-13 native compile-down target profiles from YAML pack data.
pub fn parse_compile_targets_yaml(
    yaml_src: &str,
) -> Result<Vec<CompileTargetProfile>, PolicyError> {
    let doc = parse_yaml(yaml_src).map_err(|e| {
        invalid(
            "compile-targets",
            format!("invalid compile-targets YAML: {e}"),
        )
    })?;
    let Some(doc_map) = doc.as_map() else {
        return Err(invalid(
            "compile-targets",
            "compile-targets YAML root must be a mapping".into(),
        ));
    };
    reject_unknown_keys(doc_map, &TOP_LEVEL_KEYS, "compile-targets", "root")?;
    if doc.get("format").and_then(YamlValue::as_str) != Some(COMPILE_TARGETS_FORMAT) {
        return Err(invalid(
            "compile-targets",
            "compile-targets YAML missing expected `format` header".into(),
        ));
    }
    let Some(items) = doc.get("targets").and_then(YamlValue::as_seq) else {
        return Err(invalid(
            "compile-targets",
            "compile-targets YAML missing `targets` sequence".into(),
        ));
    };
    let mut profiles = Vec::with_capacity(items.len());
    let mut seen_ids = BTreeSet::new();
    let mut default_renderers = BTreeSet::new();
    for entry in items {
        let Some(map) = entry.as_map() else {
            return Err(invalid(
                "compile-targets",
                "target profile entry must be mapping".into(),
            ));
        };
        let profile = parse_profile(map)?;
        if !seen_ids.insert(profile.id.clone()) {
            return Err(invalid(
                &profile.id,
                format!("duplicate compile target id `{}`", profile.id),
            ));
        }
        if profile.is_default {
            let renderer_key = format!("{:?}", profile.renderer);
            if !default_renderers.insert(renderer_key) {
                return Err(invalid(
                    &profile.id,
                    format!(
                        "multiple default compile targets declared for renderer {:?}",
                        profile.renderer
                    ),
                ));
            }
        }
        profiles.push(profile);
    }
    Ok(profiles)
}

fn parse_profile(map: &Fields) -> Result<CompileTargetProfile, PolicyError> {
    let id = map
        .get("id")
        .and_then(YamlValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| invalid("compile-targets", "target profile missing `id`".into()))?
        .to_owned();
    for key in map.keys() {
        if key != "mcp_deny" && !TARGET_KEYS.contains(&key.as_str()) {
            return Err(invalid(
                &id,
                format!("unknown compile target field `{key}`"),
            ));
        }
    }
    let format = match opt_str(map, "format", &id)?.as_deref().unwrap_or("yaml") {
        "json" => TargetRenderFormat::Json,
        "toml" => TargetRenderFormat::Toml,
        "yaml" => TargetRenderFormat::Yaml,
        other => {
            return Err(invalid(
                &id,
                format!("unsupported compile target format `{other}`"),
            ));
        }
    };
    let renderer = match opt_str(map, "renderer", &id)?
        .as_deref()
        .unwrap_or("generic")
    {
        "generic" => TargetRenderer::Generic,
        "json-settings" => TargetRenderer::JsonSettings,
        "toml-config" => TargetRenderer::TomlConfig,
        other => {
            return Err(invalid(
                &id,
                format!("unsupported compile target renderer `{other}`"),
            ));
        }
    };
    let profile = CompileTargetProfile {
        format,
        renderer,
        is_default: opt_bool(map, "default", &id)?.unwrap_or(false),
        schema: opt_str(map, "schema", &id)?.unwrap_or_default(),
        verdict_token: opt_str(map, "verdict_token", &id)?.unwrap_or_else(|| "deny".into()),
        supports_allow_overrides: opt_bool(map, "supports_allow_overrides", &id)?.unwrap_or(false),
        supports_exec_rules: opt_bool(map, "supports_exec_rules", &id)?.unwrap_or(true),
        tools: DenyTools {
            read: opt_str(map, "read_tool", &id)?.unwrap_or_default(),
            write: opt_str(map, "write_tool", &id)?.unwrap_or_default(),
            exec: opt_str(map, "exec_tool", &id)?.unwrap_or_default(),
            net: opt_str(map, "net_tool", &id)?.unwrap_or_default(),
            exec_suffix: opt_str(map, "exec_pattern_suffix", &id)?.unwrap_or_default(),
        },
        settings: parse_settings(map, &id)?,
        deny_path: parse_deny_path(map, &id)?,
        toml_layout: parse_toml_layout(map, &id)?,
        id,
    };
    check_renderer_fields(&profile)?;
    Ok(profile)
}

fn check_renderer_fields(profile: &CompileTargetProfile) -> Result<(), PolicyError> {
    let id = profile.id.as_str();
    match profile.renderer {
        TargetRenderer::Generic => Ok(()),
        TargetRenderer::JsonSettings => {
            if profile.format != TargetRenderFormat::Json {
                return Err(invalid(
                    id,
                    "renderer `json-settings` requires `format: json`".into(),
                ));
            }
            let Some(first) = profile.deny_path.first() else {
                return Err(invalid(
                    id,
                    "renderer `json-settings` needs `deny_path`".into(),
                ));
            };
            if profile.settings.keys().any(|k| k.trim().is_empty()) {
                return Err(invalid(
                    id,
                    "renderer `json-settings` setting keys must be non-empty".into(),
                ));
            }
            let tools = &profile.tools;
            let tool_fields = [
                ("read_tool", &tools.read),
                ("write_tool", &tools.write),
                ("exec_tool", &tools.exec),
                ("net_tool", &tools.net),
                ("exec_pattern_suffix", &tools.exec_suffix),
            ];
            for (label, value) in tool_fields {
                if value.is_empty() {
                    return Err(invalid(
                        id,
                        format!("renderer `json-settings` needs non-empty `{label}`"),
                    ));
                }
                if value.contains(['(', ')', '\r', '\n', '\0']) {
                    return Err(invalid(
                        id,
                        format!("`{label}` contains forbidden grammar or control character"),
                    ));
                }
            }
            if profile.settings.contains_key(first) {
                return Err(invalid(
                    id,
                    format!("setting `{first}` collides with the start of `deny_path`"),
                ));
            }
            Ok(())
        }
        TargetRenderer::TomlConfig => {
            if profile.format != TargetRenderFormat::Toml {
                return Err(invalid(
                    id,
                    "renderer `toml-config` requires `format: toml`".into(),
                ));
            }
            let Some(layout) = &profile.toml_layout else {
                return Err(invalid(
                    id,
                    "renderer `toml-config` needs `exec_rules` and `mcp_deny`".into(),
                ));
            };
            let names = profile.settings.keys().map(String::as_str).chain([
                layout.exec_rules.table.as_str(),
                layout.exec_rules.decision_key.as_str(),
                layout.exec_rules.pattern_key.as_str(),
                layout.mcp_deny.table.as_str(),
                layout.mcp_deny.key.as_str(),
            ]);
            if let Some(bad) = names.into_iter().find(|name| !is_bare_toml_key(name)) {
                return Err(invalid(
                    id,
                    format!("`{bad}` is not a bare TOML key (letters, digits, `_`, `-`)"),
                ));
            }
            if layout.exec_rules.table == layout.mcp_deny.table {
                return Err(invalid(
                    id,
                    "`exec_rules.table` and `mcp_deny.table` cannot collide".into(),
                ));
            }
            if layout.exec_rules.decision_key == layout.exec_rules.pattern_key {
                return Err(invalid(
                    id,
                    "`exec_rules.decision_key` and `exec_rules.pattern_key` cannot collide".into(),
                ));
            }
            if profile.settings.contains_key(&layout.exec_rules.table)
                || profile.settings.contains_key(&layout.mcp_deny.table)
            {
                return Err(invalid(
                    id,
                    "a TOML `settings` key collides with `exec_rules.table` or `mcp_deny.table`"
                        .into(),
                ));
            }
            Ok(())
        }
    }
}

pub(super) fn is_bare_toml_key(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fn reject_unknown_keys(
    map: &Fields,
    allowed: &[&str],
    id: &str,
    section: &str,
) -> Result<(), PolicyError> {
    if let Some(bad) = map.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(invalid(
            id,
            format!("unknown compile target field `{bad}` in `{section}`"),
        ));
    }
    Ok(())
}

fn parse_settings(map: &Fields, id: &str) -> Result<BTreeMap<String, SettingValue>, PolicyError> {
    let Some(raw) = map.get("settings") else {
        return Ok(BTreeMap::new());
    };
    let entries = raw.as_map().ok_or_else(|| {
        invalid(
            id,
            "target profile field `settings` must be a mapping".into(),
        )
    })?;
    entries
        .iter()
        .map(|(key, value)| {
            let parsed = match value {
                YamlValue::Str(text) => SettingValue::Text(text.clone()),
                YamlValue::Bool(flag) => SettingValue::Flag(*flag),
                _ => {
                    return Err(invalid(
                        id,
                        format!("setting `{key}` must be a string or a boolean"),
                    ));
                }
            };
            Ok((key.clone(), parsed))
        })
        .collect()
}

fn parse_deny_path(map: &Fields, id: &str) -> Result<Vec<String>, PolicyError> {
    let Some(raw) = opt_str(map, "deny_path", id)? else {
        return Ok(Vec::new());
    };
    let segments: Vec<String> = raw.split(DENY_PATH_SEPARATOR).map(str::to_owned).collect();
    if segments.iter().any(String::is_empty) {
        return Err(invalid(
            id,
            format!("`deny_path` `{raw}` has an empty segment"),
        ));
    }
    Ok(segments)
}

fn parse_toml_layout(map: &Fields, id: &str) -> Result<Option<TomlLayout>, PolicyError> {
    let (Some(exec), Some(mcp)) = (map.get("exec_rules"), map.get("mcp_deny")) else {
        if map.contains_key("exec_rules") || map.contains_key("mcp_deny") {
            return Err(invalid(
                id,
                "both `exec_rules` and `mcp_deny` must be declared together".into(),
            ));
        }
        return Ok(None);
    };
    let exec = nested(exec, "exec_rules", id)?;
    let mcp = nested(mcp, "mcp_deny", id)?;
    reject_unknown_keys(exec, &EXEC_RULES_KEYS, id, "exec_rules")?;
    reject_unknown_keys(mcp, &MCP_DENY_KEYS, id, "mcp_deny")?;
    Ok(Some(TomlLayout {
        exec_rules: ExecRuleLayout {
            table: required(exec, "table", id)?,
            decision_key: required(exec, "decision_key", id)?,
            decision: required(exec, "decision", id)?,
            pattern_key: required(exec, "pattern_key", id)?,
        },
        mcp_deny: McpDenyLayout {
            table: required(mcp, "table", id)?,
            key: required(mcp, "key", id)?,
        },
    }))
}

fn nested<'a>(value: &'a YamlValue, key: &str, id: &str) -> Result<&'a Fields, PolicyError> {
    value.as_map().ok_or_else(|| {
        invalid(
            id,
            format!("target profile field `{key}` must be a mapping"),
        )
    })
}

fn required(map: &Fields, key: &str, id: &str) -> Result<String, PolicyError> {
    opt_str(map, key, id)?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid(id, format!("target profile is missing `{key}`")))
}

fn opt_str(map: &Fields, key: &str, id: &str) -> Result<Option<String>, PolicyError> {
    match map.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| Some(s.to_owned()))
            .ok_or_else(|| invalid(id, format!("target profile field `{key}` must be a string"))),
    }
}

fn opt_bool(map: &Fields, key: &str, id: &str) -> Result<Option<bool>, PolicyError> {
    match map.get(key) {
        None => Ok(None),
        Some(v) => v.as_bool().map(Some).ok_or_else(|| {
            invalid(
                id,
                format!("target profile field `{key}` must be a boolean"),
            )
        }),
    }
}

fn invalid(rule_id: &str, detail: String) -> PolicyError {
    PolicyError::ValidationFailed {
        rule_id: rule_id.to_owned(),
        detail,
    }
}
