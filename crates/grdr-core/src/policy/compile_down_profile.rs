// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Parses the compile-down target profiles an agent or tool declares in
//! `packs/lists/compile-targets.yaml`: the renderer kind and the keys its output uses.

use std::collections::BTreeMap;

use grdr_discover::yaml::{YamlValue, parse_yaml};

use super::PolicyError;
use super::compile_down_targets::{
    CompileTargetProfile, DenyTools, ExecRuleLayout, McpDenyLayout, SettingValue,
    TargetRenderFormat, TargetRenderer, TomlLayout,
};

const COMPILE_TARGETS_FORMAT: &str = "grdr.compile-targets.v1";
const DENY_PATH_SEPARATOR: char = '.';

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
    for entry in items {
        let Some(map) = entry.as_map() else {
            return Err(invalid(
                "compile-targets",
                "target profile entry must be mapping".into(),
            ));
        };
        profiles.push(parse_profile(map)?);
    }
    Ok(profiles)
}

fn parse_profile(map: &Fields) -> Result<CompileTargetProfile, PolicyError> {
    let id = map
        .get("id")
        .and_then(YamlValue::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("compile-targets", "target profile missing `id`".into()))?
        .to_owned();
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
            let Some(first) = profile.deny_path.first() else {
                return Err(invalid(
                    id,
                    "renderer `json-settings` needs `deny_path`".into(),
                ));
            };
            let tools = &profile.tools;
            if [
                &tools.read,
                &tools.write,
                &tools.exec,
                &tools.net,
                &tools.exec_suffix,
            ]
            .iter()
            .any(|name| name.is_empty())
            {
                return Err(invalid(
                    id,
                    "renderer `json-settings` needs `read_tool`, `write_tool`, `exec_tool`, `net_tool` and `exec_pattern_suffix`".into(),
                ));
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
            match names.into_iter().find(|name| !is_bare_toml_key(name)) {
                Some(bad) => Err(invalid(
                    id,
                    format!("`{bad}` is not a bare TOML key (letters, digits, `_`, `-`)"),
                )),
                None => Ok(()),
            }
        }
    }
}

fn is_bare_toml_key(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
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
        return Ok(None);
    };
    let exec = nested(exec, "exec_rules", id)?;
    let mcp = nested(mcp, "mcp_deny", id)?;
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
