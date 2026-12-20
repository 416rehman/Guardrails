// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Strict YAML parsing for `packs/lists/content-sources.yaml` (`P14`).

use std::collections::BTreeMap;

use grdr_model::yaml::{YamlValue, parse_yaml};

use crate::analyze::content_sources::{
    CommandSourceRule, ContentSourceCatalog, PathSourceRule, RemotePolicy,
};
use crate::analyze::mcp_content::is_invisible_or_bidi_char;
use crate::analyze::pack_io::pack_list_max_bytes;

const CONTENT_SOURCES_FORMAT: &str = "grdr.content-sources.v1";
const MAX_COMMAND_RULES: usize = 256;
const MAX_PATH_RULES: usize = 256;
const MAX_PHRASES: usize = 512;
const MAX_ORG_ENTRIES: usize = 512;
const MAX_LIST_ITEMS: usize = 256;

pub(crate) fn parse_content_sources_yaml(raw_yaml: &str) -> Result<ContentSourceCatalog, String> {
    let max_bytes = usize::try_from(pack_list_max_bytes()?).unwrap_or(usize::MAX);
    if raw_yaml.len() > max_bytes {
        return Err("content-sources YAML exceeds byte limit".into());
    }
    let doc = parse_yaml(raw_yaml).map_err(|e| format!("invalid content-sources YAML: {e}"))?;
    let root = doc
        .as_map()
        .ok_or_else(|| "content-sources YAML root must be a mapping".to_owned())?;
    check_allowed_keys(
        root,
        &[
            "format",
            "pack_id",
            "org_remotes",
            "org_mcp_servers",
            "read_commands",
            "commands",
            "paths",
            "mcp_responses",
        ],
        "root",
    )?;

    let format = required_str(root, "format")?;
    if format != CONTENT_SOURCES_FORMAT {
        return Err(format!("unexpected content-sources format `{format}`"));
    }
    let pack_id = required_str(root, "pack_id")?;
    let org_remotes = optional_string_list(root, "org_remotes", MAX_ORG_ENTRIES)?;
    let org_mcp_servers = optional_string_list(root, "org_mcp_servers", MAX_ORG_ENTRIES)?;
    let read_commands = optional_string_list(root, "read_commands", MAX_LIST_ITEMS)?
        .into_iter()
        .collect();

    let commands = parse_command_rules(root.get("commands"))?;
    let paths = parse_path_rules(root.get("paths"))?;
    let (mcp_default_label, mcp_instruction_phrases) =
        parse_mcp_responses(root.get("mcp_responses"))?;

    Ok(ContentSourceCatalog {
        pack_id,
        org_remotes,
        org_mcp_servers,
        read_commands,
        commands,
        paths,
        mcp_default_label,
        mcp_instruction_phrases,
    })
}

fn parse_command_rules(val: Option<&YamlValue>) -> Result<Vec<CommandSourceRule>, String> {
    let seq = val
        .and_then(YamlValue::as_seq)
        .ok_or_else(|| "content-sources missing `commands` sequence".to_owned())?;
    if seq.len() > MAX_COMMAND_RULES {
        return Err(format!(
            "content-sources `commands` exceeds {MAX_COMMAND_RULES} entries"
        ));
    }
    let mut rules = Vec::with_capacity(seq.len());
    for item in seq {
        let map = item
            .as_map()
            .ok_or_else(|| "content-sources command entry must be a mapping".to_owned())?;
        check_allowed_keys(
            map,
            &[
                "id",
                "label",
                "programs",
                "subcommands",
                "operand_flags",
                "flags_skip_value",
                "remote_policy",
            ],
            "commands[]",
        )?;
        let id = required_str(map, "id")?;
        let label = required_untrusted_label(map, "label")?;
        let programs = required_string_list(map, "programs", MAX_LIST_ITEMS)?;
        if programs.is_empty() {
            return Err(format!("command rule `{id}` requires at least one program"));
        }
        let subcommands = parse_subcommands(&id, map.get("subcommands"))?;
        let operand_flags = optional_string_list(map, "operand_flags", MAX_LIST_ITEMS)?;
        let flags_skip_value = optional_string_list(map, "flags_skip_value", MAX_LIST_ITEMS)?;
        let remote_policy = match required_str(map, "remote_policy")?.as_str() {
            "always" => RemotePolicy::Always,
            "non-org-remote" => RemotePolicy::NonOrgRemote,
            "non-org-url" => RemotePolicy::NonOrgUrl,
            other => {
                return Err(format!(
                    "command rule `{id}` unknown remote_policy `{other}`"
                ));
            }
        };
        rules.push(CommandSourceRule {
            id,
            label,
            programs,
            subcommands,
            operand_flags,
            flags_skip_value,
            remote_policy,
        });
    }
    Ok(rules)
}

fn parse_subcommands(id: &str, val: Option<&YamlValue>) -> Result<Vec<Vec<String>>, String> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let outer = v
        .as_seq()
        .ok_or_else(|| format!("command rule `{id}` subcommands must be sequence"))?;
    if outer.len() > MAX_LIST_ITEMS {
        return Err(format!("command rule `{id}` subcommands exceed limit"));
    }
    let mut parsed = Vec::with_capacity(outer.len());
    for sub in outer {
        let parts = sub
            .try_to_string_list()
            .map_err(|e| format!("command rule `{id}` bad subcommand: {e}"))?;
        if parts.is_empty() {
            return Err(format!("command rule `{id}` has empty subcommand"));
        }
        parsed.push(parts.into_iter().map(|s| s.to_ascii_lowercase()).collect());
    }
    Ok(parsed)
}

fn parse_path_rules(val: Option<&YamlValue>) -> Result<Vec<PathSourceRule>, String> {
    let seq = val
        .and_then(YamlValue::as_seq)
        .ok_or_else(|| "content-sources missing `paths` sequence".to_owned())?;
    if seq.len() > MAX_PATH_RULES {
        return Err(format!(
            "content-sources `paths` exceeds {MAX_PATH_RULES} entries"
        ));
    }
    let mut rules = Vec::with_capacity(seq.len());
    for item in seq {
        let map = item
            .as_map()
            .ok_or_else(|| "content-sources path entry must be a mapping".to_owned())?;
        check_allowed_keys(map, &["id", "label", "segments"], "paths[]")?;
        let id = required_str(map, "id")?;
        let label = required_untrusted_label(map, "label")?;
        let segments = required_string_list(map, "segments", MAX_LIST_ITEMS)?;
        if segments.is_empty() {
            return Err(format!("path rule `{id}` requires at least one segment"));
        }
        rules.push(PathSourceRule {
            id,
            label,
            segments,
        });
    }
    Ok(rules)
}

fn parse_mcp_responses(val: Option<&YamlValue>) -> Result<(String, Vec<String>), String> {
    let map = val
        .and_then(YamlValue::as_map)
        .ok_or_else(|| "content-sources missing `mcp_responses` mapping".to_owned())?;
    check_allowed_keys(
        map,
        &[
            "default_label",
            "override_phrases",
            "exfil_phrases",
            "instruction_phrases",
        ],
        "mcp_responses",
    )?;
    let default_label = required_untrusted_label(map, "default_label")?;
    let mut phrases: Vec<String> = Vec::new();
    for key in ["instruction_phrases", "override_phrases", "exfil_phrases"] {
        let list = if key == "instruction_phrases" {
            required_string_list(map, key, MAX_PHRASES)?
        } else {
            optional_string_list(map, key, MAX_PHRASES)?
        };
        for item in list {
            let norm = item.to_lowercase();
            if !phrases.contains(&norm) {
                phrases.push(norm);
            }
        }
    }
    Ok((default_label, phrases))
}

fn check_allowed_keys(
    map: &BTreeMap<String, YamlValue>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown key `{key}` in content-sources {ctx}"));
        }
    }
    Ok(())
}

fn required_str(map: &BTreeMap<String, YamlValue>, key: &str) -> Result<String, String> {
    let raw = map
        .get(key)
        .and_then(YamlValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("content-sources missing non-empty `{key}`"))?;
    Ok(raw.to_owned())
}

fn required_untrusted_label(
    map: &BTreeMap<String, YamlValue>,
    key: &str,
) -> Result<String, String> {
    let label = required_str(map, key)?
        .to_ascii_lowercase()
        .replace('_', "-");
    if !label.starts_with("untrusted-")
        || label.len() <= "untrusted-".len()
        || label
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi_char(c))
    {
        return Err(format!(
            "content-sources label `{label}` must start with `untrusted-`"
        ));
    }
    Ok(label)
}

fn optional_string_list(
    map: &BTreeMap<String, YamlValue>,
    key: &str,
    limit: usize,
) -> Result<Vec<String>, String> {
    match map.get(key) {
        None => Ok(Vec::new()),
        Some(v) => string_list_from_value(v, key, limit),
    }
}

fn required_string_list(
    map: &BTreeMap<String, YamlValue>,
    key: &str,
    limit: usize,
) -> Result<Vec<String>, String> {
    let v = map
        .get(key)
        .ok_or_else(|| format!("content-sources missing `{key}` list"))?;
    string_list_from_value(v, key, limit)
}

fn string_list_from_value(val: &YamlValue, key: &str, limit: usize) -> Result<Vec<String>, String> {
    let items = val
        .try_to_string_list()
        .map_err(|e| format!("invalid list `{key}` in content-sources: {e}"))?;
    if items.len() > limit {
        return Err(format!("content-sources `{key}` exceeds {limit} entries"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            return Err(format!("content-sources `{key}` contains empty entry"));
        }
        out.push(trimmed.to_ascii_lowercase());
    }
    Ok(out)
}
