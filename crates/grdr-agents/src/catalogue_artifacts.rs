// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Parsing and validation of `routes.artifacts.plugin_layout` and `managed_artifacts`.

use std::collections::BTreeMap;

use grdr_discover::yaml::YamlValue;
use grdr_model::CodedError;

use crate::catalogue::{ManagedArtifactRoutes, PluginLayoutSpec};
use crate::catalogue_parse::{cat_err, clean_str_list, opt_clean_str, req_str};
use crate::fs_safe;

const CODE_CATALOGUE: &str = "GRDR-AGENTS-0004";

pub(crate) fn parse_plugin_layout(
    art_map: Option<&BTreeMap<String, YamlValue>>,
    id: &str,
) -> Result<Option<PluginLayoutSpec>, CodedError> {
    let Some(layout_map) = art_map
        .and_then(|m| m.get("plugin_layout"))
        .and_then(YamlValue::as_map)
    else {
        return Ok(None);
    };

    let manifest_file = req_str(layout_map, "manifest_file", CODE_CATALOGUE)?;
    validate_rel_field(&manifest_file, id, "plugin_layout.manifest_file")?;

    let install_index = opt_rel_field(layout_map, "install_index", id, "plugin_layout")?;
    let enabled_settings_path =
        opt_rel_field(layout_map, "enabled_settings_path", id, "plugin_layout")?;
    let enabled_settings_key = opt_clean_str(layout_map, "enabled_settings_key", CODE_CATALOGUE)?;
    if enabled_settings_path.is_some() != enabled_settings_key.is_some() {
        return Err(cat_err(
            CODE_CATALOGUE,
            format!(
                "agent `{id}` plugin_layout must set both enabled_settings_path and enabled_settings_key together"
            ),
        ));
    }

    let marketplace_dirs = clean_str_list(layout_map, "marketplace_dirs", CODE_CATALOGUE)?;
    for rel in &marketplace_dirs {
        validate_rel_field(rel, id, "plugin_layout.marketplace_dirs")?;
    }
    let marketplace_subdirs = clean_str_list(layout_map, "marketplace_subdirs", CODE_CATALOGUE)?;
    for seg in &marketplace_subdirs {
        validate_single_segment(seg, id, "plugin_layout.marketplace_subdirs")?;
    }
    let container_dirs = clean_str_list(layout_map, "container_dirs", CODE_CATALOGUE)?;
    for seg in &container_dirs {
        validate_single_segment(seg, id, "plugin_layout.container_dirs")?;
    }

    let skills_dir = opt_rel_field(layout_map, "skills_dir", id, "plugin_layout")?;
    let commands_dir = opt_rel_field(layout_map, "commands_dir", id, "plugin_layout")?;
    let agents_dir = opt_rel_field(layout_map, "agents_dir", id, "plugin_layout")?;
    let hooks_file = opt_rel_field(layout_map, "hooks_file", id, "plugin_layout")?;
    let mcp_config_file = opt_rel_field(layout_map, "mcp_config_file", id, "plugin_layout")?;

    Ok(Some(PluginLayoutSpec {
        manifest_file,
        install_index,
        marketplace_dirs,
        marketplace_subdirs,
        container_dirs,
        enabled_settings_path,
        enabled_settings_key,
        skills_dir,
        commands_dir,
        agents_dir,
        hooks_file,
        mcp_config_file,
    }))
}

pub(crate) fn parse_managed_artifacts(
    art_map: Option<&BTreeMap<String, YamlValue>>,
    id: &str,
) -> Result<ManagedArtifactRoutes, CodedError> {
    let Some(managed_map) = art_map
        .and_then(|m| m.get("managed_artifacts"))
        .and_then(YamlValue::as_map)
    else {
        return Ok(ManagedArtifactRoutes::default());
    };
    let skills = rel_list_field(managed_map, "skills", id)?;
    let plugins = rel_list_field(managed_map, "plugins", id)?;
    let rules = rel_list_field(managed_map, "rules", id)?;
    let commands = rel_list_field(managed_map, "commands", id)?;
    let subagents = rel_list_field(managed_map, "subagents", id)?;
    Ok(ManagedArtifactRoutes {
        skills,
        plugins,
        rules,
        commands,
        subagents,
    })
}

pub(crate) fn parse_rules_scan_mode(
    art_map: Option<&BTreeMap<String, YamlValue>>,
    id: &str,
) -> Result<Option<String>, CodedError> {
    let mode = match art_map {
        Some(m) => opt_clean_str(m, "rules_scan_mode", CODE_CATALOGUE)?,
        None => None,
    };
    if let Some(ref value) = mode
        && !matches!(value.as_str(), "markdown" | "cursor-mdc")
    {
        return Err(cat_err(
            CODE_CATALOGUE,
            format!("agent `{id}` unknown rules_scan_mode `{value}`"),
        ));
    }
    Ok(mode)
}

fn rel_list_field(
    map: &BTreeMap<String, YamlValue>,
    key: &str,
    id: &str,
) -> Result<Vec<String>, CodedError> {
    let items = clean_str_list(map, key, CODE_CATALOGUE)?;
    for rel in &items {
        validate_rel_field(rel, id, key)?;
    }
    Ok(items)
}

fn opt_rel_field(
    map: &BTreeMap<String, YamlValue>,
    key: &str,
    id: &str,
    prefix: &str,
) -> Result<Option<String>, CodedError> {
    let opt = opt_clean_str(map, key, CODE_CATALOGUE)?;
    if let Some(rel) = &opt {
        validate_rel_field(rel, id, &format!("{prefix}.{key}"))?;
    }
    Ok(opt)
}

fn validate_rel_field(rel: &str, id: &str, field: &str) -> Result<(), CodedError> {
    fs_safe::validate_safe_rel_path(rel, false, false, false)
        .map_err(|e| cat_err(CODE_CATALOGUE, format!("agent `{id}` {field}: {e}")))
}

fn validate_single_segment(seg: &str, id: &str, field: &str) -> Result<(), CodedError> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains(':')
        || seg.chars().any(char::is_control)
    {
        return Err(cat_err(
            CODE_CATALOGUE,
            format!("agent `{id}` {field}: invalid directory name `{seg}`"),
        ));
    }
    Ok(())
}
