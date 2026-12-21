// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Parses the artifact routes of a catalogue entry: a path, optionally with the scan mode that
//! says how its content is read, so no code guesses the mode from the shape of the path.

use std::collections::BTreeMap;

use grdr_discover::yaml::YamlValue;
use grdr_model::CodedError;

use crate::catalogue::{ArtifactRoute, ArtifactRouteMode};
use crate::catalogue_parse::cat_err;
use crate::fs_safe;

const CODE_ROUTE: &str = "GRDR-AGENTS-0004";
const ROUTE_KEYS: [&str; 3] = ["path", "mode", "extension"];
const MODE_SKILL_DIRS: &str = "skill-dirs";
const MODE_PLUGIN_DIRS: &str = "plugin-dirs";
const MODE_FILES: &str = "files";
const MODE_FILE: &str = "file";
const MARKDOWN_EXTENSION: &str = "md";

/// The mode a bare path takes under an artifact section, or none when the section needs every
/// route to say its mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SectionDefault {
    SkillDirs,
    PluginDirs,
    MarkdownFiles,
    Explicit,
}

pub(crate) fn parse_route_list(
    art_map: Option<&BTreeMap<String, YamlValue>>,
    section: &str,
    default: SectionDefault,
) -> Result<Vec<ArtifactRoute>, CodedError> {
    let Some(items) = art_map.and_then(|m| m.get(section)) else {
        return Ok(Vec::new());
    };
    let seq = items
        .as_seq()
        .ok_or_else(|| cat_err(CODE_ROUTE, format!("`artifacts.{section}` must be a list")))?;
    seq.iter()
        .map(|item| parse_route(item, section, default))
        .collect()
}

fn parse_route(
    item: &YamlValue,
    section: &str,
    default: SectionDefault,
) -> Result<ArtifactRoute, CodedError> {
    let route = match item {
        YamlValue::Str(path) => ArtifactRoute {
            path: path.clone(),
            mode: default_mode(default).ok_or_else(|| {
                cat_err(
                    CODE_ROUTE,
                    format!("`artifacts.{section}` route `{path}` must give a `mode`"),
                )
            })?,
        },
        YamlValue::Map(map) => parse_route_map(map, section)?,
        _ => {
            return Err(cat_err(
                CODE_ROUTE,
                format!("`artifacts.{section}` routes must be a path or a map"),
            ));
        }
    };
    fs_safe::validate_safe_rel_path(&route.path, true, false, false)
        .map_err(|e| cat_err(CODE_ROUTE, e))?;
    Ok(route)
}

fn parse_route_map(
    map: &BTreeMap<String, YamlValue>,
    section: &str,
) -> Result<ArtifactRoute, CodedError> {
    if let Some(key) = map.keys().find(|k| !ROUTE_KEYS.contains(&k.as_str())) {
        return Err(cat_err(
            CODE_ROUTE,
            format!("`artifacts.{section}` route has unknown key `{key}`"),
        ));
    }
    let field = |key: &str| map.get(key).and_then(YamlValue::as_str);
    let path = field("path").filter(|p| !p.is_empty()).ok_or_else(|| {
        cat_err(
            CODE_ROUTE,
            format!("`artifacts.{section}` route needs a `path`"),
        )
    })?;
    let mode = match (field("mode"), field("extension")) {
        (Some(MODE_SKILL_DIRS), None) => ArtifactRouteMode::SkillDirs,
        (Some(MODE_PLUGIN_DIRS), None) => ArtifactRouteMode::PluginDirs,
        (Some(MODE_FILE), None) => ArtifactRouteMode::File,
        (Some(MODE_FILES), Some(ext)) if !ext.is_empty() && !ext.contains(['.', '/', '\\']) => {
            ArtifactRouteMode::Files {
                extension: ext.to_owned(),
            }
        }
        _ => {
            return Err(cat_err(
                CODE_ROUTE,
                format!(
                    "`artifacts.{section}` route `{path}` needs `mode` of {MODE_SKILL_DIRS}, \
                     {MODE_PLUGIN_DIRS}, {MODE_FILE} or {MODE_FILES} with an `extension`"
                ),
            ));
        }
    };
    Ok(ArtifactRoute {
        path: path.to_owned(),
        mode,
    })
}

fn default_mode(default: SectionDefault) -> Option<ArtifactRouteMode> {
    match default {
        SectionDefault::SkillDirs => Some(ArtifactRouteMode::SkillDirs),
        SectionDefault::PluginDirs => Some(ArtifactRouteMode::PluginDirs),
        SectionDefault::MarkdownFiles => Some(ArtifactRouteMode::Files {
            extension: MARKDOWN_EXTENSION.to_owned(),
        }),
        SectionDefault::Explicit => None,
    }
}
