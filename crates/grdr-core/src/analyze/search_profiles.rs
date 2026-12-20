// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! YAML parsing for recursive search profiles, non-reading programs, and credential env vars (`P14`).

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::yaml::YamlValue;

use crate::analyze::arg_roles::FlagSpelling;

const MAX_SEARCH_PROFILES: usize = 128;
const MAX_CREDENTIAL_ENV_VARS: usize = 256;

#[derive(Debug, Clone)]
pub(crate) struct SearchProfile {
    names: Vec<String>,
    pub(crate) subcommand: Option<String>,
    pub(crate) recursive_by_default: bool,
    pub(crate) recursive_flags: Vec<FlagSpelling>,
    pub(crate) pattern_flags: Vec<FlagSpelling>,
    pub(crate) root_flags: Vec<FlagSpelling>,
    pub(crate) glob_flags: Vec<FlagSpelling>,
    pub(crate) exclude_flags: Vec<FlagSpelling>,
    pub(crate) ignore_when_flags: Vec<FlagSpelling>,
    pub(crate) hidden_by_default: bool,
    pub(crate) hidden_flags: Vec<FlagSpelling>,
    pub(crate) skip_first_operand_if_no_pattern_flag: bool,
    pub(crate) skip_first_when_two_or_more_operands: bool,
    pub(crate) takes_value: Vec<FlagSpelling>,
}

impl SearchProfile {
    pub(crate) fn matches_name(&self, name: &str) -> bool {
        self.names.iter().any(|pattern| {
            pattern
                .strip_suffix('*')
                .map_or(pattern == name, |prefix| name.starts_with(prefix))
        })
    }

    pub(crate) fn switch_names(&self) -> impl Iterator<Item = String> + '_ {
        self.recursive_flags
            .iter()
            .chain(&self.pattern_flags)
            .chain(&self.root_flags)
            .chain(&self.glob_flags)
            .chain(&self.exclude_flags)
            .chain(&self.ignore_when_flags)
            .chain(&self.hidden_flags)
            .chain(&self.takes_value)
            .filter_map(|spelling| match spelling {
                FlagSpelling::Switch(name) => Some(name.clone()),
                _ => None,
            })
    }
}

pub(crate) fn parse_non_reading_programs(doc: &YamlValue) -> Result<BTreeSet<String>, String> {
    let Some(value) = doc.get("non_reading_programs") else {
        return Ok(BTreeSet::new());
    };
    let items = value
        .try_to_string_list()
        .map_err(|e| format!("`non_reading_programs`: {e}"))?;
    Ok(items
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect())
}

pub(crate) fn parse_credential_env_vars(
    doc: &YamlValue,
) -> Result<BTreeMap<String, String>, String> {
    let Some(map) = doc.get("credential_env_vars").and_then(YamlValue::as_map) else {
        return Ok(BTreeMap::new());
    };
    if map.len() > MAX_CREDENTIAL_ENV_VARS {
        return Err("argument roles `credential_env_vars` exceeds bound".into());
    }
    let mut out = BTreeMap::new();
    for (key, value) in map {
        let path = value
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("credential env var `{key}` needs a non-empty path"))?;
        out.insert(key.trim().to_owned(), path.to_owned());
    }
    Ok(out)
}

pub(crate) fn parse_search_profiles(doc: &YamlValue) -> Result<Vec<SearchProfile>, String> {
    let Some(node) = doc.get("search_profiles") else {
        return Ok(Vec::new());
    };
    let seq = node
        .as_seq()
        .ok_or_else(|| "`search_profiles` must be a sequence".to_owned())?;
    if seq.len() > MAX_SEARCH_PROFILES {
        return Err("argument roles `search_profiles` exceeds bound".into());
    }
    seq.iter().map(parse_profile).collect()
}

fn parse_profile(node: &YamlValue) -> Result<SearchProfile, String> {
    let names: Vec<String> = opt_strings(node, "names")?
        .into_iter()
        .map(|n| n.to_ascii_lowercase())
        .collect();
    if names.is_empty() {
        return Err("search profile needs `names`".into());
    }
    Ok(SearchProfile {
        names,
        subcommand: node
            .get("subcommand")
            .and_then(YamlValue::as_str)
            .map(|s| s.to_ascii_lowercase()),
        recursive_by_default: opt_bool(node, "recursive_by_default"),
        recursive_flags: opt_flags(node, "recursive_flags")?,
        pattern_flags: opt_flags(node, "pattern_flags")?,
        root_flags: opt_flags(node, "root_flags")?,
        glob_flags: opt_flags(node, "glob_flags")?,
        exclude_flags: opt_flags(node, "exclude_flags")?,
        ignore_when_flags: opt_flags(node, "ignore_when_flags")?,
        hidden_by_default: opt_bool(node, "hidden_by_default"),
        hidden_flags: opt_flags(node, "hidden_flags")?,
        skip_first_operand_if_no_pattern_flag: opt_bool(
            node,
            "skip_first_operand_if_no_pattern_flag",
        ),
        skip_first_when_two_or_more_operands: opt_bool(
            node,
            "skip_first_when_two_or_more_operands",
        ),
        takes_value: opt_flags(node, "takes_value")?,
    })
}

fn opt_bool(node: &YamlValue, key: &str) -> bool {
    node.get(key).and_then(YamlValue::as_bool).unwrap_or(false)
}

fn opt_strings(node: &YamlValue, key: &str) -> Result<Vec<String>, String> {
    node.get(key).map_or_else(
        || Ok(Vec::new()),
        |value| {
            value
                .try_to_string_list()
                .map_err(|e| format!("`{key}`: {e}"))
        },
    )
}

fn opt_flags(node: &YamlValue, key: &str) -> Result<Vec<FlagSpelling>, String> {
    opt_strings(node, key)?
        .iter()
        .map(|raw| FlagSpelling::parse(raw))
        .collect()
}
