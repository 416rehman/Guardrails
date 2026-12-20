// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! YAML parsing for search profiles, cwd rules, non-reading programs, and credential env vars (`P14`).

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::yaml::YamlValue;

use crate::analyze::arg_roles::FlagSpelling;

const MAX_SEARCH_PROFILES: usize = 128;
const MAX_CREDENTIAL_ENV_VARS: usize = 256;
const MAX_CHDIR_WRAPPERS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShortBundleValue<'a> {
    Attached { flag: char, value: &'a str },
    NextArg { flag: char },
}

#[derive(Debug, Clone)]
pub(crate) struct SearchProfile {
    names: Vec<String>,
    pub(crate) subcommand: Option<String>,
    pub(crate) recursive_by_default: bool,
    pub(crate) last_match_wins: bool,
    pub(crate) files_flags: Vec<FlagSpelling>,
    pub(crate) recursive_flags: Vec<FlagSpelling>,
    pub(crate) pattern_flags: Vec<FlagSpelling>,
    pub(crate) file_flags: Vec<FlagSpelling>,
    pub(crate) root_flags: Vec<FlagSpelling>,
    pub(crate) glob_flags: Vec<FlagSpelling>,
    pub(crate) exclude_flags: Vec<FlagSpelling>,
    pub(crate) exclude_file_flags: Vec<FlagSpelling>,
    pub(crate) exclude_dir_flags: Vec<FlagSpelling>,
    pub(crate) ignore_when_flags: Vec<FlagSpelling>,
    pub(crate) exec_action_flags: Vec<FlagSpelling>,
    pub(crate) dereference_flags: Vec<FlagSpelling>,
    pub(crate) ignore_case_flags: Vec<FlagSpelling>,
    pub(crate) case_insensitive: bool,
    pub(crate) hidden_by_default: bool,
    pub(crate) hidden_flags: Vec<FlagSpelling>,
    pub(crate) skip_first_operand_if_no_pattern_flag: bool,
    pub(crate) skip_first_when_two_or_more_operands: bool,
    pub(crate) takes_value: Vec<FlagSpelling>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CwdRules {
    pub(crate) cd_commands: BTreeSet<String>,
    pub(crate) popd_commands: BTreeSet<String>,
    pub(crate) terminator_commands: BTreeSet<String>,
    pub(crate) cd_value_flags: Vec<FlagSpelling>,
    pub(crate) cd_ignore_switches: BTreeSet<String>,
    pub(crate) passthrough_wrappers: BTreeSet<String>,
    pub(crate) chdir_wrappers: Vec<ChdirWrapper>,
}

#[derive(Debug, Clone)]
pub(crate) struct ChdirWrapper {
    pub(crate) names: BTreeSet<String>,
    pub(crate) chdir_flags: Vec<FlagSpelling>,
    pub(crate) value_flags: Vec<FlagSpelling>,
    pub(crate) bundle_value_flags: Vec<char>,
    pub(crate) allow_mid_command: bool,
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
            .chain(&self.files_flags)
            .chain(&self.pattern_flags)
            .chain(&self.file_flags)
            .chain(&self.root_flags)
            .chain(&self.glob_flags)
            .chain(&self.exclude_flags)
            .chain(&self.exclude_file_flags)
            .chain(&self.exclude_dir_flags)
            .chain(&self.ignore_when_flags)
            .chain(&self.exec_action_flags)
            .chain(&self.dereference_flags)
            .chain(&self.ignore_case_flags)
            .chain(&self.hidden_flags)
            .chain(&self.takes_value)
            .filter_map(|spelling| match spelling {
                FlagSpelling::Switch(name) => Some(name.clone()),
                _ => None,
            })
    }

    pub(crate) fn takes_value_flag(&self, arg: &str) -> bool {
        self.takes_value.iter().any(|f| f.matches_exact(arg))
            || self.glob_flags.iter().any(|f| f.matches_exact(arg))
            || self.exclude_flags.iter().any(|f| f.matches_exact(arg))
            || self.exclude_file_flags.iter().any(|f| f.matches_exact(arg))
            || self.exclude_dir_flags.iter().any(|f| f.matches_exact(arg))
            || self.root_flags.iter().any(|f| f.matches_exact(arg))
            || self.pattern_flags.iter().any(|f| f.matches_exact(arg))
            || self.file_flags.iter().any(|f| f.matches_exact(arg))
    }

    pub(crate) fn short_bundle_value<'a>(&self, arg: &'a str) -> Option<ShortBundleValue<'a>> {
        let rest = arg.strip_prefix('-')?;
        if rest.starts_with('-') || rest.is_empty() {
            return None;
        }
        for (idx, ch) in rest.char_indices() {
            if self.is_short_value_flag(ch) {
                let tail = rest.get(idx.saturating_add(ch.len_utf8())..)?;
                return Some(if tail.is_empty() {
                    if idx == 0 {
                        return None;
                    }
                    ShortBundleValue::NextArg { flag: ch }
                } else {
                    ShortBundleValue::Attached {
                        flag: ch,
                        value: tail,
                    }
                });
            }
        }
        None
    }

    fn is_short_value_flag(&self, ch: char) -> bool {
        self.glob_flags
            .iter()
            .chain(&self.exclude_flags)
            .chain(&self.exclude_file_flags)
            .chain(&self.exclude_dir_flags)
            .chain(&self.root_flags)
            .chain(&self.pattern_flags)
            .chain(&self.file_flags)
            .chain(&self.takes_value)
            .any(|f| matches!(f, FlagSpelling::Short(letter) if *letter == ch))
    }
}

pub(crate) fn parse_non_reading_programs(doc: &YamlValue) -> Result<BTreeSet<String>, String> {
    opt_lower_set(doc, "non_reading_programs")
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

pub(crate) fn parse_cwd_rules(doc: &YamlValue) -> Result<CwdRules, String> {
    let Some(node) = doc.get("cwd_rules") else {
        return Ok(CwdRules::default());
    };
    let wrappers = match node.get("chdir_wrappers") {
        None => Vec::new(),
        Some(items) => {
            let seq = items
                .as_seq()
                .ok_or_else(|| "`chdir_wrappers` must be a sequence".to_owned())?;
            if seq.len() > MAX_CHDIR_WRAPPERS {
                return Err("argument roles `chdir_wrappers` exceeds bound".into());
            }
            seq.iter()
                .map(parse_chdir_wrapper)
                .collect::<Result<_, _>>()?
        }
    };
    Ok(CwdRules {
        cd_commands: opt_lower_set(node, "cd_commands")?,
        popd_commands: opt_lower_set(node, "popd_commands")?,
        terminator_commands: opt_lower_set(node, "terminator_commands")?,
        cd_value_flags: opt_flags(node, "cd_value_flags")?,
        cd_ignore_switches: opt_lower_set(node, "cd_ignore_switches")?,
        passthrough_wrappers: opt_lower_set(node, "passthrough_wrappers")?,
        chdir_wrappers: wrappers,
    })
}

fn parse_chdir_wrapper(node: &YamlValue) -> Result<ChdirWrapper, String> {
    let names = opt_lower_set(node, "names")?;
    if names.is_empty() {
        return Err("chdir wrapper needs `names`".into());
    }
    let bundle_value_flags = opt_strings(node, "bundle_value_flags")?
        .into_iter()
        .filter_map(|s| s.chars().next())
        .collect();
    Ok(ChdirWrapper {
        names,
        chdir_flags: opt_flags(node, "chdir_flags")?,
        value_flags: opt_flags(node, "value_flags")?,
        bundle_value_flags,
        allow_mid_command: opt_bool(node, "allow_mid_command"),
    })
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
        last_match_wins: opt_bool(node, "last_match_wins"),
        files_flags: opt_flags(node, "files_flags")?,
        recursive_flags: opt_flags(node, "recursive_flags")?,
        pattern_flags: opt_flags(node, "pattern_flags")?,
        file_flags: opt_flags(node, "file_flags")?,
        root_flags: opt_flags(node, "root_flags")?,
        glob_flags: opt_flags(node, "glob_flags")?,
        exclude_flags: opt_flags(node, "exclude_flags")?,
        exclude_file_flags: opt_flags(node, "exclude_file_flags")?,
        exclude_dir_flags: opt_flags(node, "exclude_dir_flags")?,
        ignore_when_flags: opt_flags(node, "ignore_when_flags")?,
        exec_action_flags: opt_flags(node, "exec_action_flags")?,
        dereference_flags: opt_flags(node, "dereference_flags")?,
        ignore_case_flags: opt_flags(node, "ignore_case_flags")?,
        case_insensitive: opt_bool(node, "case_insensitive"),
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

fn opt_lower_set(node: &YamlValue, key: &str) -> Result<BTreeSet<String>, String> {
    Ok(opt_strings(node, key)?
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect())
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
