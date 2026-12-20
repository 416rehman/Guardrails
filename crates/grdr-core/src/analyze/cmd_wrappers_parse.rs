// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! YAML parsing and validation for `CommandWrapperCatalog` (`grdr.command-wrappers.v1`).

use grdr_model::yaml::{YamlValue, parse_yaml};
use regex::{Regex, RegexBuilder};

use crate::analyze::arg_roles::CODE_REGEX_SIZE_LIMIT;
use crate::analyze::cmd_wrappers_catalog::{
    CommandWrapperCatalog, ConfigWrapper, FlagSpec, InlineInterpreter, ProcessLauncher,
};
use crate::analyze::pack_io::pack_list_max_bytes;

const COMMAND_WRAPPERS_FORMAT: &str = "grdr.command-wrappers.v1";
const MAX_WRAPPER_ENTRIES: usize = 256;
const MAX_DYNAMIC_PATTERNS: usize = 256;
const TOP_KEYS: &[&str] = &[
    "format",
    "pack_id",
    "executable_suffixes",
    "inline_interpreters",
    "config_wrappers",
    "process_launchers",
];
const INTERP_KEYS: &[&str] = &[
    "names",
    "flags",
    "takes_value",
    "script_file_flags",
    "positional_script",
    "dynamic_patterns",
];
const CONFIG_KEYS: &[&str] = &[
    "names",
    "flag",
    "env_flags",
    "takes_value",
    "keys",
    "key_prefixes",
    "unresolved",
];
const LAUNCHER_KEYS: &[&str] = &[
    "names",
    "file_flags",
    "arg_flags",
    "takes_value",
    "unresolved_when_args_present",
    "dynamic_patterns",
];

pub(super) fn parse_wrapper_catalog(yaml_src: &str) -> Result<CommandWrapperCatalog, String> {
    let max_bytes = usize::try_from(pack_list_max_bytes()?).unwrap_or(usize::MAX);
    if yaml_src.len() > max_bytes {
        return Err("command wrappers YAML exceeds byte limit".into());
    }
    let doc = parse_yaml(yaml_src).map_err(|e| format!("invalid command wrappers YAML: {e}"))?;
    check_allowed_keys(&doc, TOP_KEYS, "command wrappers root")?;
    if doc.get("format").and_then(YamlValue::as_str) != Some(COMMAND_WRAPPERS_FORMAT) {
        return Err("command wrappers YAML has an unexpected `format` header".into());
    }
    let executable_suffixes = lower_strings_of(&doc, "executable_suffixes")?;
    let mut pattern_count = 0usize;
    let inline_interpreters = parse_interpreters(&doc, &mut pattern_count)?;
    let config_wrappers = parse_config_wrappers(&doc)?;
    let process_launchers = parse_launchers(&doc, &mut pattern_count)?;
    Ok(CommandWrapperCatalog {
        executable_suffixes,
        inline_interpreters,
        config_wrappers,
        process_launchers,
    })
}

fn check_allowed_keys(node: &YamlValue, allowed: &[&str], label: &str) -> Result<(), String> {
    let Some(map) = node.as_map() else {
        return Err(format!("{label} must be a mapping"));
    };
    for key in map.keys() {
        if !allowed.iter().any(|a| a == key) {
            return Err(format!("unknown key `{key}` in {label}"));
        }
    }
    Ok(())
}

fn parse_interpreters(
    doc: &YamlValue,
    pattern_count: &mut usize,
) -> Result<Vec<InlineInterpreter>, String> {
    let Some(items) = doc.get("inline_interpreters").and_then(YamlValue::as_seq) else {
        return Ok(Vec::new());
    };
    if items.len() > MAX_WRAPPER_ENTRIES {
        return Err("command wrappers `inline_interpreters` exceeds bound".into());
    }
    items
        .iter()
        .map(|node| {
            check_allowed_keys(node, INTERP_KEYS, "inline_interpreters entry")?;
            let names = lower_strings_of(node, "names")?;
            if names.is_empty() {
                return Err("inline interpreter entry needs `names`".into());
            }
            Ok(InlineInterpreter {
                names,
                flags: strings_of(node, "flags")?,
                takes_value: strings_of(node, "takes_value")?,
                script_file_flags: strings_of(node, "script_file_flags")?,
                positional_script: node
                    .get("positional_script")
                    .and_then(YamlValue::as_bool)
                    .unwrap_or(false),
                dynamic_patterns: compile_patterns(node, "dynamic_patterns", pattern_count)?,
            })
        })
        .collect()
}

fn parse_config_wrappers(doc: &YamlValue) -> Result<Vec<ConfigWrapper>, String> {
    let Some(items) = doc.get("config_wrappers").and_then(YamlValue::as_seq) else {
        return Ok(Vec::new());
    };
    if items.len() > MAX_WRAPPER_ENTRIES {
        return Err("command wrappers `config_wrappers` exceeds bound".into());
    }
    items
        .iter()
        .map(|node| {
            check_allowed_keys(node, CONFIG_KEYS, "config_wrappers entry")?;
            let names = lower_strings_of(node, "names")?;
            if names.is_empty() {
                return Err("config wrapper entry needs `names`".into());
            }
            let flag = node
                .get("flag")
                .and_then(YamlValue::as_str)
                .ok_or_else(|| "config wrapper entry needs `flag`".to_owned())?
                .to_owned();
            Ok(ConfigWrapper {
                names,
                flag,
                env_flags: strings_of(node, "env_flags")?,
                takes_value: strings_of(node, "takes_value")?,
                keys: lower_strings_of(node, "keys")?,
                key_prefixes: lower_strings_of(node, "key_prefixes")?,
                unresolved: node
                    .get("unresolved")
                    .and_then(YamlValue::as_bool)
                    .unwrap_or(true),
            })
        })
        .collect()
}

fn parse_launchers(
    doc: &YamlValue,
    pattern_count: &mut usize,
) -> Result<Vec<ProcessLauncher>, String> {
    let Some(items) = doc.get("process_launchers").and_then(YamlValue::as_seq) else {
        return Ok(Vec::new());
    };
    if items.len() > MAX_WRAPPER_ENTRIES {
        return Err("command wrappers `process_launchers` exceeds bound".into());
    }
    items
        .iter()
        .map(|node| {
            check_allowed_keys(node, LAUNCHER_KEYS, "process_launchers entry")?;
            let names = lower_strings_of(node, "names")?;
            if names.is_empty() {
                return Err("process launcher entry needs `names`".into());
            }
            Ok(ProcessLauncher {
                names,
                file_flags: parse_flag_specs(node, "file_flags")?,
                arg_flags: parse_flag_specs(node, "arg_flags")?,
                takes_value: parse_flag_specs(node, "takes_value")?,
                unresolved_when_args_present: node
                    .get("unresolved_when_args_present")
                    .and_then(YamlValue::as_bool)
                    .unwrap_or(true),
                dynamic_patterns: compile_patterns(node, "dynamic_patterns", pattern_count)?,
            })
        })
        .collect()
}

fn parse_flag_specs(node: &YamlValue, key: &str) -> Result<Vec<FlagSpec>, String> {
    strings_of(node, key)?
        .into_iter()
        .map(|raw| {
            let clean = raw
                .trim_start_matches(['-', '\u{2013}', '\u{2014}', '\u{2212}', '/'])
                .to_ascii_lowercase();
            let (name, min_len) = match clean.split_once(':') {
                Some((n, m)) => {
                    let parsed = m
                        .parse::<usize>()
                        .map_err(|_| format!("invalid min prefix length `{raw}`"))?;
                    (n.to_owned(), parsed.max(1))
                }
                None => {
                    let default_min = clean.len().clamp(1, 2);
                    (clean, default_min)
                }
            };
            if name.is_empty() {
                return Err(format!("empty flag spec `{raw}`"));
            }
            Ok(FlagSpec { name, min_len })
        })
        .collect()
}

fn compile_patterns(
    node: &YamlValue,
    key: &str,
    pattern_count: &mut usize,
) -> Result<Vec<Regex>, String> {
    let raw = strings_of(node, key)?;
    *pattern_count = pattern_count.saturating_add(raw.len());
    if *pattern_count > MAX_DYNAMIC_PATTERNS {
        return Err("command wrappers dynamic patterns exceed bound".into());
    }
    raw.iter()
        .map(|pat| {
            RegexBuilder::new(pat)
                .size_limit(CODE_REGEX_SIZE_LIMIT)
                .build()
                .map_err(|e| format!("invalid wrapper pattern regex: {e}"))
        })
        .collect()
}

fn strings_of(node: &YamlValue, key: &str) -> Result<Vec<String>, String> {
    node.get(key).map_or_else(
        || Ok(Vec::new()),
        |value| {
            value
                .try_to_string_list()
                .map_err(|e| format!("`{key}`: {e}"))
        },
    )
}

fn lower_strings_of(node: &YamlValue, key: &str) -> Result<Vec<String>, String> {
    Ok(strings_of(node, key)?
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect())
}
