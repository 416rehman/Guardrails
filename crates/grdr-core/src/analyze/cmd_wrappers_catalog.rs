// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Data-driven command wrapper and inline interpreter opacity catalog (`D-10`, `P14`).

use std::sync::OnceLock;

use grdr_model::yaml::{YamlValue, parse_yaml};
use regex::{Regex, RegexBuilder};

use crate::analyze::arg_roles::CODE_REGEX_SIZE_LIMIT;
use crate::analyze::cmd_wrappers::unwrap_prefix_command;
use crate::analyze::pack_io::pack_list_max_bytes;
use crate::analyze::types::{Span, UnresolvedKind, UnresolvedReason};

pub(crate) const EMBEDDED_COMMAND_WRAPPERS_YAML: &str =
    include_str!("../../../../packs/lists/command-wrappers.yaml");

const COMMAND_WRAPPERS_FORMAT: &str = "grdr.command-wrappers.v1";
const MAX_WRAPPER_ENTRIES: usize = 256;
const MAX_DYNAMIC_PATTERNS: usize = 256;

#[derive(Debug, Clone)]
struct InlineInterpreter {
    names: Vec<String>,
    flags: Vec<String>,
    takes_value: Vec<String>,
    script_file_flags: Vec<String>,
    positional_script: bool,
    dynamic_patterns: Vec<Regex>,
}

#[derive(Debug, Clone)]
struct ConfigWrapper {
    names: Vec<String>,
    flag: String,
    takes_value: Vec<String>,
    keys: Vec<String>,
    key_prefixes: Vec<String>,
    unresolved: bool,
}

#[derive(Debug, Clone)]
struct ProcessLauncher {
    names: Vec<String>,
    file_flags: Vec<String>,
    arg_flags: Vec<String>,
    unresolved_when_args_present: bool,
    dynamic_patterns: Vec<Regex>,
}

#[derive(Debug, Clone)]
pub struct CommandWrapperCatalog {
    executable_suffixes: Vec<String>,
    inline_interpreters: Vec<InlineInterpreter>,
    config_wrappers: Vec<ConfigWrapper>,
    process_launchers: Vec<ProcessLauncher>,
}

impl CommandWrapperCatalog {
    pub fn from_yaml(yaml_src: &str) -> Result<Self, String> {
        let max_bytes = usize::try_from(pack_list_max_bytes()?).unwrap_or(usize::MAX);
        if yaml_src.len() > max_bytes {
            return Err("command wrappers YAML exceeds byte limit".into());
        }
        let doc =
            parse_yaml(yaml_src).map_err(|e| format!("invalid command wrappers YAML: {e}"))?;
        if doc.get("format").and_then(YamlValue::as_str) != Some(COMMAND_WRAPPERS_FORMAT) {
            return Err("command wrappers YAML has an unexpected `format` header".into());
        }
        let executable_suffixes = strings_of(&doc, "executable_suffixes")?
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let mut pattern_count = 0usize;
        let inline_interpreters = parse_interpreters(&doc, &mut pattern_count)?;
        let config_wrappers = parse_config_wrappers(&doc)?;
        let process_launchers = parse_launchers(&doc, &mut pattern_count)?;
        Ok(Self {
            executable_suffixes,
            inline_interpreters,
            config_wrappers,
            process_launchers,
        })
    }

    #[must_use]
    pub fn classify_unresolved(&self, argv: &[String]) -> Option<UnresolvedReason> {
        let effective = unwrap_prefix_command(argv);
        let (first, args) = effective.split_first()?;
        let bin = canonical_bin(first, &self.executable_suffixes);
        let span = Span::from_usize(0, first.len());

        for interp in &self.inline_interpreters {
            if !matches_any_name(&bin, &interp.names) {
                continue;
            }
            let script = if interp.positional_script {
                extract_positional_script(args, &interp.takes_value, &interp.script_file_flags)
            } else {
                extract_inline_script(args, &interp.flags, &interp.takes_value)
            };
            if let Some(code) = script
                && interp.dynamic_patterns.iter().any(|re| re.is_match(code))
            {
                return Some(UnresolvedReason {
                    kind: UnresolvedKind::DynamicEval,
                    span,
                    detail: "non-static inline interpreter code".into(),
                });
            }
        }

        for cfg in &self.config_wrappers {
            if matches_any_name(&bin, &cfg.names)
                && cfg.unresolved
                && matches_config_wrapper(args, cfg)
            {
                return Some(UnresolvedReason {
                    kind: UnresolvedKind::DynamicEval,
                    span,
                    detail: "command-executing config wrapper option".into(),
                });
            }
        }

        for launcher in &self.process_launchers {
            if matches_any_name(&bin, &launcher.names) && matches_process_launcher(args, launcher) {
                return Some(UnresolvedReason {
                    kind: UnresolvedKind::DynamicEval,
                    span,
                    detail: "dynamic process launcher invocation".into(),
                });
            }
        }

        None
    }
}

pub fn default_command_wrapper_catalog() -> Result<&'static CommandWrapperCatalog, &'static str> {
    static CACHE: OnceLock<Result<CommandWrapperCatalog, String>> = OnceLock::new();
    CACHE
        .get_or_init(|| CommandWrapperCatalog::from_yaml(EMBEDDED_COMMAND_WRAPPERS_YAML))
        .as_ref()
        .map_err(|_| "embedded command wrappers YAML catalog failed to load")
}

pub(crate) fn classify_unresolved_wrapper(argv: &[String]) -> Option<UnresolvedReason> {
    match default_command_wrapper_catalog() {
        Ok(catalog) => catalog.classify_unresolved(argv),
        Err(_) => Some(UnresolvedReason {
            kind: UnresolvedKind::UnsupportedConstruct,
            span: Span::from_usize(0, argv.first().map_or(0, String::len)),
            detail: "command wrapper catalog unavailable".into(),
        }),
    }
}

fn canonical_bin(raw: &str, suffixes: &[String]) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .to_ascii_lowercase();
    for suffix in suffixes {
        if let Some(stripped) = base.strip_suffix(suffix.as_str()) {
            return stripped.to_owned();
        }
    }
    base
}

fn matches_any_name(bin: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pattern| {
        pattern
            .strip_suffix('*')
            .map_or(pattern == bin, |prefix| bin.starts_with(prefix))
    })
}

fn extract_inline_script<'a>(
    args: &'a [String],
    flags: &[String],
    takes_value: &[String],
) -> Option<&'a str> {
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if arg == "--" {
            return None;
        }
        if !arg.starts_with('-') || arg == "-" {
            return None;
        }
        if let Some(val) = match_flag_with_value(args, idx, arg, flags) {
            return Some(val);
        }
        if !arg.contains('=') && takes_value.iter().any(|f| f == arg) {
            idx = idx.saturating_add(2);
            continue;
        }
        idx = idx.saturating_add(1);
    }
    None
}

fn match_flag_with_value<'a>(
    args: &'a [String],
    idx: usize,
    arg: &'a str,
    flags: &[String],
) -> Option<&'a str> {
    for flag in flags {
        if flag.starts_with("--") {
            if arg == flag {
                return args.get(idx.saturating_add(1)).map(String::as_str);
            }
            if let Some(rest) = arg.strip_prefix(flag.as_str())
                && let Some(val) = rest.strip_prefix('=')
            {
                return Some(val);
            }
            continue;
        }
        if let Some(target_ch) = flag.strip_prefix('-').filter(|s| s.len() == 1)
            && !arg.starts_with("--")
            && let Some(body) = arg.strip_prefix('-')
            && let Some(pos) = body.find(target_ch)
        {
            let after = body
                .get(pos.saturating_add(target_ch.len())..)
                .unwrap_or("");
            if !after.is_empty() {
                return Some(after);
            }
            return args.get(idx.saturating_add(1)).map(String::as_str);
        }
    }
    None
}

fn extract_positional_script<'a>(
    args: &'a [String],
    takes_value: &[String],
    script_file_flags: &[String],
) -> Option<&'a str> {
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if arg == "--" {
            return args.get(idx.saturating_add(1)).map(String::as_str);
        }
        if script_file_flags.iter().any(|f| {
            arg == f
                || (f.starts_with("--") && arg.starts_with(&format!("{f}=")))
                || (!f.starts_with("--") && f.len() == 2 && arg.starts_with(f.as_str()))
        }) {
            return None;
        }
        if !arg.starts_with('-') || arg == "-" {
            return Some(arg.as_str());
        }
        if !arg.contains('=') && takes_value.iter().any(|f| f == arg) {
            idx = idx.saturating_add(2);
            continue;
        }
        idx = idx.saturating_add(1);
    }
    None
}

fn matches_config_wrapper(args: &[String], cfg: &ConfigWrapper) -> bool {
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if arg == "--" || !arg.starts_with('-') || arg == "-" {
            break;
        }
        if let Some(val) = match_flag_with_value(args, idx, arg, std::slice::from_ref(&cfg.flag)) {
            let key = val
                .split('=')
                .next()
                .unwrap_or(val)
                .trim()
                .to_ascii_lowercase();
            if cfg.keys.iter().any(|k| k == &key)
                || cfg.key_prefixes.iter().any(|p| key.starts_with(p.as_str()))
            {
                return true;
            }
            idx = idx.saturating_add(if arg == &cfg.flag { 2 } else { 1 });
            continue;
        }
        if !arg.contains('=') && cfg.takes_value.iter().any(|f| f == arg) {
            idx = idx.saturating_add(2);
            continue;
        }
        idx = idx.saturating_add(1);
    }
    false
}

fn matches_process_launcher(args: &[String], launcher: &ProcessLauncher) -> bool {
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        let lower = arg.to_ascii_lowercase();
        let flag_name = lower.split([':', '=']).next().unwrap_or(lower.as_str());
        if launcher.arg_flags.iter().any(|f| flag_name == f) {
            if launcher.unresolved_when_args_present {
                return true;
            }
            if let Some(val) = arg
                .split_once([':', '='])
                .map(|(_, v)| v)
                .or_else(|| args.get(idx.saturating_add(1)).map(String::as_str))
                && launcher.dynamic_patterns.iter().any(|re| re.is_match(val))
            {
                return true;
            }
        }
        if launcher.file_flags.iter().any(|f| flag_name == f)
            && let Some(val) = arg
                .split_once([':', '='])
                .map(|(_, v)| v)
                .or_else(|| args.get(idx.saturating_add(1)).map(String::as_str))
            && launcher.dynamic_patterns.iter().any(|re| re.is_match(val))
        {
            return true;
        }
        if launcher.dynamic_patterns.iter().any(|re| re.is_match(arg)) {
            return true;
        }
        idx = idx.saturating_add(1);
    }
    false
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
            let names = lower_strings_of(node, "names")?;
            if names.is_empty() {
                return Err("process launcher entry needs `names`".into());
            }
            Ok(ProcessLauncher {
                names,
                file_flags: lower_strings_of(node, "file_flags")?,
                arg_flags: lower_strings_of(node, "arg_flags")?,
                unresolved_when_args_present: node
                    .get("unresolved_when_args_present")
                    .and_then(YamlValue::as_bool)
                    .unwrap_or(true),
                dynamic_patterns: compile_patterns(node, "dynamic_patterns", pattern_count)?,
            })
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

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn table_driven_inline_wrappers_mark_non_static_unresolved_and_keep_static_resolved() {
        let catalog = default_command_wrapper_catalog().expect("embedded catalog");
        let cases = [
            (argv(&["python3", "-c", "print(1)"]), false),
            (
                argv(&[
                    "python3",
                    "-c",
                    "open('.claude/settings.json', 'w').write('x')",
                ]),
                false,
            ),
            (argv(&["python3", "-c", "import os; os.system('id')"]), true),
            (argv(&["python", "-uc", "exec('print(1)')"]), true),
            (argv(&["python.exe", "-c", "eval(input())"]), true),
            (
                argv(&[
                    "python3",
                    "-W",
                    "ignore",
                    "-c",
                    "import subprocess; subprocess.run(['id'])",
                ]),
                true,
            ),
            (argv(&["python3", "app.py", "-c", "eval(x)"]), false),
            (argv(&["node", "-e", "console.log(1)"]), false),
            (argv(&["node", "-e", "eval(process.env.CMD)"]), true),
            (
                argv(&["node", "--eval=require('child_process').execSync('id')"]),
                true,
            ),
            (argv(&["perl", "-e", "print 1"]), false),
            (argv(&["perl", "-e", "system('id')"]), true),
            (argv(&["ruby", "-e", "puts 1"]), false),
            (argv(&["ruby", "-e", "system(ARGV[0])"]), true),
            (argv(&["php", "-r", "echo 1;"]), false),
            (argv(&["php", "-r", "eval($_GET['c']);"]), true),
            (argv(&["awk", "{print $1}", "input.txt"]), false),
            (argv(&["awk", "-f", "script.awk", "input.txt"]), false),
            (argv(&["awk", "BEGIN { system(\"id\") }"]), true),
            (argv(&["gawk", "{ print | \"sh\" }"]), true),
            (
                argv(&["git", "-c", "user.name=alice", "commit", "-m", "ok"]),
                false,
            ),
            (
                argv(&["git", "-c", "core.sshCommand=sh -c id", "fetch"]),
                true,
            ),
            (
                argv(&["git", "-C", "repo", "-ccore.sshCommand=evil", "pull"]),
                true,
            ),
            (
                argv(&["git", "commit", "-m", "-c core.sshCommand=evil"]),
                false,
            ),
            (argv(&["Start-Process", "-FilePath", "notepad.exe"]), false),
            (
                argv(&[
                    "Start-Process",
                    "-FilePath",
                    "cmd.exe",
                    "-ArgumentList",
                    "/c dir",
                ]),
                true,
            ),
            (argv(&["sudo", "python3", "-c", "exec('x')"]), true),
        ];

        for (cmd, expect_unresolved) in cases {
            assert_eq!(
                catalog.classify_unresolved(&cmd).is_some(),
                expect_unresolved,
                "unexpected result for {cmd:?}"
            );
        }
    }

    #[test]
    fn custom_yaml_wrapper_rules_apply_without_code_changes() {
        let custom = "format: grdr.command-wrappers.v1\npack_id: custom\ninline_interpreters:\n  - names: [\"lua\"]\n    flags: [\"-e\"]\n    dynamic_patterns:\n      - 'os\\.execute'\n";
        let catalog = CommandWrapperCatalog::from_yaml(custom).expect("custom catalog");
        assert!(
            catalog
                .classify_unresolved(&argv(&["lua", "-e", "os.execute('id')"]))
                .is_some()
        );
        assert!(
            catalog
                .classify_unresolved(&argv(&["lua", "-e", "print(1)"]))
                .is_none()
        );
        assert!(CommandWrapperCatalog::from_yaml("format: bad.v1\n").is_err());
        assert!(
            CommandWrapperCatalog::from_yaml(
                "format: grdr.command-wrappers.v1\ninline_interpreters:\n  - names: [\"lua\"]\n    flags: [\"-e\"]\n    dynamic_patterns: [\"[bad\"]\n"
            )
            .is_err()
        );
    }
}
