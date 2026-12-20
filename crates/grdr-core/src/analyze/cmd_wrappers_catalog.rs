// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Data-driven command wrapper and inline interpreter opacity catalog (`D-10`, `P14`).

use std::sync::OnceLock;

use regex::Regex;

use crate::analyze::arg_roles::pattern_matches_name;
use crate::analyze::cmd_wrappers::unwrap_prefix_command;
use crate::analyze::cmd_wrappers_parse::parse_wrapper_catalog;
use crate::analyze::decode_pipe::matches_ps_switch_prefix;
use crate::analyze::types::{Span, UnresolvedKind, UnresolvedReason};

pub(crate) const EMBEDDED_COMMAND_WRAPPERS_YAML: &str =
    include_str!("../../../../packs/lists/command-wrappers.yaml");

enum FlagMatch<'a> {
    Value(&'a str, usize),
    Skip(usize),
    None,
}

#[derive(Debug, Clone)]
pub(super) struct FlagSpec {
    pub(super) name: String,
    pub(super) min_len: usize,
}

#[derive(Debug, Clone)]
pub(super) struct InlineInterpreter {
    pub(super) names: Vec<String>,
    pub(super) flags: Vec<String>,
    pub(super) takes_value: Vec<String>,
    pub(super) script_file_flags: Vec<String>,
    pub(super) positional_script: bool,
    pub(super) dynamic_patterns: Vec<Regex>,
}

#[derive(Debug, Clone)]
pub(super) struct ConfigWrapper {
    pub(super) names: Vec<String>,
    pub(super) flag: String,
    pub(super) env_flags: Vec<String>,
    pub(super) takes_value: Vec<String>,
    pub(super) keys: Vec<String>,
    pub(super) key_prefixes: Vec<String>,
    pub(super) unresolved: bool,
}

#[derive(Debug, Clone)]
pub(super) struct ProcessLauncher {
    pub(super) names: Vec<String>,
    pub(super) file_flags: Vec<FlagSpec>,
    pub(super) arg_flags: Vec<FlagSpec>,
    pub(super) takes_value: Vec<FlagSpec>,
    pub(super) unresolved_when_args_present: bool,
    pub(super) dynamic_patterns: Vec<Regex>,
}

#[derive(Debug, Clone)]
pub struct CommandWrapperCatalog {
    pub(super) executable_suffixes: Vec<String>,
    pub(super) inline_interpreters: Vec<InlineInterpreter>,
    pub(super) config_wrappers: Vec<ConfigWrapper>,
    pub(super) process_launchers: Vec<ProcessLauncher>,
}

impl CommandWrapperCatalog {
    pub fn from_yaml(yaml_src: &str) -> Result<Self, String> {
        parse_wrapper_catalog(yaml_src)
    }

    #[must_use]
    pub fn classify_unresolved(&self, argv: &[String]) -> Option<UnresolvedReason> {
        let effective = unwrap_prefix_command(argv);
        let (first, args) = effective.split_first()?;
        let bin = canonical_bin(first, &self.executable_suffixes);
        let span = Span::from_usize(0, first.len());

        for interp in &self.inline_interpreters {
            if !pattern_matches_name(&interp.names, &bin) {
                continue;
            }
            let scripts = collect_inline_scripts(args, interp);
            if scripts
                .iter()
                .any(|code| interp.dynamic_patterns.iter().any(|re| re.is_match(code)))
            {
                return Some(UnresolvedReason {
                    kind: UnresolvedKind::DynamicEval,
                    span,
                    detail: "non-static inline interpreter code".into(),
                });
            }
        }

        for cfg in &self.config_wrappers {
            if pattern_matches_name(&cfg.names, &bin)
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
            if pattern_matches_name(&launcher.names, &bin)
                && matches_process_launcher(args, launcher)
            {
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

fn collect_inline_scripts<'a>(args: &'a [String], interp: &InlineInterpreter) -> Vec<&'a str> {
    let mut scripts = Vec::new();
    let mut saw_script_source = false;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if arg == "--" {
            if interp.positional_script
                && !saw_script_source
                && let Some(pos) = args.get(idx.saturating_add(1))
            {
                scripts.push(pos.as_str());
            }
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            if interp.positional_script && !saw_script_source {
                scripts.push(arg.as_str());
            }
            break;
        }
        if !interp.flags.is_empty() {
            match scan_flag_token(args, idx, arg, &interp.flags, &interp.takes_value) {
                FlagMatch::Value(val, step) => {
                    scripts.push(val);
                    saw_script_source = true;
                    idx = idx.saturating_add(step);
                    continue;
                }
                FlagMatch::Skip(step) => {
                    if is_script_file_flag(arg, &interp.script_file_flags) {
                        saw_script_source = true;
                    }
                    idx = idx.saturating_add(step);
                    continue;
                }
                FlagMatch::None => {}
            }
        }
        if is_script_file_flag(arg, &interp.script_file_flags) {
            saw_script_source = true;
            let attached = arg.contains('=')
                || (!arg.starts_with("--")
                    && interp.script_file_flags.iter().any(|f| {
                        !f.starts_with("--")
                            && f.len() == 2
                            && arg.len() > 2
                            && arg.starts_with(f.as_str())
                    }));
            idx = idx.saturating_add(if attached { 1 } else { 2 });
            continue;
        }
        if !arg.contains('=') && interp.takes_value.iter().any(|f| f == arg) {
            idx = idx.saturating_add(2);
            continue;
        }
        idx = idx.saturating_add(1);
    }
    scripts
}

fn is_script_file_flag(arg: &str, file_flags: &[String]) -> bool {
    file_flags.iter().any(|f| {
        arg == f
            || (f.starts_with("--")
                && arg
                    .strip_prefix(f.as_str())
                    .is_some_and(|rest| rest.starts_with('=')))
            || (!f.starts_with("--") && f.len() == 2 && arg.starts_with(f.as_str()))
    })
}

fn scan_flag_token<'a>(
    args: &'a [String],
    idx: usize,
    arg: &'a str,
    target_flags: &[String],
    takes_value: &[String],
) -> FlagMatch<'a> {
    if arg.starts_with("--") {
        for flag in target_flags.iter().filter(|f| f.starts_with("--")) {
            if arg == flag {
                return match args.get(idx.saturating_add(1)) {
                    Some(v) => FlagMatch::Value(v.as_str(), 2),
                    None => FlagMatch::Skip(1),
                };
            }
            if let Some(val) = arg
                .strip_prefix(flag.as_str())
                .and_then(|rest| rest.strip_prefix('='))
            {
                return FlagMatch::Value(val, 1);
            }
        }
        for flag in takes_value.iter().filter(|f| f.starts_with("--")) {
            if arg == flag {
                return FlagMatch::Skip(2);
            }
            if arg
                .strip_prefix(flag.as_str())
                .is_some_and(|rest| rest.starts_with('='))
            {
                return FlagMatch::Skip(1);
            }
        }
        return FlagMatch::None;
    }
    let Some(body) = arg.strip_prefix('-') else {
        return FlagMatch::None;
    };
    for (byte_idx, ch) in body.char_indices() {
        let mut buf = [b'-', 0, 0, 0, 0];
        let Some(tail_buf) = buf.get_mut(1..) else {
            break;
        };
        let encoded = ch.encode_utf8(tail_buf);
        let len = 1usize.saturating_add(encoded.len());
        let Ok(short) = std::str::from_utf8(buf.get(..len).unwrap_or(&[])) else {
            continue;
        };
        let rest_start = byte_idx.saturating_add(ch.len_utf8());
        let rest = body.get(rest_start..).unwrap_or("");
        if target_flags.iter().any(|f| f == short) {
            if !rest.is_empty() {
                return FlagMatch::Value(rest, 1);
            }
            return match args.get(idx.saturating_add(1)) {
                Some(v) => FlagMatch::Value(v.as_str(), 2),
                None => FlagMatch::Skip(1),
            };
        }
        if takes_value.iter().any(|f| f == short) {
            return FlagMatch::Skip(if rest.is_empty() { 2 } else { 1 });
        }
    }
    FlagMatch::None
}

fn matches_config_wrapper(args: &[String], cfg: &ConfigWrapper) -> bool {
    let mut target_flags = vec![cfg.flag.clone()];
    target_flags.extend(cfg.env_flags.iter().cloned());
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if arg == "--" || !arg.starts_with('-') || arg == "-" {
            break;
        }
        match scan_flag_token(args, idx, arg, &target_flags, &cfg.takes_value) {
            FlagMatch::Value(val, step) => {
                let key = val
                    .split('=')
                    .next()
                    .unwrap_or(val)
                    .trim()
                    .to_ascii_lowercase();
                if config_key_matches(&key, &cfg.keys, &cfg.key_prefixes) {
                    return true;
                }
                idx = idx.saturating_add(step);
            }
            FlagMatch::Skip(step) => idx = idx.saturating_add(step),
            FlagMatch::None => idx = idx.saturating_add(1),
        }
    }
    false
}

fn config_key_matches(key: &str, patterns: &[String], prefixes: &[String]) -> bool {
    prefixes.iter().any(|p| key.starts_with(p.as_str()))
        || patterns.iter().any(|pat| wildcard_match(pat, key))
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == text;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let Some((&first, rest)) = parts.split_first() else {
        return false;
    };
    let Some(mut tail) = text.strip_prefix(first) else {
        return false;
    };
    let Some((&last, middle)) = rest.split_last() else {
        return tail.is_empty();
    };
    for part in middle {
        let Some(pos) = tail.find(part) else {
            return false;
        };
        tail = tail.get(pos.saturating_add(part.len())..).unwrap_or("");
    }
    tail.ends_with(last)
}

fn matches_process_launcher(args: &[String], launcher: &ProcessLauncher) -> bool {
    let mut idx = 0usize;
    let mut positionals = 0usize;
    while let Some(arg) = args.get(idx) {
        if launcher.dynamic_patterns.iter().any(|re| re.is_match(arg)) {
            return true;
        }
        let attached = arg.split_once([':', '=']).map(|(_, v)| v);
        if spec_matches(arg, &launcher.arg_flags) {
            if launcher.unresolved_when_args_present {
                return true;
            }
            let val = attached.or_else(|| args.get(idx.saturating_add(1)).map(String::as_str));
            if val.is_some_and(|v| launcher.dynamic_patterns.iter().any(|re| re.is_match(v))) {
                return true;
            }
            idx = idx.saturating_add(if attached.is_some() { 1 } else { 2 });
            continue;
        }
        if spec_matches(arg, &launcher.file_flags) {
            let val = attached.or_else(|| args.get(idx.saturating_add(1)).map(String::as_str));
            if val.is_some_and(|v| launcher.dynamic_patterns.iter().any(|re| re.is_match(v))) {
                return true;
            }
            positionals = positionals.saturating_add(1);
            idx = idx.saturating_add(if attached.is_some() { 1 } else { 2 });
            continue;
        }
        if spec_matches(arg, &launcher.takes_value) {
            idx = idx.saturating_add(if attached.is_some() { 1 } else { 2 });
            continue;
        }
        if !arg.starts_with(['-', '\u{2013}', '\u{2014}', '\u{2212}']) {
            positionals = positionals.saturating_add(1);
            if launcher.unresolved_when_args_present && positionals >= 2 {
                return true;
            }
        }
        idx = idx.saturating_add(1);
    }
    false
}

fn spec_matches(arg: &str, specs: &[FlagSpec]) -> bool {
    specs
        .iter()
        .any(|spec| matches_ps_switch_prefix(arg, &spec.name, spec.min_len))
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
            (argv(&["python3", "-Wonce", "-c", "print(1)"]), false),
            (argv(&["python3", "-Wonce", "-c", "exec('id')"]), true),
            (
                argv(&["python3", "-Xpycache_prefix=/tmp", "-c", "eval(input())"]),
                true,
            ),
            (
                argv(&[
                    "python3",
                    "--check-hash-based-pycs",
                    "always",
                    "-c",
                    "eval('1')",
                ]),
                true,
            ),
            (
                argv(&["python3", "-c", "importlib.import_module('os')"]),
                true,
            ),
            (
                argv(&["python3", "-c", "asyncio.create_subprocess_shell('id')"]),
                true,
            ),
            (
                argv(&["python3", "-c", "base64.urlsafe_b64decode('aQ==')"]),
                true,
            ),
            (argv(&["node", "-r./check.js", "-e", "eval(x)"]), true),
            (argv(&["node20", "-e", "console.log(1)"]), false),
            (
                argv(&["node", "--input-type", "module", "-e", "import('fs')"]),
                true,
            ),
            (
                argv(&["node", "-e", "(()=>{})['constructor']('id')()"]),
                true,
            ),
            (argv(&["node", "-e", "atob('aQ==')"]), true),
            (argv(&["deno", "eval", "Deno.run(['id'])"]), false),
            (argv(&["deno", "-e", "Deno.Command('id')"]), true),
            (argv(&["perl", "-Mfeature", "-e", "print 1"]), false),
            (argv(&["perl", "-e", "print 1", "-e", "system('id')"]), true),
            (argv(&["perl5.38", "-e", "readpipe('id')"]), true),
            (argv(&["perl", "-e", "do $f"]), true),
            (argv(&["ruby", "-rhelper", "-e", "puts 1"]), false),
            (
                argv(&["ruby3.3", "-e", "puts 1", "-e", "send(:system, 'id')"]),
                true,
            ),
            (argv(&["ruby", "-e", "%x(id)"]), true),
            (
                argv(&["php", "-derror_reporting=0", "-r", "echo 1;"]),
                false,
            ),
            (
                argv(&["php8.3", "-r", "echo 1;", "-r", "call_user_func('id');"]),
                true,
            ),
            (argv(&["php", "-r", "`id`;"]), true),
            (argv(&["awk", "{print $1}", "input.txt"]), false),
            (
                argv(&["awk", "{if ($1==1 || $2==2) print}", "input.txt"]),
                false,
            ),
            (argv(&["awk", "-f", "script.awk", "input.txt"]), false),
            (
                argv(&["gawk", "-e", "{print 1}", "-e", "BEGIN{system(\"id\")}"]),
                true,
            ),
            (argv(&["gawk", "--source={print | cmd}"]), true),
            (
                argv(&["git", "-c", "user.name=alice", "commit", "-m", "ok"]),
                false,
            ),
            (
                argv(&["git", "-c", "core.sshCommand=sh -c id", "fetch"]),
                true,
            ),
            (
                argv(&["git", "--config-env=core.sshCommand=SSH", "fetch"]),
                true,
            ),
            (
                argv(&[
                    "git",
                    "-c",
                    "credential.https://example.com.helper=!sh",
                    "fetch",
                ]),
                true,
            ),
            (argv(&["git", "-c", "diff.py.textconv=cat", "diff"]), true),
            (
                argv(&["git", "-c", "remote.origin.uploadpack=/bin/sh", "fetch"]),
                true,
            ),
            (
                argv(&["git", "-c", "include.path=/tmp/evil", "status"]),
                true,
            ),
            (
                argv(&[
                    "git",
                    "-c",
                    "includeIf.gitdir:/tmp.path=/tmp/evil",
                    "status",
                ]),
                true,
            ),
            (argv(&["Start-Process", "-FilePath", "notepad.exe"]), false),
            (
                argv(&["Start-Process", "-File", "cmd.exe", "-Ar", "/c dir"]),
                true,
            ),
            (argv(&["Start-Process", "notepad.exe", "/c dir"]), true),
            (
                argv(&["Start-Process", "-Verb", "RunAs", "notepad.exe"]),
                false,
            ),
            (
                argv(&["Start-Process", "-Verb", "RunAs", "powershell"]),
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
    fn custom_yaml_wrapper_rules_and_unknown_keys_are_enforced() {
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
                "format: grdr.command-wrappers.v1\nunknown_field: []\n"
            )
            .is_err()
        );
    }
}
