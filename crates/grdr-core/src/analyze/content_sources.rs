// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Data-driven content-source classifier mapping commands, paths, and MCP servers to untrusted labels (`P14`, `D-28`).

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::OnceLock;

use grdr_model::ActionClass;

use crate::analyze::cmd::CommandTree;
use crate::analyze::cmd_wrappers::unwrap_prefix_command;
use crate::analyze::content_sources_parse::parse_content_sources_yaml;
pub use crate::analyze::content_sources_url::is_org_remote;
use crate::analyze::content_sources_url::{
    collect_expanded_clauses, is_git_remote_operand, is_web_url_operand,
    split_raw_clauses_preserving_backslash, strip_leading_env_assignments,
};
use crate::analyze::pack_io::{pack_list_max_bytes, read_pack_child_text};
use crate::analyze::path::canonicalize_path_lex;

pub(crate) const EMBEDDED_CONTENT_SOURCES_YAML: &str =
    include_str!("../../../../packs/lists/content-sources.yaml");

const EXE_SUFFIXES: &[&str] = &[".exe", ".cmd", ".bat", ".com", ".ps1"];
const CATALOG_UNAVAILABLE_RISK_SCORE: u32 = 90;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemotePolicy {
    Always,
    NonOrgRemote,
    NonOrgUrl,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSourceRule {
    pub id: String,
    pub label: String,
    pub programs: Vec<String>,
    pub subcommands: Vec<Vec<String>>,
    pub operand_flags: Vec<String>,
    pub flags_skip_value: Vec<String>,
    pub remote_policy: RemotePolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathSourceRule {
    pub id: String,
    pub label: String,
    pub segments: Vec<String>,
}

/// Shared operator configuration overriding embedded `org_remotes` and `org_mcp_servers` (`P14`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OrgContentPolicy {
    pub org_remotes: Vec<String>,
    pub org_mcp_servers: Vec<String>,
}

impl OrgContentPolicy {
    #[must_use]
    pub fn from_embedded_catalog() -> Self {
        default_content_source_catalog()
            .map(|cat| Self {
                org_remotes: cat.org_remotes.clone(),
                org_mcp_servers: cat.org_mcp_servers.clone(),
            })
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentSourceCatalog {
    pub pack_id: String,
    pub org_remotes: Vec<String>,
    pub org_mcp_servers: Vec<String>,
    pub read_commands: BTreeSet<String>,
    pub commands: Vec<CommandSourceRule>,
    pub paths: Vec<PathSourceRule>,
    pub mcp_default_label: String,
    pub mcp_instruction_phrases: Vec<String>,
}

impl ContentSourceCatalog {
    pub fn from_yaml(raw_yaml: &str) -> Result<Self, String> {
        parse_content_sources_yaml(raw_yaml)
    }

    pub fn load_from_packs_dir(packs_dir: &Path) -> Result<Self, String> {
        let yaml = read_pack_child_text(
            packs_dir,
            "lists/content-sources.yaml",
            pack_list_max_bytes()?,
        )?;
        Self::from_yaml(&yaml)
    }

    #[must_use]
    pub fn classify(
        &self,
        action_class: ActionClass,
        target: &str,
        exec_tree: Option<&CommandTree>,
        org_remotes_override: Option<&[String]>,
    ) -> Vec<String> {
        let org_remotes = org_remotes_override.unwrap_or(&self.org_remotes);
        let mut labels = Vec::new();
        match action_class {
            ActionClass::FileRead => {
                self.classify_path(target, &mut labels);
            }
            ActionClass::Exec | ActionClass::Elevate => {
                for clause in collect_expanded_clauses(target, exec_tree) {
                    let effective = strip_leading_env_assignments(unwrap_prefix_command(&clause));
                    let argv = if effective.is_empty() {
                        clause.as_slice()
                    } else {
                        effective
                    };
                    self.classify_command_clause(argv, org_remotes, &mut labels);
                }
                // Preserve Windows/PowerShell backslashes when the shell parser picked POSIX escapes.
                if target.contains('\\') {
                    for clause in split_raw_clauses_preserving_backslash(target) {
                        let effective =
                            strip_leading_env_assignments(unwrap_prefix_command(&clause));
                        let argv = if effective.is_empty() {
                            clause.as_slice()
                        } else {
                            effective
                        };
                        if let Some(cmd0) = argv.first()
                            && self.read_commands.contains(&normalize_program_name(cmd0))
                        {
                            for arg in argv.get(1..).unwrap_or(&[]) {
                                if !arg.starts_with('-') {
                                    self.classify_path(arg, &mut labels);
                                }
                            }
                        }
                    }
                }
            }
            ActionClass::McpCall => {
                let server = target.split('/').next().unwrap_or("");
                if let Some(label) = self.classify_mcp_server(server, None) {
                    push_unique(&mut labels, label);
                }
            }
            _ => {}
        }
        labels
    }

    #[must_use]
    pub fn classify_mcp_server<'a>(
        &'a self,
        server_name: &str,
        org_mcp_override: Option<&[String]>,
    ) -> Option<&'a str> {
        let org_servers = org_mcp_override.unwrap_or(&self.org_mcp_servers);
        if is_org_mcp_server(server_name, org_servers) {
            None
        } else {
            Some(self.mcp_default_label.as_str())
        }
    }

    fn classify_path(&self, raw_path: &str, out: &mut Vec<String>) {
        let canon = canonicalize_path_lex(raw_path);
        let lower = canon.replace('\\', "/").to_ascii_lowercase();
        let segments: Vec<&str> = lower.split('/').filter(|s| !s.is_empty()).collect();
        for rule in &self.paths {
            if rule
                .segments
                .iter()
                .any(|needle| segments.iter().any(|seg| seg == needle))
            {
                push_unique(out, &rule.label);
            }
        }
    }

    fn classify_command_clause(
        &self,
        argv: &[String],
        org_remotes: &[String],
        out: &mut Vec<String>,
    ) {
        let Some(cmd0) = argv.first() else {
            return;
        };
        let bin = normalize_program_name(cmd0);
        if bin.is_empty() {
            return;
        }
        let rest = argv.get(1..).unwrap_or(&[]);
        for rule in &self.commands {
            if !rule.programs.iter().any(|p| p == &bin) {
                continue;
            }
            let positionals =
                extract_positionals(rest, &rule.flags_skip_value, &rule.operand_flags);
            let Some(sub_len) = matched_subcommand_len(&rule.subcommands, &positionals) else {
                continue;
            };
            let operands = positionals.get(sub_len..).unwrap_or(&[]);
            let matched = match rule.remote_policy {
                RemotePolicy::Always => true,
                RemotePolicy::NonOrgRemote => operands
                    .iter()
                    .filter(|op| is_git_remote_operand(op))
                    .any(|op| !is_org_remote(op, org_remotes)),
                RemotePolicy::NonOrgUrl => operands
                    .iter()
                    .filter(|op| is_web_url_operand(op))
                    .any(|op| !is_org_remote(op, org_remotes)),
            };
            if matched {
                push_unique(out, &rule.label);
            }
        }
        if self.read_commands.contains(&bin) {
            for arg in rest {
                if !arg.starts_with('-') {
                    self.classify_path(arg, out);
                }
            }
        }
    }
}

pub fn default_content_source_catalog() -> Result<&'static ContentSourceCatalog, &'static str> {
    static CACHE: OnceLock<Result<ContentSourceCatalog, String>> = OnceLock::new();
    CACHE
        .get_or_init(|| ContentSourceCatalog::from_yaml(EMBEDDED_CONTENT_SOURCES_YAML))
        .as_ref()
        .map_err(|_| "embedded content-sources YAML catalog failed to load")
}

pub(crate) fn apply_content_source_risk(
    action_class: ActionClass,
    target: &str,
    exec_tree: Option<&CommandTree>,
    risk_tags: &mut Vec<String>,
    risk_score: &mut u32,
) {
    let Ok(catalog) = default_content_source_catalog() else {
        push_unique(risk_tags, "catalog.unavailable");
        *risk_score = (*risk_score).max(CATALOG_UNAVAILABLE_RISK_SCORE);
        return;
    };
    for label in catalog.classify(action_class, target, exec_tree, None) {
        push_unique(risk_tags, &label);
    }
}

/// Returns true when `server_name` matches an entry in `org_mcp_servers` (ASCII case-insensitive).
#[must_use]
pub fn is_org_mcp_server(server_name: &str, org_mcp_servers: &[String]) -> bool {
    let needle = server_name.trim().to_ascii_lowercase();
    !needle.is_empty()
        && org_mcp_servers
            .iter()
            .any(|entry| entry.trim().to_ascii_lowercase() == needle)
}

fn extract_positionals<'a>(
    args: &'a [String],
    skip_value_flags: &[String],
    operand_flags: &[String],
) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut skip_next = false;
    let mut take_operand_next = false;
    let mut after_dd = false;
    for arg in args {
        if take_operand_next {
            take_operand_next = false;
            out.push(arg.as_str());
            continue;
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        if !after_dd {
            if arg == "--" {
                after_dd = true;
                continue;
            }
            if arg.starts_with('-') {
                if let Some((flag, value)) = arg.split_once('=').or_else(|| arg.split_once(':')) {
                    if operand_flags.iter().any(|op| op.eq_ignore_ascii_case(flag))
                        && !value.is_empty()
                    {
                        out.push(value);
                    }
                    continue;
                }
                if operand_flags.iter().any(|op| op.eq_ignore_ascii_case(arg)) {
                    take_operand_next = true;
                    continue;
                }
                if skip_value_flags
                    .iter()
                    .any(|flag| flag.eq_ignore_ascii_case(arg))
                {
                    skip_next = true;
                }
                continue;
            }
        }
        out.push(arg.as_str());
    }
    out
}

fn matched_subcommand_len(subcommands: &[Vec<String>], positionals: &[&str]) -> Option<usize> {
    if subcommands.is_empty() {
        return Some(0);
    }
    subcommands.iter().find_map(|seq| {
        (positionals.len() >= seq.len()
            && seq
                .iter()
                .zip(positionals.iter())
                .all(|(want, got)| got.eq_ignore_ascii_case(want)))
        .then_some(seq.len())
    })
}

fn normalize_program_name(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    for suffix in EXE_SUFFIXES {
        if let Some(stripped) = base.strip_suffix(suffix) {
            return stripped.to_owned();
        }
    }
    base
}

fn push_unique(out: &mut Vec<String>, label: &str) {
    if !out.iter().any(|existing| existing == label) {
        out.push(label.to_owned());
    }
}
