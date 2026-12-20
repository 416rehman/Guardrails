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
use crate::analyze::exec_tokenize::tokenize_shell_for_decode;
use crate::analyze::pack_io::{pack_list_max_bytes, read_pack_child_text};
use crate::analyze::path::canonicalize_path_lex;

pub(crate) const EMBEDDED_CONTENT_SOURCES_YAML: &str =
    include_str!("../../../../packs/lists/content-sources.yaml");

const EXE_SUFFIXES: &[&str] = &[".exe", ".cmd", ".bat", ".com", ".ps1"];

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
    pub flags_skip_value: Vec<String>,
    pub remote_policy: RemotePolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathSourceRule {
    pub id: String,
    pub label: String,
    pub segments: Vec<String>,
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
                let clauses = collect_clauses(target, exec_tree);
                for clause in clauses {
                    let effective = unwrap_prefix_command(&clause);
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
                        let effective = unwrap_prefix_command(&clause);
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
            let positionals = extract_positionals(rest, &rule.flags_skip_value);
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
) {
    let Ok(catalog) = default_content_source_catalog() else {
        push_unique(risk_tags, "catalog.unavailable");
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

/// Returns true when `remote` matches an entry in `org_remotes` at a host or path boundary.
#[must_use]
pub fn is_org_remote(remote: &str, org_remotes: &[String]) -> bool {
    let Some(norm_remote) = normalize_remote_for_match(remote) else {
        return false;
    };
    org_remotes.iter().any(|entry| {
        let Some(norm_prefix) = normalize_remote_for_match(entry) else {
            return false;
        };
        if norm_remote == norm_prefix {
            return true;
        }
        norm_remote
            .strip_prefix(&norm_prefix)
            .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn normalize_remote_for_match(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lowered = trimmed.to_ascii_lowercase();
    let without_scheme = if let Some((scheme, rest)) = lowered.split_once("://") {
        if scheme == "file" {
            return None;
        }
        // Reject query/fragment spoofing in org prefix comparisons.
        let path_end = rest.find(['?', '#']).unwrap_or(rest.len());
        let no_query = rest.get(..path_end).unwrap_or(rest);
        match no_query.find('@') {
            Some(at_idx)
                if no_query
                    .find('/')
                    .is_none_or(|slash_idx| at_idx < slash_idx) =>
            {
                no_query.get(at_idx.saturating_add(1)..).unwrap_or(no_query)
            }
            _ => no_query,
        }
    } else if let Some((user_host, path)) = lowered.split_once(':') {
        let host = user_host.split_once('@').map_or(user_host, |(_, h)| h);
        if host.is_empty() || host.contains('/') || host.contains('\\') || path.starts_with("//") {
            return None;
        }
        let path_end = path.find(['?', '#']).unwrap_or(path.len());
        let clean_path = path.get(..path_end).unwrap_or(path).trim_start_matches('/');
        let combined = format!("{host}/{clean_path}");
        let trimmed_end = combined.trim_end_matches('/');
        return Some(
            trimmed_end
                .strip_suffix(".git")
                .unwrap_or(trimmed_end)
                .to_owned(),
        );
    } else {
        let path_end = lowered.find(['?', '#']).unwrap_or(lowered.len());
        lowered.get(..path_end).unwrap_or(&lowered)
    };
    let clean = without_scheme.trim_end_matches('/');
    let no_git = clean.strip_suffix(".git").unwrap_or(clean);
    (!no_git.is_empty()).then(|| no_git.to_owned())
}

fn split_raw_clauses_preserving_backslash(target: &str) -> Vec<Vec<String>> {
    let mut clauses = Vec::new();
    let mut cur_clause = Vec::new();
    let mut cur_tok = String::new();
    let mut quote: Option<char> = None;
    let mut chars = target.chars().peekable();
    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur_tok.push(ch);
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            c if c.is_whitespace() => {
                if !cur_tok.is_empty() {
                    cur_clause.push(std::mem::take(&mut cur_tok));
                }
            }
            ';' | '|' | '&' => {
                if !cur_tok.is_empty() {
                    cur_clause.push(std::mem::take(&mut cur_tok));
                }
                if (ch == '|' || ch == '&') && chars.peek() == Some(&ch) {
                    let _ = chars.next();
                }
                if !cur_clause.is_empty() {
                    clauses.push(std::mem::take(&mut cur_clause));
                }
            }
            other => cur_tok.push(other),
        }
    }
    if !cur_tok.is_empty() {
        cur_clause.push(cur_tok);
    }
    if !cur_clause.is_empty() {
        clauses.push(cur_clause);
    }
    clauses
}

fn collect_clauses(target: &str, exec_tree: Option<&CommandTree>) -> Vec<Vec<String>> {
    if let Some(tree) = exec_tree
        && !tree.clauses.is_empty()
    {
        return tree.clauses.iter().map(|c| c.argv.clone()).collect();
    }
    let tokens = tokenize_shell_for_decode(target);
    let mut clauses = Vec::new();
    let mut cur = Vec::new();
    for tok in tokens {
        if matches!(tok.as_str(), "&&" | "||" | ";" | "|") {
            if !cur.is_empty() {
                clauses.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(tok);
        }
    }
    if !cur.is_empty() {
        clauses.push(cur);
    }
    clauses
}

fn extract_positionals<'a>(args: &'a [String], skip_value_flags: &[String]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut skip_next = false;
    let mut after_dd = false;
    for arg in args {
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
                let name = arg.split_once('=').map_or(arg.as_str(), |(k, _)| k);
                if !arg.contains('=')
                    && skip_value_flags
                        .iter()
                        .any(|flag| flag.eq_ignore_ascii_case(name))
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

fn is_git_remote_operand(op: &str) -> bool {
    let low = op.trim().to_ascii_lowercase();
    if low.starts_with("file://") {
        return false;
    }
    if let Some((scheme, _)) = low.split_once("://") {
        return matches!(scheme, "http" | "https" | "ssh" | "git");
    }
    if let Some((lhs, rhs)) = low.split_once(':') {
        let is_win_drive = lhs.len() == 1 && lhs.bytes().all(|b| b.is_ascii_alphabetic());
        return !is_win_drive
            && !lhs.is_empty()
            && !rhs.is_empty()
            && !lhs.contains('/')
            && !lhs.contains('\\')
            && (lhs.contains('@') || lhs.contains('.'));
    }
    false
}

fn is_web_url_operand(op: &str) -> bool {
    let low = op.trim().to_ascii_lowercase();
    if low.starts_with("file://") || low.starts_with('/') || low.starts_with('.') {
        return false;
    }
    if let Some((scheme, _)) = low.split_once("://") {
        return matches!(scheme, "http" | "https" | "ftp");
    }
    !low.contains('\\')
        && (low.contains('.') || low == "localhost" || low.starts_with("localhost:"))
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
