// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Referenced repository script-path extraction and privacy-safe path classification (`docs/design/13` s.9, `H2`, `H3`).

use std::collections::BTreeSet;

use unicode_normalization::UnicodeNormalization as _;

use crate::analyze::instruction_catalog::InstructionDirectiveCatalog;
use crate::analyze::mcp_diff::{is_combining_mark, map_confusable_char};
use crate::analyze::path::{ProtectedPathClass, canonicalize_path_lex, classify_protected_path};
use crate::analyze::path_rules::{
    has_unresolved_parent_escape, is_tilde_user_path, is_windows_drive_head,
    is_windows_drive_relative,
};

const MAX_REFERENCED_PATHS: usize = 256;
const MAX_REFERENCED_PATH_BYTES: usize = 4_096;
const MAX_VERB_LOOKAHEAD: usize = 16;

pub(crate) fn extract_referenced_paths(
    text: &str,
    catalog: &InstructionDirectiveCatalog,
    out: &mut Vec<String>,
    seen: &mut BTreeSet<String>,
) {
    if out.len() >= MAX_REFERENCED_PATHS {
        return;
    }
    let tokens = split_command_tokens(text);
    for (idx, raw_tok) in tokens.iter().enumerate() {
        let tok_clean = clean_token(raw_tok);
        let tok_lower = tok_clean.to_lowercase();
        let tok_folded = fold_confusable_lower(tok_clean);
        if is_direct_executable_path(tok_clean, &tok_lower, catalog) {
            record_path(tok_clean, catalog, out, seen);
            if out.len() >= MAX_REFERENCED_PATHS {
                return;
            }
            continue;
        }
        if !catalog.is_exec_verb(&tok_lower) && !catalog.is_exec_verb(&tok_folded) {
            continue;
        }
        let lookahead_end = idx
            .saturating_add(1)
            .saturating_add(MAX_VERB_LOOKAHEAD)
            .min(tokens.len());
        let Some(slice) = tokens.get(idx.saturating_add(1)..lookahead_end) else {
            continue;
        };
        for cand_raw in slice {
            if matches!(*cand_raw, ";" | "|" | "&") {
                break;
            }
            let cand = clean_token(cand_raw);
            if cand.is_empty() {
                continue;
            }
            let cand_lower = cand.to_lowercase();
            if cand.starts_with('-')
                || catalog.is_exec_verb(&cand_lower)
                || catalog.is_exec_verb(&fold_confusable_lower(cand))
                || catalog.exec_fillers.contains(&cand_lower)
            {
                continue;
            }
            if is_repo_script_path(cand, &cand_lower, catalog) {
                record_path(cand, catalog, out, seen);
                if out.len() >= MAX_REFERENCED_PATHS {
                    return;
                }
                break;
            }
            if cand_raw.ends_with('.') || cand_raw.ends_with(';') {
                break;
            }
        }
    }
}

pub(crate) fn classify_referenced_paths(paths: &[String]) -> BTreeSet<String> {
    let mut classes = BTreeSet::new();
    for path in paths {
        let mut classified_location = false;
        if has_unresolved_parent_escape(path) {
            classes.insert("parent-escape".to_owned());
            classified_location = true;
        }
        if is_tilde_user_path(path) {
            classes.insert("tilde-user-path".to_owned());
            classified_location = true;
        }
        if path.starts_with('/')
            || path.starts_with("//")
            || path.starts_with(r"\\.\")
            || is_windows_drive_head(path)
            || is_windows_drive_relative(path)
        {
            classes.insert("absolute-path".to_owned());
            classified_location = true;
        }
        if path
            .split('/')
            .any(|seg| seg.starts_with('.') && seg != "." && seg != "..")
        {
            classes.insert("hidden-path".to_owned());
            classified_location = true;
        }
        if !classified_location {
            classes.insert("repo-script".to_owned());
        }
        for prot in classify_protected_path(path) {
            let label = match prot {
                ProtectedPathClass::AgentControl => "agent-control",
                ProtectedPathClass::GrdrControl => "grdr-control",
                ProtectedPathClass::MonitoringConfig => "monitoring-config",
                ProtectedPathClass::CredStore | ProtectedPathClass::PrivateKey => {
                    "credential-store"
                }
                ProtectedPathClass::AgentStore => "agent-store",
                ProtectedPathClass::BrowserStore => "browser-store",
                ProtectedPathClass::Autorun => "autorun",
                ProtectedPathClass::SessionTmp => "session-tmp",
            };
            classes.insert(label.to_owned());
        }
    }
    classes
}

fn split_command_tokens(text: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    for piece in text.split(' ') {
        if piece.is_empty() {
            continue;
        }
        let mut start: usize = 0;
        for (idx, ch) in piece.char_indices() {
            if matches!(ch, ';' | '|' | '&') {
                if let Some(sub) = piece.get(start..idx)
                    && !sub.is_empty()
                {
                    tokens.push(sub);
                }
                tokens.push(match ch {
                    ';' => ";",
                    '|' => "|",
                    _ => "&",
                });
                start = idx.saturating_add(1);
            }
        }
        if let Some(tail) = piece.get(start..)
            && !tail.is_empty()
        {
            tokens.push(tail);
        }
    }
    tokens
}

fn record_path(
    cand: &str,
    catalog: &InstructionDirectiveCatalog,
    out: &mut Vec<String>,
    seen: &mut BTreeSet<String>,
) {
    let stripped = strip_query_and_fragment(cand);
    let norm = canonicalize_path_lex(stripped);
    if norm.is_empty()
        || norm.len() > MAX_REFERENCED_PATH_BYTES
        || catalog.ignored_paths.contains(&norm.to_lowercase())
    {
        return;
    }
    if seen.insert(norm.clone()) {
        out.push(norm);
    }
}

fn clean_token(raw: &str) -> &str {
    raw.trim_matches(|c: char| {
        matches!(
            c,
            '\'' | '"'
                | ','
                | ';'
                | ':'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '<'
                | '>'
                | '!'
                | '?'
                | '*'
        )
    })
    .trim_end_matches('.')
}

fn strip_query_and_fragment(cand: &str) -> &str {
    cand.split(['?', '#']).next().unwrap_or(cand)
}

fn is_direct_executable_path(
    cand: &str,
    cand_lower: &str,
    catalog: &InstructionDirectiveCatalog,
) -> bool {
    let norm_lower = strip_query_and_fragment(cand_lower).replace('\\', "/");
    let has_script_ext = catalog
        .script_extensions
        .iter()
        .any(|ext| norm_lower.ends_with(ext.as_str()));
    let explicit_exec = norm_lower.starts_with("./")
        || norm_lower.starts_with("../")
        || norm_lower.starts_with("//")
        || norm_lower
            .split('/')
            .next()
            .is_some_and(|seg| seg.starts_with('.') && seg.len() > 1);
    explicit_exec && has_script_ext && is_repo_script_path(cand, cand_lower, catalog)
}

fn is_repo_script_path(
    cand: &str,
    cand_lower: &str,
    catalog: &InstructionDirectiveCatalog,
) -> bool {
    let stripped = strip_query_and_fragment(cand);
    if stripped.len() > MAX_REFERENCED_PATH_BYTES
        || stripped.contains("://")
        || is_email_like(stripped)
        || stripped.chars().any(char::is_control)
        || !stripped.chars().any(|c| c.is_ascii_alphanumeric())
    {
        return false;
    }
    let norm_lower = strip_query_and_fragment(cand_lower).replace('\\', "/");
    if catalog.ignored_paths.contains(&norm_lower) || norm_lower.ends_with('/') {
        return false;
    }
    let has_script_ext = catalog
        .script_extensions
        .iter()
        .any(|ext| norm_lower.ends_with(ext.as_str()));
    if has_script_ext {
        return true;
    }
    let explicit_prefix = norm_lower.starts_with("./")
        || norm_lower.starts_with("../")
        || norm_lower.starts_with('/')
        || is_windows_drive_head(&norm_lower)
        || catalog
            .script_dir_prefixes
            .iter()
            .any(|p| norm_lower.starts_with(p.as_str()));
    explicit_prefix && norm_lower.contains('/')
}

fn fold_confusable_lower(raw: &str) -> String {
    raw.nfkd()
        .filter(|c| !is_combining_mark(*c))
        .flat_map(char::to_lowercase)
        .map(map_confusable_char)
        .collect()
}

fn is_email_like(cand: &str) -> bool {
    let Some((left, right)) = cand.split_once('@') else {
        return false;
    };
    if left.is_empty() || left.contains('/') || left.contains('\\') {
        return false;
    }
    !right.contains('/') && !right.contains('\\') && right.contains('.')
}
