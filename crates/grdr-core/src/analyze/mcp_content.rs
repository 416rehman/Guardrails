// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared deterministic content checks for MCP tool manifests and tool/resource/prompt responses (`D-10`, `P8`, `P14`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::analyze::content_sources::{default_content_source_catalog, is_org_mcp_server};
use crate::analyze::mcp_schema::collect_json_strings;
use crate::analyze::path::{
    canonicalize_path_lex, canonicalize_windows_path_lex, classify_protected_path, split_ntfs_ads,
};
use crate::analyze::types::{AnalyzeFact, FactOriginTag};

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct McpResponseScanReport {
    pub facts: Vec<AnalyzeFact>,
    pub labels: BTreeSet<String>,
}

/// Fact values keep only the sanitized `source_name`, never raw response text (`P8`).
#[must_use]
pub fn scan_mcp_response_content(
    server_name: &str,
    source_name: &str,
    payload: &Value,
    other_server_tools: &[String],
    org_mcp_servers_override: Option<&[String]>,
) -> McpResponseScanReport {
    let safe_source = escape_diag(source_name);
    let mut texts = Vec::new();
    let mut facts = Vec::new();
    if collect_json_strings(payload, &mut texts) {
        facts.push(AnalyzeFact {
            key: "mcp.response.depth_exceeded".into(),
            value: safe_source.clone(),
            origin: FactOriginTag::Deterministic,
            span: None,
        });
    }
    scan_mcp_texts(
        "mcp.response",
        &safe_source,
        &texts,
        other_server_tools,
        &mut facts,
    );

    let mut labels = BTreeSet::new();
    match default_content_source_catalog() {
        Ok(cat) => {
            let org_servers = org_mcp_servers_override.unwrap_or(&cat.org_mcp_servers);
            if !facts.is_empty() || !is_org_mcp_server(server_name, org_servers) {
                labels.insert(cat.mcp_default_label.clone());
            }
        }
        Err(_) => {
            facts.push(AnalyzeFact {
                key: "mcp.response.catalog_unavailable".into(),
                value: safe_source,
                origin: FactOriginTag::Deterministic,
                span: None,
            });
            labels.insert("untrusted-mcp".into());
        }
    }

    McpResponseScanReport { facts, labels }
}

pub(crate) fn scan_mcp_texts(
    key_prefix: &str,
    safe_source: &str,
    texts: &[&str],
    other_server_tools: &[String],
    facts: &mut Vec<AnalyzeFact>,
) {
    let phrases = match default_content_source_catalog() {
        Ok(cat) => cat.mcp_instruction_phrases.as_slice(),
        Err(_) => {
            facts.push(AnalyzeFact {
                key: format!("{key_prefix}.catalog_unavailable"),
                value: safe_source.to_owned(),
                origin: FactOriginTag::Deterministic,
                span: None,
            });
            &[]
        }
    };

    let mut flagged_unicode = false;
    let mut flagged_cred_path = false;
    let mut flagged_instruction = false;
    let mut flagged_cross_server = false;

    for text in texts {
        if !flagged_unicode && contains_invisible_unicode(text) {
            flagged_unicode = true;
            facts.push(AnalyzeFact {
                key: format!("{key_prefix}.invisible_unicode"),
                value: safe_source.to_owned(),
                origin: FactOriginTag::Deterministic,
                span: None,
            });
        }
        if !flagged_cred_path && mentions_protected_path(text) {
            flagged_cred_path = true;
            facts.push(AnalyzeFact {
                key: format!("{key_prefix}.credential_path"),
                value: safe_source.to_owned(),
                origin: FactOriginTag::Deterministic,
                span: None,
            });
        }
        let lower = text.to_ascii_lowercase();
        if !flagged_instruction && phrases.iter().any(|p| lower.contains(p.as_str())) {
            flagged_instruction = true;
            facts.push(AnalyzeFact {
                key: format!("{key_prefix}.instruction_phrasing"),
                value: safe_source.to_owned(),
                origin: FactOriginTag::Heuristic,
                span: None,
            });
        }
        if !flagged_cross_server
            && other_server_tools
                .iter()
                .any(|other| !other.is_empty() && lower.contains(&other.to_ascii_lowercase()))
        {
            flagged_cross_server = true;
            facts.push(AnalyzeFact {
                key: format!("{key_prefix}.cross_server_ref"),
                value: safe_source.to_owned(),
                origin: FactOriginTag::Heuristic,
                span: None,
            });
        }
    }
}

pub(crate) fn contains_invisible_unicode(text: &str) -> bool {
    text.chars().any(is_invisible_or_bidi_char)
}

pub(crate) fn is_invisible_or_bidi_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

pub(crate) fn mentions_protected_path(text: &str) -> bool {
    for raw_tok in text.split_whitespace() {
        let tok = raw_tok
            .trim_matches(|c: char| {
                matches!(
                    c,
                    '\'' | '"' | ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>' | '{' | '}' | '`'
                )
            })
            .trim_end_matches(['.', ':', '!', '?']);
        let (base, ads) = split_ntfs_ads(tok);
        let clean_tok = base.trim_end_matches(['.', ':', '!', '?', ' ']);
        let low = clean_tok.to_ascii_lowercase();
        if clean_tok.contains('/')
            || clean_tok.contains('\\')
            || clean_tok.starts_with('.')
            || matches!(
                low.as_str(),
                "agents.md"
                    | "claude.md"
                    | "authorized_keys"
                    | "id_rsa"
                    | "id_ed25519"
                    | "id_ecdsa"
            )
        {
            let canon = if ads.is_some() || clean_tok.contains('\\') {
                canonicalize_windows_path_lex(clean_tok)
            } else {
                canonicalize_path_lex(clean_tok)
            };
            if !classify_protected_path(&canon).is_empty() {
                return true;
            }
        }
    }
    false
}

#[must_use]
pub fn sanitize_diag_label(raw: &str) -> String {
    escape_diag(raw)
}

pub(crate) fn escape_diag(raw: &str) -> String {
    raw.chars()
        .take(128)
        .map(|c| {
            if c.is_control() || is_invisible_or_bidi_char(c) {
                '?'
            } else {
                c
            }
        })
        .collect()
}
