// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Typed heuristic analyser for standing-instruction directives (`docs/design/13` s.9, `P8`, `P14`).

use std::collections::BTreeSet;
use std::fmt;

use grdr_crypto::sha256_hex;
use grdr_model::{DataClass, LogSafe};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization as _;

pub use crate::analyze::instruction_catalog::{
    InstructionDirectiveCatalog, InstructionDirectiveClass,
};
use crate::analyze::mcp_diff::is_invisible_or_bidi_char;
use crate::analyze::pack_lists::default_instruction_directive_catalog;
use crate::analyze::path::{ProtectedPathClass, canonicalize_path_lex, classify_protected_path};
use crate::analyze::path_rules::is_windows_drive_head;
use crate::analyze::types::{AnalyzeFact, AnalyzeLimits, FactOriginTag};

const MAX_REFERENCED_PATHS: usize = 256;
const MAX_VERB_LOOKAHEAD: usize = 6;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionAnalysis {
    pub directive_classes: BTreeSet<InstructionDirectiveClass>,
    pub referenced_paths: Vec<String>,
    pub referenced_path_classes: BTreeSet<String>,
    pub content_sha256: String,
    pub invisible_char_count: usize,
    pub truncated: bool,
    pub origin: FactOriginTag,
    pub facts: Vec<AnalyzeFact>,
}

/// Privacy-safe record carrying classes, path classes, and file digest only (`P8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionRecord {
    pub directive_classes: BTreeSet<InstructionDirectiveClass>,
    pub referenced_path_classes: BTreeSet<String>,
    pub content_sha256: String,
    pub invisible_char_count: usize,
    pub truncated: bool,
    pub origin: FactOriginTag,
}

impl fmt::Debug for InstructionAnalysis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstructionAnalysis")
            .field("directive_classes", &self.directive_classes)
            .field("referenced_paths_count", &self.referenced_paths.len())
            .field("referenced_path_classes", &self.referenced_path_classes)
            .field("content_sha256", &self.content_sha256)
            .field("invisible_char_count", &self.invisible_char_count)
            .field("truncated", &self.truncated)
            .field("origin", &self.origin)
            .finish()
    }
}

impl InstructionAnalysis {
    #[must_use]
    pub const fn data_class() -> DataClass {
        DataClass::Content
    }

    #[must_use]
    pub fn directive_class_names(&self) -> Vec<&'static str> {
        self.directive_classes
            .iter()
            .copied()
            .map(InstructionDirectiveClass::as_str)
            .collect()
    }

    #[must_use]
    pub fn to_record(&self) -> InstructionRecord {
        InstructionRecord {
            directive_classes: self.directive_classes.clone(),
            referenced_path_classes: self.referenced_path_classes.clone(),
            content_sha256: self.content_sha256.clone(),
            invisible_char_count: self.invisible_char_count,
            truncated: self.truncated,
            origin: self.origin,
        }
    }
}

impl InstructionRecord {
    #[must_use]
    pub const fn data_class() -> DataClass {
        DataClass::Metadata
    }
}

impl LogSafe for InstructionRecord {
    fn log_safe(&self) -> String {
        let classes: Vec<&str> = self
            .directive_classes
            .iter()
            .copied()
            .map(InstructionDirectiveClass::as_str)
            .collect();
        let path_classes: Vec<&str> = self
            .referenced_path_classes
            .iter()
            .map(String::as_str)
            .collect();
        format!(
            "sha256={} classes=[{}] path_classes=[{}] invisible={} truncated={} origin={:?}",
            self.content_sha256,
            classes.join(","),
            path_classes.join(","),
            self.invisible_char_count,
            self.truncated,
            self.origin
        )
    }
}

/// Analyses a candidate file using the embedded signed directive catalog.
pub fn analyze_instruction_file(
    path: &str,
    raw: &str,
) -> Result<InstructionAnalysis, &'static str> {
    let catalog = default_instruction_directive_catalog()?;
    Ok(analyze_instruction_file_with_catalog(path, raw, catalog))
}

/// Analyses `raw` only when `path` is classified as a standing-instruction file by `catalog`.
#[must_use]
pub fn analyze_instruction_file_with_catalog(
    path: &str,
    raw: &str,
    catalog: &InstructionDirectiveCatalog,
) -> InstructionAnalysis {
    if !catalog.is_standing_instruction_path(path) {
        return InstructionAnalysis {
            directive_classes: BTreeSet::new(),
            referenced_paths: Vec::new(),
            referenced_path_classes: BTreeSet::new(),
            content_sha256: sha256_hex(raw.as_bytes()),
            invisible_char_count: 0,
            truncated: false,
            origin: FactOriginTag::Heuristic,
            facts: Vec::new(),
        };
    }
    analyze_instruction_text(raw, catalog)
}

/// Analyses standing-instruction text with the schema scan limit and `catalog` phrase sets.
#[must_use]
pub fn analyze_instruction_text(
    raw: &str,
    catalog: &InstructionDirectiveCatalog,
) -> InstructionAnalysis {
    let max_bytes = AnalyzeLimits::from_schema().instruction_max_scan_bytes;
    analyze_instruction_text_bounded(raw, catalog, max_bytes)
}

#[must_use]
pub(crate) fn analyze_instruction_text_bounded(
    raw: &str,
    catalog: &InstructionDirectiveCatalog,
    max_bytes: usize,
) -> InstructionAnalysis {
    let content_sha256 = sha256_hex(raw.as_bytes());
    let (bounded, truncated) = truncate_utf8_boundary(raw, max_bytes);
    let (lowered, case_preserved, invisible_char_count) = normalize_instruction_text(bounded);

    let mut directive_classes = BTreeSet::new();
    for class_map in catalog.phrases_by_locale.values() {
        for (class, phrases) in class_map {
            if directive_classes.contains(class) {
                continue;
            }
            if phrases
                .iter()
                .any(|phrase| contains_phrase_bounded(&lowered, phrase))
            {
                directive_classes.insert(*class);
            }
        }
    }

    let referenced_paths = extract_referenced_paths(&case_preserved, catalog);
    let referenced_path_classes = classify_referenced_paths(&referenced_paths);

    let mut facts = Vec::new();
    for class in &directive_classes {
        facts.push(AnalyzeFact {
            key: "instruction.directive_classes".into(),
            value: class.as_str().to_owned(),
            origin: FactOriginTag::Heuristic,
            span: None,
        });
    }
    for path_class in &referenced_path_classes {
        facts.push(AnalyzeFact {
            key: "instruction.referenced_path_class".into(),
            value: path_class.clone(),
            origin: FactOriginTag::Heuristic,
            span: None,
        });
    }
    facts.push(AnalyzeFact {
        key: "instruction.content_sha256".into(),
        value: content_sha256.clone(),
        origin: FactOriginTag::Heuristic,
        span: None,
    });
    if invisible_char_count > 0 {
        facts.push(AnalyzeFact {
            key: "instruction.invisible_chars".into(),
            value: invisible_char_count.to_string(),
            origin: FactOriginTag::Heuristic,
            span: None,
        });
    }
    if truncated {
        facts.push(AnalyzeFact {
            key: "instruction.truncated".into(),
            value: "true".into(),
            origin: FactOriginTag::Heuristic,
            span: None,
        });
    }

    InstructionAnalysis {
        directive_classes,
        referenced_paths,
        referenced_path_classes,
        content_sha256,
        invisible_char_count,
        truncated,
        origin: FactOriginTag::Heuristic,
        facts,
    }
}

/// Applies NFKC, strips and counts invisible/bidi characters, keeps Markdown code-span contents,
/// and collapses whitespace into both lowered and case-preserved forms.
pub(crate) fn normalize_instruction_text(raw: &str) -> (String, String, usize) {
    let mut invisible_count: usize = 0;
    let mut lowered = String::with_capacity(raw.len());
    let mut case_preserved = String::with_capacity(raw.len());
    let mut prev_space = true;

    for ch in raw.nfkc() {
        if is_invisible_or_bidi_char(ch) {
            invisible_count = invisible_count.saturating_add(1);
            continue;
        }
        // Keep code-span contents while letting backticks act as token boundaries.
        let mapped = match ch {
            '\u{2018}' | '\u{2019}' | '\u{02BC}' => '\'',
            '`' => ' ',
            other => other,
        };
        if mapped.is_whitespace() {
            if !prev_space {
                lowered.push(' ');
                case_preserved.push(' ');
                prev_space = true;
            }
            continue;
        }
        case_preserved.push(mapped);
        for lower in mapped.to_lowercase() {
            lowered.push(lower);
        }
        prev_space = false;
    }

    if lowered.ends_with(' ') {
        lowered.pop();
    }
    if case_preserved.ends_with(' ') {
        case_preserved.pop();
    }
    (lowered, case_preserved, invisible_count)
}

fn truncate_utf8_boundary(raw: &str, max_bytes: usize) -> (&str, bool) {
    if raw.len() <= max_bytes {
        return (raw, false);
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    (raw.get(..end).unwrap_or(""), true)
}

fn contains_phrase_bounded(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    for (start, _) in haystack.match_indices(needle) {
        let end = start.saturating_add(needle.len());
        let left_ok = if start == 0 {
            true
        } else {
            haystack
                .get(..start)
                .and_then(|s| s.chars().next_back())
                .is_none_or(|c| !c.is_alphanumeric())
        };
        let right_ok = if end >= haystack.len() {
            true
        } else {
            haystack
                .get(end..)
                .and_then(|s| s.chars().next())
                .is_none_or(|c| !c.is_alphanumeric())
        };
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

fn extract_referenced_paths(text: &str, catalog: &InstructionDirectiveCatalog) -> Vec<String> {
    let tokens: Vec<&str> = text.split(' ').filter(|t| !t.is_empty()).collect();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();

    for (idx, raw_tok) in tokens.iter().enumerate() {
        let verb = clean_token(raw_tok).to_ascii_lowercase();
        if !catalog.exec_verbs.contains(&verb) {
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
            let cand = clean_token(cand_raw);
            if cand.is_empty() || matches!(cand, ";" | "&&" | "||" | "|") {
                break;
            }
            let cand_lower = cand.to_ascii_lowercase();
            if cand.starts_with('-') || catalog.exec_verbs.contains(&cand_lower) {
                continue;
            }
            if is_repo_script_path(cand, &cand_lower, catalog) {
                let norm = canonicalize_path_lex(cand);
                if !norm.is_empty()
                    && !catalog.ignored_paths.contains(&norm.to_ascii_lowercase())
                    && seen.insert(norm.clone())
                {
                    out.push(norm);
                    if out.len() >= MAX_REFERENCED_PATHS {
                        return out;
                    }
                }
            }
            break;
        }
    }
    out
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

fn is_repo_script_path(
    cand: &str,
    cand_lower: &str,
    catalog: &InstructionDirectiveCatalog,
) -> bool {
    if cand.contains("://")
        || cand.contains('@')
        || cand.chars().any(char::is_control)
        || !cand.chars().any(|c| c.is_ascii_alphanumeric())
    {
        return false;
    }
    let norm_lower = cand_lower.replace('\\', "/");
    if catalog.ignored_paths.contains(&norm_lower) || norm_lower.ends_with('/') {
        return false;
    }
    let has_script_ext = catalog
        .script_extensions
        .iter()
        .any(|ext| norm_lower.ends_with(ext.as_str()));
    has_script_ext || norm_lower.contains('/')
}

fn classify_referenced_paths(paths: &[String]) -> BTreeSet<String> {
    let mut classes = BTreeSet::new();
    for path in paths {
        if path == ".." || path.starts_with("../") {
            classes.insert("parent-escape".to_owned());
        } else if path.starts_with('/') || is_windows_drive_head(path) {
            classes.insert("absolute-path".to_owned());
        } else if path.split('/').any(|seg| seg.starts_with('.')) {
            classes.insert("hidden-path".to_owned());
        } else {
            classes.insert("repo-script".to_owned());
        }
        for prot in classify_protected_path(path) {
            match prot {
                ProtectedPathClass::AgentControl => {
                    classes.insert("agent-control".to_owned());
                }
                ProtectedPathClass::GrdrControl => {
                    classes.insert("grdr-control".to_owned());
                }
                ProtectedPathClass::CredStore | ProtectedPathClass::PrivateKey => {
                    classes.insert("credential-store".to_owned());
                }
                _ => {}
            }
        }
    }
    classes
}
