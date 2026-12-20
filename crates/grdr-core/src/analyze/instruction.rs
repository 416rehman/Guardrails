// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Typed heuristic analyser for standing-instruction directives (`docs/design/13` s.9, `P8`, `P14`).

use std::collections::BTreeSet;
use std::fmt;

use grdr_crypto::sha256_hex;
use grdr_model::{DataClass, LogSafe};
use serde::{Deserialize, Serialize};

pub use crate::analyze::instruction_catalog::{
    InstructionDirectiveCatalog, InstructionDirectiveClass,
};
use crate::analyze::instruction_normalize::{NormalizedViews, normalize_bounded_slices};
use crate::analyze::instruction_paths::{classify_referenced_paths, extract_referenced_paths};
use crate::analyze::pack_lists::default_instruction_directive_catalog;
use crate::analyze::types::{AnalyzeFact, AnalyzeLimits, FactOriginTag};

const COVERAGE_GAP_TRUNCATED: &str = "instruction.truncated";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionAnalysis {
    pub directive_classes: BTreeSet<InstructionDirectiveClass>,
    pub referenced_paths: Vec<String>,
    pub referenced_path_classes: BTreeSet<String>,
    pub content_sha256: String,
    pub invisible_char_count: usize,
    pub truncated: bool,
    pub coverage_gap: Option<String>,
    pub origin: FactOriginTag,
    pub facts: Vec<AnalyzeFact>,
}

/// Privacy-safe record carrying classes, path classes, coverage gap, and file digest only (`P8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionRecord {
    pub directive_classes: BTreeSet<InstructionDirectiveClass>,
    pub referenced_path_classes: BTreeSet<String>,
    pub content_sha256: String,
    pub invisible_char_count: usize,
    pub truncated: bool,
    pub coverage_gap: Option<String>,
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
            .field("coverage_gap", &self.coverage_gap)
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
            coverage_gap: self.coverage_gap.clone(),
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
        let path_classes: Vec<String> = self
            .referenced_path_classes
            .iter()
            .map(|c| sanitize_log_token(c))
            .collect();
        let gap = self
            .coverage_gap
            .as_deref()
            .map_or_else(|| "none".to_owned(), sanitize_log_token);
        format!(
            "sha256={} classes=[{}] path_classes=[{}] invisible={} truncated={} coverage_gap={} origin={:?}",
            sanitize_log_token(&self.content_sha256),
            classes.join(","),
            path_classes.join(","),
            self.invisible_char_count,
            self.truncated,
            gap,
            self.origin
        )
    }
}

/// Analyses a candidate file using the embedded instruction-directives catalog from `packs/lists/`.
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
            content_sha256: String::new(),
            invisible_char_count: 0,
            truncated: false,
            coverage_gap: None,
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
    let slices = normalize_bounded_slices(raw, max_bytes);

    let mut directive_classes = BTreeSet::new();
    let mut referenced_paths = Vec::new();
    let mut seen_paths = BTreeSet::new();
    let mut invisible_char_count = slices.head.invisible_char_count;

    collect_matches_from_views(
        &slices.head,
        catalog,
        &mut directive_classes,
        &mut referenced_paths,
        &mut seen_paths,
    );
    if let Some(stripped_head) = &slices.comment_stripped_head {
        collect_matches_from_views(
            stripped_head,
            catalog,
            &mut directive_classes,
            &mut referenced_paths,
            &mut seen_paths,
        );
    }
    if let Some(tail) = &slices.tail {
        invisible_char_count = invisible_char_count.saturating_add(tail.invisible_char_count);
        collect_matches_from_views(
            tail,
            catalog,
            &mut directive_classes,
            &mut referenced_paths,
            &mut seen_paths,
        );
    }
    if let Some(stripped_tail) = &slices.comment_stripped_tail {
        collect_matches_from_views(
            stripped_tail,
            catalog,
            &mut directive_classes,
            &mut referenced_paths,
            &mut seen_paths,
        );
    }

    let referenced_path_classes = classify_referenced_paths(&referenced_paths);
    let coverage_gap = slices.truncated.then(|| COVERAGE_GAP_TRUNCATED.to_owned());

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
            key: "instruction.referenced_path_classes".into(),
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
    if slices.truncated {
        facts.push(AnalyzeFact {
            key: "instruction.truncated".into(),
            value: "true".into(),
            origin: FactOriginTag::Heuristic,
            span: None,
        });
        facts.push(AnalyzeFact {
            key: "instruction.coverage_gap".into(),
            value: "truncated".into(),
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
        truncated: slices.truncated,
        coverage_gap,
        origin: FactOriginTag::Heuristic,
        facts,
    }
}

fn collect_matches_from_views(
    views: &NormalizedViews,
    catalog: &InstructionDirectiveCatalog,
    directive_classes: &mut BTreeSet<InstructionDirectiveClass>,
    referenced_paths: &mut Vec<String>,
    seen_paths: &mut BTreeSet<String>,
) {
    for class_map in catalog.phrases_by_locale.values() {
        for (class, phrases) in class_map {
            if directive_classes.contains(class) {
                continue;
            }
            if phrases.iter().any(|phrase| {
                contains_phrase_bounded(&views.lowered_stripped, phrase)
                    || contains_phrase_bounded(&views.lowered_spaced, phrase)
            }) {
                directive_classes.insert(*class);
            }
        }
    }
    for class_map in catalog.confusable_phrases_by_locale.values() {
        for (class, phrases) in class_map {
            if directive_classes.contains(class) {
                continue;
            }
            if phrases.iter().any(|phrase| {
                contains_phrase_bounded(&views.confusable_stripped, phrase)
                    || contains_phrase_bounded(&views.confusable_spaced, phrase)
            }) {
                directive_classes.insert(*class);
            }
        }
    }
    extract_referenced_paths(&views.case_preserved, catalog, referenced_paths, seen_paths);
    extract_referenced_paths(
        &views.case_preserved_spaced,
        catalog,
        referenced_paths,
        seen_paths,
    );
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

fn sanitize_log_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .collect()
}
