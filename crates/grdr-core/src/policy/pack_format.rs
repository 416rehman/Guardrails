// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Lossless, idempotent Cedar 4.x policy file formatter (`grdr policy fmt`).

use std::str::FromStr;

use cedar_policy::PolicySet;

use super::PolicyError;
use super::essentials_cedar::split_cedar_statements;
use super::lint_scan::check_cedar_nesting_depth;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CedarFormatOutcome {
    pub formatted: String,
    pub changed: bool,
    pub policy_count: usize,
}

/// Validates and canonically formats a Cedar 4.x policy source file while preserving comments.
pub fn format_cedar_source(source: &str) -> Result<CedarFormatOutcome, PolicyError> {
    check_cedar_nesting_depth("cedar-fmt", source)?;
    let statements = split_cedar_statements(source)?;
    let parsed_set = PolicySet::from_str(source).map_err(|e| PolicyError::CompileFailed {
        rule_id: "cedar-fmt".into(),
        detail: e.to_string(),
    })?;
    let policy_count = parsed_set.policies().count();
    if policy_count != statements.len() {
        return Err(PolicyError::CompileFailed {
            rule_id: "cedar-fmt".into(),
            detail: "formatted statement count does not match parsed Cedar policy count".into(),
        });
    }

    let formatted = normalize_cedar_layout(source);
    let reparsed = PolicySet::from_str(&formatted).map_err(|e| PolicyError::CompileFailed {
        rule_id: "cedar-fmt".into(),
        detail: format!("formatted output failed re-parse: {e}"),
    })?;
    if reparsed.policies().count() != policy_count {
        return Err(PolicyError::CompileFailed {
            rule_id: "cedar-fmt".into(),
            detail: "formatted output changed policy count".into(),
        });
    }
    let changed = formatted != source;
    Ok(CedarFormatOutcome {
        formatted,
        changed,
        policy_count,
    })
}

fn normalize_cedar_layout(source: &str) -> String {
    let lf = source.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines = Vec::new();
    let mut depth: usize = 0;
    let mut prev_blank = true;

    for raw_line in lf.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            if !prev_blank {
                lines.push(String::new());
                prev_blank = true;
            }
            continue;
        }
        prev_blank = false;

        let leading_closes = count_leading_closers(trimmed);
        let indent_level = depth.saturating_sub(leading_closes);
        let indent = "  ".repeat(indent_level);
        lines.push(format!("{indent}{trimmed}"));

        let (opens, closes) = count_delimiters_outside_strings(trimmed);
        depth = depth.saturating_add(opens).saturating_sub(closes);
    }

    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

fn count_leading_closers(line: &str) -> usize {
    let mut count = 0usize;
    for ch in line.chars() {
        if matches!(ch, ')' | '}' | ']') {
            count = count.saturating_add(1);
        } else {
            break;
        }
    }
    count
}

fn count_delimiters_outside_strings(line: &str) -> (usize, usize) {
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'/') {
            break;
        }
        if ch == '"' {
            in_str = true;
            continue;
        }
        match ch {
            '(' | '{' | '[' => opens = opens.saturating_add(1),
            ')' | '}' | ']' => closes = closes.saturating_add(1),
            _ => {}
        }
    }
    (opens, closes)
}
