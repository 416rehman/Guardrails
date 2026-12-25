// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Source scans that keep the audit history honest: no placeholder actor, and every kind a writer
//! records is declared in `contracts/audit_kinds.json` (issue 542).

use std::path::{Path, PathBuf};

use grdr_schema::audit_kinds::audit_kinds_manifest;

/// How far past a writer call to look for its kind argument.
const CALL_WINDOW: usize = 240;

/// Kinds of the operator realm's own ledger, which is not an organisation's audit history.
const OPERATOR_LEDGER_PREFIX: &str = "operator.";

const ACTOR_PLACEHOLDERS: [&str; 6] = [
    "actor: \"",
    "\"console-",
    "AuditActor::person(\"",
    "AuditActor::service(\"",
    "AuditActor::device(\"",
    "AuditActor::person(String::new",
];

const KIND_WRITERS: [&str; 11] = [
    ".entry(",
    "audit_endpoint(",
    "audit_org_endpoint(",
    "record_org_intel_audit(",
    "push_compliance_audit(",
    "push_quorum_audit(",
    "record_feed_audit(",
    "record_support(",
    "record_narrowing_support(",
    "queue_pending_org_audit(",
    "append_rule_audit(",
];

fn production_sources(dir: &Path, found: &mut Vec<(PathBuf, String)>) {
    for item in std::fs::read_dir(dir).expect("source folder") {
        let path = item.expect("entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                production_sources(&path, found);
            }
        } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") && name != "tests.rs" {
            let source = std::fs::read_to_string(&path).expect("source");
            let production = source.split("#[cfg(test)]").next().unwrap_or_default();
            found.push((path, production.to_owned()));
        }
    }
}

fn all_production_sources(sub: &str) -> Vec<(PathBuf, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(sub);
    let mut found = Vec::new();
    production_sources(&root, &mut found);
    found
}

fn is_kind_shaped(text: &str) -> bool {
    text.contains('.')
        && text.split('.').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
}

/// The first quoted text in `text` that is shaped like an audit kind.
fn first_kind_literal(text: &str) -> Option<&str> {
    text.split('"')
        .skip(1)
        .step_by(2)
        .find(|quoted| is_kind_shaped(quoted))
}

fn kind_literals(source: &str) -> Vec<String> {
    let mut kinds = Vec::new();
    for writer in KIND_WRITERS {
        for (at, _) in source.match_indices(writer) {
            let Some(tail) = source.get(at..) else {
                continue;
            };
            let end = tail
                .char_indices()
                .nth(CALL_WINDOW)
                .map_or(tail.len(), |(end, _)| end);
            let window = tail.get(..end).unwrap_or(tail);
            kinds.extend(first_kind_literal(window).map(str::to_owned));
        }
    }
    let builds_audit_entries = source.contains("AuditEntry");
    for line in source.lines() {
        let line = line.trim();
        let declared_const = line.contains("const ")
            && (line.contains("AUDIT_KIND") || line.contains("AUDIT_ACCESS"));
        let kind_field = builds_audit_entries && line.starts_with("kind: \"");
        if declared_const || kind_field {
            kinds.extend(first_kind_literal(line).map(str::to_owned));
        }
    }
    kinds
}

#[test]
fn no_audit_entry_in_the_store_is_written_under_a_literal_actor() {
    let mut offenders = Vec::new();
    for (path, production) in all_production_sources("store") {
        for (number, line) in production.lines().enumerate() {
            if ACTOR_PLACEHOLDERS
                .iter()
                .any(|needle| line.contains(needle))
            {
                offenders.push(format!("{}:{}", path.display(), number + 1));
            }
        }
    }
    assert!(offenders.is_empty(), "literal actors: {offenders:?}");
}

#[test]
fn every_audit_kind_a_writer_records_is_declared_in_the_manifest() {
    let manifest = audit_kinds_manifest().expect("manifest");
    let mut undeclared = Vec::new();
    for (path, production) in all_production_sources("") {
        for kind in kind_literals(&production) {
            if !kind.starts_with(OPERATOR_LEDGER_PREFIX) && !manifest.declares(&kind) {
                undeclared.push(format!("{kind} ({})", path.display()));
            }
        }
    }
    undeclared.sort();
    undeclared.dedup();
    assert!(
        undeclared.is_empty(),
        "undeclared audit kinds: {undeclared:?}"
    );
}
