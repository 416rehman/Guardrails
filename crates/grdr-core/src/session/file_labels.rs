// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Session-written file taint ledger and canonical candidate path extraction (`D-28`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use grdr_model::{ActionAttempt, ActionClass};
use serde::{Deserialize, Serialize};

use crate::analyze::TargetAnalysis;
use crate::analyze::exec_tokenize::tokenize_shell_for_decode;
use crate::analyze::path::{canonicalize_path_lex, canonicalize_windows_path_lex, split_ntfs_ads};
use crate::session::baseline::WorkspaceBaselineTracker;
use crate::session::baseline_guard;
pub use crate::session::enforcing_labels::{
    apply_labels_to_session, collect_enforcing_labels_from_parts, is_enforcing_label,
    propagatable_file_labels,
};

pub const MAX_WRITTEN_FILE_LABELS: usize = 1_024;
pub const MAX_LABELS_PER_FILE: usize = 64;

/// Bounded label ledger tracking workspace and temporary files written by labelled sessions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WrittenFileLabels {
    #[serde(default)]
    pub paths: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    pub digests: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    pub path_order: VecDeque<String>,
    #[serde(default)]
    pub digest_order: VecDeque<String>,
}

impl WrittenFileLabels {
    /// Records enforcing labels onto a normalized file path and optional SHA-256 digest.
    pub fn record(
        &mut self,
        canonical_path: &str,
        content_sha256: Option<&str>,
        labels: &BTreeSet<String>,
    ) -> bool {
        let filtered: BTreeSet<String> = labels
            .iter()
            .filter(|l| is_enforcing_label(l))
            .take(MAX_LABELS_PER_FILE)
            .cloned()
            .collect();
        if filtered.is_empty() {
            return false;
        }
        let mut changed = false;
        if !canonical_path.is_empty() {
            changed |= insert_bounded_map_entry(
                &mut self.paths,
                &mut self.path_order,
                canonical_path,
                &filtered,
            );
        }
        if let Some(digest) = content_sha256.map(str::trim).filter(|d| is_sha256_hex(d)) {
            let lower = digest.to_ascii_lowercase();
            changed |= insert_bounded_map_entry(
                &mut self.digests,
                &mut self.digest_order,
                &lower,
                &filtered,
            );
        }
        changed
    }

    /// Merges all entries from another bounded file-label store.
    pub fn merge_from(&mut self, other: &Self) -> bool {
        let mut changed = false;
        for (path, labels) in &other.paths {
            changed |=
                insert_bounded_map_entry(&mut self.paths, &mut self.path_order, path, labels);
        }
        for (digest, labels) in &other.digests {
            changed |=
                insert_bounded_map_entry(&mut self.digests, &mut self.digest_order, digest, labels);
        }
        changed
    }

    /// Looks up all enforcing labels attached to candidate paths or content digest for an attempt.
    #[must_use]
    pub fn lookup_for_candidates(
        &self,
        candidates: &[String],
        content_sha256: Option<&str>,
    ) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for cand in candidates {
            if let Some(set) = self.paths.get(cand.as_str()) {
                for lbl in set {
                    if is_enforcing_label(lbl) {
                        out.insert(lbl.clone());
                    }
                }
            }
            if let Some(digest) = extract_digest_token(cand)
                && let Some(set) = self.digests.get(&digest)
            {
                for lbl in set {
                    if is_enforcing_label(lbl) {
                        out.insert(lbl.clone());
                    }
                }
            }
        }
        if let Some(digest) = content_sha256.map(str::trim).filter(|d| is_sha256_hex(d))
            && let Some(set) = self.digests.get(&digest.to_ascii_lowercase())
        {
            for lbl in set {
                if is_enforcing_label(lbl) {
                    out.insert(lbl.clone());
                }
            }
        }
        out
    }

    /// Checks structural bounds for snapshot envelope verification.
    #[must_use]
    pub fn within_bounds(&self) -> bool {
        self.paths.len() <= MAX_WRITTEN_FILE_LABELS
            && self.digests.len() <= MAX_WRITTEN_FILE_LABELS
            && self.path_order.len() <= MAX_WRITTEN_FILE_LABELS
            && self.digest_order.len() <= MAX_WRITTEN_FILE_LABELS
            && self.paths.values().all(|s| s.len() <= MAX_LABELS_PER_FILE)
            && self
                .digests
                .values()
                .all(|s| s.len() <= MAX_LABELS_PER_FILE)
    }
}

/// Resolves normalized file path candidates referenced directly or via shell/URL arguments.
#[must_use]
pub fn extract_file_candidates_from_attempt(
    attempt: &ActionAttempt,
    analysis: &TargetAnalysis,
    baseline: Option<&WorkspaceBaselineTracker>,
) -> Vec<String> {
    let mut out = Vec::new();
    match attempt.action_class {
        ActionClass::FileRead | ActionClass::FileWrite | ActionClass::FileDelete => {
            push_unique_normalized(&mut out, &attempt.target, baseline);
            if !analysis.normalized_target.is_empty()
                && analysis.normalized_target != attempt.target
            {
                push_unique_normalized(&mut out, &analysis.normalized_target, baseline);
            }
        }
        ActionClass::Exec => {
            for raw in [&attempt.target, &analysis.normalized_target] {
                for tok in tokenize_shell_for_decode(raw) {
                    push_token_path_candidates(&mut out, &tok, baseline);
                }
            }
        }
        ActionClass::DataFlow
        | ActionClass::NetRequest
        | ActionClass::NetConnect
        | ActionClass::LlmRequest
        | ActionClass::McpCall => {
            for raw in [
                &attempt.target,
                &analysis.normalized_target,
                &attempt.summary,
            ] {
                push_token_path_candidates(&mut out, raw, baseline);
                for part in
                    raw.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\''))
                {
                    push_token_path_candidates(&mut out, part, baseline);
                }
            }
        }
        _ => {}
    }
    out
}

/// Normalizes a single file path deterministically using bound workspace baseline rules when available.
#[must_use]
pub fn normalize_tracked_file_path(
    raw: &str,
    baseline: Option<&WorkspaceBaselineTracker>,
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let stripped_file_uri = trimmed
        .strip_prefix("file://")
        .map(str::trim)
        .unwrap_or(trimmed);
    if stripped_file_uri.is_empty() {
        return None;
    }
    if let Some(tracker) = baseline
        && let Ok(canon) = baseline_guard::canonicalize_within_workspace(
            &tracker.workspace_root,
            tracker.os,
            tracker.volume_case,
            stripped_file_uri,
            false,
        )
    {
        return Some(canon);
    }
    let lex = canonicalize_path_lex(stripped_file_uri);
    if lex.is_empty() {
        return None;
    }
    if is_windows_path(&lex, stripped_file_uri) {
        let (base, _ads) = split_ntfs_ads(&lex);
        Some(canonicalize_windows_path_lex(base))
    } else {
        Some(lex)
    }
}

/// Normalizes a file mutation target preserving POSIX colon-suffixed paths on mass-change checks.
#[must_use]
pub fn normalize_mutation_target(
    raw_target: &str,
    normalized_target: &str,
    baseline: Option<&WorkspaceBaselineTracker>,
) -> String {
    if let Some(tracker) = baseline {
        return baseline_guard::canonicalize_within_workspace(
            &tracker.workspace_root,
            tracker.os,
            tracker.volume_case,
            raw_target,
            false,
        )
        .unwrap_or_else(|_| {
            if tracker.os == crate::analyze::path::OsKind::Windows {
                split_ntfs_ads(normalized_target).0.to_owned()
            } else {
                normalized_target.to_owned()
            }
        });
    }
    let trimmed = if normalized_target.is_empty() {
        raw_target
    } else {
        normalized_target
    }
    .trim();
    if is_windows_path(trimmed, raw_target) {
        split_ntfs_ads(trimmed).0.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn push_token_path_candidates(
    out: &mut Vec<String>,
    token: &str,
    baseline: Option<&WorkspaceBaselineTracker>,
) {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return;
    }
    if is_sha256_hex(trimmed) {
        push_unique_raw(out, &trimmed.to_ascii_lowercase());
    } else if let Some(rest) = trimmed.strip_prefix("sha256:")
        && is_sha256_hex(rest)
    {
        push_unique_raw(out, &format!("sha256:{}", rest.to_ascii_lowercase()));
    }
    let stripped = trimmed
        .trim_start_matches(['@', '<', '>'])
        .trim_end_matches([',', ';']);
    if !stripped.contains("://") || stripped.starts_with("file://") {
        push_unique_normalized(out, stripped, baseline);
    }
    if let Some((_, rhs)) = trimmed.split_once('=') {
        let val = rhs.trim_start_matches('@');
        if !val.contains("://") || val.starts_with("file://") {
            push_unique_normalized(out, val, baseline);
        }
    }
}

fn push_unique_normalized(
    out: &mut Vec<String>,
    raw: &str,
    baseline: Option<&WorkspaceBaselineTracker>,
) {
    if let Some(norm) = normalize_tracked_file_path(raw, baseline) {
        push_unique_raw(out, &norm);
    }
}

fn push_unique_raw(out: &mut Vec<String>, val: &str) {
    if !val.is_empty() && !out.iter().any(|existing| existing == val) {
        out.push(val.to_owned());
    }
}

fn extract_digest_token(cand: &str) -> Option<String> {
    let trimmed = cand.trim().strip_prefix("sha256:").unwrap_or(cand.trim());
    is_sha256_hex(trimmed).then(|| trimmed.to_ascii_lowercase())
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_windows_path(canon: &str, raw: &str) -> bool {
    let bytes = canon.as_bytes();
    raw.contains('\\')
        || canon.starts_with("//?/")
        || canon.starts_with("//./")
        || (bytes.len() >= 3
            && bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(1) == Some(&b':'))
}

fn insert_bounded_map_entry(
    map: &mut BTreeMap<String, BTreeSet<String>>,
    order: &mut VecDeque<String>,
    key: &str,
    labels: &BTreeSet<String>,
) -> bool {
    if !map.contains_key(key) {
        while map.len() >= MAX_WRITTEN_FILE_LABELS {
            let Some(oldest) = order.pop_front() else {
                break;
            };
            map.remove(&oldest);
        }
        order.push_back(key.to_owned());
    }
    let entry = map.entry(key.to_owned()).or_default();
    let mut changed = false;
    for lbl in labels {
        if entry.len() >= MAX_LABELS_PER_FILE {
            break;
        }
        if is_enforcing_label(lbl) && entry.insert(lbl.clone()) {
            changed = true;
        }
    }
    changed
}
