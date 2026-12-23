// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Extended snapshot canonicalization and bounds validation (`D-28`, `D-54`).

use super::PolicyError;
use super::engine_types::{SessionSnapshotEntry, push_len, push_opt};
use crate::session::baseline::WorkspaceBaselineTracker;
use crate::session::file_labels::{
    MAX_LABELS_PER_FILE, MAX_WRITTEN_FILE_LABELS, WrittenFileLabels,
};
use crate::session::taint::{
    MAX_CONSUMED_GRANTS, MAX_DECLASSIFICATION_GRANTS, MAX_QUARANTINED_CHILDREN, TwoAxisTaintState,
};
use crate::session::{MAX_ADVISORY_LABELS_PER_SESSION, is_valid_advisory_label};

pub(crate) const MAX_EXTRA_LABELS_PER_SESSION: usize = 256;
const MAX_ACTION_CLASSES_IN_HISTORY: usize = 64;
const MAX_ACTION_HISTORY_LEN: usize = 2_048;
const MAX_BASELINE_FILES_BOUND: usize = 16_384;
const MAX_BASELINE_MUTATIONS_BOUND: usize = 4_096;

pub(crate) fn append_extended_session_bytes(buf: &mut String, entry: &SessionSnapshotEntry) {
    buf.push_str(&format!(
        "EX{}:{}:{:?}:{}:{:?};",
        entry.extra_labels.len(),
        entry.latest_ts_sec,
        entry.pending_future_ts,
        entry.action_history.len(),
        entry.breaker_state,
    ));
    for lbl in &entry.extra_labels {
        push_len(buf, lbl);
    }
    buf.push_str(&format!("AD{};", entry.advisory_labels.len()));
    for lbl in &entry.advisory_labels {
        push_len(buf, lbl);
    }
    append_taint_bytes(buf, &entry.taint);
    append_baseline_bytes(buf, entry.baseline.as_ref());
    append_written_files_bytes(buf, &entry.written_files);
    for (ac, hist) in &entry.action_history {
        push_len(buf, ac);
        buf.push_str(&format!("{};", hist.len()));
        for ts in hist {
            buf.push_str(&format!("{ts},"));
        }
    }
    buf.push_str(&format!("BM{};", entry.bulk_mutations.len()));
    for (ts, tgt) in &entry.bulk_mutations {
        buf.push_str(&format!("{ts}:"));
        push_len(buf, tgt);
    }
}

pub(crate) fn append_written_files_bytes(buf: &mut String, files: &WrittenFileLabels) {
    buf.push_str(&format!(
        "WF{}:{}:{}:{};",
        files.paths.len(),
        files.digests.len(),
        files.path_order.len(),
        files.digest_order.len()
    ));
    for (path, labels) in &files.paths {
        push_len(buf, path);
        buf.push_str(&format!("{};", labels.len()));
        for l in labels {
            push_len(buf, l);
        }
    }
    for (digest, labels) in &files.digests {
        push_len(buf, digest);
        buf.push_str(&format!("{};", labels.len()));
        for l in labels {
            push_len(buf, l);
        }
    }
    for p in &files.path_order {
        push_len(buf, p);
    }
    for d in &files.digest_order {
        push_len(buf, d);
    }
}

fn append_taint_bytes(buf: &mut String, taint: &TwoAxisTaintState) {
    buf.push_str(&format!(
        "TT{}:{}:{}:{}:{}:{}:{};",
        taint.taint_epoch,
        taint.integrity.len(),
        taint.confidentiality.len(),
        taint.quarantined_children.len(),
        taint.declassification_grants.len(),
        taint.consumed_grant_ids.len(),
        taint.consumed_grant_order.len(),
    ));
    for ax in &taint.integrity {
        buf.push_str(&format!("{ax:?},"));
    }
    for ax in &taint.confidentiality {
        buf.push_str(&format!("{ax:?},"));
    }
    for (cid, child) in &taint.quarantined_children {
        push_len(buf, cid);
        push_len(buf, &child.parent_session_id);
        buf.push_str(&format!(
            "{}:{}:{}:{};",
            child.inherited_taint_epoch,
            child.inherited_integrity.len(),
            child.inherited_confidentiality.len(),
            child.allowed_return_fields.len()
        ));
        for ax in &child.inherited_integrity {
            buf.push_str(&format!("{ax:?},"));
        }
        for ax in &child.inherited_confidentiality {
            buf.push_str(&format!("{ax:?},"));
        }
        for (field, schema) in &child.allowed_return_fields {
            push_len(buf, field);
            buf.push_str(&format!("{schema:?};"));
        }
    }
    for g in &taint.declassification_grants {
        push_len(buf, &g.grant_id);
        push_len(buf, &g.session_id);
        push_opt(buf, g.sink.map(|s| s.as_str()));
        push_len(buf, &g.content_digest_sha256);
        push_len(buf, &g.destination_prefix);
        buf.push_str(&format!(
            "{}:{}:{}:{};",
            g.issued_taint_epoch, g.single_use, g.consumed, g.expires_at_ms
        ));
    }
    for gid in &taint.consumed_grant_ids {
        push_len(buf, gid);
    }
    for gid in &taint.consumed_grant_order {
        push_len(buf, gid);
    }
}

fn append_baseline_bytes(buf: &mut String, baseline: Option<&WorkspaceBaselineTracker>) {
    let Some(b) = baseline else {
        buf.push_str("BL0;");
        return;
    };
    buf.push_str("BL1:");
    push_len(buf, &b.snapshot_id);
    push_len(buf, &b.workspace_root);
    buf.push_str(&format!(
        "{:?}:{:?}:{:?}:{}:{}:{}:{}:{}:{}:{:?};",
        b.os,
        b.volume_case,
        b.breaker_state,
        b.baseline_files.len(),
        b.modified_baseline_paths.len(),
        b.created_paths.len(),
        b.rejected_paths.len(),
        b.mutations.len(),
        b.latest_seen_ms,
        b.pending_future_ms,
    ));
    for (p, h) in &b.baseline_files {
        push_len(buf, p);
        push_len(buf, h);
    }
    for p in &b.modified_baseline_paths {
        push_len(buf, p);
    }
    for p in &b.created_paths {
        push_len(buf, p);
    }
    for (p, r) in &b.rejected_paths {
        push_len(buf, p);
        push_len(buf, r);
    }
    for m in &b.mutations {
        buf.push_str(&format!(
            "{}:{}:{};",
            m.timestamp_ms, m.byte_len, m.is_symlink
        ));
        push_len(buf, &m.canonical_path);
        push_opt(buf, m.post_sha256.as_deref());
    }
}

pub(crate) fn validate_extended_session_entry(
    entry: &SessionSnapshotEntry,
) -> Result<(), PolicyError> {
    if entry.extra_labels.len() > MAX_EXTRA_LABELS_PER_SESSION
        || entry.advisory_labels.len() > MAX_ADVISORY_LABELS_PER_SESSION
        || entry
            .advisory_labels
            .iter()
            .any(|lbl| !is_valid_advisory_label(lbl))
        || entry.action_history.len() > MAX_ACTION_CLASSES_IN_HISTORY
        || entry
            .action_history
            .values()
            .any(|h| h.len() > MAX_ACTION_HISTORY_LEN)
        || entry.bulk_mutations.len() > MAX_ACTION_HISTORY_LEN
        || !entry.written_files.within_bounds()
        || entry.taint.quarantined_children.len() > MAX_QUARANTINED_CHILDREN
        || entry.taint.declassification_grants.len() > MAX_DECLASSIFICATION_GRANTS
        || entry.taint.consumed_grant_ids.len() > MAX_CONSUMED_GRANTS
        || entry.taint.consumed_grant_order.len() > MAX_CONSUMED_GRANTS
    {
        return Err(PolicyError::SnapshotCorrupt {
            detail: format!(
                "session `{}` extended state exceeds bounded limits",
                entry.session_id
            ),
        });
    }
    if let Some(ref base) = entry.baseline
        && (base.baseline_files.len() > MAX_BASELINE_FILES_BOUND
            || base.mutations.len() > MAX_BASELINE_MUTATIONS_BOUND
            || base.rejected_paths.len() > MAX_BASELINE_MUTATIONS_BOUND)
    {
        return Err(PolicyError::SnapshotCorrupt {
            detail: format!(
                "session `{}` baseline state exceeds bounded limits",
                entry.session_id
            ),
        });
    }
    Ok(())
}

pub(crate) fn validate_written_files_envelope(
    files: &WrittenFileLabels,
) -> Result<(), PolicyError> {
    if !files.within_bounds()
        || files.paths.len() > MAX_WRITTEN_FILE_LABELS
        || files.paths.values().any(|s| s.len() > MAX_LABELS_PER_FILE)
    {
        return Err(PolicyError::SnapshotCorrupt {
            detail: "snapshot shared_written_files exceeds bounded limits".into(),
        });
    }
    Ok(())
}
