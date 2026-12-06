// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Archive segments of the operator audit ledger. Each segment holds a run of entries the ledger
//! row moved out, oldest first, with the digest that precedes them, so the archive and the row
//! form one hash chain the signed ledger head commits to. A segment leaves the archive only when
//! every entry in it is older than the audit retention of the applied operator configuration.

use grdr_model::CodedError;
use grdr_ports::operator_namespaces::OPERATOR_AUDIT_ARCHIVE;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::store::kv::{DurableKv, Expect, KvError};

use super::ledger::{
    OperatorAuditLedger, OperatorAuditRecord, kv_io_error, load_ledger, tampered, verify_chain,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ArchiveSegment {
    pub first_seq: u64,
    pub prev_digest: String,
    pub entries: Vec<OperatorAuditRecord>,
}

/// Whether a segment is in place for the ledger row that will count it. `Conflict` means another
/// writer committed the archive at this key since the ledger was read, so the append starts over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SegmentWrite {
    Stored,
    Conflict,
}

impl ArchiveSegment {
    pub(crate) fn last_seq(&self) -> u64 {
        self.entries
            .last()
            .map_or(self.first_seq.saturating_sub(1), |e| e.seq)
    }

    pub(crate) fn last_digest(&self) -> &str {
        self.entries
            .last()
            .map_or(self.prev_digest.as_str(), |e| e.chain_digest.as_str())
    }

    fn newest_at(&self) -> Option<Timestamp> {
        self.entries.last().map(|e| e.recorded_at)
    }
}

/// Zero-padded so the stored keys sort in sequence order.
fn segment_key(first_seq: u64) -> String {
    format!("{first_seq:020}")
}

fn load_segment(
    kv: &DurableKv,
    first_seq: u64,
) -> Result<Option<(u64, ArchiveSegment)>, CodedError> {
    Ok(kv
        .get::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, &segment_key(first_seq))
        .map_err(kv_io_error)?
        .map(|stored| (stored.version, stored.value)))
}

/// Writes a segment before the ledger row that drops its entries. A segment a committed ledger
/// already counts is evidence and is never replaced. A segment no committed ledger counts was left
/// by a write whose ledger update failed or is still in flight on this writer; it is replaced
/// under compare-and-swap, which also makes a concurrent replacement of the same leftover lose.
/// Only the store writer reaches this (`D-70`), so two writers with different segment sizes
/// never race on one key.
pub(crate) fn store_segment(
    kv: &DurableKv,
    segment: &ArchiveSegment,
) -> Result<SegmentWrite, CodedError> {
    let key = segment_key(segment.first_seq);
    match kv.put(OPERATOR_AUDIT_ARCHIVE, &key, Expect::Absent, segment) {
        Ok(_) => return Ok(SegmentWrite::Stored),
        Err(KvError::Mismatch { .. }) => {}
        Err(err) => return Err(kv_io_error(err)),
    }
    let Some((version, existing)) = load_segment(kv, segment.first_seq)? else {
        return Ok(SegmentWrite::Conflict);
    };
    let committed =
        load_ledger(kv)?.is_some_and(|stored| stored.value.rotated_count() >= existing.first_seq);
    if committed {
        return Ok(SegmentWrite::Conflict);
    }
    match kv.put(
        OPERATOR_AUDIT_ARCHIVE,
        &key,
        Expect::Version(version),
        segment,
    ) {
        Ok(_) => Ok(SegmentWrite::Stored),
        Err(KvError::Mismatch { .. }) => Ok(SegmentWrite::Conflict),
        Err(err) => Err(kv_io_error(err)),
    }
}

/// Checks in one read that the newest segment the signed head names is stored and ends where the
/// row's chain begins, so an append never extends a ledger whose archive was deleted or altered.
pub(crate) fn check_newest_segment(
    kv: &DurableKv,
    ledger: &OperatorAuditLedger,
) -> Result<(), CodedError> {
    if ledger.rotated_count() <= ledger.pruned_count() {
        return Ok(());
    }
    match load_segment(kv, ledger.newest_segment())? {
        Some((_, newest))
            if newest.first_seq == ledger.newest_segment()
                && newest.last_seq() == ledger.rotated_count()
                && newest.last_digest() == ledger.checkpoint_digest() =>
        {
            Ok(())
        }
        _ => Err(tampered(
            "the newest operator audit archive segment is missing or altered",
        )),
    }
}

/// The segments the ledger counts as archived, in sequence order. Segments below the pruned
/// floor (a delete that did not finish) and past the archived range are not part of the chain.
fn archived_segments(
    kv: &DurableKv,
    ledger: &OperatorAuditLedger,
) -> Result<Vec<ArchiveSegment>, CodedError> {
    let mut segments: Vec<ArchiveSegment> = kv
        .list::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, "")
        .map_err(kv_io_error)?
        .into_iter()
        .map(|(_, stored)| stored.value)
        .filter(|s| s.last_seq() > ledger.pruned_count() && s.first_seq <= ledger.rotated_count())
        .collect();
    segments.sort_by_key(|s| s.first_seq);
    Ok(segments)
}

/// Every archived entry, oldest first, after checking the archive chains from the ledger's
/// floor to its checkpoint without a gap. A missing, altered or reordered segment fails.
pub(crate) fn verified_entries(
    kv: &DurableKv,
    ledger: &OperatorAuditLedger,
) -> Result<Vec<OperatorAuditRecord>, String> {
    let segments = archived_segments(kv, ledger).map_err(|e| e.message)?;
    let mut seq = ledger.pruned_count();
    let mut digest = ledger.floor_digest().to_owned();
    let mut entries = Vec::new();
    for segment in segments {
        if segment.first_seq != seq.saturating_add(1) || segment.prev_digest != digest {
            return Err(format!(
                "operator audit archive segment {} does not follow entry {seq}",
                segment.first_seq
            ));
        }
        (seq, digest) = verify_chain(segment.entries.iter(), seq, &digest)?;
        entries.extend(segment.entries);
    }
    if seq != ledger.rotated_count() || digest != ledger.checkpoint_digest() {
        return Err("operator audit archive is missing entries".into());
    }
    Ok(entries)
}

/// Whether the oldest archived segment aged out: every entry in it is older than `retention`
/// before `reference`. Returns the new pruned count and the digest it ends at. The floor moves one
/// segment at a time, so no single append can sweep the archive.
pub(crate) fn aged_out(
    kv: &DurableKv,
    ledger: &OperatorAuditLedger,
    retention: SignedDuration,
    reference: Timestamp,
) -> Result<Option<(u64, String)>, CodedError> {
    if ledger.rotated_count() <= ledger.pruned_count() {
        return Ok(None);
    }
    let Ok(cutoff) = reference.checked_sub(retention) else {
        return Ok(None);
    };
    let Some((_, oldest)) = load_segment(kv, ledger.pruned_count().saturating_add(1))? else {
        return Ok(None);
    };
    let linked =
        oldest.prev_digest == ledger.floor_digest() && oldest.last_seq() <= ledger.rotated_count();
    if !linked || oldest.newest_at().is_none_or(|at| at >= cutoff) {
        return Ok(None);
    }
    Ok(Some((oldest.last_seq(), oldest.last_digest().to_owned())))
}

/// Deletes segments that lie wholly below the pruned floor. A failed delete leaves a segment the
/// chain no longer counts, and the next prune retries it.
pub(crate) fn delete_pruned(kv: &DurableKv, pruned_count: u64) {
    let stored = match kv.list::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, "") {
        Ok(stored) => stored,
        Err(err) => {
            tracing::warn!(error = ?err, "operator audit archive could not be listed for pruning");
            return;
        }
    };
    for (key, segment) in stored {
        if segment.value.last_seq() <= pruned_count
            && let Err(err) = kv.delete(OPERATOR_AUDIT_ARCHIVE, &key)
        {
            tracing::warn!(error = ?err, "operator audit archive segment could not be deleted");
        }
    }
}
