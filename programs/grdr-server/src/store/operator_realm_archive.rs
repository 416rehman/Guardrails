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

use crate::store::kv::{DurableKv, Expect};

use super::ledger::{OperatorAuditLedger, OperatorAuditRecord, kv_io_error, verify_chain};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ArchiveSegment {
    pub first_seq: u64,
    pub prev_digest: String,
    pub entries: Vec<OperatorAuditRecord>,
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

/// Writes a segment before the ledger row that drops its entries. A segment already stored under
/// the same key lies past the ledger's archived range (a write whose ledger update lost a race or
/// failed), so it is not yet evidence and is replaced.
pub(crate) fn store_segment(kv: &DurableKv, segment: &ArchiveSegment) -> Result<(), CodedError> {
    kv.put(
        OPERATOR_AUDIT_ARCHIVE,
        &segment_key(segment.first_seq),
        Expect::Any,
        segment,
    )
    .map(|_| ())
    .map_err(kv_io_error)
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

/// How far the archive floor can advance: the run of oldest segments whose newest entry is older
/// than `retention` at `now`. Returns the new pruned count and the digest it ends at.
pub(crate) fn aged_out(
    kv: &DurableKv,
    ledger: &OperatorAuditLedger,
    retention: SignedDuration,
    now: Timestamp,
) -> Result<Option<(u64, String)>, CodedError> {
    let Ok(cutoff) = now.checked_sub(retention) else {
        return Ok(None);
    };
    let mut floor: Option<(u64, String)> = None;
    let mut seq = ledger.pruned_count();
    let mut digest = ledger.floor_digest().to_owned();
    for segment in archived_segments(kv, ledger)? {
        let linked = segment.first_seq == seq.saturating_add(1) && segment.prev_digest == digest;
        if !linked || segment.newest_at().is_none_or(|at| at >= cutoff) {
            break;
        }
        seq = segment.last_seq();
        digest = segment.last_digest().to_owned();
        floor = Some((seq, digest.clone()));
    }
    Ok(floor)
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
