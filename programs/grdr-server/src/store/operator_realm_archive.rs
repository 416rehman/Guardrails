// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Archive segments of the operator audit ledger. Each segment holds a run of entries the ledger
//! row moved out, oldest first, with the digest that precedes them, so the archive and the row
//! form one hash chain the signed ledger head commits to. A segment leaves the archive only when
//! every entry in it is older than the audit retention of the applied operator configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use grdr_model::CodedError;
use grdr_ports::operator_namespaces::OPERATOR_AUDIT_ARCHIVE;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::store::kv::{DurableKv, Expect, KvError, RawRecord};

use super::ledger::{OperatorAuditLedger, OperatorAuditRecord, verify_chain};
use super::ledger_ops::{audit_kv_error, load_ledger, tampered};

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

/// A stored segment whose chain verified, with its entries newest first and the fingerprint of
/// the stored bytes it was read from.
#[derive(Debug)]
pub(crate) struct VerifiedSegment {
    fingerprint: String,
    prev_digest: String,
    pub last_seq: u64,
    pub last_digest: String,
    newest_at: Timestamp,
    pub entries: Arc<[OperatorAuditRecord]>,
}

/// Checks that the archive chains from the ledger's floor to its checkpoint without a gap and
/// returns its segments, oldest first. Every segment is read on every call, so a deleted, altered
/// or reordered segment anywhere in the archive fails; only segments whose stored bytes changed
/// since they were last verified are decoded and hashed again. A segment past the checkpoint
/// fails too, unless it is the one leftover an unfinished append can leave (`store_segment`), so
/// a ledger row rolled back behind archived evidence never verifies.
///
/// Budget: one listing of the retained archive per call (the operator plane appends a handful of
/// entries per change), and the retained entries held once in memory, shared with every history
/// read. Retention (`audit_days`) bounds both.
#[derive(Default)]
pub(crate) struct VerifiedArchive {
    held: Mutex<BTreeMap<u64, Arc<VerifiedSegment>>>,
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
}

impl VerifiedArchive {
    pub(crate) fn verify(
        &self,
        kv: &DurableKv,
        ledger: &OperatorAuditLedger,
    ) -> Result<Vec<Arc<VerifiedSegment>>, CodedError> {
        let records = kv
            .list_records(OPERATOR_AUDIT_ARCHIVE, "")
            .map_err(audit_kv_error)?;
        let mut stored = BTreeMap::new();
        for record in records {
            let first_seq = require_segment_key(&record.key)?;
            if stored.insert(first_seq, record).is_some() {
                tracing::error!(first_seq, "duplicate operator audit archive segment key");
                return Err(tampered(
                    "the operator audit archive contains duplicate segment keys",
                ));
            }
        }
        let next_key = ledger.rotated_count().saturating_add(1);
        if let Some((&beyond, _)) = stored.last_key_value()
            && beyond > next_key
        {
            return Err(tampered(&format!(
                "operator audit archive segment {beyond} lies beyond the ledger's checkpoint"
            )));
        }
        let mut visited = BTreeSet::new();
        if let Some(leftover) = stored.get(&next_key) {
            verify_leftover(leftover, ledger, next_key)?;
            visited.insert(next_key);
        }
        let held = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut seq = ledger.pruned_count();
        let mut digest = ledger.floor_digest().to_owned();
        let mut chain = BTreeMap::new();
        while seq < ledger.rotated_count() {
            let first_seq = seq.saturating_add(1);
            let record = stored.get(&first_seq).ok_or_else(|| {
                tampered(&format!(
                    "operator audit archive segment {first_seq} is missing"
                ))
            })?;
            let fingerprint = record.fingerprint();
            let segment = match held.get(&first_seq) {
                Some(known) if known.fingerprint == fingerprint && known.prev_digest == digest => {
                    Arc::clone(known)
                }
                _ => Arc::new(verify_segment(record, fingerprint, first_seq, &digest)?),
            };
            visited.insert(first_seq);
            (seq, digest) = (segment.last_seq, segment.last_digest.clone());
            chain.insert(first_seq, segment);
        }
        let newest_matches = chain
            .last_key_value()
            .is_none_or(|(first_seq, _)| *first_seq == ledger.newest_segment());
        if seq != ledger.rotated_count() || digest != ledger.checkpoint_digest() || !newest_matches
        {
            return Err(tampered(
                "the operator audit archive does not end at the checkpoint",
            ));
        }
        if let Some(&stray) = stored
            .keys()
            .find(|&&k| k > ledger.pruned_count() && !visited.contains(&k))
        {
            return Err(tampered(&format!(
                "operator audit archive segment {stray} is not part of the verified chain"
            )));
        }
        let segments = chain.values().cloned().collect();
        *self.held.lock().unwrap_or_else(PoisonError::into_inner) = chain;
        Ok(segments)
    }
}

/// Zero-padded so the stored keys sort in sequence order.
fn segment_key(first_seq: u64) -> String {
    format!("{first_seq:020}")
}

fn parse_segment_key(key: &str) -> Option<u64> {
    key.parse::<u64>()
        .ok()
        .filter(|seq| *seq > 0 && key == segment_key(*seq))
}

fn require_segment_key(key: &str) -> Result<u64, CodedError> {
    parse_segment_key(key).ok_or_else(|| {
        tracing::error!(key, "operator audit archive contains invalid segment key");
        tampered("the operator audit archive contains an invalid segment key")
    })
}

fn load_segment(
    kv: &DurableKv,
    first_seq: u64,
) -> Result<Option<(u64, ArchiveSegment)>, CodedError> {
    Ok(kv
        .get::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, &segment_key(first_seq))
        .map_err(audit_kv_error)?
        .map(|stored| (stored.version, stored.value)))
}

/// Writes a segment before the ledger row that drops its entries. A segment a committed ledger
/// already counts is evidence and is never replaced. The only other segment that can exist is one
/// a write whose ledger update failed, or is still in flight on this writer, cut from the current
/// row: it sits at `rotated_count + 1` and starts at the row's checkpoint. That one is replaced
/// under compare-and-swap, which also makes a concurrent replacement of the same leftover lose.
/// Anything else at the key fails as tampering. Only the store writer reaches this (`D-70`), so
/// two writers with different segment sizes never race on one key.
pub(crate) fn store_segment(
    kv: &DurableKv,
    segment: &ArchiveSegment,
) -> Result<SegmentWrite, CodedError> {
    let key = segment_key(segment.first_seq);
    match kv.put(OPERATOR_AUDIT_ARCHIVE, &key, Expect::Absent, segment) {
        Ok(_) => return Ok(SegmentWrite::Stored),
        Err(KvError::Mismatch { .. }) => {}
        Err(err) => return Err(audit_kv_error(err)),
    }
    let Some((version, existing)) = load_segment(kv, segment.first_seq)? else {
        return Ok(SegmentWrite::Conflict);
    };
    let row = load_ledger(kv)?
        .map(|stored| stored.value)
        .unwrap_or_default();
    if row.rotated_count() >= segment.first_seq {
        return Ok(SegmentWrite::Conflict);
    }
    if !is_leftover_of(&row, segment.first_seq, &existing) {
        let err = tampered(&format!(
            "operator audit archive segment {} was not cut from the ledger's checkpoint",
            segment.first_seq
        ));
        tracing::error!(detail = %err.message, "operator audit archive failed verification");
        return Err(err);
    }
    match kv.put(
        OPERATOR_AUDIT_ARCHIVE,
        &key,
        Expect::Version(version),
        segment,
    ) {
        Ok(_) => Ok(SegmentWrite::Stored),
        Err(KvError::Mismatch { .. }) => Ok(SegmentWrite::Conflict),
        Err(err) => Err(audit_kv_error(err)),
    }
}

/// Whether `segment`, stored at `first_seq`, is one an unfinished append cut from `row`.
/// Because `segment_entries <= max_entries`, a real unfinished append only moves entries the
/// stored row already holds, oldest first.
fn is_leftover_of(row: &OperatorAuditLedger, first_seq: u64, segment: &ArchiveSegment) -> bool {
    first_seq == row.rotated_count().saturating_add(1)
        && segment.first_seq == first_seq
        && segment.prev_digest == row.checkpoint_digest()
        && !segment.entries.is_empty()
        && segment.entries.len() <= row.entries().len()
        && row
            .entries()
            .iter()
            .rev()
            .take(segment.entries.len())
            .eq(segment.entries.iter())
}

/// Checks a segment at `rotated_count + 1`: it is valid only as a leftover cut from `ledger`.
fn verify_leftover(
    record: &RawRecord,
    ledger: &OperatorAuditLedger,
    next_key: u64,
) -> Result<(), CodedError> {
    let segment = record
        .decode::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE)
        .map_err(audit_kv_error)?
        .value;
    if !is_leftover_of(ledger, next_key, &segment) {
        return Err(tampered(&format!(
            "operator audit archive segment {next_key} was not cut from the ledger's checkpoint"
        )));
    }
    verify_chain(
        segment.entries.iter(),
        next_key.saturating_sub(1),
        ledger.checkpoint_digest(),
    )
    .map_err(|e| tampered(&e))?;
    Ok(())
}

/// Decodes one stored segment and checks it starts at `first_seq`, follows `prev_digest` and
/// holds at least one entry whose chain verifies.
fn verify_segment(
    record: &RawRecord,
    fingerprint: String,
    first_seq: u64,
    prev_digest: &str,
) -> Result<VerifiedSegment, CodedError> {
    let segment = record
        .decode::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE)
        .map_err(audit_kv_error)?
        .value;
    if segment.first_seq != first_seq
        || segment.prev_digest != prev_digest
        || segment.entries.is_empty()
    {
        return Err(tampered(&format!(
            "operator audit archive segment {first_seq} does not follow entry {}",
            first_seq.saturating_sub(1)
        )));
    }
    let (last_seq, last_digest) = verify_chain(
        segment.entries.iter(),
        first_seq.saturating_sub(1),
        prev_digest,
    )
    .map_err(|e| tampered(&e))?;
    let newest_at = segment
        .entries
        .iter()
        .map(|e| e.recorded_at)
        .max()
        .unwrap_or_default();
    let mut entries = segment.entries;
    entries.reverse();
    Ok(VerifiedSegment {
        fingerprint,
        prev_digest: prev_digest.to_owned(),
        last_seq,
        last_digest,
        newest_at,
        entries: entries.into(),
    })
}

/// Whether the oldest verified segment aged out: every entry in it is older than `retention`
/// before `reference`. Returns the new pruned count and the digest it ends at. The floor moves
/// one segment at a time, so no single append can sweep the archive.
pub(crate) fn aged_out(
    oldest: &VerifiedSegment,
    retention: SignedDuration,
    reference: Timestamp,
) -> Option<(u64, String)> {
    let cutoff = reference.checked_sub(retention).ok()?;
    (oldest.newest_at < cutoff).then(|| (oldest.last_seq, oldest.last_digest.clone()))
}

/// Deletes segments that lie wholly below the pruned floor. A failed delete or an unreadable
/// record leaves that entry alone and continues pruning the rest.
pub(crate) fn delete_pruned(kv: &DurableKv, pruned_count: u64) {
    let stored = match kv.list_records(OPERATOR_AUDIT_ARCHIVE, "") {
        Ok(stored) => stored,
        Err(err) => {
            tracing::warn!(error = ?err, "operator audit archive could not be listed for pruning");
            return;
        }
    };
    for record in stored {
        let Some(first_seq) = parse_segment_key(&record.key) else {
            tracing::warn!(
                key = %record.key,
                "skipping non-segment key in operator audit archive during pruning"
            );
            continue;
        };
        let segment = match record.decode::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE) {
            Ok(segment) => segment,
            Err(err) => {
                tracing::warn!(
                    key = %record.key,
                    error = ?err,
                    "skipping unreadable operator audit archive record during pruning"
                );
                continue;
            }
        };
        if segment.value.first_seq == first_seq
            && segment.value.last_seq() <= pruned_count
            && let Err(err) = kv.delete(OPERATOR_AUDIT_ARCHIVE, &record.key)
        {
            tracing::warn!(
                key = %record.key,
                error = ?err,
                "operator audit archive segment could not be deleted"
            );
        }
    }
}
