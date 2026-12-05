// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The operator audit log (design/21 section 17): append-only records of the operator realm,
//! each chained to the one before, kept in the realm's own rows and never in an organisation's.
//! Records are kept by age; pruning moves the chain's starting point forward so the rest still
//! verifies.

use grdr_core::audit::{GENESIS_PREV_HASH, compute_chain_hash};
use grdr_model::error::CODE_STORE_CORRUPT;
use grdr_model::{AuditEntry, CodedError};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use super::kv::{DurableKv, Expect, KvError, Versioned};

const RECORDS: &str = "operator_audit";
const CURSORS: &str = "operator_audit_cursor";
const HEAD: &str = "head";
const TAIL: &str = "tail";
const REALM: &str = "operator";

/// One operator audit record. `cross_ref` names the copy written to an organisation's log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OperatorAuditRecord {
    pub seq: u64,
    pub realm: String,
    pub entry: AuditEntry,
    pub org_id: String,
    pub cross_ref: String,
    pub prev_hash: String,
    pub hash: String,
}

/// A position in the chain: the latest record (head), or the first kept record and the hash
/// before it (tail).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Cursor {
    seq: u64,
    hash: String,
}

/// What a new record says; the chain fields are added on append.
pub(crate) struct NewRecord {
    pub entry: AuditEntry,
    pub org_id: String,
    pub cross_ref: String,
}

#[derive(Serialize)]
struct Payload<'a> {
    seq: u64,
    realm: &'a str,
    entry: &'a AuditEntry,
    org_id: &'a str,
    cross_ref: &'a str,
}

/// How long records are kept and how many expired ones one write may drop.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Retention {
    pub days: u32,
    pub prune_batch: u32,
}

impl Default for Cursor {
    fn default() -> Self {
        Self {
            seq: 0,
            hash: GENESIS_PREV_HASH.to_owned(),
        }
    }
}

impl OperatorAuditRecord {
    fn chained(seq: u64, prev_hash: &str, new: NewRecord) -> Result<Self, CodedError> {
        let payload = serde_json::to_vec(&Payload {
            seq,
            realm: REALM,
            entry: &new.entry,
            org_id: &new.org_id,
            cross_ref: &new.cross_ref,
        })
        .map_err(|_| corrupt("encode an operator audit record"))?;
        Ok(Self {
            seq,
            realm: REALM.to_owned(),
            hash: compute_chain_hash(prev_hash, &payload),
            prev_hash: prev_hash.to_owned(),
            entry: new.entry,
            org_id: new.org_id,
            cross_ref: new.cross_ref,
        })
    }

    fn verify(&self, prev_hash: &str) -> bool {
        self.prev_hash == prev_hash
            && Self::chained(
                self.seq,
                prev_hash,
                NewRecord {
                    entry: self.entry.clone(),
                    org_id: self.org_id.clone(),
                    cross_ref: self.cross_ref.clone(),
                },
            )
            .is_ok_and(|again| again.hash == self.hash)
    }
}

fn record_key(seq: u64) -> String {
    format!("{seq:020}")
}

fn corrupt(what: &str) -> CodedError {
    CodedError::new(
        CODE_STORE_CORRUPT,
        format!("Could not {what}."),
        "Inspect the operator audit records in the relational store.",
    )
}

fn storage(err: KvError) -> CodedError {
    match err {
        KvError::Storage(coded) => coded,
        KvError::Mismatch { .. } => corrupt("update the operator audit cursor"),
    }
}

fn cursor(kv: &DurableKv, key: &str) -> Result<Option<Versioned<Cursor>>, CodedError> {
    kv.get::<Cursor>(CURSORS, key).map_err(storage)
}

fn record(kv: &DurableKv, seq: u64) -> Result<Option<OperatorAuditRecord>, CodedError> {
    Ok(kv
        .get::<OperatorAuditRecord>(RECORDS, &record_key(seq))
        .map_err(storage)?
        .map(|stored| stored.value))
}

/// Moves the head cursor to `to` unless another writer already moved it.
fn advance_head(
    kv: &DurableKv,
    seen: Option<&Versioned<Cursor>>,
    to: Cursor,
) -> Result<(), CodedError> {
    let expect = seen.map_or(Expect::Absent, |head| Expect::Version(head.version));
    match kv.put(CURSORS, HEAD, expect, &to) {
        Ok(_) | Err(KvError::Mismatch { .. }) => Ok(()),
        Err(KvError::Storage(coded)) => Err(coded),
    }
}

/// Appends one record after the current head. The record's own conditional write decides its
/// place, so two replicas never write the same sequence number; a head cursor left behind by a
/// failed writer is moved forward by the next one.
pub(crate) fn append(
    kv: &DurableKv,
    new: NewRecord,
    retention: Retention,
) -> Result<OperatorAuditRecord, CodedError> {
    let mut new = Some(new);
    loop {
        let head = cursor(kv, HEAD)?;
        let at = head.as_ref().map(|h| h.value.clone()).unwrap_or_default();
        let seq = at.seq.saturating_add(1);
        if let Some(existing) = record(kv, seq)? {
            advance_head(
                kv,
                head.as_ref(),
                Cursor {
                    seq,
                    hash: existing.hash,
                },
            )?;
            continue;
        }
        let Some(pending) = new.take() else {
            return Err(corrupt("append an operator audit record"));
        };
        let chained = OperatorAuditRecord::chained(seq, &at.hash, pending)?;
        match kv.put(RECORDS, &record_key(seq), Expect::Absent, &chained) {
            Ok(_) => {
                advance_head(
                    kv,
                    head.as_ref(),
                    Cursor {
                        seq,
                        hash: chained.hash.clone(),
                    },
                )?;
                prune(kv, retention, chained.entry.timestamp)?;
                return Ok(chained);
            }
            Err(KvError::Mismatch { .. }) => {
                new = Some(NewRecord {
                    entry: chained.entry,
                    org_id: chained.org_id,
                    cross_ref: chained.cross_ref,
                });
            }
            Err(KvError::Storage(coded)) => return Err(coded),
        }
    }
}

/// Drops up to `prune_batch` records older than the retention window, oldest first, always
/// keeping the newest record. The tail cursor moves before a record is deleted.
fn prune(kv: &DurableKv, retention: Retention, now: Timestamp) -> Result<(), CodedError> {
    let cutoff = now
        .checked_sub(SignedDuration::from_hours(
            i64::from(retention.days).saturating_mul(24),
        ))
        .map_err(|_| corrupt("work out the operator audit retention window"))?;
    let head = cursor(kv, HEAD)?.map(|h| h.value.seq).unwrap_or_default();
    for _ in 0..retention.prune_batch {
        let tail = cursor(kv, TAIL)?;
        let first = tail.as_ref().map_or(1, |t| t.value.seq);
        if first >= head {
            return Ok(());
        }
        let Some(oldest) = record(kv, first)? else {
            return Ok(());
        };
        if oldest.entry.timestamp >= cutoff {
            return Ok(());
        }
        let expect = tail
            .as_ref()
            .map_or(Expect::Absent, |t| Expect::Version(t.version));
        let next = Cursor {
            seq: first.saturating_add(1),
            hash: oldest.hash,
        };
        match kv.put(CURSORS, TAIL, expect, &next) {
            Ok(_) => kv.delete(RECORDS, &record_key(first)).map_err(storage)?,
            Err(KvError::Mismatch { .. }) => return Ok(()),
            Err(KvError::Storage(coded)) => return Err(coded),
        }
    }
    Ok(())
}

/// Up to `limit` records, newest first, starting below `before` (or at the head).
pub(crate) fn page(
    kv: &DurableKv,
    before: Option<u64>,
    limit: usize,
) -> Result<Vec<OperatorAuditRecord>, CodedError> {
    let head = cursor(kv, HEAD)?.map(|h| h.value.seq).unwrap_or_default();
    let first = cursor(kv, TAIL)?.map_or(1, |t| t.value.seq);
    let mut seq = before.map_or(head, |b| b.saturating_sub(1).min(head));
    let mut out = Vec::new();
    while seq >= first && seq > 0 && out.len() < limit {
        if let Some(found) = record(kv, seq)? {
            out.push(found);
        }
        seq = seq.saturating_sub(1);
    }
    Ok(out)
}

/// Walks the chain from its first kept record and checks every link; returns how many records
/// it checked.
pub(crate) fn verify(kv: &DurableKv) -> Result<u64, CodedError> {
    let tail = cursor(kv, TAIL)?.map(|t| t.value).unwrap_or_default();
    let (mut seq, mut prev) = (tail.seq.max(1), tail.hash);
    let mut checked = 0u64;
    while let Some(found) = record(kv, seq)? {
        if found.seq != seq || !found.verify(&prev) {
            return Err(corrupt(&format!(
                "verify operator audit record {seq}: the chain is broken"
            )));
        }
        prev = found.hash;
        seq = seq.saturating_add(1);
        checked = checked.saturating_add(1);
    }
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(at: Timestamp, n: u32) -> NewRecord {
        NewRecord {
            entry: AuditEntry {
                id: format!("aud_{n}"),
                timestamp: at,
                kind: "support.access.requested".into(),
                actor: "opr_alice".into(),
                summary: format!("record {n}"),
                target: "sgr_1".into(),
            },
            org_id: "org-default".into(),
            cross_ref: format!("aud_org_{n}"),
        }
    }

    const KEEP: Retention = Retention {
        days: 396,
        prune_batch: 64,
    };

    #[test]
    fn records_chain_and_verify_and_a_changed_record_breaks_the_chain() {
        let kv = DurableKv::new(None).unwrap();
        let now = Timestamp::now();
        for n in 0..5 {
            append(&kv, entry(now, n), KEEP).unwrap();
        }
        assert_eq!(verify(&kv).unwrap(), 5);
        let newest = page(&kv, None, 2).unwrap();
        assert_eq!(newest.iter().map(|r| r.seq).collect::<Vec<_>>(), vec![5, 4]);
        assert_eq!(page(&kv, Some(4), 10).unwrap().len(), 3);

        let mut forged = record(&kv, 3).unwrap().unwrap();
        forged.entry.actor = "opr_mallory".into();
        kv.put(RECORDS, &record_key(3), Expect::Any, &forged)
            .unwrap();
        assert!(verify(&kv).is_err());
    }

    #[test]
    fn expired_records_go_by_age_and_the_rest_still_verify() {
        let kv = DurableKv::new(None).unwrap();
        let now = Timestamp::now();
        let old = now
            .checked_sub(SignedDuration::from_hours(24 * 400))
            .unwrap();
        for n in 0..3 {
            append(&kv, entry(old, n), KEEP).unwrap();
        }
        for n in 3..1_500 {
            append(&kv, entry(now, n), KEEP).unwrap();
        }
        assert_eq!(
            verify(&kv).unwrap(),
            1_497,
            "only expired records are dropped"
        );
        assert!(page(&kv, None, 2_000).unwrap().iter().all(|r| r.seq > 3));
    }

    #[test]
    fn a_head_cursor_left_behind_is_repaired_by_the_next_writer() {
        let kv = DurableKv::new(None).unwrap();
        let now = Timestamp::now();
        append(&kv, entry(now, 0), KEEP).unwrap();
        kv.put(CURSORS, HEAD, Expect::Any, &Cursor::default())
            .unwrap();
        let next = append(&kv, entry(now, 1), KEEP).unwrap();
        assert_eq!(next.seq, 2);
        assert_eq!(verify(&kv).unwrap(), 2);
    }
}
