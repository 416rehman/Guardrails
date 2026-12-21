// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Durable append and verification of the operator audit ledger (`operator_realm_ledger.rs`)
//! against its anchored high-water mark and archive chain. Every append verifies the whole archive
//! chain first so a damaged archive is never extended.

use std::sync::Arc;

use grdr_crypto::SigningKeypair;
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_CORRUPT;
use grdr_ports::operator_namespaces::OPERATOR_AUDIT;
use jiff::{SignedDuration, Timestamp};

use crate::store::kv::{DurableKv, Expect, KvError, Versioned};
use crate::store::{CODE_STORE_IO, CODE_STORE_WRITER_STANDBY};

use super::SERVER_ACTOR;
use super::anchor::{AuditAnchor, VerifiedAnchor};
use super::archive::{self, SegmentWrite, VerifiedArchive, VerifiedSegment};
use super::ledger::{LedgerPolicy, OperatorAuditLedger, OperatorAuditRecord, OperatorAuditSpec};

pub(super) const KEY_LEDGER: &str = "entries";
pub(crate) const CODE_OPERATOR_AUDIT_TAMPERED: &str = "GRDR-OPERATOR-0001";
const PRUNED_KIND: &str = "operator.audit.pruned";

/// A verified ledger row, its store version and the archive segments behind it, oldest first.
pub(super) struct VerifiedLedger {
    pub version: Option<u64>,
    pub row: OperatorAuditLedger,
    pub archive: Vec<Arc<VerifiedSegment>>,
}

/// An append that did not complete. `committed` is the entry when the ledger row took it but the
/// anchor did not, so the caller can record that the change it announced did not happen.
#[derive(Debug)]
pub(crate) struct AppendError {
    pub error: CodedError,
    pub committed: Option<Box<OperatorAuditRecord>>,
}

impl From<CodedError> for AppendError {
    fn from(error: CodedError) -> Self {
        Self {
            error,
            committed: None,
        }
    }
}

pub(crate) fn load_ledger(
    kv: &DurableKv,
) -> Result<Option<Versioned<OperatorAuditLedger>>, CodedError> {
    kv.get(OPERATOR_AUDIT, KEY_LEDGER).map_err(audit_kv_error)
}

/// Verifies the stored ledger row against its signature and the anchor kept outside the database,
/// then the whole archive chain behind it, and anchors what it saw. The row and the archive are
/// read one after another, so a check that fails while another append moved the row is read
/// again.
pub(super) fn verify_stored(
    kv: &DurableKv,
    archive: &VerifiedArchive,
    anchor: &AuditAnchor,
    key: &SigningKeypair,
    cas_attempts: usize,
) -> Result<VerifiedLedger, CodedError> {
    let max_attempts = cas_attempts.max(1);
    let mut attempt: usize = 0;
    loop {
        let stored = load_ledger(kv)?;
        let read_version = stored.as_ref().map(|s| s.version);
        let err = match verify_read(kv, archive, anchor, key, stored) {
            Ok(verified) => return Ok(verified),
            Err(err) => err,
        };
        attempt = attempt.saturating_add(1);
        let moved = err.code == CODE_OPERATOR_AUDIT_TAMPERED
            && attempt < max_attempts
            && load_ledger(kv)?.map(|s| s.version) != read_version;
        if !moved {
            if err.code == CODE_OPERATOR_AUDIT_TAMPERED {
                tracing::error!(detail = %err.message, "operator audit ledger failed verification");
            }
            return Err(err);
        }
    }
}

fn verify_read(
    kv: &DurableKv,
    archive: &VerifiedArchive,
    anchor: &AuditAnchor,
    key: &SigningKeypair,
    stored: Option<Versioned<OperatorAuditLedger>>,
) -> Result<VerifiedLedger, CodedError> {
    let public_key_b64 = key.public_key_b64();
    let anchored = anchor.read_verified(&public_key_b64)?;
    let (version, row) = match stored {
        Some(stored) => (Some(stored.version), stored.value),
        None if anchored.as_ref().is_none_or(|a| a.entry_count == 0) => {
            (None, OperatorAuditLedger::default())
        }
        None => return Err(tampered("the operator audit ledger is missing")),
    };
    row.verify(&public_key_b64).map_err(|e| tampered(&e))?;
    if let Some(mark) = &anchored
        && row.entry_count() < mark.entry_count
    {
        return Err(tampered(
            "the operator audit ledger holds fewer entries than it has recorded",
        ));
    }
    let archive = archive.verify(kv, &row)?;
    if let Some(mark) = &anchored {
        verify_anchor_continuity(mark, &row, &archive)?;
    }
    anchor.raise(key, row.entry_count(), row.head_digest())?;
    Ok(VerifiedLedger {
        version,
        row,
        archive,
    })
}

/// Ensures the verified ledger continues through the exact digest held in the external anchor.
/// Fails closed if retention pruned past the anchored sequence number.
fn verify_anchor_continuity(
    mark: &VerifiedAnchor,
    row: &OperatorAuditLedger,
    archive: &[Arc<VerifiedSegment>],
) -> Result<(), CodedError> {
    if mark.entry_count == 0 {
        return Ok(());
    }
    if row.entry_count() == mark.entry_count {
        return if row.head_digest() == mark.head_digest {
            Ok(())
        } else {
            Err(tampered(
                "the operator audit ledger head does not match the anchored digest",
            ))
        };
    }
    if mark.entry_count < row.pruned_count() {
        return Err(tampered(
            "the operator audit ledger pruned past the anchored entry; continuity cannot be verified",
        ));
    }
    let digest = if mark.entry_count == row.rotated_count() {
        Some(row.checkpoint_digest())
    } else if mark.entry_count > row.rotated_count() {
        row.entries()
            .iter()
            .find(|entry| entry.seq == mark.entry_count)
            .map(|entry| entry.chain_digest.as_str())
    } else if mark.entry_count == row.pruned_count() {
        Some(row.floor_digest())
    } else {
        archive
            .iter()
            .flat_map(|segment| segment.entries.iter())
            .find(|entry| entry.seq == mark.entry_count)
            .map(|entry| entry.chain_digest.as_str())
    };
    match digest {
        Some(found) if found == mark.head_digest => Ok(()),
        Some(_) => Err(tampered(
            "the operator audit ledger diverged from the anchored digest",
        )),
        None => Err(tampered(
            "the anchored operator audit entry could not be located for continuity verification",
        )),
    }
}

/// Appends one entry under compare-and-swap after verifying the stored ledger and its archive.
/// Entries the row no longer holds are archived before the row is replaced, and the anchor is
/// raised before the append counts as done. A ledger that fails verification is never
/// extended.
///
/// Timestamps and retention checks use the relational store's clock when backed by a shared
/// database (PostgreSQL), falling back to the host clock on single-host stores. Retention is
/// measured from the latest time recorded in the ledger row, nothing ages out while the clock
/// reads earlier than that time, and at most one segment ages out per append with an
/// `operator.audit.pruned` entry naming the range.
pub(crate) fn append_entry(
    kv: &DurableKv,
    archive: &VerifiedArchive,
    anchor: &AuditAnchor,
    key: &SigningKeypair,
    policy: &LedgerPolicy,
    spec: &OperatorAuditSpec,
) -> Result<OperatorAuditRecord, AppendError> {
    let cas_attempts = policy.cas_attempts.max(1);
    for attempt in 0..cas_attempts {
        let retry = attempt.saturating_add(1) < cas_attempts;
        let verified = verify_stored(kv, archive, anchor, key, cas_attempts)?;
        let trusted = kv.trusted_clock().map_err(kv_io_error)?;
        let clock = trusted.unwrap_or_else(Timestamp::now);
        let mut ledger = verified.row;
        let entries_before = ledger.entries().len();
        let pruned_before = ledger.pruned_count();
        let aged =
            policy
                .retention
                .zip(verified.archive.first())
                .and_then(|(retention, oldest)| {
                    let latest = ledger.latest_recorded_at()?;
                    let reference = trusted.unwrap_or(latest);
                    let aged = (clock >= latest)
                        .then(|| archive::aged_out(oldest, retention, reference))??;
                    Some((retention, aged))
                });
        let entry = ledger.push_at(spec, clock);
        if let Some((retention, (count, digest))) = aged {
            ledger.advance_floor(count, digest);
            ledger.push_at(
                &pruned_spec(pruned_before.saturating_add(1), count, retention),
                clock,
            );
        }
        // An unfinished append must never move newly pushed entries into an archive leftover.
        let rotate_policy = LedgerPolicy {
            segment_entries: policy.segment_entries.min(entries_before.max(1)),
            ..*policy
        };
        if let Some(segment) = ledger.take_segment(&rotate_policy)
            && archive::store_segment(kv, &segment)? == SegmentWrite::Conflict
        {
            if retry {
                continue;
            }
            break;
        }
        ledger.seal(key);
        let expect = verified.version.map_or(Expect::Absent, Expect::Version);
        match kv.put(OPERATOR_AUDIT, KEY_LEDGER, expect, &ledger) {
            Ok(_) => {
                if let Err(error) = anchor.raise(key, ledger.entry_count(), ledger.head_digest()) {
                    return Err(AppendError {
                        error,
                        committed: Some(Box::new(entry)),
                    });
                }
                if ledger.pruned_count() > pruned_before {
                    archive::delete_pruned(kv, ledger.pruned_count());
                }
                return Ok(entry);
            }
            Err(KvError::Mismatch { .. }) if retry => {}
            Err(err) => return Err(audit_kv_error(err).into()),
        }
    }
    Err(CodedError::new(
        CODE_STORE_IO,
        "Operator audit writes kept conflicting.",
        "Retry the operator request.",
    )
    .into())
}

fn pruned_spec(first: u64, last: u64, retention: SignedDuration) -> OperatorAuditSpec {
    let days = retention.as_hours().checked_div(24).unwrap_or_default();
    OperatorAuditSpec {
        actor: SERVER_ACTOR.to_owned(),
        kind: PRUNED_KIND.to_owned(),
        summary: format!(
            "Operator audit entries {first} to {last} passed the {days}-day retention and were removed"
        ),
        target: format!("{first}-{last}"),
    }
}

pub(super) fn tampered(detail: &str) -> CodedError {
    CodedError::new(
        CODE_OPERATOR_AUDIT_TAMPERED,
        format!("The operator audit ledger failed verification: {detail}."),
        concat!(
            "If this server was just migrated, start it with the operator.key the source server ",
            "used. Otherwise treat this as a security incident: restore the operator_kv table ",
            "from a verified backup, with the operator-audit.anchor kept beside that backup in ",
            "this server's state directory.",
        ),
    )
}

/// Operator audit and archive reads fail closed with `CODE_OPERATOR_AUDIT_TAMPERED` when stored
/// JSON cannot be decoded.
pub(super) fn audit_kv_error(err: KvError) -> CodedError {
    if let KvError::Storage(coded) = &err
        && coded.code == CODE_STORE_CORRUPT
    {
        tracing::error!(error = ?err, "operator audit record failed to decode");
        return tampered("a stored operator audit record could not be decoded");
    }
    kv_io_error(err)
}

/// A storage failure as the caller sees it: internal detail stays in the log. A standby's refusal
/// keeps its own code, so the client knows to retry against the writer.
pub(crate) fn kv_io_error(err: KvError) -> CodedError {
    if let KvError::Storage(coded) = &err {
        if coded.code == CODE_STORE_WRITER_STANDBY {
            return coded.clone();
        }
        if coded.code == CODE_STORE_CORRUPT {
            tracing::error!(error = ?err, "operator realm record failed to decode");
            return CodedError::new(
                CODE_STORE_CORRUPT,
                "Operator realm record could not be decoded.",
                "Restore operator_kv from a verified backup.",
            );
        }
    }
    tracing::error!(error = ?err, "operator realm persistence operation failed");
    CodedError::new(
        CODE_STORE_IO,
        "Operator realm persistence operation failed.",
        "Inspect relational database state and retry.",
    )
}

#[cfg(test)]
#[path = "operator_realm_ledger_tests.rs"]
mod tests;
