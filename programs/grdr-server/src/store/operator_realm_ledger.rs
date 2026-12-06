// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The operator audit ledger: a hash chain over canonically encoded entries whose head is signed
//! on every append, plus a high-water mark kept outside the ledger row so a truncated, rolled-back
//! or deleted ledger fails verification.
//!
//! The row holds the newest entries; older ones move to archive segments
//! (`operator_realm_archive.rs`), so no burst of operator calls can push evidence out. The signed
//! head commits to every boundary: the archive floor (digest before the oldest kept entry), the
//! checkpoint (digest before the oldest entry in the row), both counts and the key of the newest
//! archive segment. Every append verifies the whole archive chain first, so a damaged archive is
//! never extended.

use std::sync::Arc;

use grdr_crypto::{SigningKeypair, domain_sha256_digest, domain_sha256_hex, verify_bytes};
use grdr_model::CodedError;
use grdr_ports::operator_namespaces::OPERATOR_AUDIT;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::store::kv::{DurableKv, Expect, KvError, Versioned};
use crate::store::{CODE_STORE_IO, CODE_STORE_WRITER_STANDBY};

use super::archive::{self, ArchiveSegment, SegmentWrite, VerifiedArchive, VerifiedSegment};
use super::hwm::{load_hwm, raise_hwm};

const KEY_LEDGER: &str = "entries";
const CHECKPOINT_DOMAIN: &str = "grdr.operator.audit-checkpoint.v3";
const ENTRY_DOMAIN: &str = "grdr.operator.audit-entry.v1";
const AUDIT_KEY_DOMAIN: &str = "grdr.operator.audit-signing-key.v1";
pub(super) const GENESIS_DIGEST: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
pub(super) const MAX_CAS_ATTEMPTS: usize = 4;
pub(crate) const CODE_OPERATOR_AUDIT_TAMPERED: &str = "GRDR-OPERATOR-0001";
const PRUNED_KIND: &str = "operator.audit.pruned";
const SERVER_ACTOR: &str = "server";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OperatorAuditRecord {
    pub id: String,
    pub seq: u64,
    pub recorded_at: Timestamp,
    pub kind: String,
    pub actor: String,
    pub summary: String,
    pub target: String,
    pub chain_digest: String,
}

#[derive(Debug, Clone)]
pub(crate) struct OperatorAuditSpec {
    pub actor: String,
    pub kind: String,
    pub summary: String,
    pub target: String,
}

/// How much the ledger row holds, how many entries move to one archive segment, and how long
/// archived entries are kept (`None` keeps them all).
#[derive(Debug, Clone, Copy)]
pub(crate) struct LedgerPolicy {
    pub max_entries: usize,
    pub segment_entries: usize,
    pub retention: Option<SignedDuration>,
}

/// Entries are newest first. Sequence numbers `1..=pruned_count` left the archive under
/// retention; `pruned_count+1..=rotated_count` sit in archive segments chained from
/// `floor_digest`, the newest of them starting at `newest_segment`; the rest are in `entries`,
/// chained from `checkpoint_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OperatorAuditLedger {
    floor_digest: String,
    pruned_count: u64,
    checkpoint_digest: String,
    rotated_count: u64,
    newest_segment: u64,
    head_signature_b64: String,
    entries: Vec<OperatorAuditRecord>,
}

/// A verified ledger row, its store version and the archive segments behind it, oldest first.
pub(super) struct VerifiedLedger {
    pub version: Option<u64>,
    pub row: OperatorAuditLedger,
    pub archive: Vec<Arc<VerifiedSegment>>,
}

/// An append that did not complete. `committed` is the entry when the ledger row took it but the
/// high-water mark did not, so the caller can record that the change it announced did not happen.
#[derive(Debug)]
pub(crate) struct AppendError {
    pub error: CodedError,
    pub committed: Option<Box<OperatorAuditRecord>>,
}

#[derive(Serialize)]
struct EntryDigestInput<'a> {
    prev: &'a str,
    seq: u64,
    id: &'a str,
    recorded_at: &'a Timestamp,
    kind: &'a str,
    actor: &'a str,
    target: &'a str,
    summary: &'a str,
}

#[derive(Serialize)]
struct HeadPayload<'a> {
    floor_digest: &'a str,
    pruned_count: u64,
    checkpoint_digest: &'a str,
    rotated_count: u64,
    newest_segment: u64,
    entry_count: u64,
    head_digest: &'a str,
}

impl Default for OperatorAuditLedger {
    fn default() -> Self {
        Self {
            floor_digest: GENESIS_DIGEST.to_owned(),
            pruned_count: 0,
            checkpoint_digest: GENESIS_DIGEST.to_owned(),
            rotated_count: 0,
            newest_segment: 0,
            head_signature_b64: String::new(),
            entries: Vec::new(),
        }
    }
}

impl From<CodedError> for AppendError {
    fn from(error: CodedError) -> Self {
        Self {
            error,
            committed: None,
        }
    }
}

impl OperatorAuditRecord {
    /// The digest this entry must carry when it follows `prev` in the chain.
    pub(super) fn expected_digest(&self, prev: &str) -> String {
        entry_digest(&EntryDigestInput {
            prev,
            seq: self.seq,
            id: &self.id,
            recorded_at: &self.recorded_at,
            kind: &self.kind,
            actor: &self.actor,
            target: &self.target,
            summary: &self.summary,
        })
    }
}

impl OperatorAuditLedger {
    pub(crate) fn entry_count(&self) -> u64 {
        self.rotated_count
            .saturating_add(u64::try_from(self.entries.len()).unwrap_or(u64::MAX))
    }

    pub(super) fn pruned_count(&self) -> u64 {
        self.pruned_count
    }

    pub(super) fn rotated_count(&self) -> u64 {
        self.rotated_count
    }

    pub(super) fn floor_digest(&self) -> &str {
        &self.floor_digest
    }

    pub(super) fn checkpoint_digest(&self) -> &str {
        &self.checkpoint_digest
    }

    pub(super) fn newest_segment(&self) -> u64 {
        self.newest_segment
    }

    /// The entries the row holds, newest first.
    pub(super) fn into_entries(self) -> Vec<OperatorAuditRecord> {
        self.entries
    }

    /// The latest time any entry in the row was recorded at. Entries from replicas whose clocks
    /// disagree need not be in time order, so this is the maximum, not the newest entry's time.
    fn latest_recorded_at(&self) -> Option<Timestamp> {
        self.entries.iter().map(|e| e.recorded_at).max()
    }

    pub(crate) fn head_digest(&self) -> &str {
        self.entries
            .first()
            .map_or(self.checkpoint_digest.as_str(), |e| e.chain_digest.as_str())
    }

    fn head_payload(&self) -> Vec<u8> {
        serde_json::to_vec(&HeadPayload {
            floor_digest: &self.floor_digest,
            pruned_count: self.pruned_count,
            checkpoint_digest: &self.checkpoint_digest,
            rotated_count: self.rotated_count,
            newest_segment: self.newest_segment,
            entry_count: self.entry_count(),
            head_digest: self.head_digest(),
        })
        .unwrap_or_default()
    }

    /// Chains one new entry onto the head. The ledger must be sealed before it is stored.
    pub(crate) fn push(&mut self, spec: &OperatorAuditSpec) -> OperatorAuditRecord {
        let mut entry = OperatorAuditRecord {
            id: format!("op_aud_{}", Uuid::now_v7().simple()),
            seq: self.entry_count().saturating_add(1),
            recorded_at: Timestamp::now(),
            kind: spec.kind.clone(),
            actor: spec.actor.clone(),
            summary: spec.summary.clone(),
            target: spec.target.clone(),
            chain_digest: String::new(),
        };
        entry.chain_digest = entry.expected_digest(self.head_digest());
        self.entries.insert(0, entry.clone());
        entry
    }

    /// Once the row holds more than `max_entries`, moves its oldest entries out as one archive
    /// segment. The newest entry always stays in the row.
    pub(crate) fn take_segment(&mut self, policy: &LedgerPolicy) -> Option<ArchiveSegment> {
        if self.entries.len() <= policy.max_entries.max(1) {
            return None;
        }
        let count = policy
            .segment_entries
            .min(self.entries.len().saturating_sub(1))
            .max(1);
        let split_at = self.entries.len().saturating_sub(count);
        let mut oldest = self.entries.split_off(split_at);
        oldest.reverse();
        let segment = ArchiveSegment {
            first_seq: self.rotated_count.saturating_add(1),
            prev_digest: self.checkpoint_digest.clone(),
            entries: oldest,
        };
        self.checkpoint_digest = segment.last_digest().to_owned();
        self.rotated_count = segment.last_seq();
        self.newest_segment = segment.first_seq;
        Some(segment)
    }

    /// Records that archived entries up to `pruned_count` (ending at `floor_digest`) aged out.
    pub(super) fn advance_floor(&mut self, pruned_count: u64, floor_digest: String) {
        if pruned_count > self.pruned_count && pruned_count <= self.rotated_count {
            self.pruned_count = pruned_count;
            self.floor_digest = floor_digest;
        }
    }

    pub(crate) fn seal(&mut self, key: &SigningKeypair) {
        self.head_signature_b64 = key.sign_bytes(CHECKPOINT_DOMAIN, &self.head_payload());
    }

    /// Checks the head signature, that sequence numbers run without gaps, and every digest.
    pub(crate) fn verify(&self, public_key_b64: &str) -> Result<(), String> {
        if self.entry_count() == 0 {
            return if self.checkpoint_digest == GENESIS_DIGEST
                && self.floor_digest == GENESIS_DIGEST
                && self.pruned_count == 0
            {
                Ok(())
            } else {
                Err("empty operator audit ledger carries a non-genesis checkpoint".into())
            };
        }
        if self.pruned_count > self.rotated_count {
            return Err("operator audit ledger prunes more entries than it archived".into());
        }
        verify_bytes(
            public_key_b64,
            CHECKPOINT_DOMAIN,
            &self.head_payload(),
            &self.head_signature_b64,
        )
        .map_err(|_| "operator audit ledger head signature does not verify".to_owned())?;
        verify_chain(
            self.entries.iter().rev(),
            self.rotated_count,
            &self.checkpoint_digest,
        )
        .map(|_| ())
    }
}

/// Walks entries oldest first from `prev`, checking each sequence number follows `after_seq`
/// and each digest. Returns the last sequence number and digest.
pub(super) fn verify_chain<'a>(
    entries: impl Iterator<Item = &'a OperatorAuditRecord>,
    after_seq: u64,
    prev: &str,
) -> Result<(u64, String), String> {
    let mut expected_seq = after_seq;
    let mut prev = prev.to_owned();
    for entry in entries {
        expected_seq = expected_seq.saturating_add(1);
        if entry.seq != expected_seq {
            return Err(format!(
                "operator audit entry {} is out of sequence",
                entry.id
            ));
        }
        if entry.expected_digest(&prev) != entry.chain_digest {
            return Err(format!("operator audit entry {} was altered", entry.id));
        }
        prev.clone_from(&entry.chain_digest);
    }
    Ok((expected_seq, prev))
}

fn entry_digest(input: &EntryDigestInput<'_>) -> String {
    let encoded = serde_json::to_vec(input).unwrap_or_default();
    domain_sha256_hex(ENTRY_DOMAIN, &encoded)
}

/// The operator realm signs its ledger with its own key, derived from the server key under a
/// separate domain, so a tenant-realm signature can never stand in for an operator checkpoint.
pub(crate) fn derive_audit_key(server_key: &SigningKeypair) -> SigningKeypair {
    SigningKeypair::from_seed(domain_sha256_digest(
        AUDIT_KEY_DOMAIN,
        server_key.seed_b64().as_bytes(),
    ))
}

pub(crate) fn load_ledger(
    kv: &DurableKv,
) -> Result<Option<Versioned<OperatorAuditLedger>>, CodedError> {
    kv.get(OPERATOR_AUDIT, KEY_LEDGER).map_err(kv_io_error)
}

/// Verifies the stored ledger row against its signature and the high-water mark kept beside it,
/// then the whole archive chain behind it. The row, the mark and the archive are read one after
/// another, so a check that fails while another append moved the row is read again.
pub(super) fn verify_stored(
    kv: &DurableKv,
    archive: &VerifiedArchive,
    public_key_b64: &str,
) -> Result<VerifiedLedger, CodedError> {
    let mut attempt: usize = 0;
    loop {
        let stored = load_ledger(kv)?;
        let read_version = stored.as_ref().map(|s| s.version);
        let err = match verify_read(kv, archive, public_key_b64, stored) {
            Ok(verified) => return Ok(verified),
            Err(err) => err,
        };
        attempt = attempt.saturating_add(1);
        let moved = err.code == CODE_OPERATOR_AUDIT_TAMPERED
            && attempt < MAX_CAS_ATTEMPTS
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
    public_key_b64: &str,
    stored: Option<Versioned<OperatorAuditLedger>>,
) -> Result<VerifiedLedger, CodedError> {
    let hwm = load_hwm(kv)?.map_or(0, |v| v.value.entry_count);
    let (version, row) = match stored {
        Some(stored) => (Some(stored.version), stored.value),
        None if hwm == 0 => (None, OperatorAuditLedger::default()),
        None => return Err(tampered("the operator audit ledger is missing")),
    };
    row.verify(public_key_b64).map_err(|e| tampered(&e))?;
    if row.entry_count() < hwm {
        return Err(tampered(
            "the operator audit ledger holds fewer entries than it has recorded",
        ));
    }
    let archive = archive.verify(kv, &row)?;
    Ok(VerifiedLedger {
        version,
        row,
        archive,
    })
}

/// Appends one entry under compare-and-swap after verifying the stored ledger and its archive.
/// Entries the row no longer holds are archived before the row is replaced, and the high-water
/// mark is raised before the append counts as done. A ledger that fails verification is never
/// extended.
///
/// Retention is measured from the latest time recorded in the ledger row, not this replica's
/// clock, and nothing ages out while this clock reads earlier than that time. At most one segment
/// ages out per append, and the same append records an `operator.audit.pruned` entry naming the
/// range, so a writer whose clock runs ahead never removes evidence silently.
pub(crate) fn append_entry(
    kv: &DurableKv,
    archive: &VerifiedArchive,
    key: &SigningKeypair,
    policy: &LedgerPolicy,
    spec: &OperatorAuditSpec,
) -> Result<OperatorAuditRecord, AppendError> {
    let public_key = key.public_key_b64();
    for attempt in 0..MAX_CAS_ATTEMPTS {
        let retry = attempt.saturating_add(1) < MAX_CAS_ATTEMPTS;
        let verified = verify_stored(kv, archive, &public_key)?;
        let mut ledger = verified.row;
        let pruned_before = ledger.pruned_count;
        let aged =
            policy
                .retention
                .zip(verified.archive.first())
                .and_then(|(retention, oldest)| {
                    let reference = ledger.latest_recorded_at()?;
                    let aged = (Timestamp::now() >= reference)
                        .then(|| archive::aged_out(oldest, retention, reference))??;
                    Some((retention, aged))
                });
        let entry = ledger.push(spec);
        if let Some((retention, (count, digest))) = aged {
            ledger.advance_floor(count, digest);
            ledger.push(&pruned_spec(
                pruned_before.saturating_add(1),
                count,
                retention,
            ));
        }
        if let Some(segment) = ledger.take_segment(policy)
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
                if let Err(error) = raise_hwm(kv, ledger.entry_count()) {
                    return Err(AppendError {
                        error,
                        committed: Some(Box::new(entry)),
                    });
                }
                if ledger.pruned_count > pruned_before {
                    archive::delete_pruned(kv, ledger.pruned_count);
                }
                return Ok(entry);
            }
            Err(KvError::Mismatch { .. }) if retry => {}
            Err(err) => return Err(kv_io_error(err).into()),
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
            "If this server was just migrated, start it with the signing.key the source server ",
            "used. Otherwise treat this as a security incident: restore the operator_kv table ",
            "from a verified backup.",
        ),
    )
}

/// A storage failure as the caller sees it: internal detail stays in the log. A standby's refusal
/// keeps its own code, so the client knows to retry against the writer.
pub(crate) fn kv_io_error(err: KvError) -> CodedError {
    if let KvError::Storage(coded) = &err
        && coded.code == CODE_STORE_WRITER_STANDBY
    {
        return coded.clone();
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
