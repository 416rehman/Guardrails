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
//! archive segment.

use grdr_crypto::{SigningKeypair, domain_sha256_digest, domain_sha256_hex, verify_bytes};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::archive::ArchiveSegment;

pub(super) const CHECKPOINT_DOMAIN: &str = "grdr.operator.audit-checkpoint.v3";
const ENTRY_DOMAIN: &str = "grdr.operator.audit-entry.v1";
const AUDIT_KEY_DOMAIN: &str = "grdr.operator.audit-signing-key.v1";
pub(super) const GENESIS_DIGEST: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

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
    pub cas_attempts: usize,
}

/// Entries are newest first. Sequence numbers `1..=pruned_count` left the archive under
/// retention; `pruned_count+1..=rotated_count` sit in archive segments chained from
/// `floor_digest`, the newest of them starting at `newest_segment`; the rest are in `entries`,
/// chained from `checkpoint_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OperatorAuditLedger {
    floor_digest: String,
    pub(super) pruned_count: u64,
    pub(super) checkpoint_digest: String,
    pub(super) rotated_count: u64,
    newest_segment: u64,
    pub(super) head_signature_b64: String,
    pub(super) entries: Vec<OperatorAuditRecord>,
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
    pub(super) fn entries(&self) -> &[OperatorAuditRecord] {
        &self.entries
    }

    /// The entries the row holds, newest first.
    pub(super) fn into_entries(self) -> Vec<OperatorAuditRecord> {
        self.entries
    }

    /// The latest time any entry in the row was recorded at. Entries from replicas whose clocks
    /// disagree need not be in time order, so this is the maximum, not the newest entry's time.
    pub(super) fn latest_recorded_at(&self) -> Option<Timestamp> {
        self.entries.iter().map(|e| e.recorded_at).max()
    }

    pub(crate) fn head_digest(&self) -> &str {
        self.entries
            .first()
            .map_or(self.checkpoint_digest.as_str(), |e| e.chain_digest.as_str())
    }

    pub(super) fn head_payload(&self) -> Vec<u8> {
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

    /// Chains one new entry onto the head at `recorded_at`. The ledger must be sealed before it
    /// is stored.
    pub(crate) fn push_at(
        &mut self,
        spec: &OperatorAuditSpec,
        recorded_at: Timestamp,
    ) -> OperatorAuditRecord {
        let mut entry = OperatorAuditRecord {
            id: format!("op_aud_{}", Uuid::now_v7().simple()),
            seq: self.entry_count().saturating_add(1),
            recorded_at,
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

    #[cfg(test)]
    pub(crate) fn push(&mut self, spec: &OperatorAuditSpec) -> OperatorAuditRecord {
        self.push_at(spec, Timestamp::now())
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
