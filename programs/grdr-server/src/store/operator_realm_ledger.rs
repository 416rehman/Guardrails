// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The operator audit ledger: a hash chain over canonically encoded entries whose head (newest
//! digest, entry count and rotated count) is signed on every append, plus a high-water mark kept
//! outside the ledger row so a truncated, rolled-back or deleted ledger fails verification.

use grdr_crypto::{SigningKeypair, domain_sha256_digest, domain_sha256_hex, verify_bytes};
use grdr_model::CodedError;
use grdr_ports::operator_namespaces::{OPERATOR_AUDIT, OPERATOR_AUDIT_HWM};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::store::CODE_STORE_IO;
use crate::store::kv::{DurableKv, Expect, KvError, Versioned};

const KEY_LEDGER: &str = "entries";
const KEY_HWM: &str = "hwm";
const CHECKPOINT_DOMAIN: &str = "grdr.operator.audit-checkpoint.v1";
const ENTRY_DOMAIN: &str = "grdr.operator.audit-entry.v1";
const AUDIT_KEY_DOMAIN: &str = "grdr.operator.audit-signing-key.v1";
const GENESIS_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_CAS_ATTEMPTS: usize = 4;
pub(crate) const CODE_OPERATOR_AUDIT_TAMPERED: &str = "GRDR-OPERATOR-0001";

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

/// Entries are newest first. `checkpoint_digest` is the digest that precedes the oldest retained
/// entry: the genesis digest until entries rotate out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OperatorAuditLedger {
    checkpoint_digest: String,
    rotated_count: u64,
    head_signature_b64: String,
    entries: Vec<OperatorAuditRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct HighWaterMark {
    entry_count: u64,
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
    checkpoint_digest: &'a str,
    rotated_count: u64,
    entry_count: u64,
    head_digest: &'a str,
}

impl Default for OperatorAuditLedger {
    fn default() -> Self {
        Self {
            checkpoint_digest: GENESIS_DIGEST.to_owned(),
            rotated_count: 0,
            head_signature_b64: String::new(),
            entries: Vec::new(),
        }
    }
}

impl OperatorAuditLedger {
    pub(crate) fn entries(&self) -> &[OperatorAuditRecord] {
        &self.entries
    }

    pub(crate) fn entry_count(&self) -> u64 {
        self.rotated_count
            .saturating_add(u64::try_from(self.entries.len()).unwrap_or(u64::MAX))
    }

    pub(crate) fn head_digest(&self) -> &str {
        self.entries
            .first()
            .map_or(self.checkpoint_digest.as_str(), |e| e.chain_digest.as_str())
    }

    fn head_payload(&self) -> Vec<u8> {
        serde_json::to_vec(&HeadPayload {
            checkpoint_digest: &self.checkpoint_digest,
            rotated_count: self.rotated_count,
            entry_count: self.entry_count(),
            head_digest: self.head_digest(),
        })
        .unwrap_or_default()
    }

    /// Appends one entry, rotates the oldest out past `max_entries`, and re-signs the head.
    pub(crate) fn append(
        &mut self,
        max_entries: usize,
        key: &SigningKeypair,
        spec: &OperatorAuditSpec,
    ) -> OperatorAuditRecord {
        let seq = self.entry_count().saturating_add(1);
        let id = format!("op_aud_{}", Uuid::now_v7().simple());
        let recorded_at = Timestamp::now();
        let chain_digest = entry_digest(
            self.head_digest(),
            seq,
            &id,
            &recorded_at,
            &spec.kind,
            &spec.actor,
            &spec.target,
            &spec.summary,
        );
        let entry = OperatorAuditRecord {
            id,
            seq,
            recorded_at,
            kind: spec.kind.clone(),
            actor: spec.actor.clone(),
            summary: spec.summary.clone(),
            target: spec.target.clone(),
            chain_digest,
        };
        self.entries.insert(0, entry.clone());
        let keep = max_entries.max(1);
        if self.entries.len() > keep {
            let evicted = self.entries.split_off(keep);
            if let Some(newest_evicted) = evicted.first() {
                self.checkpoint_digest = newest_evicted.chain_digest.clone();
                self.rotated_count = self
                    .rotated_count
                    .saturating_add(u64::try_from(evicted.len()).unwrap_or(u64::MAX));
            }
        }
        self.head_signature_b64 = key.sign_bytes(CHECKPOINT_DOMAIN, &self.head_payload());
        entry
    }

    /// Checks the head signature, that sequence numbers run without gaps, and every digest.
    pub(crate) fn verify(&self, public_key_b64: &str) -> Result<(), String> {
        if self.entry_count() == 0 {
            return if self.checkpoint_digest == GENESIS_DIGEST {
                Ok(())
            } else {
                Err("empty operator audit ledger carries a non-genesis checkpoint".into())
            };
        }
        verify_bytes(
            public_key_b64,
            CHECKPOINT_DOMAIN,
            &self.head_payload(),
            &self.head_signature_b64,
        )
        .map_err(|_| "operator audit ledger head signature does not verify".to_owned())?;
        let mut prev = self.checkpoint_digest.as_str();
        let mut expected_seq = self.rotated_count;
        for entry in self.entries.iter().rev() {
            expected_seq = expected_seq.saturating_add(1);
            if entry.seq != expected_seq {
                return Err(format!(
                    "operator audit entry {} is out of sequence",
                    entry.id
                ));
            }
            let digest = entry_digest(
                prev,
                entry.seq,
                &entry.id,
                &entry.recorded_at,
                &entry.kind,
                &entry.actor,
                &entry.target,
                &entry.summary,
            );
            if digest != entry.chain_digest {
                return Err(format!("operator audit entry {} was altered", entry.id));
            }
            prev = entry.chain_digest.as_str();
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn entry_digest(
    prev: &str,
    seq: u64,
    id: &str,
    recorded_at: &Timestamp,
    kind: &str,
    actor: &str,
    target: &str,
    summary: &str,
) -> String {
    let encoded = serde_json::to_vec(&EntryDigestInput {
        prev,
        seq,
        id,
        recorded_at,
        kind,
        actor,
        target,
        summary,
    })
    .unwrap_or_default();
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

fn load_hwm(kv: &DurableKv) -> Result<Option<Versioned<HighWaterMark>>, CodedError> {
    kv.get(OPERATOR_AUDIT_HWM, KEY_HWM).map_err(kv_io_error)
}

/// Verifies the stored ledger against its signature and the high-water mark kept beside it.
pub(crate) fn verify_stored(
    kv: &DurableKv,
    public_key_b64: &str,
) -> Result<OperatorAuditLedger, CodedError> {
    let ledger = load_ledger(kv)?.map(|v| v.value);
    let hwm = load_hwm(kv)?.map_or(0, |v| v.value.entry_count);
    let ledger = match ledger {
        Some(ledger) => ledger,
        None if hwm == 0 => OperatorAuditLedger::default(),
        None => return Err(tampered("the operator audit ledger is missing")),
    };
    ledger.verify(public_key_b64).map_err(|e| tampered(&e))?;
    if ledger.entry_count() < hwm {
        return Err(tampered(
            "the operator audit ledger holds fewer entries than it has recorded",
        ));
    }
    Ok(ledger)
}

/// Appends one entry under compare-and-swap after verifying the stored ledger, then raises the
/// high-water mark. A ledger that fails verification is never extended or re-signed.
pub(crate) fn append_entry(
    kv: &DurableKv,
    key: &SigningKeypair,
    max_entries: usize,
    spec: &OperatorAuditSpec,
) -> Result<OperatorAuditRecord, CodedError> {
    let public_key = key.public_key_b64();
    for attempt in 0..MAX_CAS_ATTEMPTS {
        let stored_version = load_ledger(kv)?.map(|v| v.version);
        let mut ledger = verify_stored(kv, &public_key)?;
        let entry = ledger.append(max_entries, key, spec);
        let expect = stored_version.map_or(Expect::Absent, Expect::Version);
        match kv.put(OPERATOR_AUDIT, KEY_LEDGER, expect, &ledger) {
            Ok(_) => {
                raise_hwm(kv, ledger.entry_count());
                return Ok(entry);
            }
            Err(KvError::Mismatch { .. }) if attempt.saturating_add(1) < MAX_CAS_ATTEMPTS => {}
            Err(err) => return Err(kv_io_error(err)),
        }
    }
    Err(CodedError::new(
        CODE_STORE_IO,
        "Operator audit writes kept conflicting.",
        "Retry the operator request.",
    ))
}

fn raise_hwm(kv: &DurableKv, entry_count: u64) {
    for _ in 0..MAX_CAS_ATTEMPTS {
        let current = match load_hwm(kv) {
            Ok(current) => current,
            Err(err) => {
                tracing::error!(error = %err.message, "operator audit high-water mark read failed");
                return;
            }
        };
        if current
            .as_ref()
            .is_some_and(|v| v.value.entry_count >= entry_count)
        {
            return;
        }
        let expect = current.map_or(Expect::Absent, |v| Expect::Version(v.version));
        match kv.put(
            OPERATOR_AUDIT_HWM,
            KEY_HWM,
            expect,
            &HighWaterMark { entry_count },
        ) {
            Ok(_) => return,
            Err(KvError::Mismatch { .. }) => continue,
            Err(err) => {
                tracing::error!(error = ?err, "operator audit high-water mark write failed");
                return;
            }
        }
    }
}

fn tampered(detail: &str) -> CodedError {
    tracing::error!(detail, "operator audit ledger failed verification");
    CodedError::new(
        CODE_OPERATOR_AUDIT_TAMPERED,
        format!("The operator audit ledger failed verification: {detail}."),
        "Treat this as a security incident: restore the operator_kv table from a verified backup.",
    )
}

pub(crate) fn kv_io_error(err: KvError) -> CodedError {
    tracing::error!(error = ?err, "operator realm persistence operation failed");
    CodedError::new(
        CODE_STORE_IO,
        "Operator realm persistence operation failed.",
        "Inspect relational database state and retry.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(summary: &str) -> OperatorAuditSpec {
        OperatorAuditSpec {
            actor: "op-admin".into(),
            kind: "operator.test".into(),
            summary: summary.into(),
            target: "cfg-rev-1".into(),
        }
    }

    fn ledger_with(n: usize, max: usize, key: &SigningKeypair) -> OperatorAuditLedger {
        let mut ledger = OperatorAuditLedger::default();
        for i in 0..n {
            ledger.append(max, key, &spec(&format!("event {i}")));
        }
        ledger
    }

    #[test]
    fn rotation_keeps_a_verifiable_signed_head() {
        let key = SigningKeypair::from_seed([7_u8; 32]);
        let ledger = ledger_with(5, 3, &key);
        assert_eq!(ledger.entries.len(), 3);
        assert_eq!(ledger.rotated_count, 2);
        assert_eq!(ledger.entry_count(), 5);
        assert!(ledger.verify(&key.public_key_b64()).is_ok());
    }

    #[test]
    fn edits_truncation_and_recomputed_chains_fail_verification() {
        let key = SigningKeypair::from_seed([7_u8; 32]);
        let pk = key.public_key_b64();
        let ledger = ledger_with(4, 10, &key);

        let mut edited = ledger.clone();
        edited.entries[0].summary = "forged".into();
        assert!(edited.verify(&pk).is_err());

        let mut truncated = ledger.clone();
        truncated.entries.remove(0);
        assert!(truncated.verify(&pk).is_err());

        let attacker = SigningKeypair::from_seed([9_u8; 32]);
        let mut recomputed = ledger.clone();
        recomputed.entries.remove(0);
        recomputed.head_signature_b64 =
            attacker.sign_bytes(CHECKPOINT_DOMAIN, &recomputed.head_payload());
        assert!(recomputed.verify(&pk).is_err());

        let mut recounted = ledger;
        recounted.rotated_count = 1;
        assert!(recounted.verify(&pk).is_err());
    }

    #[test]
    fn delimiter_characters_in_fields_cannot_collide() {
        let a = entry_digest("p", 1, "id", &Timestamp::UNIX_EPOCH, "k", "a|b", "t", "s");
        let b = entry_digest("p", 1, "id", &Timestamp::UNIX_EPOCH, "k", "a", "t", "b|s");
        assert_ne!(a, b);
    }

    #[test]
    fn stored_ledger_rollback_and_deletion_are_detected_by_the_high_water_mark() {
        let key = SigningKeypair::from_seed([3_u8; 32]);
        let pk = key.public_key_b64();
        let kv = DurableKv::operator_in_memory().unwrap();
        append_entry(&kv, &key, 10, &spec("one")).unwrap();
        let older = load_ledger(&kv).unwrap().unwrap();
        append_entry(&kv, &key, 10, &spec("two")).unwrap();
        assert!(verify_stored(&kv, &pk).is_ok());

        let current = load_ledger(&kv).unwrap().unwrap();
        kv.put(
            OPERATOR_AUDIT,
            KEY_LEDGER,
            Expect::Version(current.version),
            &older.value,
        )
        .unwrap();
        assert!(verify_stored(&kv, &pk).is_err());
        assert!(append_entry(&kv, &key, 10, &spec("three")).is_err());

        kv.delete(OPERATOR_AUDIT, KEY_LEDGER).unwrap();
        assert!(verify_stored(&kv, &pk).is_err());
    }

    #[test]
    fn derived_audit_key_differs_from_the_server_key() {
        let server = SigningKeypair::from_seed([1_u8; 32]);
        assert_ne!(
            derive_audit_key(&server).public_key_b64(),
            server.public_key_b64()
        );
    }

    #[test]
    fn kv_io_error_strips_internal_debug_details() {
        let err = kv_io_error(KvError::Storage(CodedError::new(
            "GRDR-TEST-0001",
            "secret internal db err",
            "none",
        )));
        assert!(!err.message.contains("secret internal"));
    }
}
