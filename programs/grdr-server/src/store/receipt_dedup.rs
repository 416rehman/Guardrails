// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, HashSet};

use grdr_crypto::sha256_hex;
use grdr_model::{
    ActionAttempt, CodedError, DecisionReceipt, error::CODE_CONFLICT, summarize_sessions,
};
use grdr_schema::limits::LimitsConfig;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::device_credentials::{forbidden, invalid_proof, storage_error};
use super::kv::{Expect, KvError};
use super::lane_sequence::StagedStreams;
use super::{AppState, StoreData};

fn dedup_kv_error(error: KvError) -> CodedError {
    match error {
        KvError::Mismatch { .. } => CodedError::new(
            CODE_CONFLICT,
            "Receipt deduplication update conflicted with another write.",
            "Retry the batch.",
        ),
        other => storage_error(other),
    }
}

const RECEIPT_DEDUP_NS: &str = "receipt_dedup";

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct ReceiptDedupEntry {
    sig_sha256: String,
    seen_at: i64,
    #[serde(default)]
    protected_until: Option<i64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct AttemptDedupEntry {
    digest_sha256: String,
    seen_at: i64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct DedupSnapshot {
    #[serde(default)]
    receipts: BTreeMap<String, ReceiptDedupEntry>,
    #[serde(default)]
    attempts: BTreeMap<String, AttemptDedupEntry>,
}

pub(super) struct StagedReceiptDedup {
    device_id: String,
    prior_version: Option<u64>,
    committed_version: Option<u64>,
    prior_state: DedupSnapshot,
    next_state: DedupSnapshot,
    changed: bool,
}

impl ReceiptDedupEntry {
    fn is_protected(&self, now_s: i64) -> bool {
        self.protected_until.is_some_and(|until| now_s <= until)
    }
}

fn dedup_bounds(limits: &LimitsConfig, now: Timestamp) -> (i64, i64, i64, usize) {
    let now_s = now.as_second();
    let max_skew_s = i64::try_from(limits.server.ingest.max_skew_seconds).unwrap_or(i64::MAX);
    let ttl_s = i64::try_from(limits.server.rest.idempotency_ttl_secs)
        .unwrap_or(i64::MAX)
        .max(max_skew_s.saturating_mul(2));
    let max_entries = limits.server.rest.idempotency_entries_per_tenant.max(1);
    (now_s, max_skew_s, ttl_s, max_entries)
}

impl AppState {
    pub(super) fn load_receipt_dedup(
        &self,
        device_id: &str,
    ) -> Result<StagedReceiptDedup, CodedError> {
        let existing = self
            .kv
            .get::<DedupSnapshot>(RECEIPT_DEDUP_NS, device_id)
            .map_err(dedup_kv_error)?;
        let (prior_version, prior_state) = existing.map_or_else(
            || (None, DedupSnapshot::default()),
            |record| (Some(record.version), record.value),
        );
        let next_state = prior_state.clone();
        Ok(StagedReceiptDedup {
            device_id: device_id.to_owned(),
            prior_version,
            committed_version: None,
            prior_state,
            next_state,
            changed: false,
        })
    }

    pub(super) fn rollback_ingest_store(
        &self,
        guard: &StoreData,
        staged: &StoreData,
        dedup: &StagedReceiptDedup,
        streams: &StagedStreams,
    ) {
        if let Err(err) = self.persist_store_snapshot(guard) {
            tracing::error!(code = %err.code, "failed to restore persisted snapshot during ingest rollback");
        }
        if let Some(storage) = &self.storage {
            let prior_findings: HashSet<&str> =
                guard.findings.iter().map(|f| f.id.as_str()).collect();
            for finding in &staged.findings {
                if !prior_findings.contains(finding.id.as_str())
                    && let Err(err) = storage.delete_finding(&finding.id)
                {
                    tracing::error!(code = %err.code, finding_id = %finding.id, "failed to delete finding during ingest rollback");
                }
            }
            let prior_sessions: HashSet<String> =
                summarize_sessions(&guard.attempts, &guard.receipts)
                    .into_iter()
                    .map(|summary| summary.id)
                    .collect();
            for summary in summarize_sessions(&staged.attempts, &staged.receipts) {
                if !prior_sessions.contains(&summary.id)
                    && let Err(err) = storage.delete_session_summary(&summary.id)
                {
                    tracing::error!(code = %err.code, session_id = %summary.id, "failed to delete session summary during ingest rollback");
                }
            }
            for (org_id, next_state) in &staged.detections.detect {
                match guard.detections.detect.get(org_id) {
                    None => {
                        if let Err(err) = storage.delete_detect_state(org_id) {
                            tracing::error!(code = %err.code, org_id = %org_id, "failed to delete detect state during ingest rollback");
                        }
                    }
                    Some(prior_state) if prior_state != next_state => {
                        if let Err(err) = storage.persist_detect_state(org_id, prior_state) {
                            tracing::error!(code = %err.code, org_id = %org_id, "failed to restore detect state during ingest rollback");
                        }
                    }
                    Some(_) => {}
                }
            }
        }
        dedup.rollback(self);
        streams.rollback(self);
    }
}

impl StagedReceiptDedup {
    pub(super) fn check_and_stage_attempt(
        &mut self,
        attempt: &ActionAttempt,
        limits: &LimitsConfig,
        now: Timestamp,
    ) -> Result<bool, CodedError> {
        let encoded = serde_json::to_vec(attempt).map_err(|_| invalid_proof())?;
        let digest_sha256 = sha256_hex(&encoded);
        if let Some(previous) = self.next_state.attempts.get(&attempt.id) {
            if previous.digest_sha256 == digest_sha256 {
                return Ok(true);
            }
            return Err(forbidden(
                "Attempt ID is already assigned to different evidence.",
            ));
        }
        let (now_s, _, ttl_s, max_entries) = dedup_bounds(limits, now);
        self.next_state
            .attempts
            .retain(|_, entry| now_s.saturating_sub(entry.seen_at) <= ttl_s);
        while self.next_state.attempts.len() >= max_entries {
            let Some(evict_key) = self
                .next_state
                .attempts
                .iter()
                .min_by_key(|(_, entry)| entry.seen_at)
                .map(|(id, _)| id.clone())
            else {
                break;
            };
            self.next_state.attempts.remove(&evict_key);
        }
        self.next_state.attempts.insert(
            attempt.id.clone(),
            AttemptDedupEntry {
                digest_sha256,
                seen_at: now_s,
            },
        );
        self.changed = true;
        Ok(false)
    }

    pub(super) fn check_and_stage(
        &mut self,
        receipt: &DecisionReceipt,
        limits: &LimitsConfig,
        now: Timestamp,
    ) -> Result<bool, CodedError> {
        let Some(signature) = receipt.signature.as_deref() else {
            return Err(invalid_proof());
        };
        let sig_sha256 = sha256_hex(signature.as_bytes());
        if let Some(previous) = self.next_state.receipts.get(&receipt.receipt_id) {
            if previous.sig_sha256 == sig_sha256 {
                return Ok(true);
            }
            return Err(forbidden(
                "Receipt ID is already assigned to different evidence.",
            ));
        }
        let (now_s, max_skew_s, ttl_s, max_entries) = dedup_bounds(limits, now);
        self.next_state.receipts.retain(|_, entry| {
            now_s.saturating_sub(entry.seen_at) <= ttl_s || entry.is_protected(now_s)
        });
        while self.next_state.receipts.len() >= max_entries {
            let evict_key = self
                .next_state
                .receipts
                .iter()
                .filter(|(_, entry)| !entry.is_protected(now_s))
                .min_by_key(|(_, entry)| entry.seen_at)
                .map(|(id, _)| id.clone());
            let Some(evict_key) = evict_key else {
                return Err(forbidden(
                    "Receipt deduplication window is full; retry shortly.",
                ));
            };
            self.next_state.receipts.remove(&evict_key);
        }
        let protected_until = receipt
            .grant_id
            .is_some()
            .then(|| receipt.decided_at.as_second().saturating_add(max_skew_s));
        self.next_state.receipts.insert(
            receipt.receipt_id.clone(),
            ReceiptDedupEntry {
                sig_sha256,
                seen_at: now_s,
                protected_until,
            },
        );
        self.changed = true;
        Ok(false)
    }

    pub(super) fn commit(&mut self, app: &AppState) -> Result<(), CodedError> {
        if !self.changed {
            return Ok(());
        }
        let expect = match self.prior_version {
            Some(version) => Expect::Version(version),
            None => Expect::Absent,
        };
        let version = app
            .kv
            .put(RECEIPT_DEDUP_NS, &self.device_id, expect, &self.next_state)
            .map_err(dedup_kv_error)?;
        self.committed_version = Some(version);
        Ok(())
    }

    pub(super) fn rollback(&self, app: &AppState) {
        if !self.changed {
            return;
        }
        let Some(version) = self.committed_version else {
            return;
        };
        if let Err(err) = app.kv.put(
            RECEIPT_DEDUP_NS,
            &self.device_id,
            Expect::Version(version),
            &self.prior_state,
        ) {
            let coded = dedup_kv_error(err);
            tracing::error!(code = %coded.code, device_id = %self.device_id, version, "failed to roll back receipt dedup state");
        }
    }
}
