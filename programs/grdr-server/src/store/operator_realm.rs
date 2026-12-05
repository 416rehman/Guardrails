// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Isolated operator-realm governance state and tamper-evident audit storage (`D-70`).
//!
//! Operator runtime configuration, upgrade preflight targets, backup drills, and operator audit
//! records live strictly in non-tenant `operator_kv` storage under `operator.*` namespaces and
//! never read or mutate customer `StoreData` or `tenant_kv`.

#[path = "operator_realm_ledger.rs"]
mod ledger;

use grdr_crypto::{SigningKeypair, sha256_hex};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_proto::common::RevisionMeta;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::connect_error::ApiError;

use super::AppState;
use super::kv::{DurableKv, Expect, KvError};
use super::surfaces_types::OperatorGovernanceState;

const NS_OPERATOR_GOVERNANCE: &str = "operator.governance";
const KEY_OPERATOR_STATE: &str = "state";
const NS_OPERATOR_AUDIT: &str = "operator.audit";
const KEY_OPERATOR_AUDIT_LOG: &str = "entries";
const NS_OPERATOR_HEALTH: &str = "operator.health";
const KEY_HEALTH_PROBE: &str = "probe";
use ledger::{
    append_ledger_entry, default_genesis_digest, kv_io_error, missing_governance_err,
    rollback_governance_kv, seeded_operator_governance, sync_audit_from_kv,
    sync_governance_from_kv, verify_audit_ledger_sync, verify_backup_metadata_sync,
    verify_kv_roundtrip_sync,
};

const OPERATOR_AUDIT_GENESIS_DIGEST: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_CAS_ATTEMPTS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OperatorAuditRecord {
    pub id: String,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct OperatorAuditLedger {
    #[serde(default = "default_genesis_digest")]
    head_checkpoint_digest: String,
    #[serde(default)]
    rotated_count: u64,
    #[serde(default)]
    checkpoint_signature_b64: Option<String>,
    entries: Vec<OperatorAuditRecord>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct OperatorPrecondition<'a> {
    pub tenant_id: &'a str,
    pub if_match: Option<&'a str>,
}

#[derive(Debug, Clone)]
struct GovernanceSlot {
    version: u64,
    state: OperatorGovernanceState,
}

#[derive(Debug, Clone)]
struct AuditSlot {
    version: u64,
    ledger: OperatorAuditLedger,
}

#[derive(Debug, Clone)]
pub(crate) struct OperatorBackupVerification {
    pub snapshot_digest: String,
    pub record_count: u32,
    pub verified_tables: u32,
    pub roundtrip_ok: bool,
    pub storage_ok: bool,
}

pub(crate) struct OperatorRealmStore {
    governance: RwLock<GovernanceSlot>,
    audit: RwLock<AuditSlot>,
    max_audit_entries: usize,
}

impl Default for OperatorAuditLedger {
    fn default() -> Self {
        Self {
            head_checkpoint_digest: default_genesis_digest(),
            rotated_count: 0,
            checkpoint_signature_b64: None,
            entries: Vec::new(),
        }
    }
}

impl OperatorRealmStore {
    pub(crate) fn load_or_init(
        kv: &DurableKv,
        max_audit_entries: usize,
    ) -> Result<Self, CodedError> {
        let gov_slot = match kv
            .get::<OperatorGovernanceState>(NS_OPERATOR_GOVERNANCE, KEY_OPERATOR_STATE)
            .map_err(kv_io_error)?
        {
            Some(existing) => GovernanceSlot {
                version: existing.version,
                state: existing.value,
            },
            None => {
                let initial = seeded_operator_governance(Timestamp::now());
                match kv.put(
                    NS_OPERATOR_GOVERNANCE,
                    KEY_OPERATOR_STATE,
                    Expect::Absent,
                    &initial,
                ) {
                    Ok(version) => GovernanceSlot {
                        version,
                        state: initial,
                    },
                    Err(KvError::Mismatch { .. }) => {
                        let existing = kv
                            .get::<OperatorGovernanceState>(
                                NS_OPERATOR_GOVERNANCE,
                                KEY_OPERATOR_STATE,
                            )
                            .map_err(kv_io_error)?
                            .ok_or_else(missing_governance_err)?;
                        GovernanceSlot {
                            version: existing.version,
                            state: existing.value,
                        }
                    }
                    Err(err) => return Err(kv_io_error(err)),
                }
            }
        };

        let audit_slot = match kv
            .get::<OperatorAuditLedger>(NS_OPERATOR_AUDIT, KEY_OPERATOR_AUDIT_LOG)
            .map_err(kv_io_error)?
        {
            Some(existing) => AuditSlot {
                version: existing.version,
                ledger: existing.value,
            },
            None => AuditSlot {
                version: 0,
                ledger: OperatorAuditLedger::default(),
            },
        };

        Ok(Self {
            governance: RwLock::new(gov_slot),
            audit: RwLock::new(audit_slot),
            max_audit_entries: max_audit_entries.max(1),
        })
    }

    pub(crate) async fn snapshot_governance(
        &self,
        kv: &DurableKv,
    ) -> Result<(u64, OperatorGovernanceState), CodedError> {
        let mut gov_guard = self.governance.write().await;
        sync_governance_from_kv(kv, &mut gov_guard)?;
        Ok((gov_guard.version, gov_guard.state.clone()))
    }

    #[cfg(test)]
    pub(crate) async fn audit_entries(&self, kv: &DurableKv) -> Vec<OperatorAuditRecord> {
        let mut audit_guard = self.audit.write().await;
        let _ = sync_audit_from_kv(kv, &mut audit_guard);
        audit_guard.ledger.entries.clone()
    }

    /// Applies a governance mutation and its operator audit entry under optimistic KV CAS,
    /// verifying `If-Match` against persisted KV state and rolling back governance if audit fails.
    pub(super) async fn mutate_with_audit<F, R>(
        &self,
        kv: &DurableKv,
        signing_key: &SigningKeypair,
        precondition: Option<OperatorPrecondition<'_>>,
        mut mutate: F,
    ) -> Result<R, ApiError>
    where
        F: FnMut(
            &mut OperatorGovernanceState,
            &OperatorAuditLedger,
        ) -> Result<(R, OperatorAuditSpec), ApiError>,
    {
        let mut gov_guard = self.governance.write().await;
        let mut audit_guard = self.audit.write().await;
        sync_governance_from_kv(kv, &mut gov_guard)?;
        sync_audit_from_kv(kv, &mut audit_guard)?;

        for attempt in 0..MAX_CAS_ATTEMPTS {
            if let Some(pre) = precondition {
                let current_etag = operator_state_revision(pre.tenant_id, gov_guard.version).etag;
                crate::routes::rest::etag::check_if_match_raw(pre.if_match, &current_etag)?;
            }
            let mut candidate_gov = gov_guard.state.clone();
            let (outcome, spec) = mutate(&mut candidate_gov, &audit_guard.ledger)?;

            let prev_gov_state = gov_guard.state.clone();
            let prev_gov_version = gov_guard.version;
            let prev_audit = audit_guard.clone();

            let mut next_ledger = prev_audit.ledger.clone();
            append_ledger_entry(&mut next_ledger, self.max_audit_entries, signing_key, &spec);

            let new_gov_ver = match kv.put(
                NS_OPERATOR_GOVERNANCE,
                KEY_OPERATOR_STATE,
                Expect::Version(prev_gov_version),
                &candidate_gov,
            ) {
                Ok(v) => v,
                Err(KvError::Mismatch { .. }) if attempt.saturating_add(1) < MAX_CAS_ATTEMPTS => {
                    sync_governance_from_kv(kv, &mut gov_guard)?;
                    sync_audit_from_kv(kv, &mut audit_guard)?;
                    continue;
                }
                Err(err) => return Err(kv_io_error(err).into()),
            };

            let audit_expect = if prev_audit.version == 0 {
                Expect::Absent
            } else {
                Expect::Version(prev_audit.version)
            };
            match kv.put(
                NS_OPERATOR_AUDIT,
                KEY_OPERATOR_AUDIT_LOG,
                audit_expect,
                &next_ledger,
            ) {
                Ok(new_audit_ver) => {
                    gov_guard.version = new_gov_ver;
                    gov_guard.state = candidate_gov;
                    audit_guard.version = new_audit_ver;
                    audit_guard.ledger = next_ledger;
                    return Ok(outcome);
                }
                Err(KvError::Mismatch { .. }) if attempt.saturating_add(1) < MAX_CAS_ATTEMPTS => {
                    rollback_governance_kv(kv, new_gov_ver, &prev_gov_state, &mut gov_guard)?;
                    sync_governance_from_kv(kv, &mut gov_guard)?;
                    sync_audit_from_kv(kv, &mut audit_guard)?;
                }
                Err(err) => {
                    rollback_governance_kv(kv, new_gov_ver, &prev_gov_state, &mut gov_guard)?;
                    if sync_audit_from_kv(kv, &mut audit_guard).is_err() {
                        *audit_guard = prev_audit;
                    }
                    return Err(kv_io_error(err).into());
                }
            }
        }

        Err(CodedError::new(
            CODE_STORE_IO,
            "Operator governance CAS contended across retries.",
            "Retry the operator request.",
        )
        .into())
    }

    pub(crate) async fn record_audit(
        &self,
        kv: &DurableKv,
        signing_key: &SigningKeypair,
        spec: &OperatorAuditSpec,
    ) -> Result<OperatorAuditRecord, CodedError> {
        let mut audit_guard = self.audit.write().await;
        sync_audit_from_kv(kv, &mut audit_guard)?;

        for attempt in 0..MAX_CAS_ATTEMPTS {
            let mut next_ledger = audit_guard.ledger.clone();
            let entry =
                append_ledger_entry(&mut next_ledger, self.max_audit_entries, signing_key, spec);
            let expect = if audit_guard.version == 0 {
                Expect::Absent
            } else {
                Expect::Version(audit_guard.version)
            };
            match kv.put(
                NS_OPERATOR_AUDIT,
                KEY_OPERATOR_AUDIT_LOG,
                expect,
                &next_ledger,
            ) {
                Ok(new_version) => {
                    audit_guard.version = new_version;
                    audit_guard.ledger = next_ledger;
                    return Ok(entry);
                }
                Err(KvError::Mismatch { .. }) if attempt.saturating_add(1) < MAX_CAS_ATTEMPTS => {
                    sync_audit_from_kv(kv, &mut audit_guard)?;
                }
                Err(err) => return Err(kv_io_error(err)),
            }
        }

        Err(CodedError::new(
            CODE_STORE_IO,
            "Operator audit CAS contended across retries.",
            "Retry the operation.",
        ))
    }

    /// Probes storage read/write health without mutating authoritative governance or audit keys.
    pub(super) fn verify_kv_roundtrip_sync(kv: &DurableKv) -> Result<(), String> {
        verify_kv_roundtrip_sync(kv)
    }

    pub(super) fn verify_audit_ledger_sync(
        kv: &DurableKv,
        signing_key: &SigningKeypair,
        mem_ledger: &OperatorAuditLedger,
    ) -> Result<(), String> {
        verify_audit_ledger_sync(kv, signing_key, mem_ledger)
    }

    pub(super) fn verify_backup_metadata_sync(
        kv: &DurableKv,
        signing_key: &SigningKeypair,
        gov: &OperatorGovernanceState,
        audit: &OperatorAuditLedger,
    ) -> Result<OperatorBackupVerification, CodedError> {
        verify_backup_metadata_sync(kv, signing_key, gov, audit)
    }

    #[cfg(test)]
    pub(crate) async fn verify_audit_ledger(
        &self,
        kv: &DurableKv,
        signing_key: &SigningKeypair,
    ) -> Result<(), String> {
        let mut guard = self.audit.write().await;
        sync_audit_from_kv(kv, &mut guard).map_err(|e| e.message)?;
        verify_audit_ledger_sync(kv, signing_key, &guard.ledger)
    }
}

pub(crate) fn operator_state_revision(tenant: &str, version: u64) -> RevisionMeta {
    let raw = format!("{tenant}:operator_state:{version}:operator");
    let short: String = sha256_hex(raw.as_bytes()).chars().take(16).collect();
    RevisionMeta {
        etag: format!("\"{short}-v{version}\""),
        high_water_mark: version,
    }
}

impl AppState {
    pub(crate) async fn record_operator_audit(
        &self,
        actor: &str,
        kind: &str,
        summary: &str,
        target: &str,
    ) -> Result<OperatorAuditRecord, CodedError> {
        let spec = OperatorAuditSpec {
            actor: actor.to_owned(),
            kind: kind.to_owned(),
            summary: summary.to_owned(),
            target: target.to_owned(),
        };
        self.operator_realm
            .record_audit(&self.operator_kv, &self.signing_key, &spec)
            .await
    }

    #[cfg(test)]
    pub(crate) async fn operator_audit_entries(&self) -> Vec<OperatorAuditRecord> {
        self.operator_realm.audit_entries(&self.operator_kv).await
    }

    #[cfg(test)]
    pub(crate) async fn verify_operator_audit_chain(&self) -> bool {
        self.operator_realm
            .verify_audit_ledger(&self.operator_kv, &self.signing_key)
            .await
            .is_ok()
    }
}
