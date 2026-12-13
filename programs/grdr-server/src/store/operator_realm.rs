// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Operator-realm governance state and its audit ledger (`D-70`). Both live only in
//! `operator_kv`; nothing here reads or writes tenant `StoreData` rows or `tenant_kv`.
//!
//! Every governance change is audited write-ahead: the audit entry is committed first, then the
//! governance record. If the governance write does not land, an abort entry names the intent, so
//! no change is ever stored without an audit record.

#[path = "operator_realm_ledger.rs"]
mod ledger;
#[path = "operator_realm_seed.rs"]
pub(crate) mod seed;

use grdr_crypto::{SigningKeypair, sha256_hex};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::operator_namespaces::OPERATOR_GOVERNANCE;
use grdr_proto::common::RevisionMeta;
use jiff::Timestamp;
use tokio::sync::Mutex;

use crate::connect_error::ApiError;

use super::kv::{DurableKv, Expect, KvError, Versioned};
use super::operator_state::OperatorPlaneState;
use super::surfaces_types::OperatorGovernanceState;

pub(crate) use ledger::{
    CODE_OPERATOR_AUDIT_TAMPERED, OperatorAuditLedger, OperatorAuditRecord, OperatorAuditSpec,
};

const KEY_OPERATOR_STATE: &str = "state";
const MAX_CAS_ATTEMPTS: usize = 4;

#[derive(Debug, Clone, Copy)]
pub(crate) struct OperatorPrecondition<'a> {
    pub tenant_id: &'a str,
    pub if_match: Option<&'a str>,
}

pub(crate) struct OperatorRealmStore {
    audit_key: SigningKeypair,
    max_audit_entries: usize,
    gate: Mutex<()>,
}

impl OperatorRealmStore {
    /// Seeds governance on first start and checks the audit ledger. A ledger that fails the check
    /// does not stop the server, but no further operator change is accepted until it is restored.
    pub(crate) fn load_or_init(
        kv: &DurableKv,
        server_key: &SigningKeypair,
        max_audit_entries: usize,
        defaults: &grdr_wire::defaults::ResolvedDefaults,
    ) -> Result<Self, CodedError> {
        if load_governance(kv)?.is_none() {
            let initial = seed::seeded_operator_governance(Timestamp::now(), &defaults.config)?;
            match kv.put(
                OPERATOR_GOVERNANCE,
                KEY_OPERATOR_STATE,
                Expect::Absent,
                &initial,
            ) {
                Ok(_) | Err(KvError::Mismatch { .. }) => {}
                Err(err) => return Err(ledger::kv_io_error(err)),
            }
        }
        let store = Self {
            audit_key: ledger::derive_audit_key(server_key),
            max_audit_entries: max_audit_entries.max(1),
            gate: Mutex::new(()),
        };
        if let Err(err) = store.verified_ledger(kv) {
            tracing::error!(code = %err.code, "operator audit ledger failed verification at start");
        }
        Ok(store)
    }

    pub(crate) fn snapshot_governance(
        &self,
        kv: &DurableKv,
    ) -> Result<(u64, OperatorGovernanceState), CodedError> {
        let loaded = load_governance(kv)?.ok_or_else(missing_governance_err)?;
        Ok((loaded.version, loaded.value))
    }

    pub(crate) fn verified_ledger(
        &self,
        kv: &DurableKv,
    ) -> Result<OperatorAuditLedger, CodedError> {
        ledger::verify_stored(kv, &self.audit_key.public_key_b64())
    }

    /// Applies one governance change, audited write-ahead, under compare-and-swap. `If-Match`
    /// is checked against the stored governance version.
    pub(super) async fn mutate_with_audit<F, R>(
        &self,
        kv: &DurableKv,
        precondition: Option<OperatorPrecondition<'_>>,
        mut mutate: F,
    ) -> Result<(R, OperatorGovernanceState), ApiError>
    where
        F: FnMut(&mut OperatorGovernanceState) -> Result<(R, OperatorAuditSpec), ApiError>,
    {
        let _gate = self.gate.lock().await;
        for attempt in 0..MAX_CAS_ATTEMPTS {
            let loaded = load_governance(kv)?.ok_or_else(missing_governance_err)?;
            if let Some(pre) = precondition {
                let current = operator_state_revision(pre.tenant_id, loaded.version).etag;
                crate::routes::rest::etag::check_if_match_raw(pre.if_match, &current)?;
            }
            let mut candidate = loaded.value;
            let (outcome, spec) = mutate(&mut candidate)?;
            let intent = self.append(kv, &spec)?;
            match kv.put(
                OPERATOR_GOVERNANCE,
                KEY_OPERATOR_STATE,
                Expect::Version(loaded.version),
                &candidate,
            ) {
                Ok(_) => return Ok((outcome, candidate)),
                Err(err) => {
                    self.append_abort(kv, &intent);
                    match err {
                        KvError::Mismatch { .. }
                            if attempt.saturating_add(1) < MAX_CAS_ATTEMPTS => {}
                        KvError::Mismatch { .. } => break,
                        other => return Err(ledger::kv_io_error(other).into()),
                    }
                }
            }
        }
        Err(CodedError::new(
            CODE_STORE_IO,
            "Operator configuration writes kept conflicting.",
            "Retry the operator request.",
        )
        .into())
    }

    pub(crate) async fn record_audit(
        &self,
        kv: &DurableKv,
        spec: &OperatorAuditSpec,
    ) -> Result<OperatorAuditRecord, CodedError> {
        let _gate = self.gate.lock().await;
        self.append(kv, spec)
    }

    /// Records that an audited change did not land. A failure here is logged: the intent entry
    /// stays, which over-reports rather than hides a change.
    pub(crate) async fn record_abort(&self, kv: &DurableKv, intent: &OperatorAuditRecord) {
        let _gate = self.gate.lock().await;
        self.append_abort(kv, intent);
    }

    fn append(
        &self,
        kv: &DurableKv,
        spec: &OperatorAuditSpec,
    ) -> Result<OperatorAuditRecord, CodedError> {
        ledger::append_entry(kv, &self.audit_key, self.max_audit_entries, spec)
    }

    fn append_abort(&self, kv: &DurableKv, intent: &OperatorAuditRecord) {
        let spec = OperatorAuditSpec {
            actor: intent.actor.clone(),
            kind: "operator.change.aborted".to_owned(),
            summary: format!("The change recorded as {} did not take effect", intent.id),
            target: intent.id.clone(),
        };
        if let Err(err) = self.append(kv, &spec) {
            tracing::error!(
                intent = %intent.id,
                code = %err.code,
                "operator audit abort entry could not be written"
            );
        }
    }
}

fn load_governance(
    kv: &DurableKv,
) -> Result<Option<Versioned<OperatorGovernanceState>>, CodedError> {
    kv.get(OPERATOR_GOVERNANCE, KEY_OPERATOR_STATE)
        .map_err(ledger::kv_io_error)
}

fn missing_governance_err() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "Operator governance record missing in relational KV.",
        "Restart the server to seed it, or restore operator_kv from a backup.",
    )
}

pub(crate) fn operator_state_revision(tenant: &str, version: u64) -> RevisionMeta {
    let raw = format!("{tenant}:operator_state:{version}:operator");
    let short: String = sha256_hex(raw.as_bytes()).chars().take(16).collect();
    RevisionMeta {
        etag: format!("\"{short}-v{version}\""),
        high_water_mark: version,
    }
}

impl OperatorPlaneState {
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
        self.realm.record_audit(&self.kv, &spec).await
    }

    pub(crate) async fn record_operator_abort(&self, intent: &OperatorAuditRecord) {
        self.realm.record_abort(&self.kv, intent).await;
    }

    /// The verified operator audit ledger, newest entry first.
    pub(crate) fn operator_audit_entries(&self) -> Result<Vec<OperatorAuditRecord>, CodedError> {
        Ok(self.realm.verified_ledger(&self.kv)?.entries().to_vec())
    }
}

impl super::AppState {
    /// The verified operator audit ledger, newest entry first.
    pub(crate) fn operator_audit_entries(&self) -> Result<Vec<OperatorAuditRecord>, CodedError> {
        self.operator_plane.operator_audit_entries()
    }

    pub(crate) async fn record_operator_audit(
        &self,
        actor: &str,
        kind: &str,
        summary: &str,
        target: &str,
    ) -> Result<OperatorAuditRecord, CodedError> {
        self.operator_plane
            .record_operator_audit(actor, kind, summary, target)
            .await
    }

    pub(crate) async fn record_operator_abort(&self, intent: &OperatorAuditRecord) {
        self.operator_plane.record_operator_abort(intent).await;
    }
}
