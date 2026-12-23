// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Operator-realm governance state and its audit ledger (`D-70`). Both live only in
//! `operator_kv`, apart from the ledger's high-water mark, anchored in the state directory; nothing here reads or writes tenant `StoreData` rows or `tenant_kv`.
//!
//! Every governance change is audited write-ahead: the audit entry is committed first, then the
//! governance record. If the governance write does not land, an abort entry names the intent, so
//! no change is ever stored without an audit record.

#[path = "operator_realm_anchor.rs"]
pub(crate) mod anchor;
#[path = "operator_realm_archive.rs"]
mod archive;
#[path = "operator_realm_history.rs"]
mod history;
#[path = "operator_realm_ledger.rs"]
mod ledger;
#[path = "operator_realm_ledger_ops.rs"]
mod ledger_ops;
#[path = "operator_realm_seed.rs"]
pub(crate) mod seed;

use std::sync::Arc;

use grdr_crypto::{SigningKeypair, sha256_hex};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::operator_namespaces::OPERATOR_GOVERNANCE;
use grdr_proto::common::RevisionMeta;
use grdr_schema::limits::ServerOperatorLimits;
use jiff::{SignedDuration, Timestamp};
use tokio::sync::Mutex;

use crate::connect_error::ApiError;

use super::AppState;
use super::kv::{DurableKv, Expect, KvError, Versioned};
use super::runtime_snapshot::AppliedRuntimeSettings;
use super::surfaces_types::{ConfigRevLifecycle, OperatorGovernanceState, OperatorRevisionRecord};

pub(crate) use history::AuditHistory;
pub(crate) use ledger::{OperatorAuditRecord, OperatorAuditSpec};
pub(crate) use ledger_ops::CODE_OPERATOR_AUDIT_TAMPERED;

pub(super) const KEY_OPERATOR_STATE: &str = "state";
/// Operator changes need the relational store, which a server started on its local snapshot
/// does not have.
pub(crate) const CODE_OPERATOR_STORE_UNAVAILABLE: &str = "GRDR-OPERATOR-0005";
/// The actor recorded for changes and maintenance the server makes on its own.
pub(crate) const SERVER_ACTOR: &str = "server";

#[derive(Debug, Clone, Copy)]
pub(crate) struct OperatorPrecondition<'a> {
    pub tenant_id: &'a str,
    pub if_match: Option<&'a str>,
}

/// Whether the realm's governance lives in the shared store or was rebuilt from the local
/// snapshot of a server that started without it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RealmSource {
    SharedStore,
    LocalSnapshot { revision_id: String },
}

pub(crate) struct OperatorRealmStore {
    source: RealmSource,
    audit_key: SigningKeypair,
    max_audit_entries: usize,
    audit_segment_entries: usize,
    cas_attempts: usize,
    archive: archive::VerifiedArchive,
    anchor: anchor::AuditAnchor,
    gate: Mutex<()>,
}

/// The outcome of one governance change and the governance version it was stored at.
pub(crate) struct Mutated<R> {
    pub outcome: R,
    pub governance: OperatorGovernanceState,
    pub version: u64,
}

impl OperatorRealmStore {
    /// Seeds governance on first start and checks the audit ledger. A ledger that fails the check
    /// does not stop the server, but no further operator change is accepted until it is restored.
    pub(crate) fn load_or_init(
        kv: &DurableKv,
        server_key: &SigningKeypair,
        limits: &ServerOperatorLimits,
        defaults: &grdr_wire::defaults::ResolvedDefaults,
        anchor: anchor::AuditAnchor,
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
                Err(err) => return Err(ledger_ops::kv_io_error(err)),
            }
        }
        let store = Self::new(RealmSource::SharedStore, server_key, limits, anchor);
        if let Err(err) = store.verified_history(kv) {
            tracing::error!(code = %err.code, "operator audit ledger failed verification at start");
        }
        Ok(store)
    }

    fn new(
        source: RealmSource,
        server_key: &SigningKeypair,
        limits: &ServerOperatorLimits,
        anchor: anchor::AuditAnchor,
    ) -> Self {
        Self {
            source,
            audit_key: ledger::derive_audit_key(server_key),
            max_audit_entries: limits.max_audit_entries.max(1),
            audit_segment_entries: limits.audit_archive_segment_entries.max(1),
            cas_attempts: limits.cas_attempts.max(1),
            archive: archive::VerifiedArchive::default(),
            anchor,
            gate: Mutex::new(()),
        }
    }

    /// A realm for a server that started without the relational store. `kv` is process-local:
    /// the applied revision of the local snapshot is its whole governance, and every change is
    /// refused until a restart finds the store again.
    pub(crate) fn from_snapshot(
        kv: &DurableKv,
        server_key: &SigningKeypair,
        limits: &ServerOperatorLimits,
        defaults: &grdr_wire::defaults::ResolvedDefaults,
        applied: &AppliedRuntimeSettings,
    ) -> Result<Self, CodedError> {
        let mut governance = seed::seeded_operator_governance(Timestamp::now(), &defaults.config)?;
        governance.current = applied.config.clone();
        governance.revisions = vec![OperatorRevisionRecord {
            revision_id: applied.revision_id.clone(),
            version: applied.version,
            state: ConfigRevLifecycle::Applied,
            author: SERVER_ACTOR.to_owned(),
            summary: applied.config.summary.clone(),
            created_at: applied.applied_at.clone(),
            applied_at: Some(applied.applied_at.clone()),
            previous_revision_id: None,
            apply_deadline_at: None,
            diff_lines: Vec::new(),
            config: applied.config.clone(),
        }];
        kv.put(
            OPERATOR_GOVERNANCE,
            KEY_OPERATOR_STATE,
            Expect::Absent,
            &governance,
        )
        .map_err(ledger_ops::kv_io_error)?;
        Ok(Self::new(
            RealmSource::LocalSnapshot {
                revision_id: applied.revision_id.clone(),
            },
            server_key,
            limits,
            anchor::AuditAnchor::in_state_dir(None),
        ))
    }

    pub(crate) fn source(&self) -> &RealmSource {
        &self.source
    }

    fn require_shared_store(&self) -> Result<(), CodedError> {
        match &self.source {
            RealmSource::SharedStore => Ok(()),
            RealmSource::LocalSnapshot { revision_id } => Err(CodedError::new(
                CODE_OPERATOR_STORE_UNAVAILABLE,
                format!(
                    "The relational store is unreachable, so this server runs on settings revision {revision_id} and cannot change them."
                ),
                "Restore the relational store; the server loads it again on its own.",
            )),
        }
    }

    pub(crate) fn snapshot_governance(
        &self,
        kv: &DurableKv,
    ) -> Result<(u64, OperatorGovernanceState), CodedError> {
        let loaded = load_governance(kv)?.ok_or_else(missing_governance_err)?;
        Ok((loaded.version, loaded.value))
    }

    /// Every retained operator audit entry, newest first, after verifying the ledger row and
    /// the archive behind it.
    pub(crate) fn verified_history(&self, kv: &DurableKv) -> Result<AuditHistory, CodedError> {
        self.archive
            .history(kv, &self.anchor, &self.audit_key, self.cas_attempts)
    }

    /// Applies one governance change, audited write-ahead, under compare-and-swap. `If-Match`
    /// is checked against the stored governance version.
    pub(super) async fn mutate_with_audit<F, R>(
        self: &Arc<Self>,
        kv: &DurableKv,
        precondition: Option<OperatorPrecondition<'_>>,
        mutate: F,
    ) -> Result<Mutated<R>, ApiError>
    where
        F: FnMut(&mut OperatorGovernanceState) -> Result<(R, OperatorAuditSpec), ApiError>,
    {
        self.mutate_with_audit_with_hooks(kv, precondition, || async {}, mutate, |_, _| async {})
            .await
    }

    /// Runs `mutate_with_audit`, capturing a pre-commit token and invoking `on_commit` before
    /// releasing the realm gate so local ceiling refreshes stay in commit order.
    pub(super) async fn mutate_with_audit_with_hooks<T, B, F, H, BFut, HFut, R>(
        self: &Arc<Self>,
        kv: &DurableKv,
        precondition: Option<OperatorPrecondition<'_>>,
        mut before_put: B,
        mut mutate: F,
        mut on_commit: H,
    ) -> Result<Mutated<R>, ApiError>
    where
        B: FnMut() -> BFut,
        BFut: std::future::Future<Output = T>,
        F: FnMut(&mut OperatorGovernanceState) -> Result<(R, OperatorAuditSpec), ApiError>,
        H: FnMut(T, &Mutated<R>) -> HFut,
        HFut: std::future::Future<Output = ()>,
    {
        self.require_shared_store()?;
        let _gate = self.gate.lock().await;
        for attempt in 0..self.cas_attempts {
            let loaded = load_governance(kv)?.ok_or_else(missing_governance_err)?;
            if let Some(pre) = precondition {
                let current = operator_state_revision(pre.tenant_id, loaded.version).etag;
                crate::routes::rest::etag::check_if_match_raw(pre.if_match, &current)?;
            }
            let mut candidate = loaded.value;
            let (outcome, spec) = mutate(&mut candidate)?;
            let intent = self
                .off_runtime(kv, move |store, kv| store.append(kv, &spec))
                .await??;
            let token = before_put().await;
            match kv.put(
                OPERATOR_GOVERNANCE,
                KEY_OPERATOR_STATE,
                Expect::Version(loaded.version),
                &candidate,
            ) {
                Ok(version) => {
                    let mutated = Mutated {
                        outcome,
                        governance: candidate,
                        version,
                    };
                    on_commit(token, &mutated).await;
                    return Ok(mutated);
                }
                Err(err) => {
                    self.abort_off_runtime(kv, &intent).await;
                    match err {
                        KvError::Mismatch { .. }
                            if attempt.saturating_add(1) < self.cas_attempts => {}
                        KvError::Mismatch { .. } => break,
                        other => return Err(ledger_ops::kv_io_error(other).into()),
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
        self: &Arc<Self>,
        kv: &DurableKv,
        spec: &OperatorAuditSpec,
    ) -> Result<OperatorAuditRecord, CodedError> {
        self.require_shared_store()?;
        let _gate = self.gate.lock().await;
        let spec = spec.clone();
        self.off_runtime(kv, move |store, kv| store.append(kv, &spec))
            .await?
    }

    /// Records an entry from a blocking context, such as a background check on a worker thread.
    /// The append is compare-and-swap on the ledger row, so it is safe without the process gate.
    pub(crate) fn record_audit_blocking(
        &self,
        kv: &DurableKv,
        spec: &OperatorAuditSpec,
    ) -> Result<OperatorAuditRecord, CodedError> {
        self.append(kv, spec)
    }

    pub(crate) fn record_abort_blocking(&self, kv: &DurableKv, intent: &OperatorAuditRecord) {
        self.append_abort(kv, intent);
    }

    pub(crate) async fn record_abort(
        self: &Arc<Self>,
        kv: &DurableKv,
        intent: &OperatorAuditRecord,
    ) {
        let _gate = self.gate.lock().await;
        self.abort_off_runtime(kv, intent).await;
    }

    async fn abort_off_runtime(self: &Arc<Self>, kv: &DurableKv, intent: &OperatorAuditRecord) {
        let intent = intent.clone();
        let id = intent.id.clone();
        if let Err(err) = self
            .off_runtime(kv, move |store, kv| store.append_abort(kv, &intent))
            .await
        {
            tracing::error!(intent = %id, code = %err.code, "operator audit abort entry could not be written");
        }
    }

    /// Runs ledger work on a blocking thread. Every append verifies the retained archive: one
    /// listing of it, plus decoding and hashing the segments whose stored bytes changed since the
    /// last check, all bounded by `audit_days`. That must not hold an async worker.
    async fn off_runtime<T: Send + 'static>(
        self: &Arc<Self>,
        kv: &DurableKv,
        work: impl FnOnce(&Self, &DurableKv) -> T + Send + 'static,
    ) -> Result<T, CodedError> {
        let store = Arc::clone(self);
        let kv = kv.clone();
        tokio::task::spawn_blocking(move || work(&store, &kv))
            .await
            .map_err(|err| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Operator audit write did not finish: {err}"),
                    "Retry the operator request.",
                )
            })
    }

    /// Appends one entry. When the ledger took the entry but the append still failed, an abort
    /// entry names it, so the trail never shows an intent for a change the caller then dropped.
    fn append(
        &self,
        kv: &DurableKv,
        spec: &OperatorAuditSpec,
    ) -> Result<OperatorAuditRecord, CodedError> {
        self.append_entry(kv, spec).map_err(|failed| {
            if let Some(intent) = &failed.committed {
                self.append_abort(kv, intent);
            }
            failed.error
        })
    }

    fn append_entry(
        &self,
        kv: &DurableKv,
        spec: &OperatorAuditSpec,
    ) -> Result<OperatorAuditRecord, ledger_ops::AppendError> {
        let policy = ledger::LedgerPolicy {
            max_entries: self.max_audit_entries,
            segment_entries: self.audit_segment_entries,
            retention: audit_retention(kv)?,
            cas_attempts: self.cas_attempts,
        };
        ledger_ops::append_entry(
            kv,
            &self.archive,
            &self.anchor,
            &self.audit_key,
            &policy,
            spec,
        )
    }

    /// Records that an audited change did not land. A failure here is logged: the intent entry
    /// stays, which over-reports rather than hides a change.
    fn append_abort(&self, kv: &DurableKv, intent: &OperatorAuditRecord) {
        let spec = OperatorAuditSpec {
            actor: intent.actor.clone(),
            kind: "operator.change.aborted".to_owned(),
            summary: format!("The change recorded as {} did not take effect", intent.id),
            target: intent.id.clone(),
        };
        if let Err(failed) = self.append_entry(kv, &spec) {
            tracing::error!(
                intent = %intent.id,
                committed_seq = intent.seq,
                code = %failed.error.code,
                "operator audit abort entry could not be written"
            );
        }
    }
}

fn load_governance(
    kv: &DurableKv,
) -> Result<Option<Versioned<OperatorGovernanceState>>, CodedError> {
    kv.get(OPERATOR_GOVERNANCE, KEY_OPERATOR_STATE)
        .map_err(ledger_ops::kv_io_error)
}

/// Archived operator audit entries are kept for the applied configuration's `audit_days`. With
/// no applied configuration, or a retention of zero days, nothing leaves the archive.
fn audit_retention(kv: &DurableKv) -> Result<Option<SignedDuration>, CodedError> {
    let days = load_governance(kv)?.map_or(0, |g| g.value.current.audit_days);
    Ok((days > 0).then(|| SignedDuration::from_hours(i64::from(days).saturating_mul(24))))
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
        ..Default::default()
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
            .record_audit(&self.operator_kv, &spec)
            .await
    }

    pub(crate) async fn record_operator_abort(&self, intent: &OperatorAuditRecord) {
        self.operator_realm
            .record_abort(&self.operator_kv, intent)
            .await;
    }

    /// The verified operator audit ledger, newest entry first.
    pub(crate) fn operator_audit_entries(&self) -> Result<AuditHistory, CodedError> {
        self.operator_realm.verified_history(&self.operator_kv)
    }

    /// The verified operator audit ledger, read on a blocking thread so a first verification of a
    /// long archive never stalls the async workers.
    pub(crate) async fn operator_audit_history(&self) -> Result<AuditHistory, CodedError> {
        let state = self.clone();
        tokio::task::spawn_blocking(move || state.operator_audit_entries())
            .await
            .map_err(|err| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Operator audit read did not finish: {err}"),
                    "Retry.",
                )
            })?
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn test_store(kv: &DurableKv, cas_attempts: usize) -> Arc<OperatorRealmStore> {
        let mut limits = grdr_schema::limits::load_embedded_limits()
            .unwrap()
            .server
            .operator;
        limits.cas_attempts = cas_attempts;
        let defaults = crate::store::defaults_source::default_store_defaults();
        let key = SigningKeypair::from_seed([9_u8; 32]);
        let anchor = anchor::AuditAnchor::in_state_dir(None);
        Arc::new(OperatorRealmStore::load_or_init(kv, &key, &limits, &defaults, anchor).unwrap())
    }

    fn bump_governance(kv: &DurableKv) {
        let current = load_governance(kv).unwrap().unwrap();
        kv.put(
            OPERATOR_GOVERNANCE,
            KEY_OPERATOR_STATE,
            Expect::Version(current.version),
            &current.value,
        )
        .unwrap();
    }

    fn test_audit(summary: &str) -> OperatorAuditSpec {
        OperatorAuditSpec {
            actor: "op-admin".into(),
            kind: "operator.test.cas".into(),
            summary: summary.into(),
            target: "state".into(),
        }
    }

    #[tokio::test]
    async fn operator_realm_honors_cas_attempts_from_limits() {
        let kv = DurableKv::new_operator(None).unwrap();
        let store = test_store(&kv, 2);
        let calls = AtomicUsize::new(0);
        let succeeded = store
            .mutate_with_audit_with_hooks(
                &kv,
                None,
                || {
                    let kv = kv.clone();
                    let attempt = calls.fetch_add(1, Ordering::Relaxed);
                    async move {
                        if attempt == 0 {
                            bump_governance(&kv);
                        }
                    }
                },
                |gov| {
                    gov.current.otlp_enabled = true;
                    Ok(((), test_audit("retry succeeds within cas_attempts")))
                },
                |_, _| async {},
            )
            .await;
        assert!(succeeded.is_ok());
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        let exhausted_calls = AtomicUsize::new(0);
        let err = store
            .mutate_with_audit_with_hooks(
                &kv,
                None,
                || {
                    let kv = kv.clone();
                    exhausted_calls.fetch_add(1, Ordering::Relaxed);
                    async move {
                        bump_governance(&kv);
                    }
                },
                |gov| {
                    gov.current.otlp_enabled = false;
                    Ok(((), test_audit("exhausted cas_attempts")))
                },
                |_, _| async {},
            )
            .await
            .err()
            .expect("conflict exhausts cas_attempts");
        assert_eq!(err.reason(), "STORE_IO");
        assert_eq!(exhausted_calls.load(Ordering::Relaxed), 2);
    }
}
