// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "outbox_bootstrap.rs"]
pub mod bootstrap;
#[path = "outbox_cursors.rs"]
pub mod cursors;
#[path = "outbox_deliver.rs"]
pub mod deliver;
#[path = "outbox_dispatch.rs"]
pub mod dispatch;
#[path = "outbox_dlq.rs"]
mod dlq;
#[path = "outbox_egress.rs"]
pub mod egress;
#[path = "outbox_engine.rs"]
mod engine;
#[path = "outbox_feed_log.rs"]
pub mod feed_log;
#[path = "outbox_ops.rs"]
mod ops;
#[cfg(test)]
#[path = "outbox_capacity_tests.rs"]
mod outbox_capacity_tests;
#[cfg(test)]
#[path = "outbox_egress_tests.rs"]
mod outbox_egress_tests;
#[cfg(test)]
#[path = "outbox_retry_tests.rs"]
mod outbox_retry_tests;
#[cfg(test)]
#[path = "outbox_tests.rs"]
mod outbox_tests;
#[cfg(test)]
#[path = "outbox_trust_tests.rs"]
mod outbox_trust_tests;
#[path = "outbox_secret_api.rs"]
pub(crate) mod secret_api;
#[path = "outbox_secrets.rs"]
mod secrets;
#[path = "outbox_store.rs"]
pub mod store;
#[path = "outbox_tuning.rs"]
pub(crate) mod tuning;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use grdr_crypto::SigningKeypair;
use grdr_identity::keystore::OsKeystore;
use grdr_identity::openbao_store::OpenBaoSecretStore;
use grdr_integrations::mailer::AddressSuppressionLedger;
use grdr_jobs::SqliteJobJournal;
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_ports::{JobEnqueueOutcome, JobEnqueueRequest, JobPort, OrgId, SingleCtx};
use jiff::Timestamp;
use tokio::sync::{Mutex as AsyncMutex, Notify};

use self::bootstrap::{
    DeclaredOutbox, declared_outbox, open_journal_and_store, resolve_org_id, storage_key_for_state,
};
use self::dispatch::{
    DestinationRuntimeSnapshot, OutboxDestinationSpec, OutboxDispatchPayload, OutboxDrainSummary,
    StoredJobEnvelope, StoredOutboxJob, collect_touched_snapshots, empty_snapshot,
    ensure_dest_queue, sync_connector_records,
};
use self::engine::{OutboxEngineState, egress_policy_for, ensure_queue_item, queue_key_for};
use self::store::OutboxStore;
use self::tuning::tuning;
use crate::store::AppState;
use grdr_egress::{EgressPolicy, OrgEgressSettings};

const OUTBOX_JOB_KIND: &str = "outbox.deliver";

static OUTBOX_WORKERS: OnceLock<Mutex<BTreeMap<String, Arc<OutboxWorker>>>> = OnceLock::new();

pub struct OutboxWorker {
    pub(crate) storage_key: String,
    pub(crate) journal: Arc<SqliteJobJournal>,
    pub(crate) store: Arc<OutboxStore>,
    pub(crate) signing_key: SigningKeypair,
    engine: Arc<Mutex<OutboxEngineState>>,
    drain_lock: AsyncMutex<()>,
    pub(crate) mail_ledger: Arc<AddressSuppressionLedger>,
    pub(super) keystore: Option<Arc<OsKeystore>>,
    pub(super) openbao: Option<Arc<OpenBaoSecretStore>>,
    pub(super) wake_notify: Arc<Notify>,
    loop_started: AtomicBool,
    pub(super) keystore_usable: AtomicBool,
    pub(super) secret_cache: Mutex<secret_api::SecretCache>,
    declared_egress: Vec<(OrgId, OrgEgressSettings)>,
}

impl OutboxWorker {
    pub fn for_app_state(state: &AppState) -> Result<Arc<Self>, CodedError> {
        Self::with_declaration(state, declared_outbox)
    }

    /// The worker for `state`, built from `declare` the first time. Declared egress settings
    /// are checked here but only come into force through `AppState::apply_egress_settings`,
    /// which audits each change before saving it.
    pub(crate) fn with_declaration(
        state: &AppState,
        declare: impl FnOnce() -> Result<DeclaredOutbox, CodedError>,
    ) -> Result<Arc<Self>, CodedError> {
        let key = storage_key_for_state(state);
        let registry = OUTBOX_WORKERS.get_or_init(|| Mutex::new(BTreeMap::new()));
        let mut guard = registry
            .lock()
            .map_err(|_| poisoned("Outbox worker registry"))?;
        if let Some(existing) = guard.get(&key) {
            return Ok(Arc::clone(existing));
        }
        let (journal, store) = open_journal_and_store(&state.backend)?;
        let mut built = Self::new(
            key.clone(),
            Arc::new(journal),
            Arc::new(store),
            state.signing_key.clone(),
        )?;
        built.keystore = secrets::open_keystore(&state.backend);
        built.openbao = secrets::open_openbao()?;
        let declared = declare()?;
        for (_, settings) in &declared.organisations {
            egress_policy_for(settings)?;
        }
        built.declared_egress = declared.organisations;
        let worker = Arc::new(built);
        for (org_id, spec) in declared.destinations {
            worker.register_destination(&org_id, spec)?;
        }
        guard.insert(key, Arc::clone(&worker));
        Ok(worker)
    }

    pub fn new(
        storage_key: String,
        journal: Arc<SqliteJobJournal>,
        store: Arc<OutboxStore>,
        signing_key: SigningKeypair,
    ) -> Result<Self, CodedError> {
        let now = Timestamp::now();
        let cutoff = now
            .as_second()
            .saturating_sub(tuning()?.dead_letter_retention_secs());
        let loaded = OutboxEngineState::load_from_store(&store, cutoff, now)?;
        Ok(Self {
            storage_key,
            journal,
            store,
            signing_key,
            engine: Arc::new(Mutex::new(loaded)),
            drain_lock: AsyncMutex::new(()),
            mail_ledger: Arc::new(AddressSuppressionLedger::default()),
            keystore: None,
            openbao: None,
            wake_notify: Arc::new(Notify::new()),
            loop_started: AtomicBool::new(false),
            keystore_usable: AtomicBool::new(true),
            secret_cache: Mutex::new(secret_api::SecretCache::default()),
            declared_egress: Vec::new(),
        })
    }

    pub fn ensure_background_loop(self: &Arc<Self>, state: &AppState) {
        if self
            .loop_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            self.loop_started.store(false, Ordering::SeqCst);
            return;
        }
        let interval = match tuning() {
            Ok(t) => t.worker_interval(),
            Err(err) => {
                tracing::error!(code = %err.code, "outbox worker not started: limits unusable");
                self.loop_started.store(false, Ordering::SeqCst);
                return;
            }
        };
        let worker = Arc::clone(self);
        let app_state = state.clone();
        tokio::spawn(async move {
            worker.reprobe_keystore().await;
            loop {
                tokio::select! {
                    _ = worker.wake_notify.notified() => {}
                    _ = tokio::time::sleep(interval) => {}
                }
                if let Err(err) = worker.drain_once(Some(&app_state)).await {
                    tracing::error!(code = %err.code, "outbox background drain failed");
                }
                app_state.feed.flush(&app_state).await;
            }
        });
    }

    pub fn register_destination(
        &self,
        org_id: &OrgId,
        spec: OutboxDestinationSpec,
    ) -> Result<(), CodedError> {
        secrets::validate_secret_refs(&spec)?;
        spec.feed.validate(&spec.sink_kind)?;
        self.store.save_destination(org_id, &spec)?;
        let destination_id = spec.destination_id.clone();
        let replaced = self
            .lock_engine()?
            .orgs
            .entry(org_id.clone())
            .or_default()
            .destinations
            .insert(destination_id.clone(), spec.clone());
        if replaced.is_some_and(|previous| previous != spec) {
            self.requeue_dead_letters(org_id, &destination_id, &spec.route_fingerprint())?;
        }
        Ok(())
    }

    #[must_use]
    pub fn has_configured_destination(&self, org_id: &OrgId, dest_id: &str) -> bool {
        self.engine.lock().is_ok_and(|g| {
            g.orgs
                .get(org_id)
                .and_then(|o| o.destinations.get(dest_id))
                .is_some_and(|d| !d.paused)
        })
    }

    /// Outbound egress rules for `org_id`, narrowed to `host_constraints`.
    pub(crate) fn egress_policy_for_org(
        &self,
        org_id: &OrgId,
        host_constraints: Vec<String>,
    ) -> Result<EgressPolicy, CodedError> {
        let settings = self
            .lock_engine()?
            .orgs
            .get(org_id)
            .map(|org| org.egress.clone())
            .unwrap_or_default();
        Ok(egress_policy_for(&settings)?.with_host_constraints(host_constraints))
    }

    /// Destinations of one organisation that can receive new work.
    pub fn active_destinations(
        &self,
        org_id: &OrgId,
    ) -> Result<Vec<OutboxDestinationSpec>, CodedError> {
        Ok(self
            .lock_engine()?
            .orgs
            .get(org_id)
            .map_or_else(Vec::new, |o| {
                o.destinations
                    .values()
                    .filter(|d| !d.paused)
                    .cloned()
                    .collect()
            }))
    }

    pub fn enqueue_dispatch(
        &self,
        destination_id: &str,
        dedup_key: &str,
        organisation_id: &str,
        dispatch: OutboxDispatchPayload,
    ) -> Result<String, CodedError> {
        let now = Timestamp::now();
        let org = resolve_org_id(organisation_id)?;
        let ctx = SingleCtx::new(org.clone());
        let pinned_route = {
            let mut guard = self.lock_engine()?;
            let route = guard.route_fingerprint(&org, destination_id);
            let org_state = guard.orgs.entry(org.clone()).or_default();
            let epoch = org_state.queue_epochs.get(dedup_key).copied().unwrap_or(0);
            let qkey = queue_key_for(destination_id, dedup_key, epoch);
            if !ensure_dest_queue(&mut org_state.queues, destination_id)?.can_accept(&qkey) {
                return Err(CodedError::new(
                    CODE_STORE_IO,
                    "The destination's outbox queue is full.",
                    "Wait for queued deliveries to drain or fix the destination.",
                ));
            }
            route
        };
        let env_payload = StoredJobEnvelope {
            destination_id: destination_id.to_owned(),
            dedup_key: dedup_key.to_owned(),
            settled_claims: 0,
            route_fingerprint: pinned_route.clone(),
            dispatch: dispatch.clone(),
            attempt_count: 0,
        };
        let payload_json = serde_json::to_string(&env_payload).map_err(|e| {
            CodedError::new(
                CODE_INVALID_INPUT,
                format!("Encode outbox payload failed: {e}"),
                "Verify payload.",
            )
        })?;
        let job_req = JobEnqueueRequest {
            kind: format!("{OUTBOX_JOB_KIND}.{destination_id}"),
            idempotency_key: format!("{destination_id}:{dedup_key}"),
            payload_json,
            not_before_ms: now.as_millisecond(),
        };
        let job_id = match self.journal.enqueue(&ctx, &job_req)? {
            JobEnqueueOutcome::Enqueued(rec) | JobEnqueueOutcome::AlreadyExists(rec) => rec.id,
        };

        let mut guard = self.lock_engine()?;
        let org_state = guard.orgs.entry(org).or_default();
        if !org_state.pending_jobs.contains_key(&job_id) {
            org_state.pending_jobs.insert(
                job_id.clone(),
                StoredOutboxJob {
                    item_id: job_id.clone(),
                    destination_id: destination_id.to_owned(),
                    dedup_key: dedup_key.to_owned(),
                    route_fingerprint: pinned_route,
                    organisation_id: organisation_id.to_owned(),
                    dispatch,
                    attempts: 0,
                },
            );
            let epoch = org_state.queue_epochs.get(dedup_key).copied().unwrap_or(0);
            let qkey = queue_key_for(destination_id, dedup_key, epoch);
            let queued =
                ensure_dest_queue(&mut org_state.queues, destination_id).and_then(|queue| {
                    ensure_queue_item(queue, &qkey, dedup_key, organisation_id, &job_id, now)
                });
            if let Err(err) = queued {
                tracing::error!(
                    code = %err.code,
                    destination = destination_id,
                    "outbox queue could not take a committed job; the journal keeps it"
                );
            }
        }
        drop(guard);
        self.wake_notify.notify_one();
        Ok(job_id)
    }

    pub async fn drain_once(
        &self,
        app_state: Option<&AppState>,
    ) -> Result<OutboxDrainSummary, CodedError> {
        self.drain_once_for_org(app_state, None).await
    }

    pub async fn drain_once_for_org(
        &self,
        app_state: Option<&AppState>,
        scope_org: Option<&OrgId>,
    ) -> Result<OutboxDrainSummary, CodedError> {
        let _drain_guard = self.drain_lock.lock().await;
        let now = Timestamp::now();
        let cutoff = now
            .as_second()
            .saturating_sub(tuning()?.dead_letter_retention_secs());
        self.store.prune_dead_letters(cutoff)?;
        let (active_targets, awaiting_endpoint) =
            self.lock_engine()?.collect_active_targets(cutoff);
        let mut summary = OutboxDrainSummary {
            processed: 0,
            delivered: 0,
            retried: 0,
            dead_lettered: 0,
            deferred: 0,
            awaiting_endpoint,
        };
        let mut touched: BTreeSet<(OrgId, String)> = BTreeSet::new();

        for (org_id, dest_id, dest, preset_secrets) in active_targets {
            if let Some(filter_org) = scope_org
                && filter_org != &org_id
            {
                continue;
            }
            let org_secrets = secrets::resolve_destination_secrets(
                self.secret_stores(),
                &org_id,
                &dest,
                &preset_secrets,
            )
            .await;
            let ctx = SingleCtx::new(org_id.clone());
            let job_kind = format!("{OUTBOX_JOB_KIND}.{dest_id}");
            while let Some(claimed) = self.journal.claim(
                &ctx,
                &[job_kind.as_str()],
                &self.storage_key,
                now.as_millisecond(),
                tuning()?.claim_lease_ms(),
            )? {
                touched.insert((org_id.clone(), dest_id.clone()));
                summary.processed = summary.processed.saturating_add(1);
                if let Err(err) = self
                    .process_claimed(
                        &ctx,
                        &org_id,
                        &dest,
                        &org_secrets,
                        &claimed,
                        now,
                        &mut summary,
                    )
                    .await
                {
                    self.handle_local_failure(
                        &ctx,
                        &org_id,
                        &dest_id,
                        &claimed,
                        &err.code,
                        now,
                        &mut summary,
                    );
                    break;
                }
            }
        }
        if let Some(state) = app_state
            && !touched.is_empty()
        {
            let snaps = collect_touched_snapshots(self, &touched);
            sync_connector_records(state, &snaps, scope_org, now).await;
        }
        Ok(summary)
    }

    #[must_use]
    pub fn snapshot_destination(
        &self,
        org_id: &OrgId,
        dest_id: &str,
    ) -> DestinationRuntimeSnapshot {
        self.engine
            .lock()
            .map(|g| g.snapshot_for(org_id, dest_id))
            .unwrap_or_else(|_| empty_snapshot(dest_id))
    }

    pub(crate) fn lock_engine(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, OutboxEngineState>, CodedError> {
        self.engine.lock().map_err(|_| poisoned("Outbox state"))
    }
}

fn poisoned(what: &str) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("{what} mutex poisoned."),
        "Restart grdr-server.",
    )
}
