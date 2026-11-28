// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "outbox_dispatch.rs"]
pub mod dispatch;
#[path = "outbox_engine.rs"]
mod engine;
#[path = "outbox_ops.rs"]
mod ops;
#[cfg(test)]
#[path = "outbox_tests.rs"]
mod outbox_tests;
#[path = "outbox_store.rs"]
pub mod store;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use grdr_crypto::SigningKeypair;
use grdr_integrations::mailer::AddressSuppressionLedger;
use grdr_jobs::SqliteJobJournal;
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_ports::{JobEnqueueOutcome, JobEnqueueRequest, JobPort, OrgId, SingleCtx};
use jiff::Timestamp;
use tokio::sync::{Mutex as AsyncMutex, Notify};

#[cfg(test)]
use self::dispatch::DeadLetterEntry;
use self::dispatch::{
    DestinationRuntimeSnapshot, OutboxDestinationSpec, OutboxDispatchPayload, OutboxDrainSummary,
    StoredJobEnvelope, StoredOutboxJob, collect_touched_snapshots, empty_snapshot,
    ensure_dest_queue, env_seeded_destinations, open_journal_and_store, resolve_org_id,
    storage_key_for_state, sync_connector_records,
};
use self::engine::{OutboxEngineState, ensure_queue_item, queue_key_for};
use self::store::OutboxStore;
use crate::store::AppState;

const OUTBOX_JOB_KIND: &str = "outbox.deliver";
const DEFAULT_WORKER_INTERVAL_MS: u64 = 1_500;
const DEAD_LETTER_RETENTION_SECS: i64 = 30 * 86_400;

static OUTBOX_WORKERS: OnceLock<Mutex<BTreeMap<String, Arc<OutboxWorker>>>> = OnceLock::new();

pub struct OutboxWorker {
    pub(crate) storage_key: String,
    pub(crate) journal: Arc<SqliteJobJournal>,
    pub(crate) store: Arc<OutboxStore>,
    pub(crate) signing_key: SigningKeypair,
    engine: Arc<Mutex<OutboxEngineState>>,
    drain_lock: AsyncMutex<()>,
    pub(crate) mail_ledger: Arc<AddressSuppressionLedger>,
    wake_notify: Arc<Notify>,
    loop_started: AtomicBool,
}

impl OutboxWorker {
    pub fn for_app_state(state: &AppState) -> Result<Arc<Self>, CodedError> {
        let key = storage_key_for_state(state);
        let registry = OUTBOX_WORKERS.get_or_init(|| Mutex::new(BTreeMap::new()));
        let mut guard = registry.lock().map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "Outbox worker registry mutex poisoned.",
                "Restart grdr-server.",
            )
        })?;
        if let Some(existing) = guard.get(&key) {
            return Ok(Arc::clone(existing));
        }
        let (journal, store) = open_journal_and_store(&state.backend)?;
        let worker = Arc::new(Self::new(
            key.clone(),
            Arc::new(journal),
            Arc::new(store),
            state.signing_key.clone(),
        )?);
        for (org_id, spec) in env_seeded_destinations()? {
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
        let cutoff = now.as_second().saturating_sub(DEAD_LETTER_RETENTION_SECS);
        let hydrated = OutboxEngineState::hydrate_from_store(&store, cutoff, now)?;
        Ok(Self {
            storage_key,
            journal,
            store,
            signing_key,
            engine: Arc::new(Mutex::new(hydrated)),
            drain_lock: AsyncMutex::new(()),
            mail_ledger: Arc::new(AddressSuppressionLedger::default()),
            wake_notify: Arc::new(Notify::new()),
            loop_started: AtomicBool::new(false),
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
        let worker = Arc::clone(self);
        let app_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = worker.wake_notify.notified() => {}
                    _ = tokio::time::sleep(Duration::from_millis(DEFAULT_WORKER_INTERVAL_MS)) => {}
                }
                if let Err(err) = worker.drain_once(Some(&app_state)).await {
                    eprintln!("outbox background drain error: {}", err.code);
                }
            }
        });
    }

    pub fn register_destination(
        &self,
        org_id: &OrgId,
        spec: OutboxDestinationSpec,
    ) -> Result<(), CodedError> {
        self.store.save_destination(org_id, &spec)?;
        let mut guard = self.lock_engine()?;
        guard
            .orgs
            .entry(org_id.clone())
            .or_default()
            .destinations
            .insert(spec.destination_id.clone(), spec);
        Ok(())
    }

    #[cfg(test)]
    pub fn set_org_secret(
        &self,
        org_id: &OrgId,
        secret_key: &str,
        secret_value: String,
    ) -> Result<(), CodedError> {
        if secret_key.trim().is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Outbox secret key cannot be empty.",
                "Provide SecretRef key.",
            ));
        }
        self.lock_engine()?
            .orgs
            .entry(org_id.clone())
            .or_default()
            .secrets
            .insert(secret_key.to_owned(), secret_value);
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
        let env_payload = StoredJobEnvelope {
            destination_id: destination_id.to_owned(),
            dedup_key: dedup_key.to_owned(),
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
                    organisation_id: organisation_id.to_owned(),
                    dispatch,
                    attempts: 0,
                    next_attempt_at_secs: now.as_second(),
                },
            );
            let epoch = org_state.queue_epochs.get(dedup_key).copied().unwrap_or(0);
            let qkey = queue_key_for(destination_id, dedup_key, epoch);
            let queue = ensure_dest_queue(&mut org_state.queues, destination_id);
            ensure_queue_item(queue, &qkey, dedup_key, organisation_id, &job_id, now)?;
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
        let cutoff = now.as_second().saturating_sub(DEAD_LETTER_RETENTION_SECS);
        self.store.prune_dead_letters(cutoff)?;
        let (active_targets, awaiting_endpoint) =
            self.lock_engine()?.collect_active_targets(cutoff);
        let mut summary = OutboxDrainSummary {
            processed: 0,
            delivered: 0,
            retried: 0,
            dead_lettered: 0,
            awaiting_endpoint,
        };
        let mut touched: BTreeSet<(OrgId, String)> = BTreeSet::new();

        for (org_id, dest_id, dest, org_secrets) in active_targets {
            if let Some(filter_org) = scope_org
                && filter_org != &org_id
            {
                continue;
            }
            let ctx = SingleCtx::new(org_id.clone());
            let job_kind = format!("{OUTBOX_JOB_KIND}.{dest_id}");
            while let Some(claimed) = self.journal.claim(
                &ctx,
                &[job_kind.as_str()],
                &self.storage_key,
                now.as_millisecond(),
                30_000,
            )? {
                touched.insert((org_id.clone(), dest_id.clone()));
                summary.processed = summary.processed.saturating_add(1);
                self.process_claimed(
                    &ctx,
                    &org_id,
                    &dest,
                    &org_secrets,
                    &claimed,
                    now,
                    &mut summary,
                )
                .await?;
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

    #[cfg(test)]
    #[must_use]
    pub fn list_dead_letters(&self, org_id: &OrgId) -> Vec<DeadLetterEntry> {
        self.engine
            .lock()
            .ok()
            .and_then(|g| {
                g.orgs
                    .get(org_id)
                    .map(|o| o.dead_letters.values().cloned().collect())
            })
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub fn retry_dead_letter(&self, org_id: &OrgId, item_id: &str) -> Result<(), CodedError> {
        let now = Timestamp::now();
        let Some(dl) = self.store.remove_dead_letter(org_id, item_id)? else {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!("Dead-letter item `{item_id}` not found."),
                "List DLQ first.",
            ));
        };
        let next_epoch = {
            let mut guard = self.lock_engine()?;
            let org_state = guard.orgs.entry(org_id.clone()).or_default();
            org_state.dead_letters.remove(item_id);
            let e = org_state
                .queue_epochs
                .get(&dl.dedup_key)
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            org_state.queue_epochs.insert(dl.dedup_key.clone(), e);
            e
        };
        let ctx = SingleCtx::new(org_id.clone());
        let env_payload = StoredJobEnvelope {
            destination_id: dl.destination_id.clone(),
            dedup_key: dl.dedup_key.clone(),
            dispatch: dl.stored_job.dispatch,
            attempt_count: 0,
        };
        let payload_json = serde_json::to_string(&env_payload).map_err(|e| {
            CodedError::new(CODE_INVALID_INPUT, e.to_string(), "Verify DLQ payload.")
        })?;
        let job_req = JobEnqueueRequest {
            kind: format!("{OUTBOX_JOB_KIND}.{}", dl.destination_id),
            idempotency_key: format!(
                "{}:{}:dlq:{next_epoch}:{}",
                dl.destination_id,
                dl.dedup_key,
                now.as_nanosecond()
            ),
            payload_json,
            not_before_ms: now.as_millisecond(),
        };
        let new_job_id = match self.journal.enqueue(&ctx, &job_req)? {
            JobEnqueueOutcome::Enqueued(r) | JobEnqueueOutcome::AlreadyExists(r) => r.id,
        };
        let mut guard = self.lock_engine()?;
        let org_state = guard.orgs.entry(org_id.clone()).or_default();
        org_state.pending_jobs.insert(
            new_job_id.clone(),
            StoredOutboxJob {
                item_id: new_job_id.clone(),
                destination_id: dl.destination_id.clone(),
                dedup_key: dl.dedup_key.clone(),
                organisation_id: org_id.as_str().to_owned(),
                dispatch: env_payload.dispatch,
                attempts: 0,
                next_attempt_at_secs: now.as_second(),
            },
        );
        let qkey = queue_key_for(&dl.destination_id, &dl.dedup_key, next_epoch);
        let queue = ensure_dest_queue(&mut org_state.queues, &dl.destination_id);
        ensure_queue_item(
            queue,
            &qkey,
            &dl.dedup_key,
            org_id.as_str(),
            &new_job_id,
            now,
        )?;
        drop(guard);
        self.wake_notify.notify_one();
        Ok(())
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
        self.engine.lock().map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "Outbox state mutex poisoned.",
                "Restart grdr-server.",
            )
        })
    }
}
