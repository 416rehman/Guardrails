// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "outbox_bootstrap.rs"]
pub mod bootstrap;
#[path = "outbox_circuit.rs"]
mod circuit;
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
#[path = "outbox_enqueue.rs"]
mod enqueue;
#[path = "outbox_env_grants.rs"]
mod env_grants;
#[path = "outbox_feed_log.rs"]
pub mod feed_log;
#[cfg(test)]
#[path = "outbox_ha_tests.rs"]
mod ha_tests;
#[path = "outbox_ops.rs"]
mod ops;
#[cfg(test)]
#[path = "outbox_alert_retry_tests.rs"]
mod outbox_alert_retry_tests;
#[cfg(test)]
#[path = "outbox_capacity_tests.rs"]
mod outbox_capacity_tests;
#[cfg(test)]
#[path = "outbox_egress_tests.rs"]
mod outbox_egress_tests;
#[cfg(test)]
#[path = "outbox_lifecycle_tests.rs"]
mod outbox_lifecycle_tests;
#[cfg(test)]
#[path = "outbox_migrate_tests.rs"]
mod outbox_migrate_tests;
#[cfg(test)]
#[path = "outbox_retry_tests.rs"]
mod outbox_retry_tests;
#[cfg(test)]
#[path = "outbox_tests.rs"]
mod outbox_tests;
#[cfg(test)]
#[path = "outbox_trust_tests.rs"]
mod outbox_trust_tests;
#[cfg(test)]
#[path = "outbox_reliability_tests.rs"]
mod reliability_tests;
#[path = "outbox_revisions.rs"]
mod revisions;
#[path = "outbox_secret_api.rs"]
pub(crate) mod secret_api;
#[path = "outbox_secrets.rs"]
mod secrets;
#[path = "outbox_settlement.rs"]
mod settlement;
#[path = "outbox_shred.rs"]
mod shred;
#[path = "outbox_sink_auth.rs"]
pub mod sink_auth;
#[path = "outbox_sink_http.rs"]
mod sink_http;
#[path = "outbox_sink_manifest.rs"]
pub mod sink_manifest;
#[path = "outbox_sink_registry.rs"]
pub mod sink_registry;
#[path = "outbox_sink_signing.rs"]
mod sink_signing;
#[path = "outbox_sink_spec.rs"]
pub mod sink_spec;
#[cfg(test)]
#[path = "outbox_sink_tests.rs"]
mod sink_tests;
#[path = "outbox_store.rs"]
pub mod store;
#[path = "outbox_suppression.rs"]
pub(crate) mod suppression;
#[path = "outbox_tuning.rs"]
pub(crate) mod tuning;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use grdr_crypto::SigningKeypair;
use grdr_identity::keystore::OsKeystore;
use grdr_identity::openbao_store::OpenBaoSecretStore;
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{JobPort, OrgId, SingleCtx};
use grdr_rel_postgres::OUTBOX_JOB_KIND;
use jiff::Timestamp;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::time::Instant;

use self::bootstrap::{
    DeclaredOutbox, OpenedOutbox, OutboxInputs, declared_outbox, storage_key_for_state,
};
use self::dispatch::{
    DestinationRuntimeSnapshot, OutboxDestinationSpec, OutboxDrainSummary, empty_snapshot,
};
use self::engine::OutboxEngineState;
use self::env_grants::EnvSecretGrants;
use self::store::OutboxStore;
use self::tuning::tuning;
use crate::store::AppState;
use grdr_egress::OrgEgressSettings;

use super::OutboxMode;

static OUTBOX_WORKERS: OnceLock<Mutex<BTreeMap<String, Arc<OutboxWorker>>>> = OnceLock::new();

pub struct OutboxWorker {
    pub(crate) storage_key: String,
    pub(crate) journal: Arc<dyn JobPort + Send + Sync>,
    pub(crate) store: Arc<OutboxStore>,
    pub(crate) signing_key: SigningKeypair,
    engine: Arc<Mutex<OutboxEngineState>>,
    drain_lock: AsyncMutex<()>,
    keystore: Option<Arc<OsKeystore>>,
    openbao: Option<Arc<OpenBaoSecretStore>>,
    env_grants: EnvSecretGrants,
    wake_notify: Arc<Notify>,
    pub(crate) loop_started: AtomicBool,
    /// Set when the organisation that built this worker is shredded; its loop then stops.
    retired: AtomicBool,
    keystore_usable: AtomicBool,
    secret_cache: Mutex<secret_api::SecretCache>,
    declared_egress: Vec<(OrgId, OrgEgressSettings)>,
    directory: Option<Arc<crate::store::organisation::OrganisationDirectory>>,
    owner_org: Option<OrgId>,
}

/// The organisations a shared worker serves: every directory entry that still holds data.
pub(super) fn directory_organisations(
    directory: Arc<crate::store::organisation::OrganisationDirectory>,
) -> store::OrganisationSource {
    Arc::new(move || {
        let now = directory.now();
        Ok(directory
            .list()?
            .into_iter()
            .filter(|org| org.has_tenant_data() && !org.writes_fenced(now))
            .map(|org| org.id)
            .collect())
    })
}

impl OutboxWorker {
    pub fn for_app_state(state: &AppState) -> Result<Arc<Self>, CodedError> {
        Self::with_declaration(state, || Self::serving_declaration(state))
    }

    /// What a serving process declares: a shared replica reads its delivery settings from
    /// PostgreSQL, so it refuses a destinations file.
    pub(crate) fn serving_declaration(state: &AppState) -> Result<DeclaredOutbox, CodedError> {
        if state.outbox_mode() == OutboxMode::Shared {
            bootstrap::check_shared_serving_config()?;
            sink_registry::load_declared_sinks()?;
            return Ok(DeclaredOutbox::default());
        }
        declared_outbox()
    }

    pub(super) async fn apply_shared_declaration(state: &AppState) -> Result<(), CodedError> {
        let declared = bootstrap::shared_outbox_declaration()?;
        let worker = Self::with_declaration(state, || Ok(DeclaredOutbox::default()))?;
        state
            .apply_egress_settings(
                &worker,
                &declared.organisations,
                egress::DESTINATIONS_FILE_ACTOR,
            )
            .await?;
        for (org, spec) in declared.destinations {
            worker.register_destination(&org, spec)?;
        }
        Ok(())
    }

    /// The worker for `state`, built from `declare` the first time.
    pub(crate) fn with_declaration(
        state: &AppState,
        declare: impl FnOnce() -> Result<DeclaredOutbox, CodedError>,
    ) -> Result<Arc<Self>, CodedError> {
        Self::with_opened(state, || OutboxInputs::read(state, declare()?)?.open(state))
    }

    /// The worker for `state`, built from the store `open` returns the first time. Declared
    /// egress settings are checked here but only come into force through
    /// `AppState::apply_egress_settings`, which audits each change before saving it.
    pub(crate) fn with_opened(
        state: &AppState,
        open: impl FnOnce() -> Result<OpenedOutbox, CodedError>,
    ) -> Result<Arc<Self>, CodedError> {
        let key = storage_key_for_state(state);
        let registry = OUTBOX_WORKERS.get_or_init(|| Mutex::new(BTreeMap::new()));
        let mut guard = registry
            .lock()
            .map_err(|_| poisoned("Outbox worker registry"))?;
        if let Some(existing) = guard.get(&key)
            && !existing.retired.load(Ordering::SeqCst)
        {
            return Ok(Arc::clone(existing));
        }
        let OpenedOutbox {
            journal,
            store,
            engine,
            openbao,
            env_grants,
            declared,
        } = open()?;
        let mut built = Self::with_loaded(
            key.clone(),
            journal,
            Arc::new(store),
            state.signing_key.clone(),
            engine,
        )?;
        built.keystore = secrets::open_keystore(&state.backend);
        built.openbao = openbao;
        built.env_grants = env_grants;
        built.declared_egress = declared.organisations;
        built.directory = Some(Arc::clone(&state.organisation_directory));
        built.owner_org = if state.outbox_mode() == OutboxMode::Shared {
            None
        } else {
            Some(state.org_id().clone())
        };
        let worker = Arc::new(built);
        for (org_id, spec) in declared.destinations {
            worker.register_destination(&org_id, spec)?;
        }
        guard.insert(key, Arc::clone(&worker));
        Ok(worker)
    }

    #[cfg(test)]
    pub fn new(
        storage_key: String,
        journal: Arc<dyn JobPort + Send + Sync>,
        store: Arc<OutboxStore>,
        signing_key: SigningKeypair,
    ) -> Result<Self, CodedError> {
        let now = Timestamp::now();
        let cutoff = now
            .as_second()
            .saturating_sub(tuning()?.dead_letter_retention_secs());
        let loaded = OutboxEngineState::load_from_store(&store, cutoff, now)?;
        Self::with_loaded(storage_key, journal, store, signing_key, loaded)
    }

    fn with_loaded(
        storage_key: String,
        journal: Arc<dyn JobPort + Send + Sync>,
        store: Arc<OutboxStore>,
        signing_key: SigningKeypair,
        loaded: OutboxEngineState,
    ) -> Result<Self, CodedError> {
        let now = Timestamp::now();
        let signing_key = store.shared_signer().cloned().unwrap_or(signing_key);
        let cutoff = now
            .as_second()
            .saturating_sub(tuning()?.dead_letter_retention_secs());
        store.bind_existing_organisation()?;
        store.prune_local_dead_letters(cutoff)?;
        store.compact_finished_jobs(now)?;
        Ok(Self {
            storage_key,
            journal,
            store,
            signing_key,
            engine: Arc::new(Mutex::new(loaded)),
            drain_lock: AsyncMutex::new(()),
            keystore: None,
            openbao: None,
            env_grants: EnvSecretGrants::default(),
            wake_notify: Arc::new(Notify::new()),
            loop_started: AtomicBool::new(false),
            retired: AtomicBool::new(false),
            keystore_usable: AtomicBool::new(true),
            secret_cache: Mutex::new(secret_api::SecretCache::default()),
            declared_egress: Vec::new(),
            directory: None,
            owner_org: None,
        })
    }

    pub(crate) fn evict_organisation(&self, org_id: &OrgId) -> Result<(), CodedError> {
        self.lock_engine()?.orgs.remove(org_id);
        self.forget_cached_secrets(org_id)
    }

    pub fn ensure_background_loop(self: &Arc<Self>, app_state: AppState) {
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
        tokio::spawn(async move {
            worker.reprobe_keystore().await;
            loop {
                if worker.retired.load(Ordering::SeqCst) {
                    break;
                }
                tokio::select! {
                    _ = worker.wake_notify.notified() => {}
                    _ = tokio::time::sleep(interval) => {}
                }
                if worker.retired.load(Ordering::SeqCst) {
                    break;
                }
                let drain_result = if app_state.outbox_mode() == OutboxMode::Shared {
                    worker.drain_once().await
                } else {
                    match app_state.organisation_directory.current(app_state.org_id()) {
                        Ok(Some(org))
                            if org.state
                                == crate::store::organisation::OrganisationState::Active => {}
                        Ok(Some(org)) if org.has_tenant_data() => continue,
                        Ok(_) => break,
                        Err(err) => {
                            tracing::error!(code = %err.code, "outbox organisation state check failed");
                            continue;
                        }
                    }
                    worker.drain_once_for_org(Some(app_state.org_id())).await
                };
                if let Err(err) = drain_result {
                    tracing::error!(code = %err.code, "outbox background drain failed");
                }
                if app_state.outbox_mode().supports_live_feed() {
                    app_state.feed.flush(&app_state).await;
                }
            }
            worker.loop_started.store(false, Ordering::SeqCst);
        });
    }

    pub fn register_destination(
        &self,
        org_id: &OrgId,
        spec: OutboxDestinationSpec,
    ) -> Result<(), CodedError> {
        spec.validate()?;
        secrets::check_env_refs(org_id, &spec, &self.env_grants)?;
        if self.store.postgres().is_some() && !spec.feed.streams.is_empty() {
            return Err(CodedError::new(
                grdr_model::error::CODE_INVALID_INPUT,
                "Live event subscriptions require Embedded delivery storage.",
                "Use an Embedded server for live event subscriptions or remove the destination's feed declaration.",
            ));
        }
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

    #[cfg(test)]
    #[must_use]
    pub fn has_configured_destination(&self, org_id: &OrgId, dest_id: &str) -> bool {
        self.engine.lock().is_ok_and(|g| {
            g.orgs
                .get(org_id)
                .and_then(|o| o.destinations.get(dest_id))
                .is_some_and(|d| !d.paused)
        })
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

    pub async fn drain_once(&self) -> Result<OutboxDrainSummary, CodedError> {
        self.drain_once_for_org(None).await
    }

    pub async fn drain_once_for_org(
        &self,
        scope_org: Option<&OrgId>,
    ) -> Result<OutboxDrainSummary, CodedError> {
        let _drain_guard = self.drain_lock.lock().await;
        let now = Timestamp::now();
        let retention = tuning()?.dead_letter_retention_secs();
        let cutoff = now.as_second().saturating_sub(retention);
        self.store.prune_dead_letters(now, retention)?;
        self.store.compact_finished_jobs(now)?;
        if self.store.postgres().is_some() {
            let destinations = self.store.load_destinations()?;
            self.lock_engine()?.refresh_destinations(destinations);
        }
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

        for (org_id, dest_id, dest, preset_secrets) in active_targets {
            if let Some(filter_org) = scope_org
                && filter_org != &org_id
            {
                continue;
            }
            if let Some(dir) = &self.directory {
                match dir.current(&org_id) {
                    Ok(Some(org))
                        if org.state == crate::store::organisation::OrganisationState::Active => {}
                    Ok(Some(org))
                        if org.state
                            == crate::store::organisation::OrganisationState::Suspended =>
                    {
                        continue;
                    }
                    Ok(_) => {
                        let _ = self.evict_organisation(&org_id);
                        continue;
                    }
                    Err(err) => {
                        tracing::error!(code = %err.code, "shared outbox directory check failed");
                        continue;
                    }
                }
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
            let lease_ms = tuning()?.claim_lease_ms();
            loop {
                // Start before claiming so replica clock skew cannot extend a database lease.
                let deadline = Instant::now() + Duration::from_millis(lease_ms.unsigned_abs());
                let Some(claimed) = self.claim_delivery(&ctx, &dest_id, &job_kind, lease_ms)?
                else {
                    break;
                };
                let now = Timestamp::now();
                summary.processed = summary.processed.saturating_add(1);
                if let Err(err) = self
                    .process_claimed(
                        &ctx,
                        &org_id,
                        &dest,
                        &org_secrets,
                        &claimed,
                        now,
                        deadline,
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
        Ok(summary)
    }

    fn claim_delivery(
        &self,
        ctx: &SingleCtx,
        destination: &str,
        kind: &str,
        ttl: i64,
    ) -> Result<Option<grdr_ports::JobRecord>, CodedError> {
        if let Some(pg) = self.store.postgres() {
            return pg.claim_outbox(ctx, destination, kind, &self.storage_key, ttl);
        }
        self.journal.claim(
            ctx,
            &[kind],
            &self.storage_key,
            Timestamp::now().as_millisecond(),
            ttl,
        )
    }

    #[must_use]
    pub fn snapshot_destination(
        &self,
        org_id: &OrgId,
        dest_id: &str,
    ) -> DestinationRuntimeSnapshot {
        let mut snapshot = self
            .engine
            .lock()
            .map(|g| g.snapshot_for(org_id, dest_id))
            .unwrap_or_else(|_| empty_snapshot(dest_id));
        if let Some(pg) = self.store.postgres() {
            let ctx = SingleCtx::new(org_id.clone());
            match self.shared_circuit_state(&ctx, dest_id) {
                Ok(state) => snapshot.circuit_state = state,
                Err(err) => {
                    tracing::error!(code = %err.code, "Could not read shared delivery circuit")
                }
            }
            match pg.outbox_destination_status(
                &ctx,
                dest_id,
                &format!("{OUTBOX_JOB_KIND}.{dest_id}"),
            ) {
                Ok(Some(status)) => {
                    snapshot.configured = status.configured;
                    snapshot.paused = status.paused;
                    snapshot.queued_count = status.queued;
                    snapshot.delivered_count = status.delivered;
                    snapshot.last_delivery_at = status
                        .last_delivery_at_ms
                        .and_then(|ms| Timestamp::from_millisecond(ms).ok());
                    snapshot.dead_letter_count = status.dead_lettered;
                    snapshot.last_error = status.last_error;
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::error!(code = %err.code, "Could not read shared delivery status")
                }
            }
        } else if let Ok(last_delivery) = self.store.local_last_delivery_at(org_id, dest_id) {
            snapshot.last_delivery_at = last_delivery;
        }
        snapshot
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
