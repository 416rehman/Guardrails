// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The tenant-plane side of deleting an organisation: counting the legal holds that pin it,
//! stopping it, and destroying its key, rows, files, blobs and delivery credentials with the
//! tenant's own connections. The operator plane reaches this only through [`TenantPort`].

#[path = "organisation_purge_files.rs"]
mod files;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};

use serde::Deserialize;

use grdr_blob::FilesystemBlobStore;
use grdr_lake::{LocalLakeKek, catalogue_active_hold_ids};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_CORRUPT;
use grdr_ports::{KvSnapshotRepo as _, OrgId, SingleCtx, TenantCtx};
use grdr_rel_postgres::{PostgresConfig, PostgresRelationalStore};
use grdr_rel_sqlite::SqliteRelationalStore;
use grdr_server_config::state_layout;

use super::kv::ProcessMap;
use super::operator_state::{PortFuture, ShredOutcome, TenantPort};
use super::organisation::OrganisationDirectory;
use super::organisation_lifecycle::held_error;
use super::outbox::OutboxWorker;
use super::persistence::EmbeddedStorage;
use super::persistence::lake_ops::{collect_ha_lake_holds_from_ports, served_elsewhere_via};
use super::profile::existing_organisation_state_dir;
use super::{AppState, LiveStreamTicket, StorageBackend, StoreData, surfaces_respond_store};
use files::{disk_holds_local_state, join_error, purge_disk_local};
pub(crate) use files::{purge_local_files, removal_failed};

const STATE_NAMESPACE: &str = "server_state";
const SURFACES_KEY: &str = "surfaces";

#[derive(Default, Deserialize)]
struct HeldSurfaces {
    #[serde(default)]
    compliance: Option<HeldCompliance>,
    #[serde(default)]
    compliance_by_org: std::collections::BTreeMap<String, HeldCompliance>,
}

#[derive(Default, Deserialize)]
struct HeldCompliance {
    #[serde(default)]
    legal_holds: Vec<grdr_comply::Hold>,
}

pub(super) type CachedPgPool = Option<(String, Arc<PostgresRelationalStore>)>;

/// Accepted in-process D-70 boundary for organisation deletion: the Operator Plane never touches
/// tenant DSNs, `StoreData`, or KV handles directly and calls this only through [`TenantPort`],
/// receiving only an aggregate hold count or [`ShredOutcome`]. In PostgreSQL profiles the database
/// role separation verified by `OPERATOR_SCOPE` keeps operator queries off tenant tables, while in
/// single-process servers this implementation executes hold reads and purges with tenant handles
/// and holds weak references only so closed organisations are never pinned alive.
#[derive(Clone)]
pub(crate) struct TenantMaintenance {
    pub(super) backend: StorageBackend,
    pub(super) primary_org: OrgId,
    pub(super) directory: Arc<OrganisationDirectory>,
    boot_ca_pem: Option<String>,
    boot_bus_credentials: Option<Arc<zeroize::Zeroizing<String>>>,
    inner: Weak<tokio::sync::RwLock<StoreData>>,
    live_tickets: Weak<Mutex<BTreeMap<String, LiveStreamTicket>>>,
    tenant_routers: Weak<tokio::sync::Mutex<BTreeMap<OrgId, axum::Router>>>,
    primary_storage: Option<Weak<EmbeddedStorage>>,
    active_storages: Weak<Mutex<BTreeMap<OrgId, Weak<EmbeddedStorage>>>>,
    process_kv: Option<Weak<Mutex<ProcessMap>>>,
    pub(super) live_primary: Weak<super::live_state::LivePrimaryCell>,
    pub(super) tenant_apps: Weak<Mutex<BTreeMap<OrgId, AppState>>>,
    pub(super) pg_pool: Arc<Mutex<CachedPgPool>>,
    pub(super) support_retention_days: u32,
}

impl TenantMaintenance {
    pub(crate) fn from_app(app: &AppState) -> Self {
        let live_primary = app
            .operator_plane
            .live_primary
            .lock()
            .ok()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let tenant_apps = app
            .operator_plane
            .tenant_apps
            .lock()
            .ok()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        Self {
            backend: app.backend.clone(),
            primary_org: app.org_id().clone(),
            directory: Arc::clone(&app.organisation_directory),
            boot_ca_pem: app.boot_ca_pem.clone(),
            boot_bus_credentials: app.boot_bus_credentials.clone(),
            inner: Arc::downgrade(&app.inner),
            live_tickets: Arc::downgrade(&app.live_tickets),
            tenant_routers: Arc::downgrade(&app.tenant_routers),
            primary_storage: app.storage.as_ref().map(Arc::downgrade),
            active_storages: Arc::downgrade(&app.active_storages),
            process_kv: app.kv.process_map_weak(),
            live_primary,
            tenant_apps,
            pg_pool: Arc::new(Mutex::new(None)),
            support_retention_days: app.limits.server.operator.support_record_retention_days,
        }
    }

    /// The directory holding the organisation's key and local state on this replica, if it
    /// has one. Never creates it.
    fn organisation_dir(&self, org: &OrgId) -> Result<Option<PathBuf>, CodedError> {
        match &self.backend {
            StorageBackend::Memory => Ok(None),
            StorageBackend::Disk(dir) => Ok(Some(dir.clone())),
            StorageBackend::Ha { state_dir, .. }
            | StorageBackend::Distributed { state_dir, .. } => {
                if org == &self.primary_org {
                    Ok(Some(state_dir.clone()))
                } else {
                    existing_organisation_state_dir(state_dir, org)
                }
            }
        }
    }

    /// Where this replica records that it removed the initial organisation's local state.
    fn primary_deleted_marker(&self, org: &OrgId) -> Option<PathBuf> {
        match &self.backend {
            StorageBackend::Memory => None,
            StorageBackend::Disk(dir)
            | StorageBackend::Ha { state_dir: dir, .. }
            | StorageBackend::Distributed { state_dir: dir, .. } => (org == &self.primary_org)
                .then(|| dir.join(state_layout::ORGANISATION_DELETED_FILE)),
        }
    }

    pub(super) fn tenant_postgres(&self, dsn: &str) -> Result<PostgresRelationalStore, CodedError> {
        let policy = self.backend.transport_policy()?;
        let cfg = PostgresConfig::parse_dsn_for_policy(dsn, policy, self.boot_ca_pem.as_deref())?;
        PostgresRelationalStore::connect(cfg)
    }

    fn open_storage(&self, org: &OrgId) -> Option<Arc<EmbeddedStorage>> {
        if org == &self.primary_org {
            return self.primary_storage.as_ref().and_then(Weak::upgrade);
        }
        let active = self.active_storages.upgrade()?;
        let guard = active.lock().ok()?;
        guard.get(org).and_then(Weak::upgrade)
    }

    /// Whether another replica holds the organisation's event-store lease. On a cluster only
    /// the holder shreds, or any replica once the lease is vacant or expired: the holder's lake
    /// catalogue is the one the organisation's lake writes and lake holds went to. A standby
    /// that has the store open does not count as serving it.
    fn served_elsewhere(&self, org: &OrgId) -> Result<bool, CodedError> {
        let (StorageBackend::Ha { postgres_dsn, .. }
        | StorageBackend::Distributed { postgres_dsn, .. }) = &self.backend
        else {
            return Ok(false);
        };
        let local_writer_active = self
            .open_storage(org)
            .is_some_and(|storage| storage.claim_store_writer().is_ok());
        served_elsewhere_via(
            &self.directory,
            &self.tenant_postgres(postgres_dsn)?,
            &state_layout::event_store_lease(org.as_str()),
            local_writer_active,
        )
    }

    async fn compliance_holds(&self, org: &OrgId) -> Result<Vec<grdr_comply::Hold>, CodedError> {
        if let StorageBackend::Memory = self.backend {
            if org != &self.primary_org {
                return Ok(Vec::new());
            }
            let Some(inner) = self.inner.upgrade() else {
                return Ok(Vec::new());
            };
            let guard = inner.read().await;
            return Ok(guard
                .surfaces
                .compliance_by_org
                .get(org.as_str())
                .into_iter()
                .chain(guard.surfaces.compliance.as_ref())
                .flat_map(|c| c.legal_holds.iter().cloned())
                .collect());
        }
        let raw = match self.open_storage(org) {
            Some(storage) => storage.kv_get(STATE_NAMESPACE, SURFACES_KEY)?,
            None => self.stored_surfaces(org)?,
        };
        let Some(raw) = raw else {
            return Ok(Vec::new());
        };
        let surfaces: HeldSurfaces = serde_json::from_str(&raw).map_err(|err| {
            CodedError::new(
                CODE_STORE_CORRUPT,
                format!("The organisation's compliance state cannot be read: {err}"),
                "Inspect the organisation's stored compliance state before deleting it.",
            )
        })?;
        Ok(surfaces
            .compliance_by_org
            .get(org.as_str())
            .into_iter()
            .chain(surfaces.compliance.as_ref())
            .flat_map(|c| c.legal_holds.iter().cloned())
            .collect())
    }

    fn stored_surfaces(&self, org: &OrgId) -> Result<Option<String>, CodedError> {
        let ctx = TenantCtx::Single(SingleCtx::new(org.clone()));
        match &self.backend {
            StorageBackend::Memory => Ok(None),
            StorageBackend::Disk(dir) => {
                let path = dir.join(state_layout::RELATIONAL_FILE);
                if !path.is_file() {
                    return Ok(None);
                }
                SqliteRelationalStore::open(&path)?.get_kv(&ctx, STATE_NAMESPACE, SURFACES_KEY)
            }
            StorageBackend::Ha { postgres_dsn, .. }
            | StorageBackend::Distributed { postgres_dsn, .. } => self
                .tenant_postgres(postgres_dsn)?
                .get_kv(&ctx, STATE_NAMESPACE, SURFACES_KEY),
        }
    }

    fn collect_ha_lake_holds(
        &self,
        org: &OrgId,
        now_ms: i64,
        lake_ids: &mut BTreeSet<String>,
    ) -> Result<(), CodedError> {
        let (StorageBackend::Ha { postgres_dsn, .. }
        | StorageBackend::Distributed { postgres_dsn, .. }) = &self.backend
        else {
            return Ok(());
        };
        let postgres = self.tenant_postgres(postgres_dsn)?;
        let active_holder = self
            .open_storage(org)
            .filter(|storage| storage.claim_store_writer().is_ok())
            .inspect(|storage| {
                let _ = storage.report_lake_holds(now_ms);
            })
            .map(|storage| storage.writer_holder().to_owned());
        collect_ha_lake_holds_from_ports(
            &postgres,
            &postgres,
            &state_layout::event_store_lease(org.as_str()),
            org,
            active_holder.as_deref(),
            now_ms,
            lake_ids,
        )
    }

    /// How many legal holds pin the organisation: those in its compliance ledger, plus lake holds
    /// from the local catalogue and any mirrored replica reports. On HA, refuses if an expired
    /// lease holder has not reported holds for its fence.
    async fn held(&self, org: &OrgId) -> Result<usize, CodedError> {
        let now_ms = self.directory.now().as_millisecond();
        let ledger = self
            .compliance_holds(org)
            .await?
            .into_iter()
            .filter(|hold| hold.lifecycle != grdr_comply::HoldLifecycle::Released)
            .filter(|hold| hold.organisation == org.as_str())
            .count();
        let mut lake_ids: BTreeSet<String> = match self.open_storage(org) {
            Some(storage) => storage.active_lake_hold_ids(now_ms)?.into_iter().collect(),
            None => match self.organisation_dir(org)? {
                Some(dir) => catalogue_active_hold_ids(
                    &dir.join(state_layout::LAKE_CATALOGUE_FILE),
                    org,
                    now_ms,
                )?
                .into_iter()
                .collect(),
                None => BTreeSet::new(),
            },
        };
        self.collect_ha_lake_holds(org, now_ms, &mut lake_ids)?;
        Ok(ledger.saturating_add(lake_ids.len()))
    }

    /// Stops serving the organisation on this replica and retires its store keys.
    async fn close(&self, org: &OrgId) {
        if let Some(routers) = self.tenant_routers.upgrade() {
            let evicted = routers.lock().await.remove(org);
            drop(evicted);
        }
        if let Some(storage) = self.open_storage(org) {
            storage.retire_key();
        }
        if let Some(active) = self.active_storages.upgrade()
            && let Ok(mut guard) = active.lock()
        {
            guard.remove(org);
        }
    }

    async fn evict_primary_cache(&self, org: &OrgId) {
        if org != &self.primary_org {
            return;
        }
        if let Some(inner) = self.inner.upgrade() {
            *inner.write().await = StoreData::default();
        }
        if let Some(tickets) = self.live_tickets.upgrade()
            && let Ok(mut guard) = tickets.lock()
        {
            guard.clear();
        }
        if let Some(map) = self.process_kv.as_ref().and_then(Weak::upgrade)
            && let Ok(mut guard) = map.lock()
        {
            guard.clear();
        }
    }

    /// Deletes the organisation's delivery credentials, stops serving it on this replica and
    /// destroys its key. Credentials go first: once the key and rows are gone nothing names them.
    async fn release(&self, org: &OrgId) -> Result<(), CodedError> {
        OutboxWorker::shred_organisation_workers(org).await?;
        self.close(org).await;
        if let Some(dir) = self.organisation_dir(org)?
            && dir.join(state_layout::LAKE_KEK_FILE).exists()
        {
            LocalLakeKek::open(&dir)?.destroy()?;
        }
        Ok(())
    }

    fn purge_data(&self, org: &OrgId) -> Result<(), CodedError> {
        surfaces_respond_store::purge_persisted_respond_for_org(&self.backend, org)?;
        let ctx = SingleCtx::new(org.clone());
        match &self.backend {
            StorageBackend::Memory => return Ok(()),
            StorageBackend::Disk(dir) => {
                let rel = dir.join(state_layout::RELATIONAL_FILE);
                if rel.is_file() {
                    SqliteRelationalStore::open(&rel)?.purge_organisation(&ctx)?;
                }
                FilesystemBlobStore::open(&dir.join(state_layout::BLOBS_DIR))?
                    .purge_organisation(org)?;
            }
            StorageBackend::Ha {
                postgres_dsn,
                object_store_dir,
                ..
            }
            | StorageBackend::Distributed {
                postgres_dsn,
                object_store_dir,
                ..
            } => {
                FilesystemBlobStore::open(object_store_dir)?.purge_organisation(org)?;
                let postgres = self.tenant_postgres(postgres_dsn)?;
                postgres.purge_organisation(&ctx)?;
                postgres.purge_lease(&state_layout::event_store_lease(org.as_str()))?;
            }
        }
        if let StorageBackend::Distributed { nats_url, .. } = &self.backend {
            let policy = self.backend.transport_policy()?;
            let cfg = grdr_bus_nats::NatsConfig::for_policy(
                nats_url,
                self.boot_ca_pem.as_deref(),
                self.boot_bus_credentials
                    .as_deref()
                    .map(|secret| secret.as_str()),
                policy,
            )?;
            grdr_bus_nats::NatsJetStreamBus::connect(cfg)?.purge_organisation(org)?;
        }
        self.purge_local(org)
    }

    /// Removes the organisation's local state on this replica and records that it did: an
    /// additional organisation's whole directory, whose absence is the record, or the initial
    /// organisation's files in the state directory, followed by its deleted marker.
    fn purge_local(&self, org: &OrgId) -> Result<(), CodedError> {
        let Some(dir) = self.organisation_dir(org)? else {
            return Ok(());
        };
        if matches!(&self.backend, StorageBackend::Disk(_)) {
            return purge_disk_local(&dir, org, &self.directory);
        }
        let Some(marker) = self.primary_deleted_marker(org) else {
            return match fs::remove_dir_all(&dir) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(removal_failed(&dir, &err)),
            };
        };
        purge_local_files(&dir, org)?;
        fs::write(&marker, org.as_str()).map_err(|err| removal_failed(&marker, &err))
    }

    /// Whether this replica still holds local state of the deleted organisation.
    fn holds_local_state(&self, org: &OrgId) -> Result<bool, CodedError> {
        if let StorageBackend::Disk(dir) = &self.backend {
            return disk_holds_local_state(dir, org, &self.primary_org, &self.directory);
        }
        if let Some(marker) = self.primary_deleted_marker(org) {
            return Ok(!marker.exists());
        }
        Ok(self.organisation_dir(org)?.is_some())
    }

    async fn shred_here(&self, org: &OrgId) -> Result<ShredOutcome, CodedError> {
        let served_elsewhere = {
            let maintenance = self.clone();
            let org = org.clone();
            tokio::task::spawn_blocking(move || maintenance.served_elsewhere(&org))
                .await
                .map_err(|err| join_error(&err))??
        };
        if served_elsewhere {
            return Ok(ShredOutcome::ServedElsewhere);
        }
        let holds = self.held(org).await?;
        if holds > 0 {
            return Err(held_error(holds));
        }
        self.release(org).await?;
        let maintenance = self.clone();
        let target = org.clone();
        tokio::task::spawn_blocking(move || maintenance.purge_data(&target))
            .await
            .map_err(|err| join_error(&err))??;
        self.evict_primary_cache(org).await;
        Ok(ShredOutcome::RowsDeleted)
    }

    /// Runs for an organisation already shredded, the initial one included. A replica that
    /// still holds its local state served it, so writes it admitted after the shred may have
    /// landed in the shared stores: it purges them again with its local state, which marks it
    /// done, so each replica does this once.
    async fn forget_here(&self, org: &OrgId) -> Result<(), CodedError> {
        self.close(org).await;
        OutboxWorker::evict_organisation_from_workers(org).await?;
        if !self.holds_local_state(org)? {
            return Ok(());
        }
        self.release(org).await?;
        let maintenance = self.clone();
        let target = org.clone();
        tokio::task::spawn_blocking(move || maintenance.purge_data(&target))
            .await
            .map_err(|err| join_error(&err))??;
        self.evict_primary_cache(org).await;
        Ok(())
    }
}

impl TenantPort for TenantMaintenance {
    fn hold_count<'a>(&'a self, org: &'a OrgId) -> PortFuture<'a, usize> {
        Box::pin(self.held(org))
    }

    fn shred<'a>(&'a self, org: &'a OrgId) -> PortFuture<'a, ShredOutcome> {
        Box::pin(self.shred_here(org))
    }

    fn forget<'a>(&'a self, org: &'a OrgId) -> PortFuture<'a, ()> {
        Box::pin(self.forget_here(org))
    }

    fn support_overview<'a>(
        &'a self,
        org: &'a OrgId,
    ) -> PortFuture<'a, grdr_model::OverviewResponse> {
        Box::pin(self.support_overview_for(org))
    }

    fn support_audit_snapshot<'a>(
        &'a self,
        org: &'a OrgId,
    ) -> PortFuture<'a, Vec<grdr_model::AuditEntry>> {
        Box::pin(self.support_audit_snapshot_for(org))
    }

    fn append_support_audit<'a>(
        &'a self,
        org: &'a OrgId,
        entry: grdr_model::AuditEntry,
    ) -> PortFuture<'a, ()> {
        Box::pin(self.append_support_audit_for(org, entry))
    }

    fn raise_break_glass_notice<'a>(
        &'a self,
        grant: &'a super::support_access::SupportGrantRecord,
        verb: &'a str,
    ) -> PortFuture<'a, ()> {
        Box::pin(self.raise_break_glass_notice_for(grant, verb))
    }

    fn withdraw_break_glass_notice<'a>(
        &'a self,
        grant: &'a super::support_access::SupportGrantRecord,
        verb: &'a str,
    ) -> PortFuture<'a, ()> {
        Box::pin(self.withdraw_break_glass_notice_for(grant, verb))
    }

    fn emit_support_live(&self, org: &OrgId, scope: &'static str, topic: &str, summary: String) {
        self.emit_support_live_for(org, scope, topic, summary);
    }

    fn prune_support_audit<'a>(
        &'a self,
        cutoff: jiff::Timestamp,
        orgs: &'a [OrgId],
    ) -> PortFuture<'a, ()> {
        Box::pin(self.prune_support_audits_for(cutoff, orgs))
    }
}
