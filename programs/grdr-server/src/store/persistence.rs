// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;
use std::sync::Arc;

use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_blob::FilesystemBlobStore;
use grdr_lake::{LakeStore, LocalLakeKek};
use grdr_model::error::{CODE_STORE_CORRUPT, CODE_STORE_IO};
use grdr_model::{AuditEntry, CodedError, Device, Finding, PolicyPack, summarize_sessions};
use grdr_ports::{
    ErasureReceipt, EventsPort, FencingToken, JobPort, LakeManifest, OrgId, SingleCtx, TenantCtx,
    TenantUserRecord,
};
#[cfg(test)]
use grdr_ports::{LakeCompactionResult, LakeFlushResult, LakeQueryIr, LakeQueryResult};
use grdr_rel_postgres::PostgresRelationalStore;
use grdr_server_config::dir_lock::DirLock;

use super::StoreData;
use super::adapters::{ServerBus, ServerRelational};
use super::device_audit::AUDIT_KEY;
use super::users::DirectoryUserRecord;

#[path = "lake_ops.rs"]
pub(in crate::store) mod lake_ops;
#[path = "persistence_lease.rs"]
mod lease;
#[path = "persistence_open.rs"]
mod open;

pub(crate) use lease::{CODE_STORE_WRITER_STANDBY, LeaseConfig, LeaseStart};
use lease::{LeaseScope, WriterLease};

pub(super) const KV_NAMESPACE_STATE: &str = "server_state";
pub(super) const KV_KEY_RECEIPTS: &str = "receipts";
const EVENTS_STREAM: &str = "events";
const STORE_CONSUMER_GROUP: &str = "store";

pub(crate) struct EmbeddedStorage {
    pub(super) org_ctx: SingleCtx,
    pub(super) relational: Arc<ServerRelational>,
    bus: Arc<ServerBus>,
    events_stream: String,
    jobs: Arc<dyn JobPort + Send + Sync>,
    lake: Arc<LakeStore<FilesystemBlobStore>>,
    lease: Arc<WriterLease>,
    /// Keeps a second process off the same data or state directory.
    _dir_lock: Arc<DirLock>,
}

/// The adapters one profile runs the store on.
struct StoreAdapters {
    relational: ServerRelational,
    bus: ServerBus,
    jobs: Arc<dyn JobPort + Send + Sync>,
}

/// Frees the event-store lease when dropped.
pub(crate) struct StoreWriterRelease(super::AppState);

impl super::AppState {
    /// Frees the event-store lease as the server stops; its successor then writes at once.
    pub(crate) fn release_store_writer(&self) {
        if let Some(storage) = &self.storage {
            storage.release_store_writer();
        }
    }

    /// Frees the event-store lease however the server returns from here, refused or stopped,
    /// so the next process writes at once instead of waiting for the lease to lapse.
    pub(crate) fn release_store_writer_on_return(&self) -> StoreWriterRelease {
        StoreWriterRelease(self.clone())
    }
}

impl Drop for StoreWriterRelease {
    fn drop(&mut self) {
        self.0.release_store_writer();
    }
}

impl Drop for EmbeddedStorage {
    fn drop(&mut self) {
        self.lease.release();
    }
}

impl EmbeddedStorage {
    pub(crate) fn dir_lock(&self) -> Arc<DirLock> {
        Arc::clone(&self._dir_lock)
    }

    pub(crate) fn postgres(&self) -> Option<&std::sync::Arc<PostgresRelationalStore>> {
        match self.relational.as_ref() {
            ServerRelational::Postgres(store) => Some(store),
            ServerRelational::Sqlite(_) => None,
        }
    }

    /// Drops the organisation's lake key from memory and its lease; lake reads and writes fail
    /// from then on.
    pub(crate) fn retire_key(&self) {
        self.lake.retire_key();
    }

    pub(crate) fn token_use_repo(&self) -> Arc<dyn grdr_ports::TokenUseRepo + Send + Sync> {
        match &*self.relational {
            ServerRelational::Sqlite(store) => {
                Arc::clone(store) as Arc<dyn grdr_ports::TokenUseRepo + Send + Sync>
            }
            ServerRelational::Postgres(store) => {
                Arc::clone(store) as Arc<dyn grdr_ports::TokenUseRepo + Send + Sync>
            }
        }
    }

    pub(crate) fn jobs_port(&self) -> Arc<dyn JobPort + Send + Sync> {
        Arc::clone(&self.jobs)
    }

    fn open_with_adapters(
        dir_lock: Arc<DirLock>,
        state_dir: &Path,
        blobs_dir: &Path,
        adapters: StoreAdapters,
        lease: LeaseConfig,
        org: &OrgId,
    ) -> Result<Self, CodedError> {
        let StoreAdapters {
            relational,
            bus,
            jobs,
        } = adapters;
        let org_ctx = SingleCtx::new(org.clone());
        let events_stream = match &bus {
            ServerBus::Nats(_) => format!("{EVENTS_STREAM}-{}", org.as_str()),
            ServerBus::Log(_) => EVENTS_STREAM.into(),
        };
        let relational = Arc::new(relational);
        let lake_blobs = FilesystemBlobStore::open(blobs_dir)?;
        let lake = Arc::new(LakeStore::open_with_local_key(
            &state_dir.join(grdr_server_config::state_layout::LAKE_CATALOGUE_FILE),
            lake_blobs,
            &LocalLakeKek::open(state_dir)?,
        )?);

        let bus = Arc::new(bus);
        let report_relational = Arc::clone(&relational);
        let report_lake = Arc::clone(&lake);
        let report_ctx = org_ctx.clone();
        let scope = LeaseScope {
            name: grdr_server_config::state_layout::event_store_lease(org.as_str()),
            stream: events_stream.clone(),
            on_acquired: Some(Arc::new(move |holder, fence| {
                if let Err(err) = lake_ops::mirror_lake_holds_snapshot(
                    &report_relational,
                    &report_lake,
                    &report_ctx,
                    holder,
                    fence,
                    jiff::Timestamp::now().as_millisecond(),
                ) {
                    tracing::warn!(
                        organisation = %report_ctx.organisation_id(),
                        holder = %holder,
                        code = %err.code,
                        "Lake holds were not mirrored after lease acquisition"
                    );
                }
            })),
        };
        let lease = WriterLease::start(jobs.clone(), bus.clone(), lease, scope)?;
        Ok(Self {
            org_ctx,
            relational,
            bus,
            events_stream,
            jobs,
            lake,
            lease,
            _dir_lock: dir_lock,
        })
    }

    /// The fence to write with, or `GRDR-STORE-0005` while this process stands by.
    pub(crate) fn claim_store_writer(&self) -> Result<FencingToken, CodedError> {
        let state = self.lease.lock()?;
        WriterLease::fence(&state)
    }

    /// Frees the event-store lease when the server stops, so its successor writes at once.
    pub(crate) fn release_store_writer(&self) {
        if self.claim_store_writer().is_ok() {
            let _ = self.report_lake_holds(jiff::Timestamp::now().as_millisecond());
        }
        self.lease.release();
    }

    /// Keeps the writer state but with a fence the lake has already passed, and frees the
    /// real lease so a reopened store can take it.
    #[cfg(test)]
    pub(in crate::store) fn force_stale_bus_fence_for_test(&self) {
        self.lease.release();
        self.lease.set_for_test(lease::StoreWriter::Holding {
            fence: FencingToken::new(0),
            valid_until: std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(3_600))
                .unwrap_or_else(std::time::Instant::now),
        });
    }

    /// Makes this process a standby that another replica's writer lease keeps from writing.
    #[cfg(test)]
    pub(crate) fn force_standby_for_test(&self) {
        self.lease.release();
        self.lease.set_for_test(lease::StoreWriter::Standby);
    }

    pub(crate) fn kv_get(&self, namespace: &str, key: &str) -> Result<Option<String>, CodedError> {
        let ctx = TenantCtx::Single(self.org_ctx.clone());
        self.relational.get_kv(&ctx, namespace, key)
    }

    pub(crate) fn kv_put_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        value: &str,
    ) -> Result<bool, CodedError> {
        self.claim_store_writer()?;
        self.relational
            .put_kv_if_unchanged(&self.org_ctx, namespace, key, expected, value)
    }

    /// Adds a record under a key nobody has used, on any replica. An insert that only succeeds
    /// while the key is absent cannot overwrite or reorder anything another writer did, so it
    /// needs no writer fence: a standby records what it serves (design/23 section 13).
    pub(crate) fn kv_insert(
        &self,
        namespace: &str,
        key: &str,
        value: &str,
    ) -> Result<bool, CodedError> {
        self.relational
            .put_kv_if_unchanged(&self.org_ctx, namespace, key, None, value)
    }

    pub(crate) fn kv_delete(&self, namespace: &str, key: &str) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        self.relational.delete_kv(&self.org_ctx, namespace, key)
    }

    pub(crate) fn kv_list(&self, namespace: &str) -> Result<Vec<(String, String)>, CodedError> {
        let ctx = TenantCtx::Single(self.org_ctx.clone());
        self.relational.list_kv(&ctx, namespace)
    }

    pub(crate) fn jobs(&self) -> &(dyn JobPort + Send + Sync) {
        self.jobs.as_ref()
    }

    pub(crate) fn schema_version(&self) -> Result<u32, CodedError> {
        let status = self.relational.schema_status()?;
        status.ensure_ready()?;
        Ok(status.database_version)
    }

    pub(crate) fn check_schema_health(&self) -> Result<u32, CodedError> {
        match self.relational.as_ref() {
            ServerRelational::Postgres(store) => store.check_runtime_schema_health(),
            ServerRelational::Sqlite(store) => {
                let status = store.schema_status()?;
                status.ensure_ready()?;
                Ok(status.database_version)
            }
        }
    }

    pub(super) fn load_auxiliary_state(&self) -> Result<StoreData, CodedError> {
        let read_ctx = TenantCtx::Single(self.org_ctx.clone());

        let mut data = StoreData {
            devices: self.relational.list_devices(&read_ctx)?,
            findings: self.relational.list_findings(&read_ctx)?,
            user_directory: self
                .relational
                .list_users(&read_ctx)?
                .into_iter()
                .map(|u| DirectoryUserRecord {
                    id: u.id,
                    display_name: u.display_name,
                    email: u.email,
                    department: u.department,
                    idp_source: u.idp_source,
                    pseudonym_id: u.pseudonym_id,
                })
                .collect(),
            ..StoreData::default()
        };

        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "privacy")? {
            data.privacy = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "otlp_config")? {
            data.otlp_config = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "kill_switch")? {
            data.kill_switch = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "integrations")? {
            data.integrations = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "browser_policies")? {
            data.browser_policies = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "approvals")? {
            data.approvals = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "grants")? {
            data.grants = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "device_owners")? {
            data.device_owners = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, AUDIT_KEY)? {
            data.audit = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "attempts")? {
            data.attempts = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "surfaces")? {
            data.surfaces = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "detections")? {
            data.detections = v;
        }
        Ok(data)
    }

    pub(crate) fn persist_store_data(&self, data: &StoreData) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        for pack in data.packs.iter().filter(|pack| pack.signature.is_some()) {
            self.relational.upsert_pack(&self.org_ctx, pack)?;
        }
        for dev in &data.devices {
            self.relational.upsert_device(&self.org_ctx, dev)?;
        }
        for finding in &data.findings {
            self.relational.upsert_finding(&self.org_ctx, finding)?;
        }
        for user in &data.user_directory {
            self.relational.upsert_user(
                &self.org_ctx,
                &TenantUserRecord {
                    id: user.id.clone(),
                    display_name: user.display_name.clone(),
                    email: user.email.clone(),
                    department: user.department.clone(),
                    idp_source: user.idp_source.clone(),
                    pseudonym_id: user.pseudonym_id.clone(),
                },
            )?;
        }
        for summary in summarize_sessions(&data.attempts, &data.receipts) {
            self.relational
                .upsert_session_summary(&self.org_ctx, &summary)?;
        }

        put_kv_json(&self.relational, &self.org_ctx, "privacy", &data.privacy)?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "otlp_config",
            &data.otlp_config,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "kill_switch",
            &data.kill_switch,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "integrations",
            &data.integrations,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "browser_policies",
            &data.browser_policies,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "approvals",
            &data.approvals,
        )?;
        put_kv_json(&self.relational, &self.org_ctx, "grants", &data.grants)?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "device_owners",
            &data.device_owners,
        )?;
        if !data.audit.is_empty() {
            self.merge_audit(&data.audit)?;
        }
        put_kv_json(&self.relational, &self.org_ctx, "attempts", &data.attempts)?;
        let receipts: Vec<_> = data
            .receipts
            .iter()
            .filter(|r| r.signature.is_some())
            .collect();
        put_kv_json(&self.relational, &self.org_ctx, KV_KEY_RECEIPTS, &receipts)?;
        put_kv_json(&self.relational, &self.org_ctx, "surfaces", &data.surfaces)?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "detections",
            &data.detections,
        )?;
        Ok(())
    }

    pub(crate) fn inventory_device(&self, id: &str) -> Result<Option<Device>, CodedError> {
        self.relational
            .get_device(&TenantCtx::Single(self.org_ctx.clone()), id)
    }

    pub(super) fn persist_inventory_device(&self, device: &Device) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        self.relational.upsert_device(&self.org_ctx, device)
    }

    pub(crate) fn delete_inventory_device(&self, id: &str) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        self.relational.delete_device(&self.org_ctx, id)
    }

    pub(crate) fn delete_finding(&self, id: &str) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        self.relational.delete_finding(&self.org_ctx, id)
    }

    pub(crate) fn delete_session_summary(&self, id: &str) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        self.relational.delete_session_summary(&self.org_ctx, id)
    }

    #[cfg(test)]
    pub(crate) fn flush_lake(&self, now_ms: i64) -> Result<LakeFlushResult, CodedError> {
        let fence = self.claim_store_writer()?;
        self.lake.flush(&self.org_ctx, fence, now_ms, now_ms)
    }

    #[cfg(test)]
    pub(crate) fn compact_lake(&self, now_ms: i64) -> Result<LakeCompactionResult, CodedError> {
        let fence = self.claim_store_writer()?;
        self.lake.compact_and_retain(&self.org_ctx, fence, now_ms)
    }

    #[cfg(test)]
    pub(crate) fn query_lake(&self, query: &LakeQueryIr) -> Result<LakeQueryResult, CodedError> {
        let read_ctx = TenantCtx::Single(self.org_ctx.clone());
        self.lake.execute_query_ir(&read_ctx, query)
    }

    pub(crate) fn erase_lake_session(
        &self,
        root_session_id: &str,
        reason: &str,
        now_ms: i64,
    ) -> Result<ErasureReceipt, CodedError> {
        self.claim_store_writer()?;
        self.lake
            .erase_session(&self.org_ctx, root_session_id, reason, now_ms)
    }

    pub(crate) fn lake_manifest(&self) -> Result<Option<LakeManifest>, CodedError> {
        let read_ctx = TenantCtx::Single(self.org_ctx.clone());
        self.lake.manifest(&read_ctx)
    }

    pub(crate) fn persist_policy_audit(
        &self,
        packs: &[PolicyPack],
        removed_pack_ids: &[&str],
        audit: &[AuditEntry],
        finding: Option<&Finding>,
    ) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        let signed_packs: Vec<PolicyPack> = packs
            .iter()
            .filter(|pack| pack.signature.is_some())
            .cloned()
            .collect();
        let audit_json = serde_json::to_string(audit).map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "The server could not serialize the policy audit history.",
                "Retry the policy change.",
            )
        })?;
        self.relational.write_policy_audit(
            &self.org_ctx,
            &signed_packs,
            removed_pack_ids,
            (KV_NAMESPACE_STATE, AUDIT_KEY),
            &audit_json,
            finding,
        )
    }
}

fn load_kv_json<T: DeserializeOwned>(
    store: &ServerRelational,
    ctx: &TenantCtx,
    key: &str,
) -> Result<Option<T>, CodedError> {
    let Some(raw) = store.get_kv(ctx, KV_NAMESPACE_STATE, key)? else {
        return Ok(None);
    };
    let parsed = serde_json::from_str(&raw).map_err(|e| {
        CodedError::new(
            CODE_STORE_CORRUPT,
            format!("Corrupt relational KV payload for `{key}`: {e}"),
            "Inspect relational database state.",
        )
    })?;
    Ok(Some(parsed))
}

fn put_kv_json<T: Serialize>(
    store: &ServerRelational,
    ctx: &SingleCtx,
    key: &str,
    value: &T,
) -> Result<(), CodedError> {
    let json = serde_json::to_string(value).map_err(|e| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Failed encoding relational KV payload for `{key}`: {e}"),
            "Check server state serialization.",
        )
    })?;
    store.put_kv(ctx, KV_NAMESPACE_STATE, key, &json)
}
