// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::{Path, PathBuf};
use std::sync::Arc;

use grdr_crypto::AeadKey;
use grdr_lake::LakeStore;
use grdr_model::CodedError;
use grdr_ports::{
    ErasureReceipt, EventsPort, FencingToken, JobPort, LakeManifest, LegalHold, LegalHoldRequest,
    OrgId, SingleCtx, TenantCtx,
};
#[cfg(test)]
use grdr_ports::{LakeCompactionResult, LakeFlushResult, LakeQueryIr, LakeQueryResult};
use grdr_rel_postgres::PostgresRelationalStore;
use grdr_server_config::dir_lock::DirLock;
use grdr_server_config::state_layout::EMBEDDED_ORG_ID;

use super::adapters::{ServerBus, ServerOperatorKv, ServerRelational};
use super::lake_blobs::LakeBlobs;

#[path = "persistence_keys.rs"]
mod keys;
#[path = "lake_ops.rs"]
mod lake_ops;
#[path = "persistence_lease.rs"]
mod lease;
#[path = "persistence_open.rs"]
mod open;
#[path = "persistence_snapshot.rs"]
mod snapshot;
#[path = "persistence_tuning.rs"]
mod tuning;

pub(in crate::store) use keys::{SnapshotKey, SnapshotOpenError};
use lease::WriterLease;
pub(crate) use lease::{CODE_STORE_WRITER_STANDBY, LeaseConfig};
pub(crate) use open::{ephemeral_signing_key, open_signing_key_and_storage};
pub(in crate::store) use snapshot::signed_packs_by_org;

pub(super) const KV_NAMESPACE_STATE: &str = "server_state";
pub(super) const KV_KEY_RECEIPTS: &str = "receipts";
pub(super) const KV_KEY_RULE_AUTHORS: &str = "rule_authors";
pub(super) const KV_KEY_PACKS_BY_ORG: &str = "packs_by_org";
pub(super) const KV_KEY_RULE_HITS: &str = "rule_hits_by_org";
/// What the store dropped to stay bounded, so Activity Coverage survives a restart.
pub(super) const KV_KEY_RETAINED: &str = "retained_horizon";
/// The domain the lake's data keys derive from the lake KEK under.
const LAKE_KEK_DOMAIN: &str = "lake.kek.v1";
const EVENTS_STREAM: &str = "events";
const STORE_CONSUMER_GROUP: &str = "store";

pub(crate) struct EmbeddedStorage {
    pub(super) org_ctx: SingleCtx,
    pub(super) relational: ServerRelational,
    operator_kv: ServerOperatorKv,
    bus: Arc<ServerBus>,
    jobs: Arc<dyn JobPort + Send + Sync>,
    lake: LakeStore<LakeBlobs>,
    blobs_dir: Option<PathBuf>,
    lease: Arc<WriterLease>,
    /// Keeps a second process off the same data or state directory.
    _dir_lock: DirLock,
}

/// The adapters one profile runs the store on.
struct StoreAdapters {
    relational: ServerRelational,
    operator_kv: ServerOperatorKv,
    bus: ServerBus,
    jobs: Arc<dyn JobPort + Send + Sync>,
}

/// Frees the event-store lease when dropped.
pub(crate) struct StoreWriterRelease(super::AppState);

impl super::AppState {
    /// Whether this replica holds the event-store writer lease (or has no shared store).
    pub(crate) fn holds_store_writer(&self) -> bool {
        self.storage
            .as_ref()
            .is_none_or(|storage| storage.claim_store_writer().is_ok())
    }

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
    pub(crate) fn postgres(&self) -> Option<&std::sync::Arc<PostgresRelationalStore>> {
        match &self.relational {
            ServerRelational::Postgres(store) => Some(store),
            ServerRelational::Sqlite(_) => None,
        }
    }

    pub(crate) fn token_use_repo(&self) -> Arc<dyn grdr_ports::TokenUseRepo + Send + Sync> {
        match &self.relational {
            ServerRelational::Sqlite(store) => {
                Arc::clone(store) as Arc<dyn grdr_ports::TokenUseRepo + Send + Sync>
            }
            ServerRelational::Postgres(store) => {
                Arc::clone(store) as Arc<dyn grdr_ports::TokenUseRepo + Send + Sync>
            }
        }
    }

    /// The local folder event lake blobs live in, or `None` when backed by an S3 bucket.
    pub(crate) fn blobs_dir(&self) -> Option<&Path> {
        self.blobs_dir.as_deref()
    }

    pub(crate) fn jobs_port(&self) -> Arc<dyn JobPort + Send + Sync> {
        Arc::clone(&self.jobs)
    }

    fn open_with_adapters(
        dir_lock: DirLock,
        state_dir: &Path,
        lake_blobs: LakeBlobs,
        adapters: StoreAdapters,
        lease: LeaseConfig,
        lake_kek: AeadKey,
    ) -> Result<Self, CodedError> {
        let StoreAdapters {
            relational,
            operator_kv,
            bus,
            jobs,
        } = adapters;
        let org = OrgId::new(EMBEDDED_ORG_ID)?;
        let org_ctx = SingleCtx::new(org);

        let blobs_dir = lake_blobs.root_dir().map(Path::to_path_buf);
        let lake = LakeStore::open(
            &state_dir.join(grdr_server_config::state_layout::LAKE_CATALOGUE_FILE),
            lake_blobs,
            lake_kek,
        )?;

        let bus = Arc::new(bus);
        let lease = WriterLease::start(jobs.clone(), bus.clone(), lease)?;
        Ok(Self {
            org_ctx,
            relational,
            operator_kv,
            bus,
            jobs,
            lake,
            blobs_dir,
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

    pub(super) fn embedded_org_id(&self) -> &OrgId {
        self.org_ctx.organisation_id()
    }

    pub(crate) fn kv_get(&self, namespace: &str, key: &str) -> Result<Option<String>, CodedError> {
        self.kv_get_for_org(self.org_ctx.organisation_id(), namespace, key)
    }

    pub(crate) fn kv_get_for_org(
        &self,
        org_id: &OrgId,
        namespace: &str,
        key: &str,
    ) -> Result<Option<String>, CodedError> {
        let ctx = TenantCtx::Single(SingleCtx::new(org_id.clone()));
        self.relational.get_kv(&ctx, namespace, key)
    }

    pub(crate) fn kv_put_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        value: &str,
    ) -> Result<bool, CodedError> {
        self.kv_put_if_unchanged_for_org(
            self.org_ctx.organisation_id(),
            namespace,
            key,
            expected,
            value,
        )
    }

    pub(crate) fn kv_put_if_unchanged_for_org(
        &self,
        org_id: &OrgId,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        value: &str,
    ) -> Result<bool, CodedError> {
        self.claim_store_writer()?;
        let ctx = SingleCtx::new(org_id.clone());
        self.relational
            .put_kv_if_unchanged(&ctx, namespace, key, expected, value)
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
        self.kv_insert_for_org(self.org_ctx.organisation_id(), namespace, key, value)
    }

    pub(crate) fn kv_insert_for_org(
        &self,
        org_id: &OrgId,
        namespace: &str,
        key: &str,
        value: &str,
    ) -> Result<bool, CodedError> {
        let ctx = SingleCtx::new(org_id.clone());
        self.relational
            .put_kv_if_unchanged(&ctx, namespace, key, None, value)
    }

    pub(crate) fn kv_delete(&self, namespace: &str, key: &str) -> Result<(), CodedError> {
        self.kv_delete_for_org(self.org_ctx.organisation_id(), namespace, key)
    }

    pub(crate) fn kv_delete_for_org(
        &self,
        org_id: &OrgId,
        namespace: &str,
        key: &str,
    ) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        let ctx = SingleCtx::new(org_id.clone());
        self.relational.delete_kv(&ctx, namespace, key)
    }

    pub(crate) fn kv_list(&self, namespace: &str) -> Result<Vec<(String, String)>, CodedError> {
        self.kv_list_for_org(self.org_ctx.organisation_id(), namespace)
    }

    pub(crate) fn kv_list_for_org(
        &self,
        org_id: &OrgId,
        namespace: &str,
    ) -> Result<Vec<(String, String)>, CodedError> {
        let ctx = TenantCtx::Single(SingleCtx::new(org_id.clone()));
        self.relational.list_kv(&ctx, namespace)
    }

    pub(crate) fn operator_kv_get(
        &self,
        namespace: &str,
        key: &str,
    ) -> Result<Option<String>, CodedError> {
        self.operator_kv.get(namespace, key)
    }

    pub(crate) fn operator_kv_put_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        value: &str,
    ) -> Result<bool, CodedError> {
        self.claim_store_writer()?;
        self.operator_kv
            .put_if_unchanged(namespace, key, expected, value)
    }

    pub(crate) fn operator_kv_delete(&self, namespace: &str, key: &str) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        self.operator_kv.delete(namespace, key)
    }

    pub(crate) fn operator_kv_delete_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: &str,
    ) -> Result<bool, CodedError> {
        self.claim_store_writer()?;
        self.operator_kv
            .delete_if_unchanged(namespace, key, expected)
    }

    pub(crate) fn operator_kv_list(
        &self,
        namespace: &str,
    ) -> Result<Vec<(String, String)>, CodedError> {
        self.operator_kv.list(namespace)
    }

    pub(crate) fn trusted_clock_ms(&self) -> Result<Option<i64>, CodedError> {
        self.relational.trusted_clock_ms()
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
        match &self.relational {
            ServerRelational::Postgres(store) => {
                let version = store.check_runtime_schema_health()?;
                self.operator_kv.check_role()?;
                Ok(version)
            }
            ServerRelational::Sqlite(store) => {
                let status = store.schema_status()?;
                status.ensure_ready()?;
                Ok(status.database_version)
            }
        }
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

    // Embedded lake writes, compaction, and erasure share self.org_ctx until #260
    // migrates them to per-org TenantCtx; namespace hold_id by org_id so holds
    // protect lake segments without colliding across organisations.
    pub(crate) fn place_lake_hold(
        &self,
        org_id: &OrgId,
        hold: &LegalHoldRequest,
    ) -> Result<LegalHold, CodedError> {
        self.claim_store_writer()?;
        let mut scoped = hold.clone();
        scoped.hold_id = scoped_lake_hold_id(org_id, &hold.hold_id);
        let mut record = self.lake.place_hold(&self.org_ctx, &scoped)?;
        record.organisation_id = org_id.clone();
        record.hold_id = hold.hold_id.clone();
        Ok(record)
    }

    pub(crate) fn release_lake_hold(
        &self,
        org_id: &OrgId,
        hold_id: &str,
        now_ms: i64,
    ) -> Result<LegalHold, CodedError> {
        self.claim_store_writer()?;
        let scoped_id = scoped_lake_hold_id(org_id, hold_id);
        let mut record = self.lake.release_hold(&self.org_ctx, &scoped_id, now_ms)?;
        record.organisation_id = org_id.clone();
        record.hold_id = hold_id.to_owned();
        Ok(record)
    }

    pub(crate) fn lake_manifest(&self) -> Result<Option<LakeManifest>, CodedError> {
        let read_ctx = TenantCtx::Single(self.org_ctx.clone());
        self.lake.manifest(&read_ctx)
    }
}

fn scoped_lake_hold_id(org_id: &OrgId, hold_id: &str) -> String {
    format!("{}:{}:{hold_id}", org_id.as_str().len(), org_id.as_str())
}
