// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

pub(crate) mod access_audit;
mod adapters;
mod browser;
#[cfg(any(test, feature = "demo-seed"))]
pub(crate) mod browser_demo;
mod connect;
#[cfg(any(test, feature = "demo-seed"))]
pub(crate) mod connect_demo;
mod connect_mdm;
mod connector_ingest;
mod decision_state;
mod deployment_credentials;
pub(crate) mod detection_packs;
mod device_audit;
pub(crate) mod device_credentials;
mod device_inventory;
#[cfg(test)]
mod ingest_hardening_tests;
mod init;
mod integrity;
#[cfg(test)]
mod integrity_tests;
pub(crate) mod kv;
pub(crate) mod operations;
mod operator_ceiling;
mod operator_deployments;
mod operator_realm;
pub(crate) mod operator_state;
pub(crate) mod organisation;
pub(crate) mod organisation_copy;
mod organisation_delete;
#[cfg(test)]
pub(crate) mod organisation_delete_tests;
#[cfg(test)]
mod organisation_fence_tests;
#[cfg(test)]
mod organisation_ha_pg_tests;
#[cfg(test)]
mod organisation_isolation_tests;
mod organisation_lifecycle;
mod organisation_operator_kv;
pub(crate) mod organisation_purge;
#[cfg(test)]
pub(crate) mod organisation_tests;
mod overview;
mod persistence;
mod policy_audit;
pub(crate) mod policy_ops;
pub mod profile;
mod query_ir;
mod receipt_audit;
mod receipt_dedup;
mod response_ops;
mod session_evidence;
mod session_ops;
mod state_types;
pub(crate) mod support_access;
pub(crate) mod support_access_audit;
pub(crate) mod support_access_notice;
pub(crate) mod support_access_ops;
pub(crate) mod support_access_owner;
pub(crate) mod support_access_reads;
pub(crate) mod support_access_store;
pub(crate) mod support_policy;
mod surfaces_comply;
mod surfaces_comply_helpers;
mod surfaces_comply_seed;
mod surfaces_exports;
mod surfaces_holds;
mod surfaces_operator;
mod surfaces_operator_helpers;
mod surfaces_operator_ops;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond_cacao;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond_hunts;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond_ops;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond_playbooks;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond_soar_sup;
mod surfaces_respond_store;
#[cfg(test)]
mod surfaces_respond_tests;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond_triage;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond_webauthn;
mod surfaces_review;
mod surfaces_types;
mod surfaces_why;
pub(crate) mod tls_pins;
#[cfg(test)]
mod transport_parity_tests;
pub(crate) mod users;
mod write_revision;

pub(crate) use init::OpenOrganisationArgs;
pub(crate) use operator_state::OperatorPlaneState;
#[cfg(test)]
pub(crate) use persistence::LeaseConfig;
pub(crate) use persistence::{CODE_STORE_WRITER_STANDBY, EmbeddedStorage, LeaseStart};
pub(crate) use surfaces_operator::OperatorView;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use tokio::sync::{RwLock, broadcast};
use uuid::Uuid;

use grdr_crypto::{AeadKey, SigningKeypair};
use grdr_model::error::CODE_STORE_IO;
use grdr_model::{CodedError, LiveEvent, Verdict};
use grdr_ports::{ErasureReceipt, OrgId};
#[cfg(test)]
use grdr_ports::{LakeCompactionResult, LakeFlushResult, LakeQueryIr, LakeQueryResult};
use grdr_proto::common::CollectionKind;

use crate::aip::revision::RevisionTable;
use crate::chat::ChatCallbacks;
use crate::feed::EventFeed;
use crate::fleet_reply::FleetReplySigner;
use crate::vpa::VpaHooks;
pub(crate) use operator_realm::{CODE_OPERATOR_AUDIT_TAMPERED, OperatorAuditRecord};
use organisation::{Organisation, OrganisationDirectory};
pub use profile::{BackendTrust, StorageBackend, validate_backend_endpoints};
#[cfg(test)]
pub use profile::{
    BlobAdapterKind, BusAdapterKind, CODE_STORE_PROFILE_MISMATCH, LakeAdapterKind,
    ProfileAdapterSet, RelationalAdapterKind, validate_profile_adapters,
};
pub use state_types::DeviceOwner;
pub(crate) use state_types::LiveStreamTicket;
pub use state_types::StoreData;
pub(crate) use surfaces_exports::{OutboxMode, outbox};

pub(crate) const MAX_RETAINED_EVENTS: usize = 500;

#[derive(Clone)]
pub(crate) struct TenantLiveEvent {
    pub tenant: String,
    pub scope: &'static str,
    pub event: LiveEvent,
}

/// What a freshly opened store starts with. `Demo` exists only in development builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedMode {
    Empty,
    #[cfg(any(test, feature = "demo-seed"))]
    Demo,
}

#[derive(Clone)]
pub struct AppState {
    pub(crate) organisation: Arc<Organisation>,
    pub(crate) organisation_directory: Arc<OrganisationDirectory>,
    pub(crate) operator_plane: Arc<OperatorPlaneState>,
    pub(crate) operator_kv: kv::DurableKv,
    pub(crate) operator_realm: Arc<operator_realm::OperatorRealmStore>,
    pub inner: Arc<RwLock<StoreData>>,
    pub live_tx: broadcast::Sender<TenantLiveEvent>,
    pub(crate) storage: Option<Arc<EmbeddedStorage>>,
    pub(crate) active_storages: Arc<Mutex<BTreeMap<OrgId, std::sync::Weak<EmbeddedStorage>>>>,
    pub(crate) tenant_routers: Arc<tokio::sync::Mutex<BTreeMap<OrgId, axum::Router>>>,
    pub(crate) schema_health: Arc<RwLock<Result<u32, CodedError>>>,
    pub backend: StorageBackend,
    pub(crate) ephemeral_outbox: bool,
    pub(crate) outbox_key_file: Option<PathBuf>,
    pub(crate) boot_ca_pem: Option<String>,
    pub(crate) boot_bus_credentials: Option<Arc<zeroize::Zeroizing<String>>>,
    pub(crate) boot_object_store_endpoint: Option<String>,
    pub signing_key: SigningKeypair,
    pub(crate) fleet_replies: Arc<FleetReplySigner>,
    pub page_key: AeadKey,
    pub revisions: Arc<RevisionTable>,
    pub(crate) live_tickets: Arc<Mutex<BTreeMap<String, LiveStreamTicket>>>,
    pub(crate) feed: Arc<EventFeed>,
    pub(crate) vpa: Arc<VpaHooks>,
    pub(crate) chat: Arc<ChatCallbacks>,
    pub limits: Arc<grdr_schema::limits::LimitsConfig>,
    pub kv: kv::DurableKv,
    /// Serialises every change to the policy packs and the GitOps binding across the console and
    /// operator planes, so a rollout and a new lock can never interleave.
    pub(crate) policy_gate: Arc<tokio::sync::Mutex<()>>,
    /// Serialises support access request quota checks and reservations inside one process.
    pub(crate) support_request_gate: Arc<tokio::sync::Mutex<()>>,
    /// Serialises pending support audit flushes inside one process.
    pub(crate) support_flush_gate: Arc<tokio::sync::Mutex<()>>,
    pub(crate) tls_rotation: Arc<crate::tls_rotation::TlsRotation>,
    /// Makes store snapshots fail, to test what callers do when the store refuses a write.
    #[cfg(test)]
    pub(crate) fail_persist: Arc<std::sync::atomic::AtomicBool>,
    /// Makes organisation support audit appends fail, to test narrowing resilience and rollbacks.
    #[cfg(test)]
    pub(crate) fail_support_audit: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) operation_waits: Arc<operations::WaitSlots>,
    pub(crate) write_gate: Arc<write_revision::WriteGate>,
}

impl AppState {
    pub(crate) fn org_id(&self) -> &OrgId {
        &self.organisation.id
    }

    pub(crate) fn register_active_storage(&self, org: &OrgId, storage: &Arc<EmbeddedStorage>) {
        if let Ok(mut guard) = self.active_storages.lock() {
            guard.insert(org.clone(), Arc::downgrade(storage));
        }
    }

    pub(crate) fn retire_active_storage(&self, org: &OrgId) {
        let storage = self
            .active_storages
            .lock()
            .ok()
            .and_then(|mut guard| guard.remove(org))
            .and_then(|weak| weak.upgrade());
        if let Some(storage) = storage {
            storage.retire_key();
        }
    }

    pub(crate) fn issue_live_ticket(
        &self,
        ctx: crate::auth::AuthContext,
    ) -> Result<String, CodedError> {
        let now = Timestamp::now();
        let expires_at = Timestamp::from_second(now.as_second().saturating_add(30)).unwrap_or(now);
        let nonce =
            crate::auth::random_csprng_hex("grdr.live.ticket.v1", ctx.principal_id.as_bytes())
                .ok_or_else(|| {
                    CodedError::new(
                        CODE_STORE_IO,
                        "OS CSPRNG entropy failure generating live stream ticket.",
                        "Check system entropy source and retry.",
                    )
                })?;
        let ticket = format!("{}.{}", self.org_id(), nonce);
        if let Ok(mut guard) = self.live_tickets.lock() {
            guard.retain(|_, v| v.expires_at > now);
            if guard.len() >= 1024
                && let Some(first) = guard.keys().next().cloned()
            {
                guard.remove(&first);
            }
            guard.insert(ticket.clone(), LiveStreamTicket { ctx, expires_at });
        }
        Ok(ticket)
    }

    pub(crate) fn consume_live_ticket(&self, ticket: &str) -> Option<crate::auth::AuthContext> {
        let now = Timestamp::now();
        let mut guard = self.live_tickets.lock().ok()?;
        guard.retain(|_, v| v.expires_at > now);
        guard
            .remove(ticket)
            .filter(|entry| entry.expires_at > now)
            .map(|entry| entry.ctx)
    }

    pub(crate) fn bump_revision(&self, collection: CollectionKind) -> u64 {
        self.revisions.bump(collection)
    }

    pub(super) fn persist_store_snapshot(&self, data: &StoreData) -> Result<(), CodedError> {
        #[cfg(test)]
        if self.fail_persist.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(CodedError::new(
                grdr_model::error::CODE_STORE_IO,
                "The test store refuses snapshots.",
                "Clear fail_persist.",
            ));
        }
        if let Some(store) = &self.storage {
            store.persist_store_data(data)?;
        }
        surfaces_respond_store::save_persisted_respond_for_org(
            &self.backend,
            self.org_id(),
            &self.signing_key,
            &data.respond,
        )
    }

    pub(crate) fn persist_store(&self, data: &mut StoreData) -> Result<(), CodedError> {
        data.bind_organisation(self.org_id())?;
        self.persist_store_snapshot(data)?;
        self.observe_live_feed(data);
        Ok(())
    }

    pub(crate) fn observe_live_feed(&self, data: &StoreData) {
        if self.outbox_mode().supports_live_feed() {
            self.feed.observe(self, data);
        }
    }

    pub(crate) fn emit_live(
        &self,
        tenant: &str,
        scope: &'static str,
        topic: &str,
        summary: String,
        verdict: Option<Verdict>,
    ) {
        let _ = self.live_tx.send(TenantLiveEvent {
            tenant: tenant.into(),
            scope,
            event: LiveEvent {
                id: format!("evt_{}", Uuid::now_v7().simple()),
                topic: topic.into(),
                summary,
                verdict,
                timestamp: Timestamp::now(),
            },
        });
    }

    fn disk_storage(&self, op: &str) -> Result<&EmbeddedStorage, CodedError> {
        self.storage.as_deref().ok_or_else(|| {
            CodedError::new(
                CODE_STORE_IO,
                format!("{op} requires disk-backed EmbeddedStorage."),
                "Initialize server with StorageBackend::Disk.",
            )
        })
    }

    #[cfg(test)]
    pub(crate) fn flush_lake(&self, now_ms: i64) -> Result<LakeFlushResult, CodedError> {
        self.disk_storage("Lake flush")?.flush_lake(now_ms)
    }

    #[cfg(test)]
    pub(crate) fn compact_lake(&self, now_ms: i64) -> Result<LakeCompactionResult, CodedError> {
        self.disk_storage("Lake compaction")?.compact_lake(now_ms)
    }

    #[cfg(test)]
    pub(crate) fn query_lake(&self, query: &LakeQueryIr) -> Result<LakeQueryResult, CodedError> {
        self.disk_storage("Lake query")?.query_lake(query)
    }

    pub(crate) fn erase_lake_session(
        &self,
        root_session_id: &str,
        reason: &str,
        now_ms: i64,
    ) -> Result<ErasureReceipt, CodedError> {
        self.disk_storage("Lake session erasure")?
            .erase_lake_session(root_session_id, reason, now_ms)
    }
}
