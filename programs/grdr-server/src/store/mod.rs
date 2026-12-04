// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod adapters;
mod browser;
mod connect;
mod connect_mdm;
mod connector_ingest;
mod decision_state;
mod integrity;
#[cfg(test)]
mod integrity_tests;
pub(crate) mod kv;
mod overview;
mod persistence;
mod policy_ops;
pub mod profile;
mod query_ir;
mod receipt_audit;
mod response_ops;
mod session_evidence;
mod session_ops;
mod surfaces_comply;
mod surfaces_comply_helpers;
mod surfaces_comply_seed;
mod surfaces_exports;
mod surfaces_holds;
mod surfaces_operator;
mod surfaces_operator_helpers;
mod surfaces_operator_ops;
mod surfaces_provider;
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
pub(crate) mod users;

pub(crate) use surfaces_operator::OperatorView;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokio::sync::{RwLock, broadcast};
use uuid::Uuid;

use grdr_core::policy;
use grdr_crypto::{AeadKey, SigningKeypair, load_or_create_keypair};
use grdr_model::error::CODE_STORE_IO;
use grdr_model::{
    ActionAttempt, ApprovalRequest, AuditEntry, BrowserAppPolicy, CodedError, DecisionReceipt,
    DeploymentKey, Device, Finding, Grant, IntegrationEntry, KillSwitchState, LiveEvent,
    OrgPrivacyConfig, OtlpFanoutConfig, PolicyPack, Verdict,
};
use grdr_ports::{ErasureReceipt, ProfileKind};
#[cfg(test)]
use grdr_ports::{
    LakeCompactionResult, LakeFlushResult, LakeManifest, LakeQueryIr, LakeQueryResult,
};
use grdr_proto::common::CollectionKind;

use crate::aip::revision::RevisionTable;
use crate::chat::ChatCallbacks;
use crate::demo;
use crate::feed::EventFeed;
use crate::fleet_reply::{FleetReplySigner, load_or_create_deployment_id};
use crate::vpa::VpaHooks;
use persistence::EmbeddedStorage;
#[cfg(test)]
pub use profile::{
    BlobAdapterKind, BusAdapterKind, CODE_STORE_PROFILE_MISMATCH, LakeAdapterKind,
    ProfileAdapterSet, RelationalAdapterKind, validate_profile_adapters,
};
pub use profile::{StorageBackend, validate_backend_endpoints};
pub(crate) use surfaces_exports::{OutboxMode, outbox};

pub(crate) const MAX_RETAINED_EVENTS: usize = 500;

/// The person a device belongs to, as bound when the device was admitted. A device's own
/// check-in cannot set or change it, so it is what an Ask is attributed to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceOwner {
    pub user_id: String,
    pub bound_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreData {
    pub packs: Vec<PolicyPack>,
    #[serde(default)]
    pub user_directory: Vec<users::DirectoryUserRecord>,
    #[serde(default)]
    pub privacy: OrgPrivacyConfig,
    #[serde(default)]
    pub deployment_keys: Vec<DeploymentKey>,
    #[serde(default)]
    pub integrations: Vec<IntegrationEntry>,
    #[serde(default)]
    pub otlp_config: OtlpFanoutConfig,
    #[serde(default)]
    pub browser_policies: Vec<BrowserAppPolicy>,
    pub devices: Vec<Device>,
    pub attempts: Vec<ActionAttempt>,
    pub receipts: Vec<DecisionReceipt>,
    pub approvals: Vec<ApprovalRequest>,
    pub grants: Vec<Grant>,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub device_owners: BTreeMap<String, DeviceOwner>,
    pub kill_switch: KillSwitchState,
    pub audit: Vec<AuditEntry>,
    #[serde(default)]
    pub surfaces: surfaces_types::SurfacesGovernanceState,
    #[serde(default)]
    pub respond: surfaces_respond::RespondOperationsState,
}

#[derive(Debug, Clone)]
pub(crate) struct LiveStreamTicket {
    pub ctx: crate::auth::AuthContext,
    pub expires_at: Timestamp,
}

#[derive(Clone)]
pub(crate) struct TenantLiveEvent {
    pub tenant: String,
    pub scope: &'static str,
    pub event: LiveEvent,
}

#[derive(Clone)]
pub struct AppState {
    pub inner: Arc<RwLock<StoreData>>,
    pub live_tx: broadcast::Sender<TenantLiveEvent>,
    pub(crate) storage: Option<Arc<EmbeddedStorage>>,
    pub backend: StorageBackend,
    pub(crate) ephemeral_outbox: bool,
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
}

impl StoreData {
    /// Binds a device to the person it was admitted for. Only an admission does this; a check-in
    /// from the device never does.
    pub fn bind_device_owner(&mut self, device_id: &str, owner: Option<&str>, now: Timestamp) {
        let Some(user_id) = owner.map(str::trim).filter(|o| !o.is_empty()) else {
            return;
        };
        self.device_owners.insert(
            device_id.to_owned(),
            DeviceOwner {
                user_id: user_id.to_owned(),
                bound_at: now,
            },
        );
    }
}

impl Default for StoreData {
    fn default() -> Self {
        Self {
            packs: Vec::new(),
            user_directory: Vec::new(),
            privacy: OrgPrivacyConfig::default(),
            deployment_keys: Vec::new(),
            integrations: Vec::new(),
            otlp_config: OtlpFanoutConfig::default(),
            browser_policies: Vec::new(),
            devices: Vec::new(),
            attempts: Vec::new(),
            receipts: Vec::new(),
            approvals: Vec::new(),
            grants: Vec::new(),
            findings: Vec::new(),
            device_owners: BTreeMap::new(),
            kill_switch: KillSwitchState::Inactive,
            audit: Vec::new(),
            surfaces: surfaces_types::SurfacesGovernanceState::default(),
            respond: surfaces_respond::RespondOperationsState::default(),
        }
    }
}

impl AppState {
    #[cfg(test)]
    pub fn init(backend: StorageBackend, demo_seed: bool) -> Result<Self, CodedError> {
        Self::init_with_profile(ProfileKind::Embedded, backend, demo_seed)
    }

    pub fn init_with_profile(
        profile: ProfileKind,
        backend: StorageBackend,
        demo_seed: bool,
    ) -> Result<Self, CodedError> {
        validate_backend_endpoints(profile, &backend)?;

        let now = Timestamp::now();
        let signing_key = match &backend {
            StorageBackend::Disk(dir) => {
                load_or_create_keypair(&dir.join("signing.key")).map_err(|e| {
                    CodedError::new(
                        CODE_STORE_IO,
                        format!("Failed initializing server signing key: {e}"),
                        "Verify write permissions in --data-dir.",
                    )
                })?
            }
            StorageBackend::Ha { state_dir, .. }
            | StorageBackend::Distributed { state_dir, .. } => {
                load_or_create_keypair(&state_dir.join("signing.key")).map_err(|e| {
                    CodedError::new(
                        CODE_STORE_IO,
                        format!("Failed initializing server signing key: {e}"),
                        "Verify write permissions in state directory.",
                    )
                })?
            }
            StorageBackend::Memory => SigningKeypair::generate().map_err(|e| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Failed generating ephemeral signing key: {e}"),
                    "Check OS entropy availability.",
                )
            })?,
        };

        let storage = match &backend {
            StorageBackend::Disk(dir) => Some(Arc::new(EmbeddedStorage::open(dir)?)),
            StorageBackend::Memory => None,
            StorageBackend::Ha {
                postgres_dsn,
                object_store_dir,
                state_dir,
            } => Some(Arc::new(EmbeddedStorage::open_ha(
                state_dir,
                object_store_dir,
                postgres_dsn,
            )?)),
            StorageBackend::Distributed {
                postgres_dsn,
                nats_url,
                object_store_dir,
                state_dir,
            } => Some(Arc::new(EmbeddedStorage::open_distributed(
                state_dir,
                object_store_dir,
                postgres_dsn,
                nats_url,
            )?)),
        };

        let mut data = match &storage {
            Some(store) => {
                let mut stored = store.restore_store_data(&signing_key, now)?;
                session_evidence::resolve_stored_provenance(&mut stored);
                stored
            }
            None => StoreData::default(),
        };
        let essentials = policy::essentials_pack();
        let mut signed_essentials = essentials.clone();
        policy_ops::sign_policy_pack(&signing_key, &mut signed_essentials)?;
        if !data.packs.iter().any(|pack| pack.id == essentials.id) {
            data.packs.insert(0, essentials);
        }
        if let Some(respond) =
            surfaces_respond_store::load_persisted_respond(&backend, &signing_key)?
        {
            data.respond = respond;
        }
        data.respond.validate_on_restore()?;

        if demo_seed && data.devices.is_empty() && data.attempts.is_empty() {
            let seed = demo::build_demo_seed(now);
            data.user_directory = seed.user_directory;
            data.devices = seed.devices;
            data.attempts = seed.attempts;
            data.receipts = seed.receipts;
            data.approvals = seed.approvals;
            data.grants = seed.grants;
            data.findings = seed.findings;
            data.audit = seed.audit;
        }
        if demo_seed && data.deployment_keys.is_empty() && data.integrations.is_empty() {
            let demo_connect = connect_mdm::demo_connect_state(now);
            data.deployment_keys = demo_connect.deployment_keys;
            data.integrations = demo_connect.integrations;
            data.otlp_config = demo_connect.otlp_config;
        }
        if demo_seed && data.browser_policies.is_empty() {
            data.browser_policies = browser::demo_browser_policies();
        }

        let page_key = signing_key.derive_aead_key("aip158.page_token");
        let (live_tx, _) = broadcast::channel(256);
        let limits = grdr_schema::limits::load_embedded_limits().map_err(|e| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Embedded operational limits failed to load: {e}"),
                "Restore contracts/limits.toml.",
            )
        })?;
        let kv = kv::DurableKv::new(storage.clone())?;
        let identity_dir = match &backend {
            StorageBackend::Disk(dir) => Some(dir.as_path()),
            StorageBackend::Ha { state_dir, .. }
            | StorageBackend::Distributed { state_dir, .. } => Some(state_dir.as_path()),
            StorageBackend::Memory => None,
        };
        let fleet_replies = Arc::new(FleetReplySigner::new(load_or_create_deployment_id(
            identity_dir,
        )?));
        Ok(Self {
            limits: Arc::new(limits),
            kv,
            inner: Arc::new(RwLock::new(data)),
            live_tx,
            storage,
            backend,
            ephemeral_outbox: false,
            signing_key,
            fleet_replies,
            page_key,
            revisions: Arc::new(RevisionTable::new()),
            live_tickets: Arc::new(Mutex::new(BTreeMap::new())),
            feed: Arc::new(EventFeed::new()),
            vpa: Arc::new(VpaHooks::new(signed_essentials)),
            chat: Arc::new(ChatCallbacks::default()),
        })
    }

    pub(crate) fn issue_live_ticket(
        &self,
        ctx: crate::auth::AuthContext,
    ) -> Result<String, CodedError> {
        let now = Timestamp::now();
        let expires_at = Timestamp::from_second(now.as_second().saturating_add(30)).unwrap_or(now);
        let ticket =
            crate::auth::random_csprng_hex("grdr.live.ticket.v1", ctx.principal_id.as_bytes())
                .ok_or_else(|| {
                    CodedError::new(
                        CODE_STORE_IO,
                        "OS CSPRNG entropy failure generating live stream ticket.",
                        "Check system entropy source and retry.",
                    )
                })?;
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

    pub(crate) fn persist_store(&self, data: &StoreData) -> Result<(), CodedError> {
        if let Some(store) = &self.storage {
            store.persist_store_data(data)?;
        }
        surfaces_respond_store::save_persisted_respond(
            &self.backend,
            &self.signing_key,
            &data.respond,
        )?;
        self.observe_live_feed(data);
        Ok(())
    }

    fn observe_live_feed(&self, data: &StoreData) {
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

    #[cfg(test)]
    pub(crate) fn flush_lake(&self, now_ms: i64) -> Result<LakeFlushResult, CodedError> {
        let Some(store) = &self.storage else {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Lake flush requires disk-backed EmbeddedStorage.",
                "Initialize server with StorageBackend::Disk.",
            ));
        };
        store.flush_lake(now_ms)
    }

    #[cfg(test)]
    pub(crate) fn compact_lake(&self, now_ms: i64) -> Result<LakeCompactionResult, CodedError> {
        let Some(store) = &self.storage else {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Lake compaction requires disk-backed EmbeddedStorage.",
                "Initialize server with StorageBackend::Disk.",
            ));
        };
        store.compact_lake(now_ms)
    }

    #[cfg(test)]
    pub(crate) fn query_lake(&self, query: &LakeQueryIr) -> Result<LakeQueryResult, CodedError> {
        let Some(store) = &self.storage else {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Lake query requires disk-backed EmbeddedStorage.",
                "Initialize server with StorageBackend::Disk.",
            ));
        };
        store.query_lake(query)
    }

    pub(crate) fn erase_lake_session(
        &self,
        root_session_id: &str,
        reason: &str,
        now_ms: i64,
    ) -> Result<ErasureReceipt, CodedError> {
        let Some(store) = &self.storage else {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Lake session erasure requires disk-backed EmbeddedStorage.",
                "Initialize server with StorageBackend::Disk.",
            ));
        };
        store.erase_lake_session(root_session_id, reason, now_ms)
    }

    #[cfg(test)]
    pub(crate) fn lake_manifest(&self) -> Result<Option<LakeManifest>, CodedError> {
        let Some(store) = &self.storage else {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Lake manifest requires disk-backed EmbeddedStorage.",
                "Initialize server with StorageBackend::Disk.",
            ));
        };
        store.lake_manifest()
    }
}
