// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

pub(crate) mod access_audit;
pub(crate) mod activity_reads;
mod adapters;
pub(crate) mod audit_actor;
mod audit_limiter;
mod audit_retention;
mod browser;
#[cfg(any(test, feature = "demo-seed"))]
pub(crate) mod browser_demo;
mod connect;
#[cfg(any(test, feature = "demo-seed"))]
pub(crate) mod connect_demo;
mod connect_mdm;
pub(crate) mod connect_mdm_scripts;
mod connector_ingest;
mod decision_state;
#[cfg(test)]
pub(crate) use decision_state::record_attempt_and_receipt;
pub(crate) mod defaults_source;
mod deployment_credentials;
pub(crate) mod detection_packs;
pub(crate) mod device_admission;
pub(crate) mod device_audit;
pub(crate) use audit_actor::AuditActor;
pub(crate) use device_audit::AUDIT_ACCESS;
mod device_credential_lifecycle;
pub(crate) mod device_credentials;
mod device_inventory;
#[cfg(test)]
mod ingest_hardening_tests;
mod integrity;
#[cfg(test)]
mod integrity_tests;
pub(crate) mod kv;
pub(crate) mod operations;
pub(crate) mod operator_ceiling;
mod operator_realm;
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
pub(crate) mod surfaces_comply_seed;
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
pub(crate) mod tls_pins;
#[cfg(test)]
mod transport_parity_tests;
pub(crate) mod users;
pub(crate) mod write_revision;

#[cfg(test)]
pub(crate) use persistence::LeaseConfig;
pub(crate) use persistence::{CODE_STORE_WRITER_STANDBY, EmbeddedStorage};
pub(crate) use surfaces_operator::OperatorView;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use tokio::sync::{RwLock, broadcast};
use uuid::Uuid;

use grdr_crypto::{AeadKey, SigningKeypair, load_or_create_keypair};
use grdr_model::error::CODE_STORE_IO;
use grdr_model::{CodedError, LiveEvent, Verdict};
use grdr_ports::ProfileKind;
use grdr_proto::common::CollectionKind;

use crate::aip::revision::RevisionTable;
use crate::chat::ChatCallbacks;
#[cfg(any(test, feature = "demo-seed"))]
use crate::demo;
use crate::feed::EventFeed;
use crate::fleet_reply::{FleetReplySigner, load_or_create_deployment_id};
use crate::vpa::VpaHooks;
pub(crate) use connect::CODE_CONNECT_NOT_FOUND;
pub(crate) use operator_realm::{
    AuditHistory, CODE_OPERATOR_AUDIT_TAMPERED, OperatorAuditRecord, SERVER_ACTOR,
};
pub(crate) use policy_audit::PolicyAuditKv;
pub use profile::{BackendTrust, StorageBackend, validate_backend_endpoints};
#[cfg(test)]
pub use profile::{
    BlobAdapterKind, BusAdapterKind, CODE_STORE_PROFILE_MISMATCH, LakeAdapterKind,
    ProfileAdapterSet, RelationalAdapterKind, validate_profile_adapters,
};
pub use state_types::DeviceOwner;
pub use state_types::StoreData;
pub(crate) use state_types::{LiveStreamTicket, RuleAuthor, is_baseline_rule, resolve_rule_author};
pub(crate) use surfaces_exports::{OutboxMode, org_owns_record, outbox};

pub(crate) const MAX_RETAINED_EVENTS: usize = 500;

#[derive(Clone)]
pub(crate) struct TenantLiveEvent {
    pub tenant: String,
    pub permission: &'static str,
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
    pub inner: Arc<RwLock<StoreData>>,
    pub live_tx: broadcast::Sender<TenantLiveEvent>,
    pub(crate) storage: Option<Arc<EmbeddedStorage>>,
    pub(crate) schema_health: Arc<RwLock<Result<u32, CodedError>>>,
    pub backend: StorageBackend,
    pub(crate) ephemeral_outbox: bool,
    pub(crate) outbox_key_file: Option<PathBuf>,
    pub signing_key: SigningKeypair,
    /// Keys the digests enrolment keys are stored as; independent of the fleet signing key.
    pub(crate) enrolment_digest_key: Arc<grdr_crypto::Zeroizing<[u8; grdr_crypto::SECRET_KEY_LEN]>>,
    pub(crate) fleet_replies: Arc<FleetReplySigner>,
    pub page_key: AeadKey,
    pub revisions: Arc<RevisionTable>,
    pub(crate) operator_revisions: Arc<RevisionTable>,
    pub(crate) live_tickets: Arc<Mutex<BTreeMap<String, LiveStreamTicket>>>,
    pub(crate) feed: Arc<EventFeed>,
    pub(crate) vpa: Arc<VpaHooks>,
    pub(crate) chat: Arc<ChatCallbacks>,
    pub limits: Arc<grdr_schema::limits::LimitsConfig>,
    pub defaults: Arc<grdr_wire::defaults::ResolvedDefaults>,
    pub kv: kv::DurableKv,
    /// Roles bound to each configured principal, resolved per request.
    pub(crate) role_bindings: Arc<crate::access::RoleBindings>,
    pub(crate) role_cache: Arc<crate::access::RoleCache>,
    pub operator_kv: kv::DurableKv,
    pub(crate) operator_realm: Arc<operator_realm::OperatorRealmStore>,
    /// Serialises every change to the policy packs and the GitOps binding across the console and
    /// operator planes, so a rollout and a new lock can never interleave.
    pub(crate) policy_gate: Arc<tokio::sync::Mutex<()>>,
    /// Serialises support access request quota checks and reservations inside one process.
    pub(crate) support_request_gate: Arc<tokio::sync::Mutex<()>>,
    /// Serialises pending support audit flushes inside one process.
    pub(crate) support_flush_gate: Arc<tokio::sync::Mutex<()>>,
    /// Counts routine audit entries per subject so a burst is merged into one counted entry.
    pub(crate) audit_limiter: Arc<std::sync::Mutex<audit_limiter::AuditLimiter>>,
    pub(crate) tls_rotation: Arc<crate::tls_rotation::TlsRotation>,
    pub(crate) activity_reads: Arc<activity_reads::ActivityReadGate>,
    pub(crate) tail_polls: Arc<activity_reads::TailPollGate>,
    /// Makes store snapshots fail, to test what callers do when the store refuses a write.
    #[cfg(test)]
    pub(crate) fail_persist: Arc<std::sync::atomic::AtomicBool>,
    /// Makes organisation support audit appends fail, to test narrowing resilience and rollbacks.
    #[cfg(test)]
    pub(crate) fail_support_audit: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) operation_waits: Arc<operations::WaitSlots>,
    pub(crate) console_writes: write_revision::WriteRealm,
    pub(crate) operator_writes: write_revision::WriteRealm,
    /// Where machines reach this server and the roots its certificate chains to, written into
    /// the enrolment files and MDM scripts the console renders.
    pub(crate) device_endpoint: DeviceEndpoint,
}

/// The origin joining machines use and the private roots that authenticate it, from boot.
#[derive(Clone, Debug, Default)]
pub(crate) struct DeviceEndpoint {
    pub(crate) origin: Option<String>,
    pub(crate) tls_anchors: Option<String>,
}

impl AppState {
    #[cfg(test)]
    pub fn init(backend: StorageBackend, demo_seed: bool) -> Result<Self, CodedError> {
        Self::init_with_profile(ProfileKind::Embedded, backend, demo_seed)
    }

    #[cfg(test)]
    pub fn init_with_profile(
        profile: ProfileKind,
        backend: StorageBackend,
        demo_seed: bool,
    ) -> Result<Self, CodedError> {
        let seed = if demo_seed {
            SeedMode::Demo
        } else {
            SeedMode::Empty
        };
        Self::init_with_boot_trust(profile, backend, seed, BackendTrust::default())
    }

    pub fn init_with_boot_trust(
        profile: ProfileKind,
        backend: StorageBackend,
        seed: SeedMode,
        trust: BackendTrust<'_>,
    ) -> Result<Self, CodedError> {
        Self::init_with_boot_defaults(profile, backend, seed, trust, None)
    }

    pub(crate) fn init_with_boot_defaults(
        profile: ProfileKind,
        backend: StorageBackend,
        seed: SeedMode,
        trust: BackendTrust<'_>,
        defaults_override: Option<grdr_wire::defaults::ResolvedDefaults>,
    ) -> Result<Self, CodedError> {
        validate_backend_endpoints(profile, &backend, trust)?;
        let policy = backend.transport_policy()?;

        let now = Timestamp::now();
        let signing_key = match &backend {
            StorageBackend::Disk(dir) => load_or_create_keypair(
                &dir.join(grdr_server_config::state_layout::SIGNING_KEY_FILE),
            )
            .map_err(|e| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Failed initializing server signing key: {e}"),
                    "Verify write permissions in --data-dir.",
                )
            })?,
            StorageBackend::Ha { state_dir, .. }
            | StorageBackend::Distributed { state_dir, .. } => load_or_create_keypair(
                &state_dir.join(grdr_server_config::state_layout::SIGNING_KEY_FILE),
            )
            .map_err(|e| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Failed initializing server signing key: {e}"),
                    "Verify write permissions in state directory.",
                )
            })?,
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
                policy,
                trust,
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
                policy,
                trust,
            )?)),
        };

        let schema_version = storage
            .as_deref()
            .map(EmbeddedStorage::schema_version)
            .transpose()?
            .unwrap_or_default();
        let defaults = match defaults_override {
            Some(d) => Arc::new(d),
            None => Arc::new(defaults_source::load_server_defaults()?),
        };
        let limits = grdr_schema::limits::load_embedded_limits().map_err(|e| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Embedded operational limits failed to load: {e}"),
                "Restore contracts/limits.toml.",
            )
        })?;
        let mut data = match &storage {
            Some(store) => store.restore_store_data(&signing_key, now)?,
            None => StoreData::default(),
        };
        let is_fresh_store = storage.is_none()
            || (data.surfaces.compliance_by_org.is_empty()
                && data.surfaces.first_run_by_org.is_empty()
                && data.devices.is_empty());
        data.defaults = Arc::clone(&defaults);
        if is_fresh_store {
            data.privacy.identity_mode = defaults_source::identity_mode_from_defaults(&defaults);
            data.otlp_config.enabled = defaults.config.privacy.otlp_enabled;
            data.surfaces.first_run.selected_profile =
                defaults.config.install.recommended_profile.clone();
        }
        let signed_essentials = integrity::normalize_restored_packs(&signing_key, &mut data)?;
        if let Some(respond) =
            surfaces_respond_store::load_persisted_respond(&backend, &signing_key)?
        {
            data.respond = respond;
        }
        data.respond.validate_on_restore()?;

        match seed {
            SeedMode::Empty => {}
            #[cfg(any(test, feature = "demo-seed"))]
            SeedMode::Demo => demo::apply_demo_seed(&mut data, now),
        }

        let page_key = signing_key.derive_aead_key("aip158.page_token");
        let (live_tx, _) = broadcast::channel(256);
        let kv = kv::DurableKv::new(storage.clone())?;
        let operator_kv = kv::DurableKv::new_operator(storage.clone())?;
        let operator_realm = Arc::new(operator_realm::OperatorRealmStore::load_or_init(
            &operator_kv,
            &signing_key,
            &limits.server.operator,
            &defaults,
        )?);
        let (version, governance) = operator_realm.snapshot_governance(&operator_kv)?;
        data.held_ceiling = operator_ceiling::HeldCeiling::current(version, &governance.current);
        let identity_dir = match &backend {
            StorageBackend::Disk(dir) => Some(dir.as_path()),
            StorageBackend::Ha { state_dir, .. }
            | StorageBackend::Distributed { state_dir, .. } => Some(state_dir.as_path()),
            StorageBackend::Memory => None,
        };
        let fleet_replies = Arc::new(FleetReplySigner::new(load_or_create_deployment_id(
            identity_dir,
            limits.server.keys.max_deployment_id_bytes,
        )?));
        let enrolment_digest_key = Arc::new(deployment_credentials::load_enrolment_digest_key(
            identity_dir,
        )?);
        let role_cache = Arc::new(crate::access::RoleCache::from_limits(
            &limits.server.tenancy,
        ));
        let console_writes =
            write_revision::WriteRealm::new(kv.clone(), limits.server.rpc.write_lock_stripes);
        let operator_writes = write_revision::WriteRealm::new(
            operator_kv.clone(),
            limits.server.rpc.write_lock_stripes,
        );
        #[cfg(any(test, feature = "demo-seed"))]
        let demo_devices = if matches!(seed, SeedMode::Demo) {
            data.devices.clone()
        } else {
            Vec::new()
        };
        let state = Self {
            limits: Arc::new(limits),
            defaults,
            kv,
            role_bindings: Arc::default(),
            role_cache,
            operator_kv,
            operator_realm,
            policy_gate: Arc::new(tokio::sync::Mutex::new(())),
            support_request_gate: Arc::new(tokio::sync::Mutex::new(())),
            support_flush_gate: Arc::new(tokio::sync::Mutex::new(())),
            audit_limiter: Arc::default(),
            tls_rotation: Arc::default(),
            activity_reads: Arc::default(),
            tail_polls: Arc::default(),
            #[cfg(test)]
            fail_persist: Arc::default(),
            #[cfg(test)]
            fail_support_audit: Arc::default(),
            operation_waits: Arc::default(),
            console_writes,
            operator_writes,
            inner: Arc::new(RwLock::new(data)),
            live_tx,
            storage,
            schema_health: Arc::new(RwLock::new(Ok(schema_version))),
            backend,
            ephemeral_outbox: false,
            outbox_key_file: None,
            signing_key,
            enrolment_digest_key,
            fleet_replies,
            page_key,
            revisions: Arc::new(RevisionTable::new()),
            operator_revisions: Arc::new(RevisionTable::new()),
            live_tickets: Arc::new(Mutex::new(BTreeMap::new())),
            feed: Arc::new(EventFeed::new()),
            vpa: Arc::new(VpaHooks::new(signed_essentials)),
            chat: Arc::new(ChatCallbacks::default()),
            device_endpoint: DeviceEndpoint::default(),
        };
        #[cfg(any(test, feature = "demo-seed"))]
        if matches!(seed, SeedMode::Demo) {
            state.seed_demo_credentials(&demo_devices)?;
        }
        Ok(state)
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
        surfaces_respond_store::save_persisted_respond(
            &self.backend,
            &self.signing_key,
            &data.respond,
        )
    }

    pub(crate) fn persist_store(&self, data: &StoreData) -> Result<(), CodedError> {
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
        permission: &'static str,
        topic: &str,
        summary: String,
        verdict: Option<Verdict>,
    ) {
        let _ = self.live_tx.send(TenantLiveEvent {
            tenant: tenant.into(),
            permission,
            event: LiveEvent {
                id: format!("evt_{}", Uuid::now_v7().simple()),
                topic: topic.into(),
                summary,
                verdict,
                timestamp: Timestamp::now(),
            },
        });
    }
}
