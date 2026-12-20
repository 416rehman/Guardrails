// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use tokio::sync::{RwLock, broadcast};

use grdr_crypto::{SigningKeypair, load_or_create_keypair};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::ProfileKind;

use super::{
    AppState, BackendTrust, DeviceEndpoint, EmbeddedStorage, SeedMode, StorageBackend, StoreData,
    defaults_source, deployment_credentials, integrity, kv, operator_ceiling, operator_realm,
    surfaces_respond_store, validate_backend_endpoints, write_revision,
};
use crate::aip::revision::RevisionTable;
use crate::chat::ChatCallbacks;
#[cfg(any(test, feature = "demo-seed"))]
use crate::demo;
use crate::feed::EventFeed;
use crate::fleet_reply::{FleetReplySigner, load_or_create_deployment_id};
use crate::vpa::VpaHooks;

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
}
