// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use grdr_crypto::{SigningKeypair, load_or_create_keypair};
use grdr_model::{CodedError, KeyPurpose, SigningKeypairExt as _, error::CODE_STORE_IO};
use grdr_ports::ProfileKind;
use jiff::Timestamp;
use tokio::sync::{RwLock, broadcast};

use crate::aip::revision::RevisionTable;
use crate::chat::ChatCallbacks;
#[cfg(any(test, feature = "demo-seed"))]
use crate::demo;
use crate::feed::EventFeed;
use crate::fleet_reply::{FleetReplySigner, load_or_create_deployment_id};
use crate::vpa::VpaHooks;

use super::operator_state::OperatorPlaneState;
use super::organisation::{BootstrapNaming, Organisation, OrganisationDirectory};
use super::organisation_purge::TenantMaintenance;
use super::persistence::{EmbeddedStorage, LeaseStart};
use super::{
    AppState, BackendTrust, SeedMode, StorageBackend, StoreData, kv, surfaces_respond_store,
    validate_backend_endpoints, write_revision,
};

pub(crate) struct OpenOrganisationArgs<'a> {
    pub(crate) backend: StorageBackend,
    pub(crate) organisation: Organisation,
    pub(crate) organisation_directory: Arc<OrganisationDirectory>,
    pub(crate) operator_plane: Arc<OperatorPlaneState>,
    pub(crate) seed: SeedMode,
    pub(crate) trust: BackendTrust<'a>,
    pub(crate) lease_start: LeaseStart,
    pub(crate) reused_dir_lock: Option<Arc<grdr_server_config::dir_lock::DirLock>>,
    pub(crate) role_bindings: Option<Arc<crate::access::RoleBindings>>,
}

impl AppState {
    #[cfg(test)]
    pub fn init(backend: StorageBackend, demo_seed: bool) -> Result<Self, CodedError> {
        Self::init_with_profile(
            ProfileKind::Embedded,
            backend,
            demo_seed,
            Some("Test organisation".into()),
            None,
        )
    }

    #[cfg(test)]
    pub fn init_with_profile(
        profile: ProfileKind,
        backend: StorageBackend,
        demo_seed: bool,
        organisation_name: Option<String>,
        operator_postgres_dsn: Option<&str>,
    ) -> Result<Self, CodedError> {
        let trust = BackendTrust::default();
        validate_backend_endpoints(profile, &backend, trust)?;
        let directory = open_directory(&backend, operator_postgres_dsn, None)?;
        let fixture = Organisation {
            id: grdr_ports::OrgId::new(super::organisation_tests::FIXTURE_ID)?,
            ..Organisation::new(
                organisation_name.as_deref().unwrap_or("Test organisation"),
                super::organisation::OwnerOfRecord::Customer,
                "deployment-bootstrap".into(),
            )?
        };
        directory.insert_initial(&fixture)?;
        let seed = if demo_seed {
            SeedMode::Demo
        } else {
            SeedMode::Empty
        };
        Self::init_with_directory_and_defaults(
            backend,
            directory,
            seed,
            trust,
            organisation_name,
            None,
        )
    }

    #[cfg(test)]
    pub fn init_with_boot_trust(
        profile: ProfileKind,
        backend: StorageBackend,
        seed: SeedMode,
        trust: BackendTrust<'_>,
    ) -> Result<Self, CodedError> {
        Self::init_with_boot_trust_and_org(profile, backend, seed, trust, None, None)
    }

    #[cfg(test)]
    pub(crate) fn init_with_boot_defaults(
        profile: ProfileKind,
        backend: StorageBackend,
        seed: SeedMode,
        trust: BackendTrust<'_>,
        defaults_override: Option<grdr_wire::defaults::ResolvedDefaults>,
    ) -> Result<Self, CodedError> {
        validate_backend_endpoints(profile, &backend, trust)?;
        let directory = open_directory(&backend, None, trust.ca_pem)?;
        Self::init_with_directory_and_defaults(
            backend,
            directory,
            seed,
            trust,
            None,
            defaults_override,
        )
    }

    pub fn init_with_boot_trust_and_org(
        profile: ProfileKind,
        backend: StorageBackend,
        seed: SeedMode,
        trust: BackendTrust<'_>,
        organisation_name: Option<String>,
        operator_postgres_dsn: Option<&str>,
    ) -> Result<Self, CodedError> {
        validate_backend_endpoints(profile, &backend, trust)?;
        let directory = open_directory(&backend, operator_postgres_dsn, trust.ca_pem)?;
        Self::init_with_directory_and_defaults(
            backend,
            directory,
            seed,
            trust,
            organisation_name,
            None,
        )
    }

    fn init_with_directory_and_defaults(
        backend: StorageBackend,
        directory: OrganisationDirectory,
        seed: SeedMode,
        trust: BackendTrust<'_>,
        organisation_name: Option<String>,
        defaults_override: Option<grdr_wire::defaults::ResolvedDefaults>,
    ) -> Result<Self, CodedError> {
        let naming = match &backend {
            StorageBackend::Disk(_) | StorageBackend::Memory => {
                BootstrapNaming::MachineNameFallback
            }
            StorageBackend::Ha { .. } | StorageBackend::Distributed { .. } => {
                BootstrapNaming::ConfiguredOnly
            }
        };
        let organisation = directory.bootstrap(organisation_name, naming)?;
        let directory = Arc::new(directory);
        let defaults = match defaults_override {
            Some(d) => Arc::new(d),
            None => Arc::new(super::defaults_source::load_server_defaults()?),
        };
        let limits = Arc::new(grdr_schema::limits::load_embedded_limits().map_err(|e| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Embedded operational limits failed to load: {e}"),
                "Restore contracts/limits.toml.",
            )
        })?);
        let operator_plane = Arc::new(OperatorPlaneState::open_with_defaults(
            &backend,
            directory.clone(),
            limits,
            Some(defaults),
        )?);
        let app = Self::open_organisation_with_operator(OpenOrganisationArgs {
            backend,
            organisation,
            organisation_directory: directory,
            operator_plane: operator_plane.clone(),
            seed,
            trust,
            lease_start: LeaseStart::AwaitExpiry,
            reused_dir_lock: None,
            role_bindings: None,
        })?;
        operator_plane.attach_tenant_port(Arc::new(TenantMaintenance::from_app(&app)));
        Ok(app)
    }

    #[cfg(test)]
    pub(crate) fn open_organisation(
        backend: StorageBackend,
        organisation: Organisation,
        organisation_directory: Arc<OrganisationDirectory>,
        demo_seed: bool,
    ) -> Result<Self, CodedError> {
        let seed = if demo_seed {
            SeedMode::Demo
        } else {
            SeedMode::Empty
        };
        Self::open_organisation_with_boot_trust(
            backend,
            organisation,
            organisation_directory,
            seed,
            BackendTrust::default(),
        )
    }

    #[cfg(test)]
    pub(crate) fn open_organisation_with_boot_trust(
        backend: StorageBackend,
        organisation: Organisation,
        organisation_directory: Arc<OrganisationDirectory>,
        seed: SeedMode,
        trust: BackendTrust<'_>,
    ) -> Result<Self, CodedError> {
        let limits = Arc::new(grdr_schema::limits::load_embedded_limits().map_err(|e| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Embedded operational limits failed to load: {e}"),
                "Restore contracts/limits.toml.",
            )
        })?);
        let operator_plane = Arc::new(OperatorPlaneState::open(
            &backend,
            organisation_directory.clone(),
            limits,
        )?);
        let app = Self::open_organisation_with_operator(OpenOrganisationArgs {
            backend,
            organisation,
            organisation_directory,
            operator_plane: operator_plane.clone(),
            seed,
            trust,
            lease_start: LeaseStart::AwaitExpiry,
            reused_dir_lock: None,
            role_bindings: None,
        })?;
        operator_plane.attach_tenant_port(Arc::new(TenantMaintenance::from_app(&app)));
        Ok(app)
    }

    pub(crate) fn open_organisation_with_operator(
        args: OpenOrganisationArgs<'_>,
    ) -> Result<Self, CodedError> {
        let OpenOrganisationArgs {
            backend,
            organisation,
            organisation_directory,
            operator_plane,
            seed,
            trust,
            lease_start,
            reused_dir_lock,
            role_bindings,
        } = args;
        let org = &organisation.id;
        let now = Timestamp::now();
        // A shredded organisation keeps only its tombstone: nothing of it is opened or recreated,
        // and admission refuses its console and devices, so the Operator Plane still starts.
        let backend = if organisation.has_tenant_data() {
            backend
        } else {
            StorageBackend::Memory
        };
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

        let policy = backend.transport_policy()?;
        let storage = match &backend {
            StorageBackend::Disk(dir) => Some(Arc::new(match reused_dir_lock {
                Some(dir_lock) => EmbeddedStorage::open_with_dir_lock(dir, org, dir_lock)?,
                None => EmbeddedStorage::open(dir, org)?,
            })),
            StorageBackend::Memory => None,
            StorageBackend::Ha {
                postgres_dsn,
                object_store_dir,
                state_dir,
            } => Some(Arc::new(EmbeddedStorage::open_ha(
                state_dir,
                object_store_dir,
                postgres_dsn,
                org,
                policy,
                trust,
                lease_start,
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
                org,
                policy,
                trust,
                lease_start,
            )?)),
        };

        let schema_version = storage
            .as_deref()
            .map(EmbeddedStorage::schema_version)
            .transpose()?
            .unwrap_or_default();
        let mut data = match &storage {
            Some(store) => store.restore_store_data(&signing_key, now)?,
            None => StoreData::default(),
        };
        let defaults = Arc::clone(&operator_plane.defaults);
        let is_fresh_store = storage.is_none()
            || (data.surfaces.compliance.is_none()
                && data.surfaces.compliance_by_org.is_empty()
                && data.surfaces.first_run_by_org.is_empty()
                && data.devices.is_empty());
        data.defaults = Arc::clone(&defaults);
        if is_fresh_store {
            data.privacy.identity_mode =
                super::defaults_source::identity_mode_from_defaults(&defaults);
            data.otlp_config.enabled = defaults.config.privacy.otlp_enabled;
            data.surfaces.first_run.selected_profile =
                defaults.config.install.recommended_profile.clone();
        }
        let signed_essentials =
            super::integrity::normalize_restored_packs(&signing_key, &mut data)?;
        if let Some(respond) =
            surfaces_respond_store::load_persisted_respond_for_org(&backend, org, &signing_key)?
        {
            data.respond = respond;
        }
        data.respond.validate_on_restore()?;

        match seed {
            SeedMode::Empty => {}
            #[cfg(any(test, feature = "demo-seed"))]
            SeedMode::Demo => demo::apply_demo_seed(&mut data, now),
        }
        #[cfg(any(test, feature = "demo-seed"))]
        let demo_devices = if matches!(seed, SeedMode::Demo) {
            data.devices.clone()
        } else {
            Vec::new()
        };

        data.bind_organisation(org)?;
        let (gov_version, governance) = operator_plane
            .realm
            .snapshot_governance(&operator_plane.kv)?;
        data.held_ceiling =
            super::operator_ceiling::HeldCeiling::current(gov_version, &governance.current);
        let revisions = Arc::new(RevisionTable::new());
        let page_key = signing_key.derive_aead_key("aip158.page_token");
        let (live_tx, _) = broadcast::channel(256);
        let limits = operator_plane.limits.clone();
        let kv = kv::DurableKv::new(storage.clone())?;
        let identity_dir = match &backend {
            StorageBackend::Disk(dir) => Some(dir.as_path()),
            StorageBackend::Ha { state_dir, .. }
            | StorageBackend::Distributed { state_dir, .. } => Some(state_dir.as_path()),
            StorageBackend::Memory => None,
        };
        let enrolment_digest_key = Arc::new(
            super::deployment_credentials::load_enrolment_digest_key(identity_dir)?,
        );
        let deployment_id = if organisation.has_tenant_data() {
            operator_plane.ensure_organisation_deployment_id(&organisation.id, identity_dir)?
        } else {
            load_or_create_deployment_id(None, limits.server.keys.max_deployment_id_bytes)?
        };
        let fleet_replies = Arc::new(FleetReplySigner::new(deployment_id));
        if organisation.has_tenant_data() {
            tracing::info!(
                organisation = %org,
                deployment_id = %fleet_replies.deployment_id(),
                fleet_key_id = %signing_key.key_id(),
                pinned_key = %signing_key.public_info_for(&KeyPurpose::fleet_delegable()).pinned_spec(),
                "Fleet trust anchor: enrol an endpoint with --deployment-id and this --pinned-key"
            );
        }
        let active_storages = Arc::new(Mutex::new(BTreeMap::new()));
        if let Some(store) = &storage
            && let Ok(mut guard) = active_storages.lock()
        {
            guard.insert(organisation.id.clone(), Arc::downgrade(store));
        }
        if organisation.has_tenant_data() {
            operator_plane.register_deployment_keys(
                &organisation.id,
                &[signing_key.public_info_for(&KeyPurpose::fleet_delegable())],
            )?;
        }
        let role_cache = Arc::new(crate::access::RoleCache::from_limits(
            &limits.server.tenancy,
        ));
        let console_writes =
            write_revision::WriteRealm::new(kv.clone(), limits.server.rpc.write_lock_stripes);
        let operator_writes = write_revision::WriteRealm::new(
            operator_plane.kv.clone(),
            limits.server.rpc.write_lock_stripes,
        );
        let tls_rotation = Arc::clone(&operator_plane.tls_rotation);
        let policy_gate = Arc::clone(&operator_plane.policy_gate);
        let app = Self {
            organisation: Arc::new(organisation),
            organisation_directory,
            operator_kv: operator_plane.kv.clone(),
            operator_realm: Arc::clone(&operator_plane.realm),
            operator_plane,
            limits,
            defaults,
            kv,
            role_bindings: role_bindings.unwrap_or_default(),
            role_cache,
            policy_gate,
            support_request_gate: Arc::new(tokio::sync::Mutex::new(())),
            support_flush_gate: Arc::new(tokio::sync::Mutex::new(())),
            tls_rotation,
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
            active_storages,
            tenant_routers: Arc::new(tokio::sync::Mutex::new(BTreeMap::new())),
            schema_health: Arc::new(RwLock::new(Ok(schema_version))),
            backend,
            ephemeral_outbox: false,
            outbox_key_file: None,
            boot_ca_pem: trust.ca_pem.map(ToString::to_string),
            boot_bus_credentials: trust
                .bus_credentials
                .map(|secret| Arc::new(zeroize::Zeroizing::new(secret.to_string()))),
            boot_object_store_endpoint: trust.object_store_endpoint.map(ToString::to_string),
            signing_key,
            enrolment_digest_key,
            fleet_replies,
            page_key,
            revisions,
            live_tickets: Arc::new(Mutex::new(BTreeMap::new())),
            feed: Arc::new(EventFeed::new()),
            vpa: Arc::new(VpaHooks::new(signed_essentials)),
            chat: Arc::new(ChatCallbacks::default()),
            device_endpoint: super::DeviceEndpoint::default(),
        };
        app.operator_plane.register_ceiling_target(&app);
        #[cfg(any(test, feature = "demo-seed"))]
        if matches!(seed, SeedMode::Demo) {
            app.seed_demo_credentials(&demo_devices)?;
        }
        Ok(app)
    }
}

fn open_directory(
    backend: &StorageBackend,
    operator_postgres_dsn: Option<&str>,
    ca_pem: Option<&str>,
) -> Result<OrganisationDirectory, CodedError> {
    let identity_dir = match backend {
        StorageBackend::Disk(dir) => Some(dir.as_path()),
        StorageBackend::Ha { state_dir, .. } | StorageBackend::Distributed { state_dir, .. } => {
            Some(state_dir.as_path())
        }
        StorageBackend::Memory => None,
    };
    if let Some(dir) = identity_dir {
        std::fs::create_dir_all(dir).map_err(|error| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Server state directory: {error}"),
                "Check the data directory and retry.",
            )
        })?;
    }
    match backend {
        StorageBackend::Disk(_) | StorageBackend::Memory => {
            OrganisationDirectory::open_embedded(identity_dir)
        }
        StorageBackend::Ha { .. } | StorageBackend::Distributed { .. } => {
            let dsn = operator_postgres_dsn.ok_or_else(|| {
                CodedError::new(
                    CODE_STORE_IO,
                    "The PostgreSQL organisation directory requires an operator database role.",
                    "Set GRDR_OPERATOR_POSTGRES_DSN to the directory-only role connection string.",
                )
            })?;
            let policy = backend.transport_policy()?;
            OrganisationDirectory::open_postgres_with_policy(dsn, policy, ca_pem)
        }
    }
}
