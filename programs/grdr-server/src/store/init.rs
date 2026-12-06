// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use grdr_core::policy;
use grdr_crypto::{SigningKeypair, load_or_create_keypair};
use grdr_model::{CodedError, KeyPurpose, SigningKeypairExt as _, error::CODE_STORE_IO};
use grdr_ports::ProfileKind;
use jiff::Timestamp;
use tokio::sync::{RwLock, broadcast};

use crate::aip::revision::RevisionTable;
use crate::chat::ChatCallbacks;
use crate::demo;
use crate::feed::EventFeed;
use crate::fleet_reply::{FleetReplySigner, load_or_create_deployment_id};
use crate::vpa::VpaHooks;

use super::operator_state::OperatorPlaneState;
use super::organisation::{BootstrapNaming, Organisation, OrganisationDirectory};
use super::organisation_purge::TenantMaintenance;
use super::persistence::{EmbeddedStorage, LeaseStart};
use super::{
    AppState, StorageBackend, StoreData, browser, connect_mdm, kv, policy_ops,
    surfaces_respond_store, validate_backend_endpoints,
};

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
        validate_backend_endpoints(profile, &backend)?;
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
        Self::init_with_directory(backend, directory, demo_seed, None, None, organisation_name)
    }

    pub fn init_with_boot_trust_and_org(
        profile: ProfileKind,
        backend: StorageBackend,
        demo_seed: bool,
        ca_pem: Option<&str>,
        bus_credentials: Option<&str>,
        organisation_name: Option<String>,
        operator_postgres_dsn: Option<&str>,
    ) -> Result<Self, CodedError> {
        validate_backend_endpoints(profile, &backend)?;
        let directory = open_directory(&backend, operator_postgres_dsn, ca_pem)?;
        Self::init_with_directory(
            backend,
            directory,
            demo_seed,
            ca_pem,
            bus_credentials,
            organisation_name,
        )
    }

    fn init_with_directory(
        backend: StorageBackend,
        directory: OrganisationDirectory,
        demo_seed: bool,
        ca_pem: Option<&str>,
        bus_credentials: Option<&str>,
        organisation_name: Option<String>,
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
        let limits = Arc::new(grdr_schema::limits::load_embedded_limits().map_err(|e| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Embedded operational limits failed to load: {e}"),
                "Restore contracts/limits.toml.",
            )
        })?);
        let operator_plane = Arc::new(OperatorPlaneState::open(
            &backend,
            directory.clone(),
            limits,
        )?);
        let app = Self::open_organisation_with_operator(
            backend,
            organisation,
            directory,
            operator_plane.clone(),
            demo_seed,
            ca_pem,
            bus_credentials,
            LeaseStart::AwaitExpiry,
        )?;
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
        Self::open_organisation_with_boot_trust(
            backend,
            organisation,
            organisation_directory,
            demo_seed,
            None,
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn open_organisation_with_boot_trust(
        backend: StorageBackend,
        organisation: Organisation,
        organisation_directory: Arc<OrganisationDirectory>,
        demo_seed: bool,
        ca_pem: Option<&str>,
        bus_credentials: Option<&str>,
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
        let app = Self::open_organisation_with_operator(
            backend,
            organisation,
            organisation_directory,
            operator_plane.clone(),
            demo_seed,
            ca_pem,
            bus_credentials,
            LeaseStart::AwaitExpiry,
        )?;
        operator_plane.attach_tenant_port(Arc::new(TenantMaintenance::from_app(&app)));
        Ok(app)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_organisation_with_operator(
        backend: StorageBackend,
        organisation: Organisation,
        organisation_directory: Arc<OrganisationDirectory>,
        operator_plane: Arc<OperatorPlaneState>,
        demo_seed: bool,
        ca_pem: Option<&str>,
        bus_credentials: Option<&str>,
        lease_start: LeaseStart,
    ) -> Result<Self, CodedError> {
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

        let storage = match &backend {
            StorageBackend::Disk(dir) => Some(Arc::new(EmbeddedStorage::open(dir, org)?)),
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
                ca_pem,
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
                ca_pem,
                bus_credentials,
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
        let essentials = policy::essentials_pack();
        let mut signed_essentials = essentials.clone();
        policy_ops::sign_policy_pack(&signing_key, &mut signed_essentials)?;
        if !data.packs.iter().any(|pack| pack.id == essentials.id) {
            data.packs.insert(0, essentials);
        }
        if let Some(respond) =
            surfaces_respond_store::load_persisted_respond_for_org(&backend, org, &signing_key)?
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
        if demo_seed && data.integrations.is_empty() {
            let demo_connect = connect_mdm::demo_connect_state(now);
            data.integrations = demo_connect.integrations;
            data.otlp_config = demo_connect.otlp_config;
        }
        if demo_seed && data.browser_policies.is_empty() {
            data.browser_policies = browser::demo_browser_policies();
        }

        data.bind_organisation(org)?;
        data.operator_ceiling = operator_plane.ceiling.clone();
        let revisions = Arc::new(RevisionTable::new());
        operator_plane.ceiling.add_reader(&revisions);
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
        let fleet_replies = Arc::new(FleetReplySigner::new(load_or_create_deployment_id(
            identity_dir,
        )?));
        tracing::info!(
            organisation = %org,
            deployment_id = %fleet_replies.deployment_id(),
            fleet_key_id = %signing_key.key_id(),
            pinned_key = %signing_key.public_info_for(&KeyPurpose::fleet_delegable()).pinned_spec(),
            "Fleet trust anchor: enrol an endpoint with --deployment-id and this --pinned-key"
        );
        let active_storages = Arc::new(Mutex::new(BTreeMap::new()));
        if let Some(store) = &storage
            && let Ok(mut guard) = active_storages.lock()
        {
            guard.insert(organisation.id.clone(), Arc::downgrade(store));
        }
        operator_plane.register_deployment_keys(
            &organisation.id,
            &[signing_key.public_info_for(&KeyPurpose::fleet_delegable())],
        )?;
        Ok(Self {
            organisation: Arc::new(organisation),
            organisation_directory,
            operator_plane,
            limits,
            kv,
            policy_gate: Arc::new(tokio::sync::Mutex::new(())),
            tls_rotation: Arc::default(),
            inner: Arc::new(RwLock::new(data)),
            live_tx,
            storage,
            active_storages,
            tenant_routers: Arc::new(tokio::sync::Mutex::new(BTreeMap::new())),
            schema_health: Arc::new(RwLock::new(Ok(schema_version))),
            backend,
            ephemeral_outbox: false,
            outbox_key_file: None,
            boot_ca_pem: ca_pem.map(ToString::to_string),
            boot_bus_credentials: bus_credentials
                .map(|secret| Arc::new(zeroize::Zeroizing::new(secret.to_string()))),
            signing_key,
            fleet_replies,
            page_key,
            revisions,
            live_tickets: Arc::new(Mutex::new(BTreeMap::new())),
            feed: Arc::new(EventFeed::new()),
            vpa: Arc::new(VpaHooks::new(signed_essentials)),
            chat: Arc::new(ChatCallbacks::default()),
        })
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
            OrganisationDirectory::open_postgres_with_ca(dsn, ca_pem)
        }
    }
}
