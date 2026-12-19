// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use grdr_bus_log::SqliteLogBus;
use grdr_bus_nats::{NatsConfig, NatsJetStreamBus};
use grdr_jobs::SqliteJobJournal;
use grdr_model::{CodedError, error::CODE_STORE_IO};
use grdr_ports::transport::BackendTransportPolicy;
use grdr_ports::{JobPort, OrgId, SchemaApply};
use grdr_rel_postgres::{CODE_PG_CONFIG, PostgresRelationalStore};
use grdr_rel_sqlite::SqliteRelationalStore;

use super::{EmbeddedStorage, LeaseConfig, LeaseStart, ServerBus, ServerRelational, StoreAdapters};
use crate::store::{BackendTrust, StorageBackend};
use grdr_server_config::dir_lock::DirLock;

impl StorageBackend {
    pub(crate) fn migrate_postgres_from_stdin(
        &self,
        ca_pem: Option<&str>,
    ) -> Result<(), CodedError> {
        self.migrate_postgres_from_reader(std::io::stdin(), ca_pem)
    }

    pub(crate) fn migrate_postgres_from_reader(
        &self,
        reader: impl Read,
        ca_pem: Option<&str>,
    ) -> Result<(), CodedError> {
        let dsn =
            crate::startup::read_bounded_stdin(reader).map_err(|_| migration_stdin_config_err())?;
        self.migrate_postgres_with_dsn(&dsn, ca_pem)
    }

    pub(crate) fn migrate_postgres_with_dsn(
        &self,
        migration_dsn: &str,
        ca_pem: Option<&str>,
    ) -> Result<(), CodedError> {
        let (Self::Ha { postgres_dsn, .. } | Self::Distributed { postgres_dsn, .. }) = self else {
            return Err(migration_stdin_config_err());
        };
        PostgresRelationalStore::apply_schema_for_runtime_with_ca(
            postgres_dsn,
            migration_dsn,
            self.transport_policy()?,
            ca_pem,
            SchemaApply::Additive,
        )?;
        Ok(())
    }
}

fn migration_stdin_config_err() -> CodedError {
    CodedError::new(
        CODE_PG_CONFIG,
        "The migration DSN must point to the runtime PostgreSQL database and schema using a different role.",
        "Pipe the migration DSN to --postgres-migration-dsn-stdin with an HA or distributed configuration.",
    )
}

impl EmbeddedStorage {
    pub(crate) fn open(dir: &Path, org: &OrgId) -> Result<Self, CodedError> {
        let lease = LeaseConfig::exclusive(&limits()?);
        Self::open_embedded(dir, org, lease)
    }

    pub(crate) fn open_with_dir_lock(
        dir: &Path,
        org: &OrgId,
        dir_lock: Arc<DirLock>,
    ) -> Result<Self, CodedError> {
        Self::open_embedded_with_lock(dir, org, LeaseConfig::exclusive(&limits()?), dir_lock)
    }

    /// The embedded store with its own lease settings; the directory lock makes this the
    /// only process on `dir`.
    pub(super) fn open_embedded(
        dir: &Path,
        org: &OrgId,
        lease: LeaseConfig,
    ) -> Result<Self, CodedError> {
        let dir_lock = Arc::new(DirLock::acquire(dir)?);
        Self::open_embedded_with_lock(dir, org, lease, dir_lock)
    }

    fn open_embedded_with_lock(
        dir: &Path,
        org: &OrgId,
        lease: LeaseConfig,
        dir_lock: Arc<DirLock>,
    ) -> Result<Self, CodedError> {
        let store = SqliteRelationalStore::open(
            &dir.join(grdr_server_config::state_layout::RELATIONAL_FILE),
        )?;
        store.bind_organisation(org)?;
        let relational = ServerRelational::Sqlite(Arc::new(store));
        let bus = ServerBus::Log(SqliteLogBus::open(
            &dir.join(grdr_server_config::state_layout::BUS_FILE),
        )?);
        let jobs = Arc::new(SqliteJobJournal::open(
            &dir.join(grdr_server_config::state_layout::JOBS_FILE),
        )?);
        Self::open_with_adapters(
            dir_lock,
            dir,
            &dir.join(grdr_server_config::state_layout::BLOBS_DIR),
            StoreAdapters {
                relational,
                bus,
                jobs,
            },
            lease,
            org,
        )
    }

    pub(crate) fn open_ha(
        state_dir: &Path,
        object_store_dir: &Path,
        postgres_dsn: &str,
        org: &OrgId,
        policy: BackendTransportPolicy,
        trust: BackendTrust<'_>,
        lease_start: LeaseStart,
    ) -> Result<Self, CodedError> {
        let dir_lock = Arc::new(lock_state_dir(state_dir)?);
        let (relational, jobs) = connect_cluster_database(postgres_dsn, policy, trust.ca_pem)?;
        let bus = ServerBus::Log(SqliteLogBus::open(
            &state_dir.join(grdr_server_config::state_layout::BUS_FILE),
        )?);
        Self::open_with_adapters(
            dir_lock,
            state_dir,
            object_store_dir,
            StoreAdapters {
                relational,
                bus,
                jobs,
            },
            LeaseConfig::shared(&limits()?).with_start(lease_start),
            org,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_distributed(
        state_dir: &Path,
        object_store_dir: &Path,
        postgres_dsn: &str,
        nats_url: &str,
        org: &OrgId,
        policy: BackendTransportPolicy,
        trust: BackendTrust<'_>,
        lease_start: LeaseStart,
    ) -> Result<Self, CodedError> {
        let dir_lock = Arc::new(lock_state_dir(state_dir)?);
        let (relational, jobs) = connect_cluster_database(postgres_dsn, policy, trust.ca_pem)?;
        let nats_cfg =
            NatsConfig::for_policy(nats_url, trust.ca_pem, trust.bus_credentials, policy)?;
        let bus = ServerBus::Nats(NatsJetStreamBus::connect(nats_cfg)?);
        Self::open_with_adapters(
            dir_lock,
            state_dir,
            object_store_dir,
            StoreAdapters {
                relational,
                bus,
                jobs,
            },
            LeaseConfig::shared(&limits()?).with_start(lease_start),
            org,
        )
    }

    /// A store on any adapters, for tests that stand several processes on one lease store.
    #[cfg(test)]
    pub(crate) fn open_on_jobs(
        state_dir: &Path,
        org: &OrgId,
        jobs: Arc<dyn JobPort + Send + Sync>,
        lease: LeaseConfig,
    ) -> Result<Self, CodedError> {
        let dir_lock = Arc::new(lock_state_dir(state_dir)?);
        let relational = ServerRelational::Sqlite(Arc::new(SqliteRelationalStore::open(
            &state_dir.join(grdr_server_config::state_layout::RELATIONAL_FILE),
        )?));
        let bus = ServerBus::Log(SqliteLogBus::open(
            &state_dir.join(grdr_server_config::state_layout::BUS_FILE),
        )?);
        Self::open_with_adapters(
            dir_lock,
            state_dir,
            &state_dir.join(grdr_server_config::state_layout::BLOBS_DIR),
            StoreAdapters {
                relational,
                bus,
                jobs,
            },
            lease,
            org,
        )
    }
}

/// The cluster profiles keep jobs and leases in the shared database, so every replica sees
/// the same writer lease.
fn connect_cluster_database(
    postgres_dsn: &str,
    policy: BackendTransportPolicy,
    ca_pem: Option<&str>,
) -> Result<(ServerRelational, Arc<dyn JobPort + Send + Sync>), CodedError> {
    let token_use_timeout_ms = limits()?.server.federation.token_use_timeout_ms;
    let store = ServerRelational::connect_postgres_store(
        postgres_dsn,
        policy,
        ca_pem,
        token_use_timeout_ms,
    )?;
    store.verify_tenant_role()?;
    let jobs: Arc<dyn JobPort + Send + Sync> = store.clone();
    Ok((ServerRelational::Postgres(store), jobs))
}

fn lock_state_dir(state_dir: &Path) -> Result<DirLock, CodedError> {
    create_state_dir(state_dir)?;
    DirLock::acquire(state_dir)
}

fn limits() -> Result<grdr_schema::limits::LimitsConfig, CodedError> {
    grdr_schema::limits::load_embedded_limits().map_err(|e| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Embedded operational limits failed to load: {e}"),
            "Rebuild the server from a tree with a valid contracts/limits.toml.",
        )
    })
}

fn create_state_dir(path: &Path) -> Result<(), CodedError> {
    fs::create_dir_all(path).map_err(|err| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Failed creating state directory {}: {err}", path.display()),
            "Verify write permissions in state directory.",
        )
    })
}
