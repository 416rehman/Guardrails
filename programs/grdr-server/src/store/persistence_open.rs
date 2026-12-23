// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use grdr_bus_log::SqliteLogBus;
use grdr_bus_nats::{NatsConfig, NatsJetStreamBus};
use grdr_crypto::{AeadKey, SigningKeypair, load_or_create_keypair};
use grdr_jobs::SqliteJobJournal;
use grdr_model::{CodedError, error::CODE_STORE_IO};
use grdr_ports::transport::BackendTransportPolicy;
use grdr_ports::{JobPort, KeyPort, SchemaApply};
use grdr_rel_postgres::{CODE_PG_CONFIG, PostgresRelationalStore};
use grdr_rel_sqlite::SqliteRelationalStore;

use super::keys::{self, ClusterSecrets, SnapshotKey};
use super::{
    EmbeddedStorage, LAKE_KEK_DOMAIN, LakeBlobs, LeaseConfig, ServerBus, ServerOperatorKv,
    ServerRelational, StoreAdapters,
};
use crate::store::{BackendTrust, StorageBackend};
use grdr_server_config::ClusterLake;
use grdr_server_config::dir_lock::DirLock;

/// A cluster replica's store with the secrets every replica shares and the opened Keys port.
pub(crate) struct ClusterStore {
    pub(crate) storage: EmbeddedStorage,
    pub(crate) signing_key: SigningKeypair,
    pub(crate) key_port: Arc<dyn KeyPort>,
}

/// What `open_signing_key_and_storage` returns for one backend.
pub(crate) struct OpenedStore {
    pub(crate) signing_key: SigningKeypair,
    pub(crate) storage: Option<Arc<EmbeddedStorage>>,
    pub(in crate::store) snapshot_key: Option<SnapshotKey>,
}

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
    pub(crate) fn open(dir: &Path) -> Result<Self, CodedError> {
        let lease = LeaseConfig::exclusive(&limits()?);
        Self::open_embedded(dir, lease)
    }

    /// The embedded store with its own lease settings; the directory lock makes this the
    /// only process on `dir`.
    pub(super) fn open_embedded(dir: &Path, lease: LeaseConfig) -> Result<Self, CodedError> {
        let dir_lock = DirLock::acquire(dir)?;
        let sqlite = Arc::new(SqliteRelationalStore::open(
            &dir.join(grdr_server_config::state_layout::RELATIONAL_FILE),
        )?);
        let relational = ServerRelational::Sqlite(sqlite.clone());
        let operator_kv = ServerOperatorKv::Sqlite(sqlite);
        let bus = ServerBus::Log(SqliteLogBus::open(
            &dir.join(grdr_server_config::state_layout::BUS_FILE),
        )?);
        let jobs = Arc::new(SqliteJobJournal::open(
            &dir.join(grdr_server_config::state_layout::JOBS_FILE),
        )?);
        Self::open_with_adapters(
            dir_lock,
            dir,
            LakeBlobs::open_directory(&dir.join(grdr_server_config::state_layout::BLOBS_DIR))?,
            StoreAdapters {
                relational,
                operator_kv,
                bus,
                jobs,
            },
            lease,
            embedded_lake_kek(dir)?,
        )
    }

    pub(crate) fn open_ha(
        state_dir: &Path,
        lake: &ClusterLake,
        postgres_dsn: &str,
        operator_postgres_dsn: &str,
        policy: BackendTransportPolicy,
        trust: BackendTrust<'_>,
    ) -> Result<ClusterStore, CodedError> {
        let dir_lock = lock_state_dir(state_dir)?;
        let (relational, operator_kv, jobs) =
            connect_cluster_database(postgres_dsn, operator_postgres_dsn, policy, trust.ca_pem)?;
        let (secrets, key_port) = cluster_secrets(&relational, state_dir, trust)?;
        let bus = ServerBus::Log(SqliteLogBus::open(
            &state_dir.join(grdr_server_config::state_layout::BUS_FILE),
        )?);
        Self::open_cluster(
            dir_lock,
            state_dir,
            LakeBlobs::open(lake)?,
            StoreAdapters {
                relational,
                operator_kv,
                bus,
                jobs,
            },
            LeaseConfig::shared(&limits()?),
            secrets,
            key_port,
        )
    }

    pub(crate) fn open_distributed(
        state_dir: &Path,
        lake: &ClusterLake,
        postgres_dsn: &str,
        operator_postgres_dsn: &str,
        nats_url: &str,
        policy: BackendTransportPolicy,
        trust: BackendTrust<'_>,
    ) -> Result<ClusterStore, CodedError> {
        let dir_lock = lock_state_dir(state_dir)?;
        let (relational, operator_kv, jobs) =
            connect_cluster_database(postgres_dsn, operator_postgres_dsn, policy, trust.ca_pem)?;
        let (secrets, key_port) = cluster_secrets(&relational, state_dir, trust)?;
        let nats_cfg =
            NatsConfig::for_policy(nats_url, trust.ca_pem, trust.bus_credentials, policy)?;
        let bus = ServerBus::Nats(NatsJetStreamBus::connect(nats_cfg)?);
        Self::open_cluster(
            dir_lock,
            state_dir,
            LakeBlobs::open(lake)?,
            StoreAdapters {
                relational,
                operator_kv,
                bus,
                jobs,
            },
            LeaseConfig::shared(&limits()?),
            secrets,
            key_port,
        )
    }

    fn open_cluster(
        dir_lock: DirLock,
        state_dir: &Path,
        lake_blobs: LakeBlobs,
        adapters: StoreAdapters,
        lease: LeaseConfig,
        secrets: ClusterSecrets,
        key_port: Arc<dyn KeyPort>,
    ) -> Result<ClusterStore, CodedError> {
        let storage = Self::open_with_adapters(
            dir_lock,
            state_dir,
            lake_blobs,
            adapters,
            lease,
            secrets.lake_kek,
        )?;
        Ok(ClusterStore {
            storage,
            signing_key: secrets.signing_key,
            key_port,
        })
    }

    /// A store on any adapters, for tests that stand several processes on one lease store.
    #[cfg(test)]
    pub(crate) fn open_on_jobs(
        state_dir: &Path,
        jobs: Arc<dyn JobPort + Send + Sync>,
        lease: LeaseConfig,
    ) -> Result<Self, CodedError> {
        let dir_lock = lock_state_dir(state_dir)?;
        let sqlite = Arc::new(SqliteRelationalStore::open(
            &state_dir.join(grdr_server_config::state_layout::RELATIONAL_FILE),
        )?);
        let relational = ServerRelational::Sqlite(sqlite.clone());
        let operator_kv = ServerOperatorKv::Sqlite(sqlite);
        let bus = ServerBus::Log(SqliteLogBus::open(
            &state_dir.join(grdr_server_config::state_layout::BUS_FILE),
        )?);
        Self::open_with_adapters(
            dir_lock,
            state_dir,
            LakeBlobs::open_directory(
                &state_dir.join(grdr_server_config::state_layout::BLOBS_DIR),
            )?,
            StoreAdapters {
                relational,
                operator_kv,
                bus,
                jobs,
            },
            lease,
            embedded_lake_kek(state_dir)?,
        )
    }

    /// A cluster replica on one database every replica shares, for tests that stand several
    /// replicas on the cluster's key records without a PostgreSQL server.
    #[cfg(test)]
    pub(crate) fn open_replica_on_shared_database(
        state_dir: &Path,
        database: &Path,
        jobs: Arc<dyn JobPort + Send + Sync>,
        lease: LeaseConfig,
        trust: BackendTrust<'_>,
    ) -> Result<ClusterStore, CodedError> {
        let dir_lock = lock_state_dir(state_dir)?;
        let sqlite = Arc::new(SqliteRelationalStore::open(database)?);
        let relational = ServerRelational::Sqlite(sqlite.clone());
        let operator_kv = ServerOperatorKv::Sqlite(sqlite);
        let (secrets, key_port) = cluster_secrets(&relational, state_dir, trust)?;
        let bus = ServerBus::Log(SqliteLogBus::open(
            &state_dir.join(grdr_server_config::state_layout::BUS_FILE),
        )?);
        Self::open_cluster(
            dir_lock,
            state_dir,
            LakeBlobs::open_directory(
                &state_dir.join(grdr_server_config::state_layout::BLOBS_DIR),
            )?,
            StoreAdapters {
                relational,
                operator_kv,
                bus,
                jobs,
            },
            lease,
            secrets,
            key_port,
        )
    }
}

/// The signing key, store, and (for cluster profiles) Keys port for `backend`. The embedded
/// profile keeps its key in a file beside the data; the cluster profiles open it, with the lake
/// KEK, through the Keys port.
pub(crate) fn open_signing_key_and_storage(
    backend: &StorageBackend,
    policy: BackendTransportPolicy,
    trust: BackendTrust<'_>,
) -> Result<OpenedStore, CodedError> {
    match backend {
        StorageBackend::Memory => Ok(OpenedStore {
            signing_key: ephemeral_signing_key()?,
            storage: None,
            snapshot_key: None,
        }),
        StorageBackend::Disk(dir) => {
            let signing_key = load_or_create_keypair(
                &dir.join(grdr_server_config::state_layout::SIGNING_KEY_FILE),
            )
            .map_err(|e| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Failed initializing server signing key: {e}"),
                    "Verify write permissions in --data-dir.",
                )
            })?;
            Ok(OpenedStore {
                signing_key,
                storage: Some(Arc::new(EmbeddedStorage::open(dir)?)),
                snapshot_key: None,
            })
        }
        StorageBackend::Ha {
            postgres_dsn,
            operator_postgres_dsn,
            lake,
            state_dir,
        } => {
            let cluster = EmbeddedStorage::open_ha(
                state_dir,
                lake,
                postgres_dsn,
                operator_postgres_dsn,
                policy,
                trust,
            )?;
            Ok(OpenedStore {
                signing_key: cluster.signing_key,
                storage: Some(Arc::new(cluster.storage)),
                snapshot_key: Some(SnapshotKey::with_port(
                    state_dir,
                    trust.keys_config,
                    cluster.key_port,
                )),
            })
        }
        StorageBackend::Distributed {
            postgres_dsn,
            operator_postgres_dsn,
            nats_url,
            lake,
            state_dir,
        } => {
            let cluster = EmbeddedStorage::open_distributed(
                state_dir,
                lake,
                postgres_dsn,
                operator_postgres_dsn,
                nats_url,
                policy,
                trust,
            )?;
            Ok(OpenedStore {
                signing_key: cluster.signing_key,
                storage: Some(Arc::new(cluster.storage)),
                snapshot_key: Some(SnapshotKey::with_port(
                    state_dir,
                    trust.keys_config,
                    cluster.key_port,
                )),
            })
        }
    }
}

pub(crate) fn ephemeral_signing_key() -> Result<SigningKeypair, CodedError> {
    SigningKeypair::generate().map_err(|e| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Failed generating ephemeral signing key: {e}"),
            "Check OS entropy availability.",
        )
    })
}

/// The embedded profile keeps its lake KEK in a file beside the data.
fn embedded_lake_kek(dir: &Path) -> Result<AeadKey, CodedError> {
    let keypair =
        load_or_create_keypair(&dir.join(grdr_server_config::state_layout::LAKE_KEK_FILE))
            .map_err(|e| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Failed initializing lake KEK: {e}"),
                    "Verify write permissions in state directory.",
                )
            })?;
    Ok(keypair.derive_aead_key(LAKE_KEK_DOMAIN))
}

fn cluster_secrets(
    relational: &ServerRelational,
    state_dir: &Path,
    trust: BackendTrust<'_>,
) -> Result<(ClusterSecrets, Arc<dyn KeyPort>), CodedError> {
    let port = keys::open_back_end(state_dir, trust.keys_config)?;
    let secrets = keys::open_secrets(relational, port.as_ref(), LAKE_KEK_DOMAIN)?;
    Ok((secrets, port))
}

/// The cluster profiles keep jobs and leases in the shared database, so every replica sees
/// the same writer lease. The operator realm connects as its own database role.
fn connect_cluster_database(
    postgres_dsn: &str,
    operator_postgres_dsn: &str,
    policy: BackendTransportPolicy,
    ca_pem: Option<&str>,
) -> Result<
    (
        ServerRelational,
        ServerOperatorKv,
        Arc<dyn JobPort + Send + Sync>,
    ),
    CodedError,
> {
    let token_use_timeout_ms = limits()?.server.federation.token_use_timeout_ms;
    let store = ServerRelational::connect_postgres_store(
        postgres_dsn,
        policy,
        ca_pem,
        token_use_timeout_ms,
    )?;
    let operator_kv = ServerOperatorKv::connect_postgres(
        &store,
        postgres_dsn,
        operator_postgres_dsn,
        policy,
        ca_pem,
    )?;
    let jobs: Arc<dyn JobPort + Send + Sync> = store.clone();
    Ok((ServerRelational::Postgres(store), operator_kv, jobs))
}

fn lock_state_dir(state_dir: &Path) -> Result<DirLock, CodedError> {
    create_state_dir(state_dir)?;
    DirLock::acquire(state_dir)
}

pub(super) fn limits() -> Result<grdr_schema::limits::LimitsConfig, CodedError> {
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
