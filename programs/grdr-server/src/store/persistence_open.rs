// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::io::Read;
use std::path::Path;

use grdr_bus_log::SqliteLogBus;
use grdr_bus_nats::{NatsConfig, NatsJetStreamBus};
use grdr_model::{CodedError, error::CODE_STORE_IO};
use grdr_ports::{OrgId, SchemaApply};
use grdr_rel_postgres::{CODE_PG_CONFIG, PostgresRelationalStore};
use grdr_rel_sqlite::SqliteRelationalStore;

use super::{EmbeddedStorage, ServerBus, ServerRelational};
use crate::store::StorageBackend;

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
        let store = SqliteRelationalStore::open(
            &dir.join(grdr_server_config::state_layout::RELATIONAL_FILE),
        )?;
        store.bind_organisation(org)?;
        let relational = ServerRelational::Sqlite(store);
        let bus = ServerBus::Log(SqliteLogBus::open(
            &dir.join(grdr_server_config::state_layout::BUS_FILE),
        )?);
        Self::open_with_adapters(
            dir,
            &dir.join(grdr_server_config::state_layout::BLOBS_DIR),
            relational,
            bus,
            org,
        )
    }

    pub(crate) fn open_ha(
        state_dir: &Path,
        object_store_dir: &Path,
        postgres_dsn: &str,
        org: &OrgId,
        ca_pem: Option<&str>,
    ) -> Result<Self, CodedError> {
        create_state_dir(state_dir)?;
        let relational = ServerRelational::connect_postgres(postgres_dsn, ca_pem)?;
        if let ServerRelational::Postgres(pg) = &relational {
            pg.verify_tenant_role()?;
        }
        let bus = ServerBus::Log(SqliteLogBus::open(
            &state_dir.join(grdr_server_config::state_layout::BUS_FILE),
        )?);
        Self::open_with_adapters(state_dir, object_store_dir, relational, bus, org)
    }

    pub(crate) fn open_distributed(
        state_dir: &Path,
        object_store_dir: &Path,
        postgres_dsn: &str,
        nats_url: &str,
        org: &OrgId,
        ca_pem: Option<&str>,
        bus_credentials: Option<&str>,
    ) -> Result<Self, CodedError> {
        create_state_dir(state_dir)?;
        let relational = ServerRelational::connect_postgres(postgres_dsn, ca_pem)?;
        if let ServerRelational::Postgres(pg) = &relational {
            pg.verify_tenant_role()?;
        }
        let nats_cfg = NatsConfig::for_server(nats_url, ca_pem, bus_credentials)?;
        let bus = ServerBus::Nats(NatsJetStreamBus::connect(nats_cfg)?);
        Self::open_with_adapters(state_dir, object_store_dir, relational, bus, org)
    }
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
