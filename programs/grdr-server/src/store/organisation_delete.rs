// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::path::{Path, PathBuf};

use grdr_blob::FilesystemBlobStore;
use grdr_lake::LocalLakeKek;
use grdr_model::CodedError;
use grdr_model::error::{CODE_NOT_FOUND, CODE_STORE_IO};
use grdr_ports::{OrgId, SingleCtx};
use grdr_rel_postgres::{PostgresConfig, PostgresRelationalStore};
use grdr_rel_sqlite::SqliteRelationalStore;
use rusqlite::{Connection, params};

use grdr_server_config::state_layout;

use super::StorageBackend;
use super::operator_state::OperatorPlaneState;
use super::organisation::{Organisation, OrganisationState};
use super::profile::{CODE_STORE_PROFILE_MISMATCH, organisation_state_dir};
use super::surfaces_respond_store;
use crate::connect_error::ApiError;

const PER_ORG_STATE_FILES: &[&str] = &[
    state_layout::SIGNING_KEY_FILE,
    state_layout::FEDERATION_FILE,
    state_layout::DEPLOYMENT_ID_FILE,
    state_layout::RESPOND_FILE,
];
const SECONDARY_SQLITE_PREFIXES: &[&str] = &[
    state_layout::JOBS_FILE,
    state_layout::BUS_FILE,
    state_layout::LAKE_CATALOGUE_FILE,
    state_layout::OUTBOX_JOBS_FILE,
];
const EMBEDDED_OUTBOX_TABLES: &[&str] = &[
    "outbox_local_revision",
    "outbox_destination",
    "outbox_dlq",
    "outbox_org_egress",
    "outbox_delivery_stats",
    "feed_log",
    "feed_cursor",
    "outbox_cursor",
    "outbox_local_organisation",
];

impl OperatorPlaneState {
    /// Suspends if active, shreds the organisation key, purges rows and blobs, and writes a tombstone.
    pub(crate) async fn delete_organisation(
        &self,
        raw_org_id: &str,
        actor: &str,
    ) -> Result<Organisation, ApiError> {
        let org = OrgId::new(raw_org_id.to_owned())?;
        let lock = self.delete_lock_for(&org);
        let _guard = lock.lock().await;
        let record = self.organisation_directory.get(&org)?.ok_or_else(|| {
            CodedError::new(
                CODE_NOT_FOUND,
                "Organisation does not exist.",
                "Check the organisation identifier.",
            )
        })?;
        if record.state == OrganisationState::Deleted {
            return Ok(record);
        }
        if record.state == OrganisationState::Active {
            self.organisation_directory
                .transition(&org, OrganisationState::Suspended, actor)?;
        }
        self.organisation_directory
            .transition(&org, OrganisationState::Deleting, actor)?;
        let _ = self.org_lifecycle_tx.send(org.clone());

        self.require_purge_control(&org, true).await;
        self.purge_organisation_data(&org).await?;
        self.require_purge_control(&org, false).await;
        self.remove_deployment_keys(&org)?;

        let tombstone =
            self.organisation_directory
                .transition(&org, OrganisationState::Deleted, actor)?;
        self.record_org_audit(
            "operator.organisation.deleted",
            actor,
            &org,
            format!("Deleted organisation {} and destroyed key material", org),
        )?;
        tracing::info!(
            code = "GRDR-OPR-ORG-DELETED",
            operator = %actor,
            organisation = %org,
            "Organisation cryptographic key destroyed and tenant data purged"
        );
        Ok(tombstone)
    }

    async fn purge_organisation_data(&self, org: &OrgId) -> Result<(), CodedError> {
        surfaces_respond_store::purge_persisted_respond_for_org(&self.backend, org)?;
        match &self.backend {
            StorageBackend::Memory => Ok(()),
            StorageBackend::Disk(dir) => self.purge_disk_organisation(dir, org),
            StorageBackend::Ha {
                postgres_dsn,
                object_store_dir,
                state_dir,
            }
            | StorageBackend::Distributed {
                postgres_dsn,
                object_store_dir,
                state_dir,
                nats_url: _,
            } => self.purge_shared_organisation(postgres_dsn, object_store_dir, state_dir, org),
        }
    }

    fn purge_disk_organisation(&self, dir: &Path, org: &OrgId) -> Result<(), CodedError> {
        if org != self.org_id() {
            return Err(CodedError::new(
                CODE_STORE_PROFILE_MISMATCH,
                "This storage profile holds only its own organisation.",
                "Delete the organisation on the server that hosts it.",
            ));
        }
        let ctx = SingleCtx::new(org.clone());
        let rel_path = dir.join(state_layout::RELATIONAL_FILE);
        if rel_path.is_file() {
            let store = SqliteRelationalStore::open(&rel_path)?;
            let _ = store.purge_organisation(&ctx)?;
        }
        purge_embedded_outbox_rows(&dir.join(state_layout::OUTBOX_JOBS_FILE), org)?;
        FilesystemBlobStore::open(&dir.join(state_layout::BLOBS_DIR))?.purge_organisation(org)?;
        LocalLakeKek::open(dir)?.destroy()?;
        cleanup_state_files(dir, false)?;
        Ok(())
    }

    fn purge_shared_organisation(
        &self,
        postgres_dsn: &str,
        object_store_dir: &Path,
        root_state_dir: &Path,
        org: &OrgId,
    ) -> Result<(), CodedError> {
        let org_state_dir = if org == self.org_id() {
            root_state_dir.to_path_buf()
        } else {
            organisation_state_dir(root_state_dir, org)?
        };
        FilesystemBlobStore::open(object_store_dir)?.purge_organisation(org)?;
        let pg_cfg = PostgresConfig::parse_verified_dsn(postgres_dsn)?
            .with_default_ca_cert_pem(self.boot_ca_pem.as_deref());
        PostgresRelationalStore::connect(pg_cfg)?
            .purge_organisation(&SingleCtx::new(org.clone()))?;
        LocalLakeKek::open(&org_state_dir)?.destroy()?;
        cleanup_state_files(&org_state_dir, org != self.org_id())?;
        Ok(())
    }
}

fn purge_embedded_outbox_rows(path: &Path, org: &OrgId) -> Result<(), CodedError> {
    if !path.is_file() {
        return Ok(());
    }
    let map_err = |err: rusqlite::Error| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Purging embedded outbox rows failed: {err}"),
            "Verify outbox SQLite permissions.",
        )
    };
    let mut conn = Connection::open(path).map_err(map_err)?;
    let tx = conn.transaction().map_err(map_err)?;
    for table in EMBEDDED_OUTBOX_TABLES {
        let _ = tx.execute(
            &format!("DELETE FROM {table} WHERE organisation_id = ?1"),
            params![org.as_str()],
        );
    }
    tx.commit().map_err(map_err)?;
    Ok(())
}

fn cleanup_state_files(dir: &Path, remove_sqlite_dbs: bool) -> Result<(), CodedError> {
    let mut targets: Vec<PathBuf> = PER_ORG_STATE_FILES
        .iter()
        .map(|name| dir.join(name))
        .collect();
    if remove_sqlite_dbs {
        for base in SECONDARY_SQLITE_PREFIXES {
            targets.push(dir.join(base));
            targets.push(dir.join(format!("{base}-wal")));
            targets.push(dir.join(format!("{base}-shm")));
        }
    }
    for path in targets {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CodedError::new(
                    CODE_STORE_IO,
                    format!(
                        "Removing deleted organisation file {}: {err}",
                        path.display()
                    ),
                    "Verify state directory permissions.",
                ));
            }
        }
    }
    Ok(())
}
