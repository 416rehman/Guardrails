// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Destroying a shredded organisation's key, rows, files, blobs and delivery credentials, on the
//! replica that runs the shred and again on every replica that served the organisation.

use std::fs;
use std::path::{Path, PathBuf};

use grdr_blob::FilesystemBlobStore;
use grdr_lake::LocalLakeKek;
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{OrgId, SingleCtx};
use grdr_rel_postgres::{PostgresConfig, PostgresRelationalStore};
use grdr_rel_sqlite::{SqliteRelationalStore, purge_organisation_file};
use grdr_server_config::state_layout;

use super::StorageBackend;
use super::operator_state::OperatorPlaneState;
use super::outbox::OutboxWorker;
use super::profile::organisation_state_dir;
use super::surfaces_respond_store;

const PER_ORG_STATE_FILES: &[&str] = &[
    state_layout::SIGNING_KEY_FILE,
    state_layout::FEDERATION_FILE,
    state_layout::DEPLOYMENT_ID_FILE,
    state_layout::RESPOND_FILE,
];
const ORGANISATION_SQLITE_FILES: &[&str] = &[
    state_layout::JOBS_FILE,
    state_layout::BUS_FILE,
    state_layout::LAKE_CATALOGUE_FILE,
    state_layout::OUTBOX_JOBS_FILE,
];

impl OperatorPlaneState {
    pub(super) fn tenant_postgres(&self, dsn: &str) -> Result<PostgresRelationalStore, CodedError> {
        let cfg = PostgresConfig::parse_verified_dsn(dsn)?
            .with_default_ca_cert_pem(self.boot_ca_pem.as_deref());
        PostgresRelationalStore::connect(cfg)
    }

    /// The directory holding the organisation's key and local state on this replica.
    pub(super) fn organisation_dir(&self, org: &OrgId) -> Result<Option<PathBuf>, CodedError> {
        Ok(match &self.backend {
            StorageBackend::Memory => None,
            StorageBackend::Disk(dir) => Some(dir.clone()),
            StorageBackend::Ha { state_dir, .. }
            | StorageBackend::Distributed { state_dir, .. } => {
                if org == self.org_id() {
                    Some(state_dir.clone())
                } else {
                    Some(organisation_state_dir(state_dir, org)?)
                }
            }
        })
    }

    /// Deletes the organisation's delivery credentials, stops serving it on this replica and
    /// destroys its key. Credentials go first: once the key and rows are gone nothing names them.
    pub(super) async fn release_organisation(&self, org: &OrgId) -> Result<(), CodedError> {
        OutboxWorker::shred_organisation_workers(org).await?;
        self.require_purge_control(org, true).await;
        if let Some(dir) = self.organisation_dir(org)? {
            LocalLakeKek::open(&dir)?.destroy()?;
        }
        Ok(())
    }

    pub(super) fn purge_organisation_data(&self, org: &OrgId) -> Result<(), CodedError> {
        surfaces_respond_store::purge_persisted_respond_for_org(&self.backend, org)?;
        let ctx = SingleCtx::new(org.clone());
        match &self.backend {
            StorageBackend::Memory => return Ok(()),
            StorageBackend::Disk(dir) => {
                let rel = dir.join(state_layout::RELATIONAL_FILE);
                if rel.is_file() {
                    SqliteRelationalStore::open(&rel)?.purge_organisation(&ctx)?;
                }
                FilesystemBlobStore::open(&dir.join(state_layout::BLOBS_DIR))?
                    .purge_organisation(org)?;
            }
            StorageBackend::Ha {
                postgres_dsn,
                object_store_dir,
                ..
            }
            | StorageBackend::Distributed {
                postgres_dsn,
                object_store_dir,
                ..
            } => {
                FilesystemBlobStore::open(object_store_dir)?.purge_organisation(org)?;
                self.tenant_postgres(postgres_dsn)?
                    .purge_organisation(&ctx)?;
            }
        }
        if let StorageBackend::Distributed { nats_url, .. } = &self.backend {
            self.purge_nats(nats_url, org)?;
        }
        match self.organisation_dir(org)? {
            Some(dir) => purge_local_files(&dir, org),
            None => Ok(()),
        }
    }

    fn purge_nats(&self, nats_url: &str, org: &OrgId) -> Result<(), CodedError> {
        let cfg = grdr_bus_nats::NatsConfig::for_server(
            nats_url,
            self.boot_ca_pem.as_deref(),
            self.boot_bus_credentials
                .as_deref()
                .map(|secret| secret.as_str()),
        )?;
        grdr_bus_nats::NatsJetStreamBus::connect(cfg)?.purge_organisation(org)?;
        Ok(())
    }

    /// Runs on every replica for an organisation another replica already shredded. A replica
    /// that still holds the organisation's key served it, so writes it admitted may have landed
    /// after the shred's purge: it purges the shared stores again before dropping its own state.
    pub(super) async fn forget_local(&self, org: &OrgId) -> Result<(), CodedError> {
        self.require_purge_control(org, true).await;
        if org == self.org_id() {
            return Ok(());
        }
        if let Some(dir) = self.organisation_dir(org)?
            && dir.join(state_layout::LAKE_KEK_FILE).is_file()
        {
            self.release_organisation(org).await?;
            self.purge_organisation_data(org)?;
        }
        Ok(())
    }
}

fn purge_local_files(dir: &Path, org: &OrgId) -> Result<(), CodedError> {
    for name in ORGANISATION_SQLITE_FILES {
        purge_organisation_file(&dir.join(name), org)?;
    }
    for path in PER_ORG_STATE_FILES.iter().map(|name| dir.join(name)) {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(removal_failed(&path, &err)),
        }
    }
    let secrets = dir.join(state_layout::OUTBOX_SECRETS_DIR);
    match fs::remove_dir_all(&secrets) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(removal_failed(&secrets, &err)),
    }
}

fn removal_failed(path: &Path, err: &std::io::Error) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!(
            "Removing deleted organisation state {}: {err}",
            path.display()
        ),
        "Verify state directory permissions.",
    )
}
