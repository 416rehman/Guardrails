// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Backend-specific signing key, storage, directory, and stale tombstone initialization.

use std::path::Path;
use std::sync::Arc;

use grdr_crypto::{SigningKeypair, load_or_create_keypair};
use grdr_model::{CodedError, error::CODE_STORE_IO};
use grdr_ports::operator_namespaces::OPERATOR_DISK_PURGES;
use grdr_ports::{OperatorKvRepo as _, OrgId};
use grdr_server_config::dir_lock::DirLock;
use grdr_server_config::state_layout;

use super::super::operator_state::OperatorPlaneState;
use super::super::organisation::{Organisation, OrganisationDirectory};
use super::super::organisation_purge;
use super::super::persistence::{EmbeddedStorage, LeaseStart};
use super::super::{BackendTrust, StorageBackend};

pub(super) fn open_signing_key_and_storage(
    backend: &StorageBackend,
    organisation: &Organisation,
    operator_plane: &OperatorPlaneState,
    trust: BackendTrust<'_>,
    lease_start: LeaseStart,
    reused_dir_lock: Option<Arc<DirLock>>,
) -> Result<(SigningKeypair, Option<Arc<EmbeddedStorage>>), CodedError> {
    let org = &organisation.id;
    let policy = backend.transport_policy()?;
    match backend {
        StorageBackend::Memory => Ok((
            SigningKeypair::generate().map_err(|e| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Failed generating ephemeral signing key: {e}"),
                    "Check OS entropy availability.",
                )
            })?,
            None,
        )),
        StorageBackend::Disk(dir) => {
            if organisation.has_tenant_data() {
                reconcile_stale_disk_tombstones(dir, org, operator_plane)?;
            }
            let signing_key = load_or_create_keypair(&dir.join(state_layout::SIGNING_KEY_FILE))
                .map_err(|e| {
                    CodedError::new(
                        CODE_STORE_IO,
                        format!("Failed initializing server signing key: {e}"),
                        "Verify write permissions in --data-dir.",
                    )
                })?;
            let store = match reused_dir_lock {
                Some(dir_lock) => EmbeddedStorage::open_with_dir_lock(dir, org, dir_lock)?,
                None => EmbeddedStorage::open(dir, org)?,
            };
            Ok((signing_key, Some(Arc::new(store))))
        }
        StorageBackend::Ha {
            postgres_dsn,
            object_store_dir,
            state_dir,
        } => {
            let keys_state_dir = keys_state_dir(operator_plane, state_dir);
            let cluster = EmbeddedStorage::open_ha(
                state_dir,
                keys_state_dir,
                object_store_dir,
                postgres_dsn,
                org,
                policy,
                trust,
                lease_start,
            )?;
            Ok((cluster.signing_key, Some(Arc::new(cluster.storage))))
        }
        StorageBackend::Distributed {
            postgres_dsn,
            nats_url,
            object_store_dir,
            state_dir,
        } => {
            let keys_state_dir = keys_state_dir(operator_plane, state_dir);
            let cluster = EmbeddedStorage::open_distributed(
                state_dir,
                keys_state_dir,
                object_store_dir,
                postgres_dsn,
                nats_url,
                org,
                policy,
                trust,
                lease_start,
            )?;
            Ok((cluster.signing_key, Some(Arc::new(cluster.storage))))
        }
    }
}

fn keys_state_dir<'a>(operator_plane: &'a OperatorPlaneState, fallback: &'a Path) -> &'a Path {
    match &operator_plane.backend {
        StorageBackend::Ha { state_dir, .. } | StorageBackend::Distributed { state_dir, .. } => {
            state_dir.as_path()
        }
        _ => fallback,
    }
}

pub(super) fn reconcile_stale_disk_tombstones(
    dir: &Path,
    org: &OrgId,
    operator_plane: &OperatorPlaneState,
) -> Result<(), CodedError> {
    if operator_plane
        .organisation_directory
        .get_operator_kv(OPERATOR_DISK_PURGES, org.as_str())?
        .is_some()
    {
        return Ok(());
    }
    let marker = dir.join(state_layout::ORGANISATION_DELETED_FILE);
    match std::fs::remove_file(&marker) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(organisation_purge::removal_failed(&marker, &err));
        }
    }
    grdr_lake::LocalLakeKek::open(dir)?.clear_destroyed_marker_for_new_organisation()
}

pub(super) fn open_directory(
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
