// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Organisation deletion (design 21 s13, design 20 s5.7): a request moves the organisation to
//! `deleting`, where the owner can still export and cancel; once the cancel window has passed
//! and no legal hold pins it, the shred sweep destroys its key, then its rows, files and blobs.

use std::fs;
use std::path::{Path, PathBuf};

use jiff::{SignedDuration, Timestamp};

use grdr_blob::FilesystemBlobStore;
use grdr_lake::{LocalLakeKek, catalogue_active_hold_ids};
use grdr_model::CodedError;
use grdr_model::error::{CODE_NOT_FOUND, CODE_STORE_IO};
use grdr_ports::{KvSnapshotRepo as _, OrgId, SingleCtx, TenantCtx};
use grdr_rel_postgres::{PostgresConfig, PostgresRelationalStore};
use grdr_rel_sqlite::{SqliteRelationalStore, purge_organisation_file};
use grdr_server_config::state_layout;
use serde::Deserialize;

use super::StorageBackend;
use super::operator_state::OperatorPlaneState;
use super::organisation::{
    CODE_ORGANISATION_CONFIRMATION, CODE_ORGANISATION_HELD, CODE_ORGANISATION_SHRED_EARLY,
    LifecycleChange, Organisation, OrganisationState,
};
use super::profile::organisation_state_dir;
use super::surfaces_respond_store;
use crate::connect_error::ApiError;

const SECONDS_PER_DAY: i64 = 86_400;
const SURFACES_KEY: &str = "surfaces";
const STATE_NAMESPACE: &str = "server_state";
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

#[derive(Default, Deserialize)]
struct HeldSurfaces {
    #[serde(default)]
    compliance: Option<HeldCompliance>,
}

#[derive(Default, Deserialize)]
struct HeldCompliance {
    #[serde(default)]
    legal_holds: Vec<grdr_comply::Hold>,
}

impl OperatorPlaneState {
    /// Moves the organisation to `deleting`; nothing is destroyed until the cancel window ends.
    pub(crate) async fn request_deletion(
        &self,
        raw_org_id: &str,
        confirmation: &str,
        actor: &str,
    ) -> Result<Organisation, ApiError> {
        let org = OrgId::new(raw_org_id.to_owned())?;
        if confirmation.trim() != org.as_str() {
            return Err(ApiError::invalid_argument(
                CODE_ORGANISATION_CONFIRMATION,
                "ORGANISATION_CONFIRMATION_REQUIRED",
                "Deleting an organisation needs its identifier typed as confirmation.",
                "Send `confirmation` equal to the organisation identifier.",
            ));
        }
        let lock = self.delete_lock_for(&org);
        let _guard = lock.lock().await;
        let record = self.existing(&org)?;
        if record.state == OrganisationState::Deleting {
            return Ok(record);
        }
        self.refuse_held(&org).await?;
        let window_days = i64::from(self.limits.server.tenancy.deletion_cancel_window_days);
        let shred_after = Timestamp::now()
            .checked_add(SignedDuration::from_secs(
                window_days.saturating_mul(SECONDS_PER_DAY),
            ))
            .map_err(|err| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Computing the shred date failed: {err}"),
                    "Check server.tenancy.deletion_cancel_window_days in limits.toml.",
                )
            })?;
        self.record_org_audit(
            "operator.organisation.deletion_requested",
            actor,
            &org,
            format!("Requested deletion of organisation {org}; it is shredded after {shred_after}"),
        )?;
        let record = self.organisation_directory.change(
            &org,
            LifecycleChange::RequestDeletion { shred_after },
            actor,
        )?;
        let _ = self.org_lifecycle_tx.send(org);
        Ok(record)
    }

    /// Runs the shred sweep on every replica at the tenancy confirm interval.
    pub(crate) fn start_deletion_sweep(&self) {
        let plane = self.clone();
        let every =
            std::time::Duration::from_secs(self.limits.server.tenancy.confirm_interval_s.max(1));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(every);
            loop {
                ticker.tick().await;
                if let Err(err) = plane.sweep_deletions(Timestamp::now()).await {
                    tracing::warn!(code = %err.code, "Organisation deletion sweep failed");
                }
            }
        });
    }

    pub(crate) async fn cancel_deletion(
        &self,
        raw_org_id: &str,
        actor: &str,
    ) -> Result<Organisation, ApiError> {
        let org = OrgId::new(raw_org_id.to_owned())?;
        let lock = self.delete_lock_for(&org);
        let _guard = lock.lock().await;
        self.existing(&org)?;
        self.record_org_audit(
            "operator.organisation.deletion_cancelled",
            actor,
            &org,
            format!("Cancelled the deletion of organisation {org}"),
        )?;
        let record =
            self.organisation_directory
                .change(&org, LifecycleChange::CancelDeletion, actor)?;
        let _ = self.org_lifecycle_tx.send(org);
        Ok(record)
    }

    /// Shreds every organisation whose cancel window has ended, and removes what this replica
    /// still holds locally for organisations another replica already shredded. An organisation
    /// under legal hold waits; the sweep tries again next time.
    pub(crate) async fn sweep_deletions(&self, now: Timestamp) -> Result<Vec<OrgId>, CodedError> {
        let mut shredded = Vec::new();
        for record in self.organisation_directory.list()? {
            match record.state {
                OrganisationState::Deleting
                    if record
                        .deletion
                        .as_ref()
                        .is_some_and(|pending| pending.shred_after <= now) =>
                {
                    match self.shred_organisation(&record.id, now).await {
                        Ok(_) => shredded.push(record.id),
                        Err(err) => tracing::warn!(
                            organisation = %record.id,
                            reason = %err.reason(),
                            "Organisation shred deferred"
                        ),
                    }
                }
                OrganisationState::Deleted => self.forget_local(&record.id).await?,
                _ => {}
            }
        }
        Ok(shredded)
    }

    pub(crate) async fn shred_organisation(
        &self,
        org: &OrgId,
        now: Timestamp,
    ) -> Result<Organisation, ApiError> {
        let lock = self.delete_lock_for(org);
        let _guard = lock.lock().await;
        let record = self.existing(org)?;
        if record.state == OrganisationState::Deleted {
            return Ok(record);
        }
        let Some(pending) = record
            .deletion
            .as_ref()
            .filter(|_| record.state == OrganisationState::Deleting)
        else {
            return Err(CodedError::new(
                grdr_model::error::CODE_CONFLICT,
                "Only an organisation pending deletion can be shredded.",
                "Request the deletion first.",
            )
            .into());
        };
        if now < pending.shred_after {
            return Err(CodedError::new(
                CODE_ORGANISATION_SHRED_EARLY,
                format!(
                    "The organisation can be cancelled until {}; it is shredded after that.",
                    pending.shred_after
                ),
                "Wait for the shred date, or cancel the deletion.",
            )
            .into());
        }
        let actor = pending.requested_by.clone();
        self.refuse_held(org).await?;
        self.record_org_audit(
            "operator.organisation.shred_started",
            &actor,
            org,
            format!("Shredding organisation {org}: key first, then rows, files and blobs"),
        )?;
        self.require_purge_control(org, true).await;
        self.destroy_organisation_key(org)?;
        self.purge_organisation_data(org)?;
        self.require_purge_control(org, false).await;
        self.remove_deployment_keys(org)?;
        let tombstone =
            self.organisation_directory
                .change(org, LifecycleChange::Shred { now }, &actor)?;
        self.record_org_audit(
            "operator.organisation.deleted",
            &actor,
            org,
            format!("Deleted organisation {org} and destroyed its key material"),
        )?;
        tracing::info!(
            operator = %actor,
            organisation = %org,
            "Organisation key destroyed and tenant data purged"
        );
        Ok(tombstone)
    }

    fn existing(&self, org: &OrgId) -> Result<Organisation, CodedError> {
        self.organisation_directory.get(org)?.ok_or_else(|| {
            CodedError::new(
                CODE_NOT_FOUND,
                "Organisation does not exist.",
                "Check the organisation identifier.",
            )
        })
    }

    async fn refuse_held(&self, org: &OrgId) -> Result<(), CodedError> {
        let holds = self.organisation_hold_ids(org).await?;
        if holds.is_empty() {
            return Ok(());
        }
        Err(CodedError::new(
            CODE_ORGANISATION_HELD,
            format!(
                "Legal holds pin this organisation's data: {}.",
                holds.join(", ")
            ),
            "Release the legal holds in the organisation before deleting it.",
        ))
    }

    /// Ids of the compliance and lake holds that still pin the organisation's data.
    pub(crate) async fn organisation_hold_ids(
        &self,
        org: &OrgId,
    ) -> Result<Vec<String>, CodedError> {
        let now = Timestamp::now();
        let compliance = match &self.backend {
            StorageBackend::Memory => self.in_memory_holds(org).await,
            _ => self.persisted_holds(org)?,
        };
        let mut held: Vec<String> = compliance
            .into_iter()
            .filter(|hold| hold.lifecycle != grdr_comply::HoldLifecycle::Released)
            .filter(|hold| hold.organisation == org.as_str())
            .map(|hold| hold.hold_id)
            .collect();
        if let Some(dir) = self.organisation_dir(org)? {
            held.extend(catalogue_active_hold_ids(
                &dir.join(state_layout::LAKE_CATALOGUE_FILE),
                org,
                now.as_millisecond(),
            )?);
        }
        Ok(held)
    }

    async fn in_memory_holds(&self, org: &OrgId) -> Vec<grdr_comply::Hold> {
        let ctrl = self.purge_control.lock().ok().and_then(|g| g.clone());
        match ctrl {
            Some(ctrl) => ctrl.legal_holds(org).await,
            None => Vec::new(),
        }
    }

    fn persisted_holds(&self, org: &OrgId) -> Result<Vec<grdr_comply::Hold>, CodedError> {
        let ctx = TenantCtx::Single(SingleCtx::new(org.clone()));
        let raw = match &self.backend {
            StorageBackend::Memory => None,
            StorageBackend::Disk(dir) => {
                let path = dir.join(state_layout::RELATIONAL_FILE);
                if !path.is_file() {
                    return Ok(Vec::new());
                }
                SqliteRelationalStore::open(&path)?.get_kv(&ctx, STATE_NAMESPACE, SURFACES_KEY)?
            }
            StorageBackend::Ha { postgres_dsn, .. }
            | StorageBackend::Distributed { postgres_dsn, .. } => self
                .tenant_postgres(postgres_dsn)?
                .get_kv(&ctx, STATE_NAMESPACE, SURFACES_KEY)?,
        };
        let Some(raw) = raw else {
            return Ok(Vec::new());
        };
        let surfaces: HeldSurfaces = serde_json::from_str(&raw).map_err(|err| {
            CodedError::new(
                grdr_model::error::CODE_STORE_CORRUPT,
                format!("The organisation's compliance state cannot be read: {err}"),
                "Inspect the organisation's stored compliance state before deleting it.",
            )
        })?;
        Ok(surfaces
            .compliance
            .map(|c| c.legal_holds)
            .unwrap_or_default())
    }

    fn tenant_postgres(&self, dsn: &str) -> Result<PostgresRelationalStore, CodedError> {
        let cfg = PostgresConfig::parse_verified_dsn(dsn)?
            .with_default_ca_cert_pem(self.boot_ca_pem.as_deref());
        PostgresRelationalStore::connect(cfg)
    }

    /// The directory holding the organisation's key and local state on this replica.
    fn organisation_dir(&self, org: &OrgId) -> Result<Option<PathBuf>, CodedError> {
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

    fn destroy_organisation_key(&self, org: &OrgId) -> Result<(), CodedError> {
        if let Some(dir) = self.organisation_dir(org)? {
            LocalLakeKek::open(&dir)?.destroy()?;
        }
        Ok(())
    }

    fn purge_organisation_data(&self, org: &OrgId) -> Result<(), CodedError> {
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

    /// Drops this replica's routers, leases and files for an organisation already shredded.
    async fn forget_local(&self, org: &OrgId) -> Result<(), CodedError> {
        self.require_purge_control(org, true).await;
        if org == self.org_id() {
            return Ok(());
        }
        if let Some(dir) = self.organisation_dir(org)?
            && dir.join(state_layout::LAKE_KEK_FILE).is_file()
        {
            LocalLakeKek::open(&dir)?.destroy()?;
            purge_local_files(&dir, org)?;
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
