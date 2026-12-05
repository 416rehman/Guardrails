// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Organisation deletion (design 21 s13, design 20 s5.7): a request moves the organisation to
//! `deleting`, where the owner can still export and cancel. When the cancel window ends every
//! replica refuses the organisation's writes; once `shred_fence_s` has also passed and no legal
//! hold pins it, the shred sweep destroys its credentials and key, then its rows, files and blobs.

use jiff::{SignedDuration, Timestamp};

use grdr_lake::catalogue_active_hold_ids;
use grdr_model::CodedError;
use grdr_model::error::{CODE_CONFLICT, CODE_NOT_FOUND, CODE_STORE_IO};
use grdr_ports::{KvSnapshotRepo as _, OrgId, SingleCtx, TenantCtx};
use grdr_rel_sqlite::SqliteRelationalStore;
use grdr_server_config::state_layout;
use serde::Deserialize;

use super::StorageBackend;
use super::operator_state::OperatorPlaneState;
use super::organisation::{
    CODE_ORGANISATION_CONFIRMATION, CODE_ORGANISATION_HELD, CODE_ORGANISATION_SECOND_OPERATOR,
    CODE_ORGANISATION_SHRED_EARLY, DeletionProposal, LifecycleChange, Organisation,
    OrganisationState, PendingDeletion,
};
use crate::connect_error::ApiError;

const SECONDS_PER_DAY: i64 = 86_400;
const SECONDS_PER_HOUR: i64 = 3_600;
const SURFACES_KEY: &str = "surfaces";
const STATE_NAMESPACE: &str = "server_state";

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
    /// With `deletion_approvers = 2`, the first operator's request is recorded as a proposal and
    /// a different operator's request moves the organisation to `deleting`. Nothing is destroyed
    /// until the cancel window ends.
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
        let now = Timestamp::now();
        if self.limits.server.tenancy.deletion_approvers > 1 {
            let standing = record
                .deletion_proposal
                .as_ref()
                .filter(|proposal| !self.proposal_lapsed(proposal, now));
            match standing {
                Some(proposal) if proposal.proposed_by != actor => {}
                Some(_) => return Err(second_operator_required().into()),
                None => {
                    return Ok(self.change_organisation(
                        &org,
                        LifecycleChange::ProposeDeletion,
                        actor,
                        "operator.organisation.deletion_proposed",
                        |_| {
                            format!(
                                "Asked for the deletion of organisation {org}; a second operator must confirm"
                            )
                        },
                    )?);
                }
            }
        }
        let shred_after = after(
            now,
            i64::from(self.limits.server.tenancy.deletion_cancel_window_days),
            SECONDS_PER_DAY,
        )?;
        Ok(self.change_organisation(
            &org,
            LifecycleChange::RequestDeletion { shred_after },
            actor,
            "operator.organisation.deletion_requested",
            |_| {
                format!(
                    "Requested deletion of organisation {org}; it is shredded after {shred_after}"
                )
            },
        )?)
    }

    fn proposal_lapsed(&self, proposal: &DeletionProposal, now: Timestamp) -> bool {
        let hours = i64::from(self.limits.server.tenancy.deletion_proposal_hours);
        after(proposal.proposed_at, hours, SECONDS_PER_HOUR).is_ok_and(|expiry| expiry <= now)
    }

    /// When the shred may purge: the cancel window's end plus `shred_fence_s`, so requests every
    /// replica admitted before the window ended have finished.
    fn purge_after(&self, pending: &PendingDeletion) -> Result<Timestamp, CodedError> {
        let fence = i64::try_from(self.limits.server.tenancy.shred_fence_s).unwrap_or(i64::MAX);
        after(pending.shred_after, fence, 1)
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

    /// Withdraws a deletion proposal, or returns an organisation in `deleting` to the state it
    /// had, until the cancel window ends.
    pub(crate) async fn cancel_deletion(
        &self,
        raw_org_id: &str,
        actor: &str,
    ) -> Result<Organisation, ApiError> {
        let org = OrgId::new(raw_org_id.to_owned())?;
        let lock = self.delete_lock_for(&org);
        let _guard = lock.lock().await;
        if self.existing(&org)?.writes_fenced(Timestamp::now()) {
            return Err(CodedError::new(
                CODE_CONFLICT,
                "The organisation's cancel window has ended; it is being shredded.",
                "Nothing can be restored once the cancel window has ended.",
            )
            .into());
        }
        Ok(self.change_organisation(
            &org,
            LifecycleChange::CancelDeletion,
            actor,
            "operator.organisation.deletion_cancelled",
            |_| format!("Cancelled the deletion of organisation {org}"),
        )?)
    }

    /// Shreds every organisation whose cancel window and fence have ended, and removes what this
    /// replica still holds for organisations another replica already shredded. An organisation
    /// under legal hold, or one whose credentials could not be deleted, waits for the next sweep.
    pub(crate) async fn sweep_deletions(&self, now: Timestamp) -> Result<Vec<OrgId>, CodedError> {
        let mut shredded = Vec::new();
        for record in self.organisation_directory.list()? {
            let outcome = match record.state {
                OrganisationState::Deleting
                    if record
                        .deletion
                        .as_ref()
                        .and_then(|pending| self.purge_after(pending).ok())
                        .is_some_and(|purge_after| purge_after <= now) =>
                {
                    self.shred_organisation(&record.id, now)
                        .await
                        .map(|_| shredded.push(record.id.clone()))
                        .map_err(|err| err.reason().to_owned())
                }
                OrganisationState::Deleted => self
                    .forget_local(&record.id)
                    .await
                    .map_err(|err| err.code.clone()),
                _ => Ok(()),
            };
            if let Err(reason) = outcome {
                tracing::warn!(organisation = %record.id, %reason, "Organisation shred deferred");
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
                CODE_CONFLICT,
                "Only an organisation pending deletion can be shredded.",
                "Request the deletion first.",
            )
            .into());
        };
        let purge_after = self.purge_after(pending)?;
        if now < purge_after {
            return Err(CodedError::new(
                CODE_ORGANISATION_SHRED_EARLY,
                format!(
                    "The organisation can be cancelled until {}; it is shredded after {purge_after}.",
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
            format!("Shredding organisation {org}: credentials and key first, then rows, files and blobs"),
        )?;
        self.release_organisation(org).await?;
        self.purge_organisation_data(org)?;
        self.require_purge_control(org, false).await;
        self.remove_deployment_keys(org)?;
        let tombstone = self.change_organisation(
            org,
            LifecycleChange::Shred { now },
            &actor,
            "operator.organisation.deleted",
            |_| format!("Deleted organisation {org} and destroyed its key material"),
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
}

fn after(start: Timestamp, count: i64, unit_seconds: i64) -> Result<Timestamp, CodedError> {
    start
        .checked_add(SignedDuration::from_secs(
            count.saturating_mul(unit_seconds),
        ))
        .map_err(|err| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Computing an organisation deletion date failed: {err}"),
                "Check the server.tenancy deletion limits in limits.toml.",
            )
        })
}

fn second_operator_required() -> CodedError {
    CodedError::new(
        CODE_ORGANISATION_SECOND_OPERATOR,
        "You already asked for this deletion; a different operator must confirm it.",
        "Ask another operator to delete the organisation, or cancel the request.",
    )
}
