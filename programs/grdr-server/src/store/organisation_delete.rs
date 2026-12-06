// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Organisation deletion (design 21 s13, design 20 s5.7): a request moves the organisation to
//! `deleting`, where the owner can still export and cancel. When the cancel window ends every
//! replica refuses the organisation's writes; once `shred_fence_s` has also passed and no legal
//! hold pins it, the tenant plane destroys its credentials and key, then deletes its rows, files
//! and blobs. The operator only changes the lifecycle state and audits it: holds and the shred
//! run behind [`TenantPort`], which never hands tenant content back.

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use grdr_model::CodedError;
use grdr_model::error::{CODE_CONFLICT, CODE_STORE_IO};
use grdr_ports::OrgId;
use grdr_ports::operator_namespaces::OPERATOR_SHRED_CLAIMS;

use super::kv::Expect;
use super::operator_state::{OperatorPlaneState, ShredOutcome};
use super::organisation::{
    CODE_ORGANISATION_CONFIRMATION, CODE_ORGANISATION_HELD, CODE_ORGANISATION_SECOND_OPERATOR,
    CODE_ORGANISATION_SHRED_EARLY, DeletionProposal, LifecycleChange, Organisation,
    OrganisationState, PendingDeletion,
};
use crate::connect_error::ApiError;

const SECONDS_PER_DAY: i64 = 86_400;
const SECONDS_PER_HOUR: i64 = 3_600;

/// Which replica runs an organisation's shred, so two replicas never shred it at once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ShredClaim {
    holder: String,
    until: Timestamp,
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
        let record = self.organisation_directory.existing(&org)?;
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
                    return Ok(self
                        .change_organisation(
                            &org,
                            LifecycleChange::ProposeDeletion,
                            actor,
                            "operator.organisation.deletion_proposed",
                            |_| {
                                format!(
                                    "Asked for the deletion of organisation {org}; a second operator must confirm"
                                )
                            },
                        )
                        .await?);
                }
            }
        }
        let shred_after = after(
            now,
            i64::from(self.limits.server.tenancy.deletion_cancel_window_days),
            SECONDS_PER_DAY,
        )?;
        Ok(self
            .change_organisation(
                &org,
                LifecycleChange::RequestDeletion { shred_after },
                actor,
                "operator.organisation.deletion_requested",
                |_| {
                    format!(
                        "Requested deletion of organisation {org}; it is shredded after {shred_after}"
                    )
                },
            )
            .await?)
    }

    fn proposal_lapsed(&self, proposal: &DeletionProposal, now: Timestamp) -> bool {
        let hours = i64::from(self.limits.server.tenancy.deletion_proposal_hours);
        after(proposal.proposed_at, hours, SECONDS_PER_HOUR).is_ok_and(|expiry| expiry <= now)
    }

    fn fence(&self) -> i64 {
        i64::try_from(self.limits.server.tenancy.shred_fence_s).unwrap_or(i64::MAX)
    }

    /// When the shred may purge: the cancel window's end plus `shred_fence_s`, so requests every
    /// replica admitted before the window ended have finished.
    fn purge_after(&self, pending: &PendingDeletion) -> Result<Timestamp, CodedError> {
        after(pending.shred_after, self.fence(), 1)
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
        if self
            .organisation_directory
            .existing(&org)?
            .writes_fenced(Timestamp::now())
        {
            return Err(CodedError::new(
                CODE_CONFLICT,
                "The organisation's cancel window has ended; it is being shredded.",
                "Nothing can be restored once the cancel window has ended.",
            )
            .into());
        }
        Ok(self
            .change_organisation(
                &org,
                LifecycleChange::CancelDeletion,
                actor,
                "operator.organisation.deletion_cancelled",
                |_| format!("Cancelled the deletion of organisation {org}"),
            )
            .await?)
    }

    /// Shreds every organisation whose cancel window and fence have ended, and drops what this
    /// replica still holds for organisations already shredded. An organisation under legal hold,
    /// served by another replica, or whose credentials could not be deleted waits for the next
    /// sweep.
    pub(crate) async fn sweep_deletions(&self, now: Timestamp) -> Result<Vec<OrgId>, CodedError> {
        let directory = self.organisation_directory.clone();
        let records = tokio::task::spawn_blocking(move || directory.list())
            .await
            .map_err(|err| sweep_error(&err))??;
        let mut shredded = Vec::new();
        for record in records {
            let outcome = match record.state {
                OrganisationState::Deleting
                    if record
                        .deletion
                        .as_ref()
                        .and_then(|pending| self.purge_after(pending).ok())
                        .is_some_and(|purge_after| purge_after <= now) =>
                {
                    match self.shred_organisation(&record.id, now).await {
                        Ok(Some(_)) => {
                            shredded.push(record.id.clone());
                            Ok(())
                        }
                        Ok(None) => Ok(()),
                        Err(err) => Err(err.reason().to_owned()),
                    }
                }
                OrganisationState::Deleted => match self.tenant_port() {
                    Ok(port) => port.forget(&record.id).await.map_err(|err| err.code),
                    Err(err) => Err(err.code),
                },
                _ => Ok(()),
            };
            if let Err(reason) = outcome {
                tracing::warn!(organisation = %record.id, %reason, "Organisation shred deferred");
            }
        }
        Ok(shredded)
    }

    /// Shreds one organisation; `None` when another replica holds its shred or serves it.
    pub(crate) async fn shred_organisation(
        &self,
        org: &OrgId,
        now: Timestamp,
    ) -> Result<Option<Organisation>, ApiError> {
        let lock = self.delete_lock_for(org);
        let _guard = lock.lock().await;
        let record = self.organisation_directory.existing(org)?;
        if record.state == OrganisationState::Deleted {
            return Ok(Some(record));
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
        let port = self.tenant_port()?;
        self.refuse_held(org).await?;
        if !self.claim_shred(org, now)? {
            return Ok(None);
        }
        let shred = self.shred_claimed(org, now, &actor, port.as_ref()).await;
        if let Err(err) = self.release_shred_claim(org) {
            tracing::warn!(organisation = %org, code = %err.code, "Shred claim not released");
        }
        shred
    }

    async fn shred_claimed(
        &self,
        org: &OrgId,
        now: Timestamp,
        actor: &str,
        port: &dyn super::operator_state::TenantPort,
    ) -> Result<Option<Organisation>, ApiError> {
        let intent = self
            .record_operator_audit(
                actor,
                "operator.organisation.shred_started",
                &format!(
                    "Shredding organisation {org}: delivery credentials and key first, then its rows, files and blobs"
                ),
                org.as_str(),
            )
            .await?;
        match port.shred(org).await {
            Ok(ShredOutcome::RowsDeleted) => {}
            Ok(ShredOutcome::ServedElsewhere) => {
                self.record_operator_abort(&intent).await;
                return Ok(None);
            }
            Err(err) => {
                self.record_operator_abort(&intent).await;
                return Err(err.into());
            }
        }
        self.remove_deployment_keys(org)?;
        let tombstone = self
            .change_organisation(
                org,
                LifecycleChange::Shred { now },
                actor,
                "operator.organisation.deleted",
                |_| {
                    format!(
                        "Deleted organisation {org}: credentials and key material destroyed, rows deleted. \
                         Crypto-shredding is not available (#143), so database backups and history keep the rows until they expire"
                    )
                },
            )
            .await?;
        tracing::info!(
            operator = %actor,
            organisation = %org,
            "Organisation key destroyed and rows deleted; backups keep them until they expire"
        );
        Ok(Some(tombstone))
    }

    /// Takes the deployment-wide shred claim for `org` in the operator store; false while
    /// another replica holds an unexpired claim.
    fn claim_shred(&self, org: &OrgId, now: Timestamp) -> Result<bool, CodedError> {
        let claim = ShredClaim {
            holder: self.replica_id.clone(),
            until: after(now, self.fence().max(1), 1)?,
        };
        let expect = match self
            .kv
            .get::<ShredClaim>(OPERATOR_SHRED_CLAIMS, org.as_str())
            .map_err(kv_error)?
        {
            None => Expect::Absent,
            Some(held) if held.value.holder == claim.holder || held.value.until <= now => {
                Expect::Version(held.version)
            }
            Some(_) => return Ok(false),
        };
        match self
            .kv
            .put(OPERATOR_SHRED_CLAIMS, org.as_str(), expect, &claim)
        {
            Ok(_) => Ok(true),
            Err(super::kv::KvError::Mismatch { .. }) => Ok(false),
            Err(err) => Err(kv_error(err)),
        }
    }

    fn release_shred_claim(&self, org: &OrgId) -> Result<(), CodedError> {
        self.kv
            .delete(OPERATOR_SHRED_CLAIMS, org.as_str())
            .map_err(kv_error)
    }

    async fn refuse_held(&self, org: &OrgId) -> Result<(), CodedError> {
        let holds = self.tenant_port()?.hold_ids(org).await?;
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

fn kv_error(err: super::kv::KvError) -> CodedError {
    match err {
        super::kv::KvError::Storage(coded) => coded,
        super::kv::KvError::Mismatch { .. } => CodedError::new(
            CODE_CONFLICT,
            "Another replica changed the organisation's shred claim.",
            "The next sweep retries the shred.",
        ),
    }
}

fn sweep_error(err: &tokio::task::JoinError) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("Reading the organisation directory failed: {err}"),
        "The next sweep retries.",
    )
}

fn second_operator_required() -> CodedError {
    CodedError::new(
        CODE_ORGANISATION_SECOND_OPERATOR,
        "You already asked for this deletion; a different operator must confirm it.",
        "Ask another operator to delete the organisation, or cancel the request.",
    )
}
