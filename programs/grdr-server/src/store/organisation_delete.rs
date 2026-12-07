// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Organisation deletion (design 21 s13, design 20 s5.7): a request moves the organisation to
//! `deleting`, where the owner can still export and cancel. When the cancel window ends every
//! replica refuses the organisation's writes; once `shred_fence_s` has also passed and no legal
//! hold pins it, the tenant plane destroys its credentials and key, then deletes its rows, files
//! and blobs. The operator only changes the lifecycle state and audits it: holds and the shred
//! run behind [`TenantPort`], which never hands tenant content back.

use std::future::Future;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use grdr_model::CodedError;
use grdr_model::error::{CODE_CONFLICT, CODE_STORE_IO};
use grdr_ports::OrgId;
use grdr_ports::operator_namespaces::OPERATOR_SHRED_CLAIMS;

use super::kv::Expect;
use super::operator_state::{OperatorPlaneState, ShredOutcome};
use super::organisation::{
    BACKUP_LIMITATION, CODE_ORGANISATION_CONFIRMATION, CODE_ORGANISATION_SHRED_EARLY,
    DeletionQuorum, LifecycleChange, Organisation, OrganisationState, PendingDeletion,
};
use super::organisation_lifecycle::held_error;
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
        let now = self.organisation_directory.database_now()?;
        let quorum = self.deletion_quorum(now)?;
        if let DeletionQuorum::Two { proposed_since } = quorum
            && !record
                .deletion_proposal
                .as_ref()
                .is_some_and(|proposal| proposal.proposed_at > proposed_since)
        {
            return Ok(self
                .change_organisation(
                    &org,
                    LifecycleChange::ProposeDeletion { now },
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
        let shred_after = after(
            now,
            i64::from(self.limits.server.tenancy.deletion_cancel_window_days),
            SECONDS_PER_DAY,
        )?;
        Ok(self
            .change_organisation(
                &org,
                LifecycleChange::RequestDeletion {
                    shred_after,
                    quorum,
                },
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

    /// How many operators the deletion needs; with two, only a proposal made after
    /// `proposed_since` still stands.
    fn deletion_quorum(&self, now: Timestamp) -> Result<DeletionQuorum, CodedError> {
        let tenancy = &self.limits.server.tenancy;
        if tenancy.deletion_approvers <= 1 {
            return Ok(DeletionQuorum::One);
        }
        let hours = i64::from(tenancy.deletion_proposal_hours);
        Ok(DeletionQuorum::Two {
            proposed_since: after(now, hours.saturating_neg(), SECONDS_PER_HOUR)?,
        })
    }

    fn fence(&self) -> i64 {
        i64::try_from(self.limits.server.tenancy.shred_fence_s).unwrap_or(i64::MAX)
    }

    /// When the shred may purge: the cancel window's end plus `shred_fence_s`, so requests every
    /// replica admitted before the window ended have finished.
    fn purge_after(&self, pending: &PendingDeletion) -> Result<Timestamp, CodedError> {
        after(pending.shred_after, self.fence(), 1)
    }

    /// Runs the shred sweep on every replica at the tenancy confirm interval, by the database
    /// clock, so replicas with skewed clocks agree on when the fence has passed.
    pub(crate) fn start_deletion_sweep(&self) {
        let plane = self.clone();
        let every =
            std::time::Duration::from_secs(self.limits.server.tenancy.confirm_interval_s.max(1));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(every);
            loop {
                ticker.tick().await;
                let swept = match plane.organisation_directory.database_now() {
                    Ok(now) => plane.sweep_deletions(now).await.map(|_| ()),
                    Err(err) => Err(err),
                };
                if let Err(err) = swept {
                    tracing::warn!(code = %err.code, "Organisation deletion sweep failed");
                }
            }
        });
    }

    /// Withdraws a deletion proposal, or returns an organisation in `deleting` to the state it
    /// had, until the cancel window ends by the database clock.
    pub(crate) async fn cancel_deletion(
        &self,
        raw_org_id: &str,
        actor: &str,
    ) -> Result<Organisation, ApiError> {
        let org = OrgId::new(raw_org_id.to_owned())?;
        let lock = self.delete_lock_for(&org);
        let _guard = lock.lock().await;
        let now = self.organisation_directory.database_now()?;
        Ok(self
            .change_organisation(
                &org,
                LifecycleChange::CancelDeletion { now },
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
        let Some(version) = self.claim_shred(org, now)? else {
            return Ok(None);
        };
        let (shred, version) = self
            .while_claimed(
                org,
                version,
                self.shred_claimed(org, now, &actor, port.as_ref()),
            )
            .await;
        let released = match &shred {
            Ok(Some(_)) => self.drop_shred_claim(org, version),
            _ => self
                .write_shred_claim(org, Expect::Version(version), Timestamp::UNIX_EPOCH)
                .map(|_| ()),
        };
        if let Err(err) = released {
            tracing::warn!(organisation = %org, code = %err.code, "Shred claim not released");
        }
        shred
    }

    /// Runs `work` while renewing the shred claim every third of its life, cancelling `work` and
    /// returning the renewal error as soon as a renewal fails so two replicas cannot purge the same
    /// organisation at once.
    async fn while_claimed<T>(
        &self,
        org: &OrgId,
        version: u64,
        work: impl Future<Output = Result<T, ApiError>>,
    ) -> (Result<T, ApiError>, u64) {
        let third = u64::try_from(self.fence() / 3).unwrap_or(1).max(1);
        self.while_claimed_every(org, version, std::time::Duration::from_secs(third), work)
            .await
    }

    pub(super) async fn while_claimed_every<T>(
        &self,
        org: &OrgId,
        mut version: u64,
        interval: std::time::Duration,
        work: impl Future<Output = Result<T, ApiError>>,
    ) -> (Result<T, ApiError>, u64) {
        let mut renew = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        tokio::pin!(work);
        loop {
            tokio::select! {
                biased;
                output = &mut work => return (output, version),
                _ = renew.tick() => {
                    let renewed = after(self.organisation_directory.now(), self.fence(), 1)
                        .and_then(|until| {
                            self.write_shred_claim(org, Expect::Version(version), until)
                        });
                    match renewed {
                        Ok(next) => version = next,
                        Err(err) => {
                            tracing::warn!(
                                organisation = %org,
                                code = %err.code,
                                "Shred claim renewal failed; aborting shred"
                            );
                            return (Err(err.into()), version);
                        }
                    }
                }
            }
        }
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
                         {BACKUP_LIMITATION}"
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

    /// Takes the deployment-wide shred claim for `org` in the operator store: the claim's
    /// version, or `None` while another replica holds an unexpired claim.
    pub(super) fn claim_shred(
        &self,
        org: &OrgId,
        now: Timestamp,
    ) -> Result<Option<u64>, CodedError> {
        let expect = match self
            .kv
            .get::<ShredClaim>(OPERATOR_SHRED_CLAIMS, org.as_str())
            .map_err(kv_error)?
        {
            None => Expect::Absent,
            Some(held) if held.value.holder == self.replica_id || held.value.until <= now => {
                Expect::Version(held.version)
            }
            Some(_) => return Ok(None),
        };
        match self.write_shred_claim(org, expect, after(now, self.fence().max(1), 1)?) {
            Ok(version) => Ok(Some(version)),
            Err(err) if err.code == CODE_CONFLICT => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Writes this replica's claim on `org` until `until` if `expect` still holds; a claim
    /// written to expire at once releases it.
    pub(super) fn write_shred_claim(
        &self,
        org: &OrgId,
        expect: Expect,
        until: Timestamp,
    ) -> Result<u64, CodedError> {
        let claim = ShredClaim {
            holder: self.replica_id.clone(),
            until,
        };
        self.kv
            .put(OPERATOR_SHRED_CLAIMS, org.as_str(), expect, &claim)
            .map_err(kv_error)
    }

    /// Removes a deleted organisation's claim, which nothing takes again, while it is still
    /// this replica's own.
    pub(super) fn drop_shred_claim(&self, org: &OrgId, version: u64) -> Result<(), CodedError> {
        let current = self
            .kv
            .get::<ShredClaim>(OPERATOR_SHRED_CLAIMS, org.as_str())
            .map_err(kv_error)?;
        if current.is_none_or(|held| held.version != version) {
            return Ok(());
        }
        self.kv
            .delete(OPERATOR_SHRED_CLAIMS, org.as_str())
            .map_err(kv_error)
    }

    async fn refuse_held(&self, org: &OrgId) -> Result<(), CodedError> {
        match self.tenant_port()?.hold_count(org).await? {
            0 => Ok(()),
            holds => Err(held_error(holds)),
        }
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
