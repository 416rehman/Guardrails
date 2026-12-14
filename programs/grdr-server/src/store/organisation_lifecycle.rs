// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Operator lifecycle changes to an organisation, audited write-ahead in the signed operator
//! ledger: the intent is recorded first, then the directory change. A change that does not land
//! gets an abort entry naming the intent, so no change is ever stored without an audit record
//! and the ledger never claims one that did not happen.

use grdr_model::CodedError;
use grdr_ports::OrgId;
use jiff::Timestamp;
use rusqlite::params;

use super::operator_state::OperatorPlaneState;
use super::organisation::{
    CODE_ORGANISATION_HELD, CODE_ORGANISATION_SECOND_OPERATOR, CODE_ORGANISATION_SHRED_EARLY,
    DeletionProposal, DeletionQuorum, DirectoryBackend, LifecycleAudit, LifecycleChange,
    LifecycleOutcome, Organisation, OrganisationDirectory, OrganisationState, PendingDeletion,
    lock, storage_error,
};

impl OperatorPlaneState {
    /// Audits `kind`, commits `change`, then tells this replica's listeners. A change that would
    /// leave the organisation as it is is neither audited nor announced.
    pub(crate) async fn change_organisation(
        &self,
        org: &OrgId,
        change: LifecycleChange,
        actor: &str,
        kind: &str,
        summary: impl FnOnce(&Organisation) -> String,
    ) -> Result<Organisation, CodedError> {
        let planned = match self.organisation_directory.preview(org, change, actor)? {
            LifecycleOutcome::Unchanged(record) => return Ok(record),
            LifecycleOutcome::Changed(record) => record,
        };
        let record = self
            .audited(kind, actor, org.as_str(), &summary(&planned), || match self
                .organisation_directory
                .change(org, change, actor)?
            {
                LifecycleOutcome::Changed(record) => Ok(record),
                LifecycleOutcome::Unchanged(_) => Err(CodedError::new(
                    grdr_model::error::CODE_CONFLICT,
                    "The organisation changed while processing this request.",
                    "Read the current organisation state and retry.",
                )),
            })
            .await?;
        let _ = self.org_lifecycle_tx.send(org.clone());
        Ok(record)
    }

    /// Records `kind` write-ahead, then runs `commit`; when `commit` fails or reports
    /// `landed = false`, an abort entry names the intent.
    pub(crate) async fn audited_when<T>(
        &self,
        kind: &str,
        actor: &str,
        target: &str,
        summary: &str,
        commit: impl FnOnce() -> Result<(T, bool), CodedError>,
    ) -> Result<T, CodedError> {
        let intent = self
            .record_operator_audit(actor, kind, summary, target)
            .await?;
        match commit() {
            Ok((value, true)) => Ok(value),
            Ok((value, false)) => {
                self.record_operator_abort(&intent).await;
                Ok(value)
            }
            Err(err) => {
                self.record_operator_abort(&intent).await;
                Err(err)
            }
        }
    }

    /// Records `kind` write-ahead, then runs `commit`; when `commit` fails an abort entry names
    /// the intent.
    pub(crate) async fn audited<T>(
        &self,
        kind: &str,
        actor: &str,
        target: &str,
        summary: &str,
        commit: impl FnOnce() -> Result<T, CodedError>,
    ) -> Result<T, CodedError> {
        self.audited_when(kind, actor, target, summary, || {
            commit().map(|value| (value, true))
        })
        .await
    }
}

impl OrganisationDirectory {
    pub(crate) fn existing(&self, org: &OrgId) -> Result<Organisation, CodedError> {
        self.get(org)?.ok_or_else(|| {
            CodedError::new(
                grdr_model::error::CODE_NOT_FOUND,
                "Organisation does not exist.",
                "Check the organisation identifier.",
            )
        })
    }

    /// What `change` would do now, without writing it.
    pub(crate) fn preview(
        &self,
        org: &OrgId,
        change: LifecycleChange,
        actor: &str,
    ) -> Result<LifecycleOutcome, CodedError> {
        let record = self.existing(org)?;
        Ok(match record.apply(change, actor)? {
            Some(next) => LifecycleOutcome::Changed(next),
            None => LifecycleOutcome::Unchanged(record),
        })
    }

    /// Whether this directory can hold more than the organisation created at first start.
    pub(crate) fn holds_many(&self) -> bool {
        #[cfg(test)]
        if self
            .holds_many_override
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return true;
        }
        matches!(self.backend, DirectoryBackend::Postgres(_))
    }

    #[cfg(test)]
    pub(crate) fn enable_multi_org_for_test(&self) {
        self.holds_many_override
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) fn insert_secondary_for_test(&self, org: &Organisation) -> Result<(), CodedError> {
        let super::organisation::DirectoryBackend::Embedded(conn) = &self.backend else {
            return Err(super::organisation::storage_error(
                "embedded directory expected",
            ));
        };
        let record = serde_json::to_string(org).map_err(super::organisation::storage_error)?;
        super::organisation::lock(conn)?
            .execute(
                "INSERT INTO organisation (organisation_id, initial, record) VALUES (?1, NULL, ?2)
                 ON CONFLICT (organisation_id) DO UPDATE SET record = excluded.record",
                rusqlite::params![org.id.as_str(), record],
            )
            .map_err(super::organisation::storage_error)?;
        self.forget();
        Ok(())
    }

    /// Applies a lifecycle change; `Unchanged` when the organisation is already there.
    pub(crate) fn change(
        &self,
        org: &OrgId,
        change: LifecycleChange,
        actor: &str,
    ) -> Result<LifecycleOutcome, CodedError> {
        let record = self.existing(org)?;
        let Some(next) = record.apply(change, actor)? else {
            return Ok(LifecycleOutcome::Unchanged(record));
        };
        let previous = serde_json::to_string(&record).map_err(storage_error)?;
        let updated = serde_json::to_string(&next).map_err(storage_error)?;
        let applied = match &self.backend {
            DirectoryBackend::Embedded(conn) => lock(conn)?.execute(
                "UPDATE organisation SET record = ?3 WHERE organisation_id = ?1 AND record = ?2",
                params![org.as_str(), previous, updated],
            ).map_err(storage_error)? == 1,
            DirectoryBackend::Postgres(store) => store.compare_and_set(org, &previous, &updated)?,
        };
        self.forget();
        if !applied {
            return Err(CodedError::new(
                grdr_model::error::CODE_CONFLICT,
                "The organisation changed while processing this request.",
                "Read the current organisation state and retry.",
            ));
        }
        Ok(LifecycleOutcome::Changed(next))
    }
}

impl Organisation {
    pub(super) fn apply(
        &self,
        change: LifecycleChange,
        actor: &str,
    ) -> Result<Option<Self>, CodedError> {
        use OrganisationState::{Active, Deleted, Deleting, Suspended};
        let mut next = self.clone();
        match (change, self.state) {
            (LifecycleChange::Suspend, Suspended)
            | (LifecycleChange::Resume, Active)
            | (LifecycleChange::RequestDeletion { .. }, Deleting)
            | (LifecycleChange::Shred { .. }, Deleted) => return Ok(None),
            (LifecycleChange::Suspend, Active) => next.state = Suspended,
            (LifecycleChange::Resume, Suspended) => next.state = Active,
            (LifecycleChange::ProposeDeletion { now }, Active | Suspended) => {
                next.deletion_proposal = Some(DeletionProposal {
                    proposed_by: actor.into(),
                    proposed_at: now,
                });
            }
            (LifecycleChange::CancelDeletion { .. }, Active | Suspended)
                if self.deletion_proposal.is_some() =>
            {
                next.deletion_proposal = None;
            }
            (
                LifecycleChange::RequestDeletion {
                    shred_after,
                    quorum,
                },
                Active | Suspended,
            ) => {
                if let DeletionQuorum::Two { proposed_since } = quorum
                    && !self.deletion_proposal.as_ref().is_some_and(|proposal| {
                        proposal.proposed_by != actor && proposal.proposed_at > proposed_since
                    })
                {
                    return Err(second_operator_required());
                }
                next.state = Deleting;
                next.deletion_proposal = None;
                next.deletion = Some(PendingDeletion {
                    requested_by: actor.into(),
                    requested_at: Timestamp::now(),
                    shred_after,
                    resume_state: self.state,
                });
            }
            (LifecycleChange::CancelDeletion { now }, Deleting) => {
                if self.writes_fenced(now) {
                    return Err(CodedError::new(
                        grdr_model::error::CODE_CONFLICT,
                        "The organisation's cancel window has ended; it is being shredded.",
                        "Nothing can be restored once the cancel window has ended.",
                    ));
                }
                next.state = self
                    .deletion
                    .as_ref()
                    .map_or(Suspended, |pending| pending.resume_state);
                next.deletion = None;
            }
            (LifecycleChange::Shred { now }, Deleting) => {
                if self
                    .deletion
                    .as_ref()
                    .is_none_or(|pending| now < pending.shred_after)
                {
                    return Err(CodedError::new(
                        CODE_ORGANISATION_SHRED_EARLY,
                        "The organisation is still inside its deletion cancel window.",
                        "Wait until the shred date shown on the organisation, or cancel the deletion.",
                    ));
                }
                next.state = Deleted;
            }
            _ => {
                return Err(CodedError::new(
                    grdr_model::error::CODE_CONFLICT,
                    "The requested organisation state transition is unavailable.",
                    "Check the current organisation state before continuing.",
                ));
            }
        }
        next.lifecycle_audit.push(LifecycleAudit {
            actor: actor.into(),
            state: next.state,
            time: Timestamp::now(),
        });
        Ok(Some(next))
    }
}

/// Says how many holds pin the organisation, never which: the operator sees no tenant content.
pub(crate) fn held_error(holds: usize) -> CodedError {
    CodedError::new(
        CODE_ORGANISATION_HELD,
        format!("{holds} legal hold(s) pin this organisation's data."),
        "Ask the organisation to release its legal holds before deleting it.",
    )
}

fn second_operator_required() -> CodedError {
    CodedError::new(
        CODE_ORGANISATION_SECOND_OPERATOR,
        "A different operator must confirm this deletion within the proposal window.",
        "Ask another operator to delete the organisation, or cancel the request.",
    )
}
