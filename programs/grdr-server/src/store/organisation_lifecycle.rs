// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Operator lifecycle changes to an organisation, audited write-ahead in the signed operator
//! ledger: the intent is recorded first, then the directory change. A change that does not land
//! gets an abort entry naming the intent, so no change is ever stored without an audit record
//! and the ledger never claims one that did not happen.

use grdr_model::CodedError;
use grdr_ports::OrgId;
use rusqlite::params;

use super::operator_state::OperatorPlaneState;
use super::organisation::{
    DirectoryBackend, LifecycleChange, LifecycleOutcome, Organisation, OrganisationDirectory, lock,
    storage_error,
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
        let intent = self
            .record_operator_audit(actor, kind, summary, target)
            .await?;
        match commit() {
            Ok(value) => Ok(value),
            Err(err) => {
                self.record_operator_abort(&intent).await;
                Err(err)
            }
        }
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
        matches!(self.backend, DirectoryBackend::Postgres(_))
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
