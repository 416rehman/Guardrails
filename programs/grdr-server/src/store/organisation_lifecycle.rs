// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Operator lifecycle changes to an organisation. The hash-chained operator audit records a
//! change only after the directory committed it, so the chain never reads that an organisation
//! was suspended, deleted or restored when it was not.

use grdr_model::CodedError;
use grdr_ports::OrgId;

use super::operator_state::OperatorPlaneState;
use super::organisation::{LifecycleChange, LifecycleOutcome, Organisation};

impl OperatorPlaneState {
    /// Commits `change`, then audits it as `kind` and tells this replica's listeners. A change
    /// that leaves the organisation as it was is neither audited nor announced.
    pub(crate) fn change_organisation(
        &self,
        org: &OrgId,
        change: LifecycleChange,
        actor: &str,
        kind: &str,
        summary: impl FnOnce(&Organisation) -> String,
    ) -> Result<Organisation, CodedError> {
        match self.organisation_directory.change(org, change, actor)? {
            LifecycleOutcome::Unchanged(record) => Ok(record),
            LifecycleOutcome::Changed(record) => {
                let _ = self.org_lifecycle_tx.send(org.clone());
                self.record_org_audit(kind, actor, org, summary(&record))?;
                Ok(record)
            }
        }
    }
}
