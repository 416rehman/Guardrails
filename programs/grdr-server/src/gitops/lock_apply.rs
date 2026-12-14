// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Applies a two-operator GitOps lock change once both proofs are in (`lock_ops.rs`).

use jiff::Timestamp;

use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::store::kv::{Expect, etag_mismatch};
use crate::store::{AppState, SERVER_ACTOR};

use super::binding::{
    PackChange, append_operator_audit_entry, apply_packs_to_store, failed_precondition,
};
use super::diff::compute_policy_diff;
use super::lock_ops::{audit_operation, lock_change_hash};
use super::store::{BINDING_KEY, GitopsStore, NS_BINDING, NS_OPERATIONS};
use super::types::{
    DriftStatus, GitopsBinding, GitopsOperation, GitopsOperationState, LockChange, PolicyChangeOp,
    UpsertGitopsBindingRequest,
};

/// Why an approved operation did not finish, and whether its change took effect anyway.
#[derive(Debug)]
pub(super) enum ApplyFailure {
    /// Nothing changed.
    NotApplied(ApiError),
    /// The policy packs changed, but the binding could not record the edit.
    BindingNotUpdated(ApiError),
}

impl ApplyFailure {
    pub(super) fn into_error(self) -> ApiError {
        match self {
            Self::NotApplied(err) | Self::BindingNotUpdated(err) => err,
        }
    }
}

impl GitopsStore {
    pub(super) async fn apply_operation(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        op: &GitopsOperation,
    ) -> Result<GitopsBinding, ApplyFailure> {
        let approvers = vec![op.requested_by.clone(), other_approver(op)];
        match &op.change {
            LockChange::EditPolicy { operations } => {
                self.edit_policy(app_state, auth, op, operations, approvers)
                    .await
            }
            LockChange::ReplaceBinding { binding } => self
                .replace_binding(app_state, auth, op, binding, approvers)
                .await
                .map_err(ApplyFailure::NotApplied),
        }
    }

    async fn edit_policy(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        op: &GitopsOperation,
        operations: &[PolicyChangeOp],
        approvers: Vec<String>,
    ) -> Result<GitopsBinding, ApplyFailure> {
        let current_packs = app_state.inner.read().await.packs.clone();
        let (diff, candidates, errors) =
            compute_policy_diff(&current_packs, operations).map_err(ApplyFailure::NotApplied)?;
        let recomputed = lock_change_hash(
            &op.change,
            &diff.effective_hash_before,
            &diff.effective_hash_after,
        )
        .map_err(ApplyFailure::NotApplied)?;
        if !errors.is_empty() || recomputed != op.diff_hash {
            return Err(ApplyFailure::NotApplied(etag_mismatch(
                "Policy packs changed since the operation was requested; request it again.",
            )));
        }
        let existing = self
            .load_binding()
            .and_then(|loaded| {
                loaded.ok_or_else(|| {
                    failed_precondition("GITOPS_NOT_LOCKED", "The GitOps binding no longer exists.")
                })
            })
            .map_err(ApplyFailure::NotApplied)?;
        let operator_summary =
            auth.with_confirm_note(format!("GitOps EditAnyway bypass: {}", op.reason));
        apply_packs_to_store(
            app_state,
            candidates,
            Some(&op.effective_hash_before),
            PackChange::Operator {
                operators: &approvers.join(","),
                source: grdr_model::PolicyAuditSource::Api,
                source_ref: None,
                change_id: &op.id,
                operator_summary: &operator_summary,
                tenant_summary: "Policy packs edited outside the GitOps source with two-operator approval",
                bypass: true,
            },
        )
        .await
        .map_err(ApplyFailure::NotApplied)?;
        let mut binding = existing.value;
        binding.drift_status = DriftStatus::Drifted;
        binding.actual_effective_hash = diff.effective_hash_after;
        binding.updated_at = Timestamp::now().to_string();
        binding.edit_anyway_approvers = approvers;
        match self.op_kv.put(
            NS_BINDING,
            BINDING_KEY,
            Expect::Version(existing.version),
            &binding,
        ) {
            Ok(version) => {
                binding.version = version;
                Ok(binding)
            }
            Err(err) => {
                tracing::error!(error = ?err, "GitOps binding update failed after an EditAnyway was applied");
                self.mark_binding_drifted(app_state).await;
                Err(ApplyFailure::BindingNotUpdated(err.into()))
            }
        }
    }

    async fn replace_binding(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        op: &GitopsOperation,
        request: &UpsertGitopsBindingRequest,
        approvers: Vec<String>,
    ) -> Result<GitopsBinding, ApiError> {
        let existing = self.load_binding()?.ok_or_else(|| {
            failed_precondition("GITOPS_NOT_LOCKED", "The GitOps binding no longer exists.")
        })?;
        let mut next = self
            .binding_from_request(
                app_state,
                request,
                &approvers.join(","),
                existing.value.bundle_version,
            )
            .await?;
        next.edit_anyway_approvers = approvers.clone();
        let summary = auth.with_confirm_note(format!(
            "GitOps binding changed to {:?}: {}",
            next.source, op.reason
        ));
        let intent = append_operator_audit_entry(
            app_state,
            &approvers.join(","),
            "policy.gitops.binding.changed",
            &summary,
        )
        .await?;
        match self.op_kv.put(
            NS_BINDING,
            BINDING_KEY,
            Expect::Version(existing.version),
            &next,
        ) {
            Ok(version) => {
                next.version = version;
                Ok(next)
            }
            Err(err) => {
                app_state.record_operator_abort(&intent).await;
                Err(err.into())
            }
        }
    }

    /// Records how an applying operation ended, audited write-ahead: the outcome entry is
    /// committed first, then the operation. The operation was claimed as `Applying` before the
    /// change, so it can never be replayed. If either write fails, the caller still gets the
    /// change's own result, the operation stays `Applying`, and it is settled as
    /// `OutcomeUnrecorded` once its approval window ends.
    pub(super) async fn settle_operation(
        &self,
        app_state: &AppState,
        actor: &str,
        op: &mut GitopsOperation,
        kind: &str,
        summary: &str,
    ) {
        let intent = match audit_operation(app_state, actor, kind, summary, &op.id).await {
            Ok(intent) => intent,
            Err(err) => {
                tracing::error!(operation = %op.id, reason = err.reason(), "GitOps operation outcome could not be audited");
                return;
            }
        };
        match self
            .op_kv
            .put(NS_OPERATIONS, &op.id, Expect::Version(op.version), &*op)
        {
            Ok(stored) => op.version = stored,
            Err(err) => {
                tracing::error!(operation = %op.id, error = ?err, "GitOps operation outcome could not be recorded");
                if op.state == GitopsOperationState::Applied {
                    let note = format!(
                        "The two-operator GitOps change took effect (applied audit {}), but the operation outcome record could not be saved",
                        intent.id
                    );
                    if let Err(audit_err) = audit_operation(
                        app_state,
                        SERVER_ACTOR,
                        "policy.gitops.operation.outcome_not_recorded",
                        &note,
                        &op.id,
                    )
                    .await
                    {
                        tracing::error!(
                            operation = %op.id,
                            reason = audit_err.reason(),
                            "GitOps operation outcome-not-recorded audit entry could not be written"
                        );
                    }
                } else {
                    app_state.record_operator_abort(&intent).await;
                }
            }
        }
    }
}

fn other_approver(op: &GitopsOperation) -> String {
    op.attestations
        .iter()
        .find(|a| a.principal_id != op.requested_by)
        .map(|a| a.principal_id.clone())
        .unwrap_or_default()
}
