// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Changes that bypass or alter the GitOps lock (edit-anyway and binding replacement or removal).
//! The requester records the exact change. Two different operators then each prove they approve
//! that operation: they fetch a fresh single-use challenge and sign it, with their own registered
//! key, bound to the operation id and diff hash. Nothing shared is accepted.

use grdr_crypto::{constant_time_eq as bytes_equal, domain_sha256_hex, verify_bytes};
use jiff::Timestamp;
use serde::Serialize;
use uuid::Uuid;

use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::step_up::{ChallengeOut, new_nonce};
use crate::store::AppState;
use crate::store::kv::{Expect, etag_mismatch};

use super::binding::{
    PackChange, append_operator_audit_entry, apply_packs_to_store, failed_precondition,
    invalid_arg, require_operator_plane, validate_binding_request,
};
use super::diff::compute_policy_diff;
use super::operations::agent_propose_only_err;
use super::store::{BINDING_KEY, GitopsStore, NS_BINDING, NS_OPERATIONS};
use super::types::{
    AttestRequest, Attestation, BindingChangeRequest, DriftStatus, EditAnywayRequest,
    GitopsBinding, GitopsOperation, GitopsOperationState, GitopsSourceKind, IssuedChallenge,
    LockChange,
};

const DIFF_HASH_DOMAIN: &str = "grdr.gitops.lock-change.v1";
pub(crate) const ATTEST_DOMAIN: &str = "grdr.gitops.attest.v1";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestOutcome {
    pub operation: GitopsOperation,
    pub binding: Option<GitopsBinding>,
}

fn attest_payload(op_id: &str, diff_hash: &str, nonce: &str, principal: &str) -> Vec<u8> {
    format!("{op_id}|{diff_hash}|{nonce}|{principal}").into_bytes()
}

fn lock_change_hash(change: &LockChange, before: &str, after: &str) -> Result<String, ApiError> {
    let encoded = serde_json::to_vec(&(change, before, after))
        .map_err(|e| invalid_arg("CHANGE_NOT_SERIALISABLE", &e.to_string()))?;
    Ok(domain_sha256_hex(DIFF_HASH_DOMAIN, &encoded))
}

fn human_operator(auth: &AuthContext) -> Result<(), ApiError> {
    require_operator_plane(auth)?;
    if GitopsStore::is_agent_lineage(auth) {
        return Err(agent_propose_only_err(
            "AgentSession cannot change the GitOps lock.",
            "Require two human operators.",
        ));
    }
    Ok(())
}

impl GitopsStore {
    pub async fn request_edit_anyway(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        req: EditAnywayRequest,
    ) -> Result<GitopsOperation, ApiError> {
        human_operator(auth)?;
        require_reason(&req.reason)?;
        self.require_active_binding()?;
        let current_packs = app_state.inner.read().await.packs.clone();
        let (diff, _candidates, errors) = compute_policy_diff(&current_packs, &req.operations)?;
        if !errors.is_empty() {
            return Err(invalid_arg("CHECK_FAILED", &errors.join("; ")));
        }
        let change = LockChange::EditPolicy {
            operations: req.operations,
        };
        let hash = lock_change_hash(
            &change,
            &diff.effective_hash_before,
            &diff.effective_hash_after,
        )?;
        self.create_operation(
            app_state,
            auth,
            req.reason,
            change,
            hash,
            diff.effective_hash_before,
        )
        .await
    }

    pub async fn request_binding_change(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        req: BindingChangeRequest,
    ) -> Result<GitopsOperation, ApiError> {
        human_operator(auth)?;
        require_reason(&req.reason)?;
        self.require_active_binding()?;
        if req.binding.source != GitopsSourceKind::None {
            validate_binding_request(&req.binding)?;
        }
        let before = Self::current_effective_hash(app_state).await?;
        let change = LockChange::ReplaceBinding {
            binding: req.binding,
        };
        let hash = lock_change_hash(&change, &before, &before)?;
        self.create_operation(app_state, auth, req.reason, change, hash, before)
            .await
    }

    fn require_active_binding(&self) -> Result<(), ApiError> {
        if self.active_binding()?.is_none() {
            return Err(failed_precondition(
                "GITOPS_NOT_LOCKED",
                "The policy store is not locked; bind it directly or use a normal PolicyChange.",
            ));
        }
        Ok(())
    }

    async fn create_operation(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        reason: String,
        change: LockChange,
        diff_hash: String,
        effective_hash_before: String,
    ) -> Result<GitopsOperation, ApiError> {
        let audit_kind = match &change {
            LockChange::EditPolicy { .. } => "policy.gitops.edit_anyway.requested",
            LockChange::ReplaceBinding { .. } => "policy.gitops.binding_change.requested",
        };
        let mut op = GitopsOperation {
            id: format!("gop_{}", Uuid::now_v7().simple()),
            version: 0,
            requested_by: auth.principal_id.clone(),
            reason,
            change,
            diff_hash,
            effective_hash_before,
            state: GitopsOperationState::AwaitingAttestations,
            challenges: Vec::new(),
            attestations: Vec::new(),
            created_unix: Timestamp::now().as_second(),
        };
        let summary = auth.with_confirm_note(format!(
            "Requested GitOps operation {} ({}): {}",
            op.id, audit_kind, op.reason
        ));
        let intent = app_state
            .record_operator_audit(&auth.principal_id, audit_kind, &summary, &op.id)
            .await
            .map_err(ApiError::from_coded)?;
        let _gate = self.op_kv.lock().await;
        match self.op_kv.put(NS_OPERATIONS, &op.id, Expect::Absent, &op) {
            Ok(version) => {
                op.version = version;
                auth.mark_confirm_audit_recorded();
                Ok(op)
            }
            Err(err) => {
                app_state.record_operator_abort(&intent).await;
                Err(err.into())
            }
        }
    }

    /// Issues the calling operator a fresh challenge for one operation. A new challenge replaces
    /// the operator's previous one.
    pub async fn issue_challenge(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        has_registered_key: bool,
        operation_id: &str,
    ) -> Result<ChallengeOut, ApiError> {
        human_operator(auth)?;
        if !has_registered_key {
            return Err(failed_precondition(
                "STEP_UP_KEY_NOT_REGISTERED",
                "This operator has no registered approval key.",
            ));
        }
        let nonce = new_nonce()?;
        let now = Timestamp::now().as_second();
        let lifetime =
            i64::try_from(self.limits.server.rest.step_up_challenge_secs).unwrap_or(i64::MAX);
        let expires_unix = now.saturating_add(lifetime);

        let _gate = self.op_kv.lock().await;
        let mut op = self.load_open_operation(operation_id, now)?;
        let version = op.version;
        op.challenges
            .retain(|c| c.principal_id != auth.principal_id);
        op.challenges.push(IssuedChallenge {
            principal_id: auth.principal_id.clone(),
            nonce: nonce.clone(),
            expires_unix,
        });
        let summary =
            auth.with_confirm_note(format!("Issued GitOps attestation challenge for {}", op.id));
        let intent = app_state
            .record_operator_audit(
                &auth.principal_id,
                "policy.gitops.challenge.issued",
                &summary,
                &op.id,
            )
            .await
            .map_err(ApiError::from_coded)?;
        if let Err(err) = self
            .op_kv
            .put(NS_OPERATIONS, operation_id, Expect::Version(version), &op)
        {
            app_state.record_operator_abort(&intent).await;
            return Err(err.into());
        }
        auth.mark_confirm_audit_recorded();
        Ok(ChallengeOut {
            challenge: nonce,
            expires_unix,
        })
    }

    /// Records one operator's proof. When the requester and a different operator have both
    /// proved the operation, it is applied.
    pub async fn attest(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        public_key_b64: Option<&str>,
        operation_id: &str,
        req: AttestRequest,
        expected_version: Option<u64>,
    ) -> Result<AttestOutcome, ApiError> {
        human_operator(auth)?;
        let Some(public_key) = public_key_b64 else {
            return Err(failed_precondition(
                "STEP_UP_KEY_NOT_REGISTERED",
                "This operator has no registered approval key.",
            ));
        };
        let now = Timestamp::now().as_second();
        let _policy = self.lock_policy_writes().await;
        let _gate = self.op_kv.lock().await;
        let mut op = self.load_open_operation(operation_id, now)?;
        let version = op.version;
        if let Some(want) = expected_version
            && want != version
        {
            return Err(etag_mismatch(
                "If-Match does not match the GitOps operation's current etag.",
            ));
        }

        let slot = op
            .challenges
            .iter()
            .position(|c| c.principal_id == auth.principal_id)
            .ok_or_else(|| {
                failed_precondition(
                    "CHALLENGE_REQUIRED",
                    "Request a challenge for this operation first.",
                )
            })?;
        let issued = op.challenges.remove(slot);
        let proven = issued.expires_unix > now
            && bytes_equal(issued.nonce.as_bytes(), req.challenge.as_bytes())
            && bytes_equal(op.diff_hash.as_bytes(), req.diff_hash.as_bytes())
            && verify_bytes(
                public_key,
                ATTEST_DOMAIN,
                &attest_payload(&op.id, &op.diff_hash, &issued.nonce, &auth.principal_id),
                &req.proof,
            )
            .is_ok();
        if !proven {
            self.op_kv
                .put(NS_OPERATIONS, operation_id, Expect::Version(version), &op)?;
            return Err(failed_precondition(
                "ATTESTATION_REJECTED",
                "The proof does not match this operation, challenge and operator.",
            ));
        }
        if !op
            .attestations
            .iter()
            .any(|a| a.principal_id == auth.principal_id)
        {
            op.attestations.push(Attestation {
                principal_id: auth.principal_id.clone(),
                at_unix: now,
            });
        }
        let requester_proved = op
            .attestations
            .iter()
            .any(|a| a.principal_id == op.requested_by);
        let other_proved = op
            .attestations
            .iter()
            .any(|a| a.principal_id != op.requested_by);
        if !(requester_proved && other_proved) {
            let summary = auth.with_confirm_note(format!(
                "Recorded GitOps attestation for {} ({}/2)",
                op.id,
                op.attestations.len()
            ));
            let intent = app_state
                .record_operator_audit(
                    &auth.principal_id,
                    "policy.gitops.attestation.recorded",
                    &summary,
                    &op.id,
                )
                .await
                .map_err(ApiError::from_coded)?;
            match self
                .op_kv
                .put(NS_OPERATIONS, operation_id, Expect::Version(version), &op)
            {
                Ok(next_version) => {
                    op.version = next_version;
                    auth.mark_confirm_audit_recorded();
                    return Ok(AttestOutcome {
                        operation: op,
                        binding: None,
                    });
                }
                Err(err) => {
                    app_state.record_operator_abort(&intent).await;
                    return Err(err.into());
                }
            }
        }

        let outcome = self.apply_operation(app_state, auth, &op).await;
        match outcome {
            Ok(binding) => {
                op.state = GitopsOperationState::Applied;
                op.version =
                    self.op_kv
                        .put(NS_OPERATIONS, operation_id, Expect::Version(version), &op)?;
                auth.mark_confirm_audit_recorded();
                Ok(AttestOutcome {
                    operation: op,
                    binding: Some(binding),
                })
            }
            Err(err) => {
                op.state = GitopsOperationState::Expired;
                self.op_kv
                    .put(NS_OPERATIONS, operation_id, Expect::Version(version), &op)?;
                Err(err)
            }
        }
    }

    fn load_open_operation(
        &self,
        operation_id: &str,
        now: i64,
    ) -> Result<GitopsOperation, ApiError> {
        let loaded = self
            .op_kv
            .get::<GitopsOperation>(NS_OPERATIONS, operation_id)?
            .ok_or_else(|| {
                failed_precondition("GITOPS_OPERATION_NOT_FOUND", "No such GitOps operation.")
            })?;
        let mut op = loaded.value;
        op.version = loaded.version;
        let ttl = self.limits.server.rest.edit_anyway_ttl_secs;
        let age = now.saturating_sub(op.created_unix);
        if op.state != GitopsOperationState::AwaitingAttestations
            || u64::try_from(age).is_ok_and(|age| age >= ttl)
        {
            return Err(failed_precondition(
                "GITOPS_OPERATION_NOT_PENDING",
                "This operation was already applied or has expired.",
            ));
        }
        Ok(op)
    }

    async fn apply_operation(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        op: &GitopsOperation,
    ) -> Result<GitopsBinding, ApiError> {
        let approvers = vec![op.requested_by.clone(), other_approver(op)];
        match &op.change {
            LockChange::EditPolicy { operations } => {
                let current_packs = app_state.inner.read().await.packs.clone();
                let (diff, candidates, errors) = compute_policy_diff(&current_packs, operations)?;
                let recomputed = lock_change_hash(
                    &op.change,
                    &diff.effective_hash_before,
                    &diff.effective_hash_after,
                )?;
                if !errors.is_empty() || recomputed != op.diff_hash {
                    return Err(etag_mismatch(
                        "Policy packs changed since the operation was requested; request it again.",
                    ));
                }
                let existing = self.load_binding()?.ok_or_else(|| {
                    failed_precondition("GITOPS_NOT_LOCKED", "The GitOps binding no longer exists.")
                })?;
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
                .await?;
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
                        Err(err.into())
                    }
                }
            }
            LockChange::ReplaceBinding { binding: request } => {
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

fn require_reason(reason: &str) -> Result<(), ApiError> {
    if reason.trim().is_empty() {
        return Err(invalid_arg(
            "MISSING_REASON",
            "A written reason is required for the audit record.",
        ));
    }
    Ok(())
}
