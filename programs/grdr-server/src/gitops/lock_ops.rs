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
use crate::store::kv::{Expect, KvError, etag_mismatch};
use crate::store::{AppState, SERVER_ACTOR};

use super::binding::{
    failed_precondition, invalid_arg, require_operator_plane, validate_binding_request,
};
use super::diff::compute_policy_diff;
use super::lock_apply::ApplyFailure;
use super::operations::agent_propose_only_err;
use super::store::{GitopsStore, NS_OPERATIONS};
use super::types::{
    AttestRequest, Attestation, BindingChangeRequest, EditAnywayRequest, GitopsBinding,
    GitopsOperation, GitopsOperationState, GitopsSourceKind, IssuedChallenge, LockChange,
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

pub(super) fn lock_change_hash(
    change: &LockChange,
    before: &str,
    after: &str,
) -> Result<String, ApiError> {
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
        let _gate = self.op_kv.lock().await;
        let intent = audit_operation(
            app_state,
            &auth.principal_id,
            "policy.gitops.operation.requested",
            &format!("Requested a two-operator GitOps change: {}", op.reason),
            &op.id,
        )
        .await?;
        match self.op_kv.put(NS_OPERATIONS, &op.id, Expect::Absent, &op) {
            Ok(version) => {
                op.version = version;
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
        let mut op = self
            .load_open_operation(app_state, operation_id, now)
            .await?;
        let version = op.version;
        op.challenges
            .retain(|c| c.principal_id != auth.principal_id);
        op.challenges.push(IssuedChallenge {
            principal_id: auth.principal_id.clone(),
            nonce: nonce.clone(),
            expires_unix,
        });
        let intent = audit_operation(
            app_state,
            &auth.principal_id,
            "policy.gitops.operation.challenge_issued",
            "Issued an approval challenge for a two-operator GitOps change",
            operation_id,
        )
        .await?;
        if let Err(err) = self
            .op_kv
            .put(NS_OPERATIONS, operation_id, Expect::Version(version), &op)
        {
            app_state.record_operator_abort(&intent).await;
            return Err(err.into());
        }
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
        let mut op = self
            .load_open_operation(app_state, operation_id, now)
            .await?;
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
            audit_operation(
                app_state,
                &auth.principal_id,
                "policy.gitops.operation.attestation_rejected",
                "Refused an approval proof for a two-operator GitOps change",
                operation_id,
            )
            .await?;
            self.consume_rejected_challenge(
                operation_id,
                version,
                &op,
                &issued,
                app_state.limits.server.operator.cas_attempts,
            );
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
        let intent = audit_operation(
            app_state,
            &auth.principal_id,
            "policy.gitops.operation.attested",
            "Proved approval of a two-operator GitOps change",
            operation_id,
        )
        .await?;
        let complete = requester_proved && other_proved;
        if complete {
            op.state = GitopsOperationState::Applying;
        }
        match self
            .op_kv
            .put(NS_OPERATIONS, operation_id, Expect::Version(version), &op)
        {
            Ok(stored) => op.version = stored,
            Err(err) => {
                app_state.record_operator_abort(&intent).await;
                return Err(err.into());
            }
        }
        if !complete {
            return Ok(AttestOutcome {
                operation: op,
                binding: None,
            });
        }

        let outcome = self.apply_operation(app_state, &op).await;
        let (state, kind, summary) = match &outcome {
            Ok(_) => (
                GitopsOperationState::Applied,
                "policy.gitops.operation.applied",
                "Applied a two-operator GitOps change",
            ),
            Err(ApplyFailure::BindingNotUpdated(_)) => (
                GitopsOperationState::Applied,
                "policy.gitops.operation.applied",
                "Applied a two-operator GitOps change; the GitOps binding could not record it",
            ),
            Err(ApplyFailure::NotApplied(_)) => (
                GitopsOperationState::Expired,
                "policy.gitops.operation.expired",
                "A two-operator GitOps change could not be applied and expired",
            ),
        };
        op.state = state;
        self.settle_operation(app_state, &auth.principal_id, &mut op, kind, summary)
            .await;
        outcome
            .map(|binding| AttestOutcome {
                operation: op,
                binding: Some(binding),
            })
            .map_err(ApplyFailure::into_error)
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

    /// Loads an operation that still takes challenges and proofs. An operation left `Applying`
    /// past its approval window (its outcome write failed) is settled here as well as by the
    /// background sweep (`lock_sweep.rs`), so it is never served as an apply in progress.
    async fn load_open_operation(
        &self,
        app_state: &AppState,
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
        let expired = self.window_ended(&op, now);
        if op.state == GitopsOperationState::Applying && expired {
            self.settle_stale(app_state, op).await?;
        } else if op.state == GitopsOperationState::AwaitingAttestations && !expired {
            return Ok(op);
        }
        Err(failed_precondition(
            "GITOPS_OPERATION_NOT_PENDING",
            "This operation was already applied or has expired.",
        ))
    }

    /// Consumes a rejected challenge best-effort without masking `ATTESTATION_REJECTED` on error.
    pub(super) fn consume_rejected_challenge(
        &self,
        operation_id: &str,
        expected_version: u64,
        updated: &GitopsOperation,
        issued: &IssuedChallenge,
        cas_attempts: usize,
    ) {
        if let Err(err) = self.try_consume_rejected_challenge(
            operation_id,
            expected_version,
            updated,
            issued,
            cas_attempts,
        ) {
            tracing::warn!(
                operation = %operation_id,
                principal = %issued.principal_id,
                error = ?err,
                "failed removing rejected GitOps approval challenge"
            );
        }
    }

    fn try_consume_rejected_challenge(
        &self,
        operation_id: &str,
        expected_version: u64,
        updated: &GitopsOperation,
        issued: &IssuedChallenge,
        cas_attempts: usize,
    ) -> Result<(), KvError> {
        let mut last_err = match self.op_kv.put(
            NS_OPERATIONS,
            operation_id,
            Expect::Version(expected_version),
            updated,
        ) {
            Ok(_) => return Ok(()),
            Err(err @ KvError::Mismatch { .. }) => err,
            Err(err) => return Err(err),
        };
        for _ in 0..cas_attempts.max(1) {
            let Some(mut latest) = self
                .op_kv
                .get::<GitopsOperation>(NS_OPERATIONS, operation_id)?
            else {
                return Ok(());
            };
            let before = latest.value.challenges.len();
            latest
                .value
                .challenges
                .retain(|c| !(c.principal_id == issued.principal_id && c.nonce == issued.nonce));
            if latest.value.challenges.len() == before {
                return Ok(());
            }
            match self.op_kv.put(
                NS_OPERATIONS,
                operation_id,
                Expect::Version(latest.version),
                &latest.value,
            ) {
                Ok(_) => return Ok(()),
                Err(err @ KvError::Mismatch { .. }) => last_err = err,
                Err(err) => return Err(err),
            }
        }
        Err(last_err)
    }
}

pub(super) async fn audit_operation(
    app_state: &AppState,
    actor: &str,
    kind: &str,
    summary: &str,
    operation_id: &str,
) -> Result<crate::store::OperatorAuditRecord, ApiError> {
    app_state
        .record_operator_audit(actor, kind, summary, operation_id)
        .await
        .map_err(ApiError::from_coded)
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
