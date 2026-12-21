// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Approval decision handlers using rollback-safe staged persistence (#581).

use grdr_model::error::{CODE_CONFLICT, CODE_NOT_FOUND, CODE_POLICY_DENIED};
use grdr_model::eval::add_seconds;
use grdr_model::{
    ApprovalGrade, ApprovalRequest, ApprovalState, AuditEntry, CodedError, DecideApprovalInput,
    Grant, GrantScope, SigningKeypairExt as _,
};
use grdr_schema::cedar::{TenantAction, TenantCaller, tenant_allows};
use jiff::Timestamp;
use uuid::Uuid;

use crate::auth::{ApprovalProofMeta, AuthContext};

use super::AppState;
use super::approval_policy::{
    check_self_approval, evaluate_quorum_vote, remove_quorum_entry, rule_approval_policy,
    set_quorum_entry, sign_grant_with, validate_approval_proof,
};
use super::surfaces_exports::{OutboxMode, org_owns_record};

impl AppState {
    pub(crate) async fn decide_approval_from_chat(
        &self,
        org_id: &str,
        approval_id: &str,
        principal: &str,
        note: &str,
    ) -> Result<ApprovalRequest, CodedError> {
        let proof = ApprovalProofMeta {
            proof_ref: format!("chat:{principal}"),
            proven_grade: ApprovalGrade::G0,
            backup_eligible: true,
        };
        self.decide_approval_inner(
            org_id,
            approval_id,
            DecideApprovalInput {
                approve: true,
                scope: Some(GrantScope::Once),
                note: Some(note.to_owned()),
            },
            principal,
            Some(proof),
            None,
            |grant| self.signing_key.sign_grant(grant),
        )
        .await
    }

    pub(crate) async fn decide_approval_as(
        &self,
        approval_id: &str,
        input: DecideApprovalInput,
        auth: &AuthContext,
    ) -> Result<ApprovalRequest, CodedError> {
        let proof = auth.confirmation.approval_proof();
        self.decide_approval_inner(
            &auth.tenant_id,
            approval_id,
            input,
            &auth.principal_id,
            proof,
            Some(auth),
            |grant| self.signing_key.sign_grant(grant),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn decide_approval_inner(
        &self,
        org_id: &str,
        approval_id: &str,
        input: DecideApprovalInput,
        actor: &str,
        proof: Option<ApprovalProofMeta>,
        auth: Option<&AuthContext>,
        sign_fn: impl FnOnce(&mut Grant) -> Result<(), grdr_crypto::CryptoError>,
    ) -> Result<ApprovalRequest, CodedError> {
        let actor = actor.trim();
        if actor.is_empty() {
            return Err(CodedError::new(
                CODE_POLICY_DENIED,
                "An authenticated approver principal is required.",
                "Sign in and retry.",
            ));
        }
        let now = Timestamp::now();
        let local = self.outbox_mode() != OutboxMode::Shared;
        let note = input.note.unwrap_or_default();
        let scope = input.scope.unwrap_or(GrantScope::Session);

        let updated =
            {
                let mut guard = self.inner.write().await;
                let idx = guard
                    .approvals
                    .iter()
                    .position(|a| {
                        a.id == approval_id
                            && org_owns_record(
                                &guard,
                                org_id,
                                self.org_id().as_str(),
                                &a.session_id,
                                &a.device_id,
                                local,
                            )
                    })
                    .ok_or_else(|| {
                        CodedError::new(
                            CODE_NOT_FOUND,
                            format!("Approval request `{approval_id}` not found."),
                            "Refresh Respond to see current requests.",
                        )
                    })?;

                let req =
                    guard.approvals.get(idx).cloned().ok_or_else(|| {
                        CodedError::new(CODE_NOT_FOUND, "Missing approval", "Retry.")
                    })?;

                if input.approve
                    && let Some(ctx) = auth
                    && !tenant_allows(
                        TenantCaller::Account,
                        TenantAction::Approve {
                            actor: &ctx.principal_id,
                            initiator: req.requested_by.as_deref().unwrap_or_default(),
                        },
                        &ctx.tenant_id,
                        self.org_id().as_str(),
                    )
                {
                    return Err(CodedError::new(
                        CODE_POLICY_DENIED,
                        "Approval needs a known requester and a distinct approver.",
                        "Have another authorised account decide the approval.",
                    ));
                }

                match req.state {
                    ApprovalState::Pending { expires_at } if expires_at <= now => {
                        let mut staged = guard.clone();
                        if let Some(slot) = staged.approvals.get_mut(idx) {
                            slot.state = ApprovalState::Expired { expired_at: now };
                        }
                        remove_quorum_entry(&mut staged, org_id, &req.id);
                        self.persist_store(&mut staged)?;
                        *guard = staged;
                        return Err(CodedError::new(
                            CODE_CONFLICT,
                            "This approval request has expired.",
                            "Trigger a new action attempt to request fresh approval.",
                        ));
                    }
                    ApprovalState::Pending { .. } => {}
                    _ => {
                        return Err(CodedError::new(
                            CODE_CONFLICT,
                            "This approval request has already been decided or expired.",
                            "Refresh the queue.",
                        ));
                    }
                }

                let mut staged = guard.clone();
                let (new_state, audit_kind, base_summary, pending_quorum, final_grant) =
                    if input.approve {
                        let rule_policy =
                            rule_approval_policy(staged.packs_for(org_id), &req.rule_id, now);
                        let required_grade = req.required_grade.max(rule_policy.min_grade);
                        let device_owner = staged
                            .device_owners
                            .get(&req.device_id)
                            .filter(|owner| owner.bound_at <= req.requested_at)
                            .map(|owner| owner.user_id.clone());
                        let requester_person = self
                            .session_sponsor(org_id, &req.session_id)
                            .or(device_owner);
                        check_self_approval(
                            &staged,
                            &req,
                            actor,
                            requester_person.as_deref(),
                            required_grade,
                            &rule_policy,
                            local,
                        )?;
                        let meta = validate_approval_proof(required_grade, proof.as_ref())?;
                        let (quorum_votes, final_grade) = if rule_policy.requires_quorum() {
                            let (votes, resolved) = evaluate_quorum_vote(
                                &staged,
                                org_id,
                                &req.id,
                                actor,
                                required_grade,
                                meta,
                            )?;
                            (Some(votes), resolved)
                        } else {
                            (None, Some(meta.proven_grade))
                        };
                        if let Some(grant_grade) = final_grade {
                            let grant_id = format!("grn_{}", Uuid::now_v7().simple());
                            let (expires_at, remaining_uses) = match scope {
                                GrantScope::Once => (Some(add_seconds(now, 300)), Some(1)),
                                GrantScope::Session => (Some(add_seconds(now, 14_400)), None),
                                GrantScope::OneHour => (Some(add_seconds(now, 3_600)), None),
                            };
                            let mut grant = Grant {
                                grant_id: grant_id.clone(),
                                rule_id: req.rule_id.clone(),
                                session_id: req.session_id.clone(),
                                device_id: req.device_id.clone(),
                                action_class: req.action_class,
                                target_pattern: req.target.clone(),
                                scope,
                                grade: grant_grade,
                                granted_at: now,
                                expires_at,
                                remaining_uses,
                                note: note.clone(),
                                key_id: None,
                                signature: None,
                            };
                            sign_grant_with(&mut grant, sign_fn)?;
                            (
                                Some(ApprovalState::Approved {
                                    grant_id,
                                    scope,
                                    decided_at: now,
                                    note: note.clone(),
                                }),
                                "approval.granted",
                                format!("Approved `{}` for {}", req.target, req.agent_name),
                                None,
                                Some(grant),
                            )
                        } else {
                            (
                                None,
                                "approval.quorum_recorded",
                                format!(
                                    "Recorded quorum approval 1/2 for `{}` ({})",
                                    req.target, req.agent_name
                                ),
                                quorum_votes,
                                None,
                            )
                        }
                    } else {
                        (
                            Some(ApprovalState::Denied {
                                decided_at: now,
                                note: note.clone(),
                            }),
                            "approval.denied",
                            format!("Denied `{}` for {}", req.target, req.agent_name),
                            None,
                            None,
                        )
                    };

                if let Some(grant) = final_grant {
                    staged.grants.insert(0, grant);
                    remove_quorum_entry(&mut staged, org_id, &req.id);
                } else if let Some(votes) = pending_quorum {
                    set_quorum_entry(&mut staged, org_id, &req.id, votes);
                } else {
                    remove_quorum_entry(&mut staged, org_id, &req.id);
                }
                if let Some(state) = new_state
                    && let Some(slot) = staged.approvals.get_mut(idx)
                {
                    slot.state = state;
                }
                let decided =
                    staged.approvals.get(idx).cloned().ok_or_else(|| {
                        CodedError::new(CODE_NOT_FOUND, "Approval missing", "Retry.")
                    })?;

                let summary = match auth {
                    Some(ctx) => ctx.with_confirm_note(base_summary),
                    None => base_summary,
                };
                staged.audit.insert(
                    0,
                    AuditEntry {
                        policy_change: None,
                        id: format!("aud_{}", Uuid::now_v7().simple()),
                        timestamp: now,
                        kind: audit_kind.into(),
                        actor: actor.to_owned(),
                        summary,
                        target: decided.id.clone(),
                        organisation: Some(org_id.to_owned()),
                    },
                );

                self.persist_store(&mut staged)?;
                *guard = staged;
                if let Some(ctx) = auth {
                    ctx.mark_confirm_audit_recorded();
                }
                decided
            };

        self.emit_live(
            org_id,
            crate::access::perm::FINDING_READ,
            "approval.decided",
            format!("Approval {} decided for {}", updated.id, updated.agent_name),
            None,
        );
        Ok(updated)
    }
}
