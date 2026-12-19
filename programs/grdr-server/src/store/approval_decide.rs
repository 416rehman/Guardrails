// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Deciding an Exception request: the tenant-boundary approval check, the signed Grant and the audit.

use jiff::Timestamp;
use uuid::Uuid;

use grdr_model::error::{CODE_CONFLICT, CODE_NOT_FOUND, CODE_POLICY_DENIED};
use grdr_model::eval::add_seconds;
use grdr_model::{
    ApprovalRequest, ApprovalState, AuditEntry, CodedError, DecideApprovalInput, Grant, GrantScope,
    SigningKeypairExt as _,
};
use grdr_schema::cedar::{TenantAction, TenantCaller, tenant_allows};

use crate::auth::AuthContext;

use super::AppState;
use super::surfaces_exports::{OutboxMode, org_owns_record};

impl AppState {
    pub async fn decide_approval(
        &self,
        org_id: &str,
        approval_id: &str,
        input: DecideApprovalInput,
        auth: &AuthContext,
    ) -> Result<ApprovalRequest, CodedError> {
        self.decide_approval_with_auth(org_id, approval_id, input, auth)
            .await
    }

    pub(crate) async fn decide_approval_as(
        &self,
        approval_id: &str,
        input: DecideApprovalInput,
        auth: &AuthContext,
    ) -> Result<ApprovalRequest, CodedError> {
        self.decide_approval_with_auth(&auth.tenant_id, approval_id, input, auth)
            .await
    }

    async fn decide_approval_with_auth(
        &self,
        org_id: &str,
        approval_id: &str,
        input: DecideApprovalInput,
        auth: &AuthContext,
    ) -> Result<ApprovalRequest, CodedError> {
        let now = Timestamp::now();
        let local = self.outbox_mode() != OutboxMode::Shared;
        let actor = auth.principal_id.clone();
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
                    && !tenant_allows(
                        TenantCaller::Account,
                        TenantAction::Approve {
                            actor: &auth.principal_id,
                            initiator: req.requested_by.as_deref().unwrap_or_default(),
                        },
                        &auth.tenant_id,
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
                        if let Some(slot) = guard.approvals.get_mut(idx) {
                            slot.state = ApprovalState::Expired { expired_at: now };
                        }
                        self.persist_store(&mut guard)?;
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

                let new_state = if input.approve {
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
                        grade: req.required_grade,
                        granted_at: now,
                        expires_at,
                        remaining_uses,
                        note: note.clone(),
                        key_id: None,
                        signature: None,
                    };
                    self.signing_key.sign_grant(&mut grant).map_err(|_| {
                        CodedError::new(
                            grdr_model::error::CODE_STORE_IO,
                            "Could not sign the approval grant.",
                            "Check the server signing key and retry.",
                        )
                    })?;
                    guard.grants.insert(0, grant);
                    ApprovalState::Approved {
                        grant_id,
                        scope,
                        decided_at: now,
                        note: note.clone(),
                    }
                } else {
                    ApprovalState::Denied {
                        decided_at: now,
                        note: note.clone(),
                    }
                };

                if let Some(slot) = guard.approvals.get_mut(idx) {
                    slot.state = new_state;
                }
                let decided =
                    guard.approvals.get(idx).cloned().ok_or_else(|| {
                        CodedError::new(CODE_NOT_FOUND, "Approval missing", "Retry.")
                    })?;

                let base_summary = format!(
                    "{} `{}` for {}",
                    if input.approve { "Approved" } else { "Denied" },
                    decided.target,
                    decided.agent_name
                );
                let summary = auth.with_confirm_note(base_summary);
                guard.audit.insert(
                    0,
                    AuditEntry {
                        organisation: Some(org_id.to_owned()),
                        policy_change: None,
                        id: format!("aud_{}", Uuid::now_v7().simple()),
                        timestamp: now,
                        kind: if input.approve {
                            "approval.granted".into()
                        } else {
                            "approval.denied".into()
                        },
                        actor,
                        summary,
                        target: decided.id.clone(),
                    },
                );

                self.persist_store(&mut guard)?;
                auth.mark_confirm_audit_recorded();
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
