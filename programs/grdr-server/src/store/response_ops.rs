// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use uuid::Uuid;

use grdr_model::error::{CODE_CONFLICT, CODE_NOT_FOUND, CODE_POLICY_DENIED};
use grdr_model::eval::add_seconds;
use grdr_model::{
    ApprovalRequest, ApprovalState, AuditEntry, CodedError, DecideApprovalInput, Finding, Grant,
    GrantScope, KillAction, KillScope, KillSwitchInput, KillSwitchState, SigningKeypairExt as _,
    UpdateFindingInput,
};
use grdr_schema::cedar::{TenantAction, TenantCaller, tenant_allows};

use crate::auth::AuthContext;

use super::AppState;

impl AppState {
    pub async fn decide_approval(
        &self,
        approval_id: &str,
        input: DecideApprovalInput,
        auth: &AuthContext,
    ) -> Result<ApprovalRequest, CodedError> {
        let now = Timestamp::now();
        let note = input.note.unwrap_or_default();
        let scope = input.scope.unwrap_or(GrantScope::Session);

        let updated =
            {
                let mut guard = self.inner.write().await;
                let idx = guard
                    .approvals
                    .iter()
                    .position(|a| a.id == approval_id)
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

                guard.audit.insert(
                    0,
                    AuditEntry {
                        organisation: None,
                        policy_change: None,
                        id: format!("aud_{}", Uuid::now_v7().simple()),
                        timestamp: now,
                        kind: if input.approve {
                            "approval.granted".into()
                        } else {
                            "approval.denied".into()
                        },
                        actor: auth.principal_id.clone(),
                        summary: format!(
                            "{} `{}` for {}",
                            if input.approve { "Approved" } else { "Denied" },
                            decided.target,
                            decided.agent_name
                        ),
                        target: decided.id.clone(),
                    },
                );

                self.persist_store(&mut guard)?;
                decided
            };

        self.emit_live(
            self.org_id().as_str(),
            "response:read",
            "approval.decided",
            format!("Approval {} decided for {}", updated.id, updated.agent_name),
            None,
        );
        Ok(updated)
    }

    pub async fn update_finding(
        &self,
        finding_id: &str,
        input: UpdateFindingInput,
    ) -> Result<Finding, CodedError> {
        let now = Timestamp::now();
        let finding = {
            let mut guard = self.inner.write().await;
            let Some(item) = guard.findings.iter_mut().find(|f| f.id == finding_id) else {
                return Err(CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Finding `{finding_id}` does not exist."),
                    "Refresh Respond to reload findings.",
                ));
            };
            item.lifecycle = input.lifecycle;
            let updated = item.clone();
            guard.audit.insert(
                0,
                AuditEntry {
                    organisation: None,
                    policy_change: None,
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "finding.lifecycle_updated".into(),
                    actor: "console-operator".into(),
                    summary: format!(
                        "Updated finding `{}` to {:?}{}",
                        updated.title,
                        updated.lifecycle,
                        input
                            .note
                            .as_deref()
                            .filter(|n| !n.trim().is_empty())
                            .map(|n| format!(": {n}"))
                            .unwrap_or_default()
                    ),
                    target: updated.id.clone(),
                },
            );
            self.persist_store(&mut guard)?;
            updated
        };

        self.emit_live(
            self.org_id().as_str(),
            "response:read",
            "finding.updated",
            format!("Finding {} marked {:?}", finding.id, finding.lifecycle),
            None,
        );
        Ok(finding)
    }

    pub async fn set_kill_switch(
        &self,
        mut input: KillSwitchInput,
    ) -> Result<KillSwitchState, CodedError> {
        if input.scope == KillScope::Organisation
            && (input.target_id.is_empty() || input.target_id == "*")
        {
            input.target_id = self.org_id().to_string();
        }
        if input.action != KillAction::Release || !input.target_id.is_empty() {
            let store = self.inner.read().await;
            let belongs = match input.scope {
                KillScope::Organisation => input.target_id == self.org_id().as_str(),
                KillScope::Device => store
                    .devices
                    .iter()
                    .any(|device| device.id == input.target_id),
                KillScope::Session => store
                    .attempts
                    .iter()
                    .any(|attempt| attempt.session_id == input.target_id),
            };
            if !belongs {
                return Err(CodedError::new(
                    grdr_ports::CODE_TENANT_SCOPE_MISMATCH,
                    "The kill-switch target is unavailable in this organisation.",
                    "Use an identifier from the authenticated organisation.",
                ));
            }
        }
        let now = Timestamp::now();
        let next = match input.action {
            KillAction::Release => KillSwitchState::Inactive,
            KillAction::Freeze => {
                let mins = input.duration_minutes.unwrap_or(60).max(1);
                let secs = mins.saturating_mul(60);
                KillSwitchState::Frozen {
                    scope: input.scope,
                    target_id: input.target_id,
                    reason: input.reason,
                    issued_at: now,
                    expires_at: add_seconds(now, secs),
                }
            }
            KillAction::Kill => KillSwitchState::Killed {
                scope: input.scope,
                target_id: input.target_id,
                reason: input.reason,
                issued_at: now,
            },
        };

        {
            let mut guard = self.inner.write().await;
            guard.kill_switch = next.clone();
            guard.audit.insert(
                0,
                AuditEntry {
                    organisation: None,
                    policy_change: None,
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "kill_switch.updated".into(),
                    actor: "console-operator".into(),
                    summary: format!("Updated kill switch state: {next:?}"),
                    target: "kill-switch".into(),
                },
            );
            self.persist_store(&mut guard)?;
        }

        self.emit_live(
            self.org_id().as_str(),
            "response:read",
            "kill_switch.updated",
            "Kill switch state updated".into(),
            None,
        );
        Ok(next)
    }
}
