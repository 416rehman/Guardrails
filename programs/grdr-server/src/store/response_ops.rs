// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use uuid::Uuid;

use grdr_model::error::{CODE_CONFLICT, CODE_NOT_FOUND};
use grdr_model::eval::add_seconds;
use grdr_model::{
    ApprovalRequest, ApprovalState, AuditEntry, CodedError, DecideApprovalInput, Finding, Grant,
    GrantScope, KillAction, KillSwitchInput, KillSwitchState, SigningKeypairExt as _,
    UpdateFindingInput,
};
use serde::{Deserialize, Serialize};

use super::AppState;
use super::kv::{Expect, tenant_key, tenant_prefix};

const NS_SESSION_SPONSORS: &str = "access.session_sponsors";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionSponsorBinding {
    sponsor_id: String,
    bound_at: i64,
}

/// Who asked for an Exception, for the self-approval forbid.
pub(crate) struct ApprovalRequester {
    pub session_id: String,
    pub person: Option<String>,
}

impl AppState {
    /// Refuses a decision on an Exception by the agent session that asked for it or by the person
    /// that session runs for (D-55 invariant 2). An approval that does not exist is left to the
    /// decision itself to report.
    pub(crate) async fn require_approval_decider(
        &self,
        auth: &crate::auth::AuthContext,
        approval_id: &str,
    ) -> Result<(), crate::connect_error::ApiError> {
        let Some(requester) = self.approval_requester(&auth.tenant_id, approval_id).await else {
            return Ok(());
        };
        crate::access::require_on(
            self,
            auth,
            crate::access::perm::EXCEPTION_APPROVE,
            crate::access::Target::Requested {
                id: approval_id,
                requester: &requester.session_id,
                requester_sponsor: requester.person.as_deref(),
            },
        )
    }

    /// Records the authoritative Console sponsor (`sponsor_id`) bound to agent session `session_id`
    /// from an OAuth / ID-JAG lease, bounded per organisation.
    pub(crate) fn bind_session_sponsor(&self, tenant_id: &str, session_id: &str, sponsor_id: &str) {
        let session = session_id.trim();
        let sponsor = sponsor_id.trim();
        if session.is_empty() || sponsor.is_empty() {
            return;
        }
        let prefix = tenant_prefix(tenant_id);
        let key = tenant_key(tenant_id, session);
        let exists = self
            .kv
            .get::<SessionSponsorBinding>(NS_SESSION_SPONSORS, &key)
            .ok()
            .flatten()
            .is_some();
        let cap = self.limits.server.federation.max_leases;
        if !exists
            && cap > 0
            && let Ok(rows) = self
                .kv
                .list::<SessionSponsorBinding>(NS_SESSION_SPONSORS, &prefix)
            && rows.len() >= cap
            && let Some((oldest, _)) = rows.iter().min_by_key(|(_, entry)| entry.value.bound_at)
        {
            let _ = self.kv.delete(NS_SESSION_SPONSORS, oldest);
        }
        let binding = SessionSponsorBinding {
            sponsor_id: sponsor.to_owned(),
            bound_at: Timestamp::now().as_second(),
        };
        let _ = self
            .kv
            .put(NS_SESSION_SPONSORS, &key, Expect::Any, &binding);
    }

    pub(crate) fn session_sponsor(&self, tenant_id: &str, session_id: &str) -> Option<String> {
        let session = session_id.trim();
        if session.is_empty() {
            return None;
        }
        let key = tenant_key(tenant_id, session);
        self.kv
            .get::<SessionSponsorBinding>(NS_SESSION_SPONSORS, &key)
            .ok()
            .flatten()
            .map(|entry| entry.value.sponsor_id)
    }

    /// The session that asked for Exception `approval_id` and its authoritative sponsor: the person
    /// named by the session's lease/sponsor binding, or else the owner bound when the device was
    /// admitted. Endpoint-reported `attempts.user_id` and `device.user_id` are never used.
    pub(crate) async fn approval_requester(
        &self,
        tenant_id: &str,
        approval_id: &str,
    ) -> Option<ApprovalRequester> {
        let (session_id, device_owner) = {
            let data = self.inner.read().await;
            let approval = data.approvals.iter().find(|a| a.id == approval_id)?;
            let device_owner = data
                .device_owners
                .get(&approval.device_id)
                .filter(|owner| owner.bound_at <= approval.requested_at)
                .map(|owner| owner.user_id.clone());
            (approval.session_id.clone(), device_owner)
        };
        let person = self
            .session_sponsor(tenant_id, &session_id)
            .or(device_owner);
        Some(ApprovalRequester { session_id, person })
    }

    pub async fn decide_approval(
        &self,
        approval_id: &str,
        input: DecideApprovalInput,
    ) -> Result<ApprovalRequest, CodedError> {
        let now = Timestamp::now();
        let actor = input.actor.unwrap_or_else(|| "console-operator".into());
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

                match req.state {
                    ApprovalState::Pending { expires_at } if expires_at <= now => {
                        if let Some(slot) = guard.approvals.get_mut(idx) {
                            slot.state = ApprovalState::Expired { expired_at: now };
                        }
                        self.persist_store(&guard)?;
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
                    let _ = self.signing_key.sign_grant(&mut grant);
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
                        policy_change: None,
                        id: format!("aud_{}", Uuid::now_v7().simple()),
                        timestamp: now,
                        kind: if input.approve {
                            "approval.granted".into()
                        } else {
                            "approval.denied".into()
                        },
                        actor,
                        summary: format!(
                            "{} `{}` for {}",
                            if input.approve { "Approved" } else { "Denied" },
                            decided.target,
                            decided.agent_name
                        ),
                        target: decided.id.clone(),
                    },
                );

                self.persist_store(&guard)?;
                decided
            };

        self.emit_live(
            crate::auth::DEFAULT_TENANT,
            crate::access::perm::FINDING_READ,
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
            self.persist_store(&guard)?;
            updated
        };

        self.emit_live(
            crate::auth::DEFAULT_TENANT,
            crate::access::perm::FINDING_READ,
            "finding.updated",
            format!("Finding {} marked {:?}", finding.id, finding.lifecycle),
            None,
        );
        Ok(finding)
    }

    pub async fn set_kill_switch(
        &self,
        input: KillSwitchInput,
    ) -> Result<KillSwitchState, CodedError> {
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
                    policy_change: None,
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "kill_switch.updated".into(),
                    actor: "console-operator".into(),
                    summary: format!("Updated kill switch state: {next:?}"),
                    target: "kill-switch".into(),
                },
            );
            self.persist_store(&guard)?;
        }

        self.emit_live(
            crate::auth::DEFAULT_TENANT,
            crate::access::perm::FINDING_READ,
            "kill_switch.updated",
            "Kill switch state updated".into(),
            None,
        );
        Ok(next)
    }
}
