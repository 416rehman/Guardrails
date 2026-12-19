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
use grdr_proto::common::CollectionKind;
use grdr_schema::cedar::{TenantAction, TenantCaller, tenant_allows};
use serde::{Deserialize, Serialize};

use crate::auth::AuthContext;

use super::AppState;
use super::kv::{Expect, tenant_key, tenant_prefix};
use super::surfaces_exports::{OutboxMode, org_owns_device, org_owns_record, owns_unassigned};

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
    pub async fn findings_for(&self, org_id: &str) -> Vec<Finding> {
        let local = self.outbox_mode() != OutboxMode::Shared;
        let guard = self.inner.read().await;
        guard
            .findings
            .iter()
            .filter(|f| {
                org_owns_record(
                    &guard,
                    org_id,
                    self.org_id().as_str(),
                    &f.session_id,
                    &f.device_id,
                    local,
                )
            })
            .cloned()
            .collect()
    }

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

    pub async fn update_finding(
        &self,
        org_id: &str,
        finding_id: &str,
        input: UpdateFindingInput,
    ) -> Result<Finding, CodedError> {
        let now = Timestamp::now();
        let local = self.outbox_mode() != OutboxMode::Shared;
        let finding = {
            let mut guard = self.inner.write().await;
            let idx = guard
                .findings
                .iter()
                .position(|f| {
                    f.id == finding_id
                        && org_owns_record(
                            &guard,
                            org_id,
                            self.org_id().as_str(),
                            &f.session_id,
                            &f.device_id,
                            local,
                        )
                })
                .ok_or_else(|| {
                    CodedError::new(
                        CODE_NOT_FOUND,
                        format!("Finding `{finding_id}` does not exist."),
                        "Refresh Respond to reload findings.",
                    )
                })?;
            let Some(item) = guard.findings.get_mut(idx) else {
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
                    organisation: Some(org_id.to_owned()),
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
            org_id,
            crate::access::perm::FINDING_READ,
            "finding.updated",
            format!("Finding {} marked {:?}", finding.id, finding.lifecycle),
            None,
        );
        Ok(finding)
    }

    #[allow(dead_code)]
    pub async fn set_kill_switch(
        &self,
        org_id: &str,
        input: KillSwitchInput,
    ) -> Result<KillSwitchState, CodedError> {
        self.set_kill_switch_with_auth(org_id, None, input).await
    }

    pub(crate) async fn set_kill_switch_as(
        &self,
        auth: &AuthContext,
        input: KillSwitchInput,
    ) -> Result<KillSwitchState, CodedError> {
        self.set_kill_switch_with_auth(&auth.tenant_id, Some(auth), input)
            .await
    }

    async fn set_kill_switch_with_auth(
        &self,
        org_id: &str,
        auth: Option<&AuthContext>,
        mut input: KillSwitchInput,
    ) -> Result<KillSwitchState, CodedError> {
        if input.scope == KillScope::Organisation && input.target_id.is_empty() {
            input.target_id = org_id.to_owned();
        }
        let now = Timestamp::now();
        let local = self.outbox_mode() != OutboxMode::Shared;
        let target_id = input.target_id.clone();
        let scope = input.scope;
        let actor = auth
            .map(|a| a.principal_id.clone())
            .unwrap_or_else(|| "console-operator".into());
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
        let base_summary = format!("Updated kill switch state: {next:?}");
        let summary = match auth {
            Some(ctx) => ctx.with_confirm_note(base_summary),
            None => base_summary,
        };

        {
            let mut guard = self.inner.write().await;
            if input.action != KillAction::Release || !target_id.trim().is_empty() {
                let server_org = self.org_id().as_str();
                let owns_target = match scope {
                    KillScope::Device => {
                        target_id == "*"
                            || ((guard.devices.iter().any(|d| d.id == target_id)
                                || guard.respond.device_orgs.contains_key(&target_id))
                                && org_owns_device(&guard, org_id, server_org, &target_id, local))
                    }
                    KillScope::Session => {
                        target_id == "*"
                            || ((guard.respond.session_orgs.contains_key(&target_id)
                                || guard.attempts.iter().any(|a| a.session_id == target_id)
                                || guard.receipts.iter().any(|r| r.session_id == target_id))
                                && guard.respond.session_orgs.get(&target_id).map_or_else(
                                    || owns_unassigned(org_id, server_org, local),
                                    |owner| owner == org_id,
                                ))
                    }
                    KillScope::Organisation => target_id == "*" || target_id == org_id,
                };
                if !owns_target {
                    return Err(CodedError::new(
                        CODE_NOT_FOUND,
                        format!("Kill-switch target `{target_id}` not found in this organisation."),
                        "Select a target owned by your organisation.",
                    ));
                }
            }
            guard
                .kill_switch_by_org
                .insert(org_id.to_owned(), next.clone());
            guard.audit.insert(
                0,
                AuditEntry {
                    organisation: Some(org_id.to_owned()),
                    policy_change: None,
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "kill_switch.updated".into(),
                    actor,
                    summary,
                    target: "kill-switch".into(),
                },
            );
            self.persist_store(&mut guard)?;
            if let Some(ctx) = auth {
                ctx.mark_confirm_audit_recorded();
            }
        }

        self.emit_live(
            org_id,
            crate::access::perm::FINDING_READ,
            "kill_switch.updated",
            "Kill switch state updated".into(),
            None,
        );
        Ok(next)
    }

    /// Records a fallback audit entry when a confirmed tenant call succeeded without emitting one.
    pub(crate) async fn record_confirmed_action_audit(
        &self,
        org_id: &str,
        principal_id: &str,
        method: &str,
        evidence_note: &str,
    ) -> Result<(), CodedError> {
        let now = Timestamp::now();
        let entry = AuditEntry {
            policy_change: None,
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: now,
            kind: "action.confirmed".into(),
            actor: principal_id.to_owned(),
            summary: format!("{method} confirmed [confirm: {evidence_note}]"),
            target: method.to_owned(),
            organisation: Some(org_id.to_owned()),
        };
        let mut guard = self.inner.write().await;
        if let Some(storage) = &self.storage {
            storage.upsert_audit_entry(&entry)?;
        }
        guard.audit.insert(0, entry);
        guard.audit.truncate(super::MAX_RETAINED_EVENTS);
        self.observe_live_feed(&guard);
        self.bump_revision(CollectionKind::AuditEvents);
        Ok(())
    }
}
