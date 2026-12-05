// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Support access lifecycle. Every change and every read under a grant writes the operator log
//! and the organisation's audit log in the same store write (design/21 sections 8, 12 and 17).

use grdr_model::AuditEntry;
use grdr_proto::api::operator_support::{ListSupportGrantsResponse, RequestSupportAccessRequest};
use grdr_proto::api::support_access::{ListSupportAccessResponse, SupportGrant};
use grdr_proto::common::CollectionKind;
use jiff::{SignedDuration, Timestamp};

use crate::auth::{AuthContext, DEFAULT_TENANT};
use crate::connect_error::ApiError;

use super::support_access::{
    Approval, Decision, GrantKind, GrantLifecycle, SupportGrantRecord, audit_entry, conflict,
    denied, new_grant_id, not_found, require_named_operator, validate_request,
};
use super::{AppState, StoreData};

const LIVE_SCOPE: &str = "support:read";
const LIVE_TOPIC: &str = "support.access";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerDecision {
    Approve,
    Deny,
    Revoke,
}

/// The organisations this server holds; one until multi-organisation storage lands.
pub(crate) fn organisation_exists(org_id: &str) -> bool {
    org_id == DEFAULT_TENANT
}

fn require_step_up(auth: &AuthContext, action: &str) -> Result<(), ApiError> {
    if auth.confirmation.is_step_up() {
        return Ok(());
    }
    Err(denied(
        format!("{action} needs a fresh step-up."),
        "Confirm with your passkey in the browser, or sign the request with your approval key.",
    ))
}

fn expiry(now: Timestamp, hours: u32) -> Result<Timestamp, ApiError> {
    now.checked_add(SignedDuration::from_hours(i64::from(hours)))
        .map_err(|_| {
            conflict(
                "The grant end time is out of range.",
                "Ask for a shorter duration.",
            )
        })
}

fn describe(grant: &SupportGrantRecord) -> String {
    format!(
        "grant {} for organisation {} (ticket {})",
        grant.id, grant.org_id, grant.ticket_ref
    )
}

impl AppState {
    /// Writes one entry to the organisation's audit log and its twin to the operator log.
    fn record_support(
        &self,
        guard: &mut StoreData,
        kind: &str,
        actor: &str,
        grant_id: &str,
        summary: String,
    ) -> Result<(), ApiError> {
        let now = Timestamp::now();
        let org_entry = audit_entry(kind, actor, grant_id, summary.clone());
        let operator_entry = AuditEntry {
            id: format!("{}_opr", org_entry.id),
            ..org_entry.clone()
        };
        guard.audit.insert(0, org_entry);
        let support = &mut guard.surfaces.support_access;
        support.operator_log.insert(0, operator_entry);
        support.bound(self.limits.server.operator.support_grant_records, now);
        self.persist_store(guard)?;
        self.bump_revision(CollectionKind::AuditEvents);
        Ok(())
    }

    fn announce(&self, org_id: &str, summary: String) {
        self.emit_live(org_id, LIVE_SCOPE, LIVE_TOPIC, summary, None);
    }

    pub(crate) async fn request_support_access(
        &self,
        auth: &AuthContext,
        req: &RequestSupportAccessRequest,
    ) -> Result<SupportGrant, ApiError> {
        require_named_operator(auth)?;
        let limits = &self.limits.server.operator;
        let new = validate_request(
            limits,
            &req.org_id,
            &req.kind,
            &req.ticket_ref,
            &req.reason,
            req.duration_hours,
        )?;
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        if new.kind == GrantKind::BreakGlass
            && guard
                .surfaces
                .support_access
                .break_glass_off
                .contains(&new.org_id)
        {
            return Err(denied(
                "This organisation has turned operator break-glass off.",
                "Ask an organisation owner to approve support access instead.",
            ));
        }
        let grant = SupportGrantRecord {
            id: new_grant_id(),
            org_id: new.org_id,
            kind: new.kind,
            ticket_ref: new.ticket_ref,
            reason: new.reason,
            requested_by: auth.principal_id.clone(),
            requested_at: now,
            duration_hours: new.duration_hours,
            lifecycle: GrantLifecycle::Pending,
        };
        let summary = format!(
            "{} asked for {}: {}",
            grant.requested_by,
            describe(&grant),
            grant.reason
        );
        guard
            .surfaces
            .support_access
            .grants
            .insert(0, grant.clone());
        let kind = format!("{}.requested", grant.kind.audit_prefix());
        self.record_support(
            &mut guard,
            &kind,
            &auth.principal_id,
            &grant.id,
            summary.clone(),
        )?;
        drop(guard);
        self.announce(&grant.org_id, summary);
        Ok(grant.to_proto(now))
    }

    pub(crate) async fn approve_break_glass(
        &self,
        auth: &AuthContext,
        grant_id: &str,
    ) -> Result<SupportGrant, ApiError> {
        require_named_operator(auth)?;
        require_step_up(auth, "Opening break-glass access")?;
        let now = Timestamp::now();
        let hours = self.limits.server.operator.break_glass_hours;
        let mut guard = self.inner.write().await;
        let blocked = guard.surfaces.support_access.break_glass_off.clone();
        let grant = guard.surfaces.support_access.grant_mut(grant_id)?;
        if grant.kind != GrantKind::BreakGlass || !grant.is_pending() {
            return Err(conflict(
                "Only a pending break-glass request can be opened.",
                "Reload the support access list.",
            ));
        }
        if grant.requested_by.eq_ignore_ascii_case(&auth.principal_id) {
            return Err(denied(
                "Break-glass needs a second operator: you asked for this access.",
                "Ask another operator on the security on-call rota to approve it.",
            ));
        }
        if blocked.contains(&grant.org_id) {
            return Err(denied(
                "This organisation has turned operator break-glass off.",
                "Ask an organisation owner to approve support access instead.",
            ));
        }
        grant.lifecycle = GrantLifecycle::Active(Approval {
            by: auth.principal_id.clone(),
            at: now,
            expires_at: expiry(now, hours)?,
        });
        let grant = grant.clone();
        let summary = format!(
            "{} opened break-glass {} requested by {}, for {} hours",
            auth.principal_id,
            describe(&grant),
            grant.requested_by,
            grant.duration_hours
        );
        self.record_support(
            &mut guard,
            "support.break_glass.opened",
            &auth.principal_id,
            &grant.id,
            summary.clone(),
        )?;
        drop(guard);
        self.announce(&grant.org_id, summary);
        Ok(grant.to_proto(now))
    }

    pub(crate) async fn end_support_access(
        &self,
        auth: &AuthContext,
        grant_id: &str,
    ) -> Result<SupportGrant, ApiError> {
        require_named_operator(auth)?;
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        let grant = guard.surfaces.support_access.grant_mut(grant_id)?;
        if !grant.requested_by.eq_ignore_ascii_case(&auth.principal_id) {
            return Err(not_found());
        }
        let ended = Decision {
            by: auth.principal_id.clone(),
            at: now,
        };
        let (lifecycle, verb) = match (&grant.lifecycle, grant.live_approval(now)) {
            (GrantLifecycle::Pending, _) => (GrantLifecycle::Withdrawn(ended), "withdrawn"),
            (_, Some(approval)) => (
                GrantLifecycle::Revoked {
                    approval: approval.clone(),
                    ended,
                },
                "revoked",
            ),
            _ => {
                return Err(conflict(
                    "This grant has already ended.",
                    "Reload the support access list.",
                ));
            }
        };
        grant.lifecycle = lifecycle;
        let grant = grant.clone();
        let summary = format!("{} ended {}", auth.principal_id, describe(&grant));
        let kind = format!("{}.{verb}", grant.kind.audit_prefix());
        self.record_support(
            &mut guard,
            &kind,
            &auth.principal_id,
            &grant.id,
            summary.clone(),
        )?;
        drop(guard);
        self.announce(&grant.org_id, summary);
        Ok(grant.to_proto(now))
    }

    pub(crate) async fn list_support_grants(&self) -> ListSupportGrantsResponse {
        let now = Timestamp::now();
        let guard = self.inner.read().await;
        let support = &guard.surfaces.support_access;
        ListSupportGrantsResponse {
            grants: support
                .grants
                .iter()
                .map(|grant| grant.to_proto(now))
                .collect(),
            activity: support
                .operator_log
                .iter()
                .map(grdr_model::proto_conv::audit_to_proto)
                .collect(),
        }
    }

    /// Checks that the caller holds an active grant and records the read in both logs. Returns
    /// the organisation the grant reaches.
    pub(crate) async fn use_support_grant(
        &self,
        auth: &AuthContext,
        grant_id: &str,
        what: &str,
    ) -> Result<String, ApiError> {
        require_named_operator(auth)?;
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        let grant = guard.surfaces.support_access.grant_mut(grant_id)?;
        if !grant.requested_by.eq_ignore_ascii_case(&auth.principal_id) {
            return Err(not_found());
        }
        if grant.live_approval(now).is_none() {
            return Err(denied(
                "This support grant does not give access now.",
                "Ask the organisation to approve a new support request.",
            ));
        }
        let org_id = grant.org_id.clone();
        let summary = format!(
            "{} read {what} under {}",
            auth.principal_id,
            describe(grant)
        );
        let id = grant.id.clone();
        self.record_support(
            &mut guard,
            "support.access.read",
            &auth.principal_id,
            &id,
            summary,
        )?;
        Ok(org_id)
    }

    pub(crate) async fn list_support_access(
        &self,
        auth: &AuthContext,
    ) -> ListSupportAccessResponse {
        let now = Timestamp::now();
        let guard = self.inner.read().await;
        let support = &guard.surfaces.support_access;
        ListSupportAccessResponse {
            grants: support
                .grants
                .iter()
                .filter(|grant| grant.org_id == auth.tenant_id)
                .map(|grant| grant.to_proto(now))
                .collect(),
            break_glass_allowed: !support.break_glass_off.contains(&auth.tenant_id),
        }
    }

    pub(crate) async fn decide_support_access(
        &self,
        auth: &AuthContext,
        grant_id: &str,
        decision: OwnerDecision,
    ) -> Result<SupportGrant, ApiError> {
        if decision == OwnerDecision::Approve {
            require_step_up(auth, "Approving support access")?;
        }
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        let grant = guard.surfaces.support_access.grant_mut(grant_id)?;
        if grant.org_id != auth.tenant_id {
            return Err(not_found());
        }
        let by = Decision {
            by: auth.principal_id.clone(),
            at: now,
        };
        let (lifecycle, verb) = match (decision, &grant.lifecycle, grant.live_approval(now)) {
            (OwnerDecision::Approve, GrantLifecycle::Pending, _)
                if grant.kind == GrantKind::Support =>
            {
                (
                    GrantLifecycle::Active(Approval {
                        by: by.by,
                        at: now,
                        expires_at: expiry(now, grant.duration_hours)?,
                    }),
                    "approved",
                )
            }
            (OwnerDecision::Deny, GrantLifecycle::Pending, _) => {
                (GrantLifecycle::Denied(by), "denied")
            }
            (OwnerDecision::Revoke, _, Some(approval)) => (
                GrantLifecycle::Revoked {
                    approval: approval.clone(),
                    ended: by,
                },
                "revoked",
            ),
            _ => {
                return Err(conflict(
                    "This support grant cannot take that action in its current state.",
                    "Reload the support access page.",
                ));
            }
        };
        grant.lifecycle = lifecycle;
        let grant = grant.clone();
        let summary = format!("{} {verb} {}", auth.principal_id, describe(&grant));
        let kind = format!("{}.{verb}", grant.kind.audit_prefix());
        self.record_support(
            &mut guard,
            &kind,
            &auth.principal_id,
            &grant.id,
            summary.clone(),
        )?;
        drop(guard);
        self.announce(&grant.org_id, summary);
        Ok(grant.to_proto(now))
    }

    /// Turning break-glass off also ends any break-glass access open now.
    pub(crate) async fn update_support_access_settings(
        &self,
        auth: &AuthContext,
        break_glass_allowed: bool,
    ) -> Result<bool, ApiError> {
        if break_glass_allowed {
            require_step_up(auth, "Allowing operator break-glass")?;
        }
        let now = Timestamp::now();
        let org = auth.tenant_id.clone();
        let mut guard = self.inner.write().await;
        let support = &mut guard.surfaces.support_access;
        let changed = if break_glass_allowed {
            support.break_glass_off.remove(&org)
        } else {
            support.break_glass_off.insert(org.clone())
        };
        if !changed {
            return Ok(break_glass_allowed);
        }
        let mut ended = Vec::new();
        if !break_glass_allowed {
            for grant in support
                .grants
                .iter_mut()
                .filter(|grant| grant.org_id == org && grant.kind == GrantKind::BreakGlass)
            {
                let ending = Decision {
                    by: auth.principal_id.clone(),
                    at: now,
                };
                grant.lifecycle = match (&grant.lifecycle, grant.live_approval(now)) {
                    (GrantLifecycle::Pending, _) => GrantLifecycle::Denied(ending),
                    (_, Some(approval)) => GrantLifecycle::Revoked {
                        approval: approval.clone(),
                        ended: ending,
                    },
                    _ => continue,
                };
                ended.push(grant.id.clone());
            }
        }
        let state = if break_glass_allowed {
            "allowed"
        } else {
            "turned off"
        };
        let mut summary = format!(
            "{} {state} operator break-glass for organisation {org}",
            auth.principal_id
        );
        if !ended.is_empty() {
            summary.push_str(&format!(" and ended {}", ended.join(", ")));
        }
        self.record_support(
            &mut guard,
            "support.settings.updated",
            &auth.principal_id,
            &org,
            summary.clone(),
        )?;
        drop(guard);
        self.announce(&org, summary);
        Ok(break_glass_allowed)
    }
}
