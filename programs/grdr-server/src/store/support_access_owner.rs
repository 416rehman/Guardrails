// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The organisation's side of support access (design/21 sections 8 and 12): its people see
//! every grant, approve, decline or revoke it, and decide whether break-glass is allowed. Only
//! people decide; agent sessions are refused.

use grdr_proto::api::support_access::{ListSupportAccessResponse, SupportGrant};
use jiff::Timestamp;

use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::routes::gitops::GitopsStore;

use super::AppState;
use super::support_access::{
    Approval, Decision, GrantKind, GrantLifecycle, add_hours, conflict, denied, not_found,
};
use super::support_access_ops::{Change, LIVE_SCOPE, LIVE_TOPIC};
use super::support_access_store::{
    SupportSettings, all_grants, find_grant, organisation_grants, put_settings, settings,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerDecision {
    Approve,
    Deny,
    Revoke,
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

/// Organisation changes are made by people: agent sessions never decide on operator access
/// (design/21 section 7 invariant 7).
fn require_person(auth: &AuthContext) -> Result<(), ApiError> {
    if GitopsStore::is_agent_lineage(auth) {
        return Err(denied(
            "Agent sessions cannot decide on operator support access.",
            "Use your own Console account.",
        ));
    }
    Ok(())
}

impl AppState {
    pub(crate) async fn list_support_access(
        &self,
        auth: &AuthContext,
    ) -> Result<ListSupportAccessResponse, ApiError> {
        let now = Timestamp::now();
        Ok(ListSupportAccessResponse {
            grants: organisation_grants(&self.operator_kv, &auth.tenant_id)?
                .iter()
                .map(|grant| grant.to_proto(now))
                .collect(),
            break_glass_allowed: settings(&self.operator_kv, &auth.tenant_id)?
                .1
                .break_glass_allowed,
        })
    }

    /// The grants giving operator staff access to the caller's organisation now, without the
    /// ticket and reason, for the banner every console session shows.
    pub(crate) async fn list_active_support_access(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<SupportGrant>, ApiError> {
        let now = Timestamp::now();
        Ok(organisation_grants(&self.operator_kv, &auth.tenant_id)?
            .iter()
            .filter(|grant| grant.live_approval(now).is_some())
            .map(|grant| SupportGrant {
                ticket_ref: String::new(),
                reason: String::new(),
                ..grant.to_proto(now)
            })
            .collect())
    }

    pub(crate) async fn decide_support_access(
        &self,
        auth: &AuthContext,
        grant_id: &str,
        decision: OwnerDecision,
    ) -> Result<SupportGrant, ApiError> {
        require_person(auth)?;
        if decision == OwnerDecision::Approve {
            require_step_up(auth, "Approving support access")?;
        }
        let now = Timestamp::now();
        let stored = find_grant(&self.operator_kv, grant_id)?;
        let grant = &stored.record;
        if grant.org_id != auth.tenant_id {
            return Err(not_found());
        }
        let by = Decision {
            by: auth.principal_id.clone(),
            at: now,
        };
        let pending = grant.is_pending(now);
        let (lifecycle, verb) = match (decision, pending, grant.live_approval(now)) {
            (OwnerDecision::Approve, true, _) if grant.kind == GrantKind::Support => (
                GrantLifecycle::Active(Approval {
                    by: by.by,
                    at: now,
                    expires_at: add_hours(now, grant.duration_hours)?,
                }),
                "approved",
            ),
            (OwnerDecision::Deny, true, _) => (GrantLifecycle::Denied(by), "denied"),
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
        let mut next = grant.clone();
        next.lifecycle = lifecycle;
        let kind = format!("{}.{verb}", grant.kind.audit_prefix());
        let next = self
            .commit(Change {
                stored: Some(&stored),
                next,
                kind,
                actor: &auth.principal_id,
            })
            .await?;
        Ok(next.to_proto(now))
    }

    /// Turning break-glass off also ends any break-glass request or access open now.
    pub(crate) async fn update_support_access_settings(
        &self,
        auth: &AuthContext,
        break_glass_allowed: bool,
    ) -> Result<bool, ApiError> {
        require_person(auth)?;
        if break_glass_allowed {
            require_step_up(auth, "Allowing operator break-glass")?;
        }
        let now = Timestamp::now();
        let org = auth.tenant_id.clone();
        let (seen, current) = settings(&self.operator_kv, &org)?;
        if current.break_glass_allowed == break_glass_allowed {
            return Ok(break_glass_allowed);
        }
        let next = SupportSettings {
            break_glass_allowed,
        };
        let written = put_settings(&self.operator_kv, &org, seen, &next)?;
        let state = if break_glass_allowed {
            "allowed"
        } else {
            "turned off"
        };
        let text = format!(
            "{} {state} operator break-glass for organisation {org}",
            auth.principal_id
        );
        if let Err(err) = self
            .record_support(
                &org,
                "support.settings.updated",
                &auth.principal_id,
                &org,
                text.clone(),
            )
            .await
        {
            if let Err(undo) = put_settings(&self.operator_kv, &org, Some(written), &current) {
                tracing::error!(error = ?undo, "support settings change could not be undone after its audit write failed");
            }
            return Err(err);
        }
        self.emit_live(&org, LIVE_SCOPE, LIVE_TOPIC, text, None);
        if !break_glass_allowed {
            for stored in all_grants(&self.operator_kv)?.iter().filter(|g| {
                g.record.org_id == org
                    && g.record.kind == GrantKind::BreakGlass
                    && !g.record.is_finished(now)
            }) {
                let ending = Decision {
                    by: auth.principal_id.clone(),
                    at: now,
                };
                let mut next = stored.record.clone();
                let verb = match stored.record.live_approval(now) {
                    Some(approval) => {
                        next.lifecycle = GrantLifecycle::Revoked {
                            approval: approval.clone(),
                            ended: ending,
                        };
                        "revoked"
                    }
                    None => {
                        next.lifecycle = GrantLifecycle::Denied(ending);
                        "denied"
                    }
                };
                self.commit(Change {
                    stored: Some(stored),
                    next,
                    kind: format!("support.break_glass.{verb}"),
                    actor: &auth.principal_id,
                })
                .await?;
            }
        }
        Ok(break_glass_allowed)
    }
}
