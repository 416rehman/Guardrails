// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The organisation's side of support access (design/21 sections 8 and 12): its people see
//! every grant, decline or revoke it; the owner approves it and decides whether break-glass is
//! allowed (`console_support_base_v1alpha1.cedar`). Only people decide; agent sessions are
//! refused.

use grdr_proto::api::support_access::{ListSupportAccessResponse, SupportGrant};
use jiff::Timestamp;

use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::routes::gitops::GitopsStore;

use super::AppState;
use super::support_access::{
    Approval, Decision, GrantKind, GrantLifecycle, add_hours, conflict, denied, not_found,
};
use super::support_access_ops::{LIVE_SCOPE, LIVE_TOPIC, Planned};
use super::support_access_store::{
    SupportSettings, all_grants, organisation_grants, put_settings, settings,
};
use super::support_policy::{Caller, authorize_owner_approval};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerDecision {
    Approve,
    Deny,
    Revoke,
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
        caller: Caller,
        grant_id: &str,
        decision: OwnerDecision,
    ) -> Result<SupportGrant, ApiError> {
        require_person(auth)?;
        if decision == OwnerDecision::Approve {
            authorize_owner_approval(auth, caller)?;
        }
        let decided = self
            .decide_grant(grant_id, &auth.principal_id, |grant, now| {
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
                Ok(Some(Planned {
                    lifecycle,
                    kind: format!("{}.{verb}", grant.kind.audit_prefix()),
                    notice: None,
                }))
            })
            .await?;
        Ok(decided.to_proto(Timestamp::now()))
    }

    /// Turning break-glass off also ends any break-glass request or access open now. Each grant
    /// is ended on its state at the time of the write, so an approval that lands while this runs
    /// is revoked, not missed.
    pub(crate) async fn update_support_access_settings(
        &self,
        auth: &AuthContext,
        caller: Caller,
        break_glass_allowed: bool,
    ) -> Result<bool, ApiError> {
        require_person(auth)?;
        if break_glass_allowed {
            authorize_owner_approval(auth, caller)?;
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
                self.end_break_glass(&stored.record.id, &auth.principal_id)
                    .await?;
            }
        }
        Ok(break_glass_allowed)
    }

    /// Ends one break-glass grant because its organisation turned break-glass off.
    async fn end_break_glass(&self, grant_id: &str, by: &str) -> Result<(), ApiError> {
        self.decide_grant(grant_id, by, |grant, now| {
            let ending = Decision {
                by: by.to_owned(),
                at: now,
            };
            let (lifecycle, verb) = match (grant.is_pending(now), grant.live_approval(now)) {
                (true, _) => (GrantLifecycle::Denied(ending), "denied"),
                (_, Some(approval)) => (
                    GrantLifecycle::Revoked {
                        approval: approval.clone(),
                        ended: ending,
                    },
                    "revoked",
                ),
                _ => return Ok(None),
            };
            Ok(Some(Planned {
                lifecycle,
                kind: format!("support.break_glass.{verb}"),
                notice: None,
            }))
        })
        .await?;
        Ok(())
    }
}
