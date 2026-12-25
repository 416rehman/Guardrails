// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The organisation's side of support access (design/21 sections 8 and 12): its people see
//! every grant, decline or revoke it; the owner approves it and decides whether break-glass is
//! allowed (`console_support_base_v1alpha1.cedar`). Only people decide; agent sessions are
//! refused.

use grdr_proto::api::support_access::{
    ListActiveSupportAccessResponse, ListSupportAccessResponse, SupportGrant,
};
use jiff::Timestamp;

use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::routes::gitops::GitopsStore;

use super::support_access::{
    Approval, Decision, GrantKind, GrantLifecycle, add_hours, conflict, denied, not_found,
};
use super::support_access_audit::{LIVE_TOPIC, org_audit_entry};
use super::support_access_ops::{CommitEffect, Planned};
use super::support_access_store::{
    SupportSettings, all_grants, organisation_grants, put_settings, raced, settings,
    try_put_settings,
};
use super::support_policy::{Caller, authorize_owner_approval};
use super::{AppState, AuditActor};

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
        self.prune_support_retention().await;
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
    ) -> Result<ListActiveSupportAccessResponse, ApiError> {
        self.prune_support_retention().await;
        let now = Timestamp::now();
        let (_, cfg) = settings(&self.operator_kv, &auth.tenant_id)?;
        let all = organisation_grants(&self.operator_kv, &auth.tenant_id)?;
        let grants = all
            .iter()
            .filter(|grant| {
                grant.live_approval(now).is_some()
                    && (grant.kind != GrantKind::BreakGlass || cfg.break_glass_allowed)
            })
            .map(|grant| SupportGrant {
                ticket_ref: String::new(),
                reason: String::new(),
                ..grant.to_proto(now)
            })
            .collect();
        let pending_support_count =
            if crate::access::permits(self, auth, crate::access::perm::SUPPORT_ACCESS_READ) {
                u32::try_from(
                    all.iter()
                        .filter(|grant| grant.kind == GrantKind::Support && grant.is_pending(now))
                        .count(),
                )
                .unwrap_or(u32::MAX)
            } else {
                0
            };
        Ok(ListActiveSupportAccessResponse {
            grants,
            pending_support_count,
        })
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
            .decide_grant(grant_id, auth, |grant, now| {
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
                let effect = match decision {
                    OwnerDecision::Approve => CommitEffect::FailClosed,
                    OwnerDecision::Deny | OwnerDecision::Revoke => CommitEffect::MustStand,
                };
                Ok(Some(Planned {
                    lifecycle,
                    kind: format!("{}.{verb}", grant.kind.audit_prefix()),
                    notice: None,
                    effect,
                }))
            })
            .await?;
        Ok(decided.to_proto(Timestamp::now()))
    }

    /// Turning break-glass off always lands even when audit writes fail or one grant races, and
    /// ends any break-glass request or access open now.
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
        if break_glass_allowed {
            let (seen, current) = settings(&self.operator_kv, &org)?;
            if !current.break_glass_allowed {
                self.widen_break_glass_setting(&org, auth, seen, &current)
                    .await?;
            }
        } else {
            self.narrow_break_glass_setting(&org, auth, now).await?;
            self.end_all_open_break_glass(&org, auth, now).await;
        }
        Ok(break_glass_allowed)
    }

    async fn widen_break_glass_setting(
        &self,
        org: &str,
        auth: &AuthContext,
        seen: Option<u64>,
        current: &SupportSettings,
    ) -> Result<(), ApiError> {
        let actor = AuditActor::from_auth(auth)?;
        let text = auth.with_confirm_note(format!(
            "{} allowed operator break-glass for organisation {org}",
            actor.id
        ));
        let operator = self
            .record_operator_audit(&actor.id, "support.settings.updated", &text, org)
            .await?;
        let next = SupportSettings {
            break_glass_allowed: true,
        };
        let written = match put_settings(&self.operator_kv, org, seen, &next) {
            Ok(version) => version,
            Err(err) => {
                self.record_operator_abort(&operator).await;
                return Err(err);
            }
        };
        let copy = org_audit_entry(
            org,
            operator.recorded_at,
            "support.settings.updated",
            &actor,
            org,
            format!("{text}; operator record {}", operator.id),
        );
        if let Err(err) = self.append_support_audit(copy).await {
            if put_settings(&self.operator_kv, org, Some(written), current).is_ok() {
                self.record_operator_abort(&operator).await;
            } else {
                tracing::error!(
                    org = %org,
                    code = %err.code,
                    "support settings widening could not be undone after org audit failure; queuing org record"
                );
                self.queue_pending_org_audit(
                    org,
                    "support.settings.updated",
                    &actor,
                    org,
                    text,
                    &operator,
                );
            }
            return Err(err.into());
        }
        auth.mark_confirm_audit_recorded();
        self.emit_live(
            org,
            crate::access::perm::OVERVIEW_READ,
            LIVE_TOPIC,
            text,
            None,
        );
        Ok(())
    }

    async fn narrow_break_glass_setting(
        &self,
        org: &str,
        auth: &AuthContext,
        now: Timestamp,
    ) -> Result<(), ApiError> {
        let actor = AuditActor::from_auth(auth)?;
        let next = SupportSettings {
            break_glass_allowed: false,
        };
        let attempts = self.limits.server.operator.support_decision_attempts;
        let mut updated = false;
        for _ in 0..attempts {
            let (seen, current) = settings(&self.operator_kv, org)?;
            if !current.break_glass_allowed {
                return Ok(());
            }
            if try_put_settings(&self.operator_kv, org, seen, &next)?.is_some() {
                updated = true;
                break;
            }
        }
        if !updated {
            return Err(raced());
        }
        let text = auth.with_confirm_note(format!(
            "{} turned off operator break-glass for organisation {org}",
            actor.id
        ));
        let both_logged = self
            .record_narrowing_support(
                org,
                "support.settings.updated",
                &actor,
                org,
                text.clone(),
                now,
            )
            .await;
        auth.mark_confirm_audit_recorded();
        if both_logged {
            self.emit_live(
                org,
                crate::access::perm::OVERVIEW_READ,
                LIVE_TOPIC,
                text,
                None,
            );
        }
        Ok(())
    }

    async fn end_all_open_break_glass(&self, org: &str, auth: &AuthContext, now: Timestamp) {
        let Ok(grants) = all_grants(&self.operator_kv) else {
            tracing::warn!(org = %org, "could not list grants while closing open break-glass access");
            return;
        };
        for stored in grants.iter().filter(|g| {
            g.record.org_id == org
                && g.record.kind == GrantKind::BreakGlass
                && !g.record.is_finished(now)
        }) {
            if let Err(err) = self.end_break_glass(&stored.record.id, auth).await {
                tracing::warn!(
                    grant = %stored.record.id,
                    reason = %err.reason(),
                    "could not end open break-glass grant while turning break-glass off"
                );
            }
        }
    }

    /// Ends one break-glass grant because its organisation turned break-glass off.
    async fn end_break_glass(&self, grant_id: &str, auth: &AuthContext) -> Result<(), ApiError> {
        self.decide_grant(grant_id, auth, |grant, now| {
            let ending = Decision {
                by: auth.principal_id.clone(),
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
                effect: CommitEffect::MustStand,
            }))
        })
        .await?;
        Ok(())
    }
}
