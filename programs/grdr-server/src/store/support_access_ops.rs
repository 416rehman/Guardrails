// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Support access lifecycle (design/21 sections 8, 12 and 17). A change is written to the
//! grant first; break-glass raises its Finding, then the record goes to the operator audit chain
//! and its copy to the organisation's log. If any of those cannot be written the grant goes back
//! to what it was, so no change stands without its records. A decision that finds the grant
//! changed under it reads it again and decides again, so ending access always lands. Reads are
//! counted in their own tally, never in the grant, and are recorded in both logs until one record
//! lands; later reads only raise the count, so reading cannot crowd other records out.

use grdr_model::AuditEntry;
use grdr_proto::api::operator_support::{ListSupportGrantsResponse, RequestSupportAccessRequest};
use grdr_proto::api::support_access::SupportGrant;
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use crate::auth::{AuthContext, DEFAULT_TENANT};
use crate::connect_error::ApiError;

use super::AppState;
use super::support_access::{
    Approval, Decision, GrantKind, GrantLifecycle, SupportGrantRecord, add_hours, conflict, denied,
    new_grant_id, require_named_operator, validate_request,
};
use super::support_access_store::{
    StoredGrant, all_grants, count_read, drop_grants_ended_before, find_grant, insert_grant,
    mark_read_recorded, raced, replace_grant, restore_grant, settings,
};
use super::support_policy::{Caller, SupportAction, authorize};

pub(super) const LIVE_SCOPE: &str = "overview:read";
pub(super) const LIVE_TOPIC: &str = "support.access";
const OPERATOR_LOG_PAGE: usize = 200;
/// How often a decision reads the grant again when another decision changed it first. A grant
/// changes state at most a few times, so this is never reached by honest traffic.
const DECISION_ATTEMPTS: usize = 8;
const REQUEST_WINDOW: SignedDuration = SignedDuration::from_hours(24);

/// One operator request: who is calling and how they proved it.
#[derive(Clone, Copy)]
pub(crate) struct OperatorCall<'a> {
    pub auth: &'a AuthContext,
    pub caller: Caller,
}

/// A grant change and how it is recorded. `notice` names the break-glass Finding the change
/// raises, if any.
struct Change<'a> {
    stored: Option<&'a StoredGrant>,
    next: SupportGrantRecord,
    kind: String,
    actor: &'a str,
    notice: Option<&'static str>,
}

/// What a decision does to a grant as it stands now.
pub(super) struct Planned {
    pub lifecycle: GrantLifecycle,
    pub kind: String,
    pub notice: Option<&'static str>,
}

/// What the organisation sees of a change: actor, operation and resource, never the operator's
/// ticket or reason (design/21 section 17).
fn summary(actor: &str, verb: &str, grant: &SupportGrantRecord) -> String {
    format!(
        "{actor} {verb} {} grant {} held by {} for organisation {}",
        grant.kind.as_str(),
        grant.id,
        grant.requested_by,
        grant.org_id,
    )
}

/// How the holder or break-glass on-call ends `grant` now.
fn plan_end(grant: &SupportGrantRecord, by: &str, now: Timestamp) -> Result<Planned, ApiError> {
    let ended = Decision {
        by: by.to_owned(),
        at: now,
    };
    let (lifecycle, verb) = match (grant.is_pending(now), grant.live_approval(now)) {
        (true, _) => (GrantLifecycle::Withdrawn(ended), "withdrawn"),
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
    Ok(Planned {
        lifecycle,
        kind: format!("{}.{verb}", grant.kind.audit_prefix()),
        notice: None,
    })
}

impl AppState {
    /// The organisation this server's store holds. A grant reaches records only when it names
    /// this organisation; the support base policy checks that on every read.
    pub(crate) fn served_organisation(&self) -> &'static str {
        DEFAULT_TENANT
    }

    /// Writes the record to the operator audit chain, then its copy in the organisation's log,
    /// which holds the actor, operation and resource id and points back at the operator record.
    /// If the copy cannot be written the chain records that the change did not happen.
    pub(super) async fn record_support(
        &self,
        org_id: &str,
        kind: &str,
        actor: &str,
        target: &str,
        text: String,
    ) -> Result<(), ApiError> {
        let operator = self
            .record_operator_audit(actor, kind, &text, target)
            .await?;
        let copy = AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: operator.recorded_at,
            kind: kind.to_owned(),
            actor: actor.to_owned(),
            summary: format!("{text}; operator record {}", operator.id),
            target: target.to_owned(),
        };
        if let Err(err) = self.append_support_audit(copy).await {
            self.record_operator_abort(&operator).await;
            tracing::error!(org = %org_id, code = %err.code, "support record could not be copied to the organisation's log");
            return Err(err.into());
        }
        Ok(())
    }

    /// Commits a grant change and its records, or neither. A grant changed since it was read is
    /// `None` and nothing is written.
    async fn try_commit(&self, change: Change<'_>) -> Result<Option<SupportGrantRecord>, ApiError> {
        let kv = &self.operator_kv;
        let written = match change.stored {
            Some(stored) => match replace_grant(kv, stored, &change.next)? {
                Some(written) => written,
                None => return Ok(None),
            },
            None => insert_grant(kv, &change.next)?,
        };
        let grant = &change.next;
        let verb = change.kind.rsplit('.').next().unwrap_or("");
        let text = summary(change.actor, verb, grant);
        if let Err(err) = self.record_change(&change, text.clone()).await {
            if let Err(undo) = restore_grant(kv, &written, change.stored.map(|s| &s.record)) {
                tracing::error!(grant = %grant.id, error = ?undo, "support grant change could not be undone after its records failed");
            }
            return Err(err);
        }
        self.emit_live(&grant.org_id, LIVE_SCOPE, LIVE_TOPIC, text, None);
        Ok(Some(change.next))
    }

    async fn record_change(&self, change: &Change<'_>, text: String) -> Result<(), ApiError> {
        let grant = &change.next;
        if let Some(verb) = change.notice {
            self.raise_break_glass_notice(grant, verb).await?;
        }
        let recorded = self
            .record_support(&grant.org_id, &change.kind, change.actor, &grant.id, text)
            .await;
        if let (Err(_), Some(verb)) = (&recorded, change.notice) {
            self.withdraw_break_glass_notice(grant, verb).await;
        }
        recorded
    }

    /// Applies `plan` to the grant as stored and commits it with its records. When another
    /// decision changed the grant first, reads it again and plans again, so the decision is
    /// always made on the grant as it now stands. `plan` returning `None` leaves the grant as it is.
    pub(super) async fn decide_grant(
        &self,
        grant_id: &str,
        actor: &str,
        mut plan: impl FnMut(&SupportGrantRecord, Timestamp) -> Result<Option<Planned>, ApiError>,
    ) -> Result<SupportGrantRecord, ApiError> {
        for _ in 0..DECISION_ATTEMPTS {
            let now = Timestamp::now();
            let stored = find_grant(&self.operator_kv, grant_id)?;
            let Some(planned) = plan(&stored.record, now)? else {
                return Ok(stored.record);
            };
            let mut next = stored.record.clone();
            next.lifecycle = planned.lifecycle;
            let change = Change {
                stored: Some(&stored),
                next,
                kind: planned.kind,
                actor,
                notice: planned.notice,
            };
            if let Some(done) = self.try_commit(change).await? {
                return Ok(done);
            }
        }
        Err(raced())
    }

    pub(crate) async fn request_support_access(
        &self,
        call: OperatorCall<'_>,
        req: &RequestSupportAccessRequest,
    ) -> Result<SupportGrant, ApiError> {
        let auth = call.auth;
        require_named_operator(auth)?;
        let limits = &self.limits.server.operator;
        let new = validate_request(
            limits,
            self.served_organisation(),
            &req.org_id,
            &req.kind,
            &req.ticket_ref,
            &req.reason,
            req.duration_hours,
        )?;
        let now = Timestamp::now();
        authorize(
            auth,
            call.caller,
            SupportAction::Request,
            &new.org_id,
            None,
            now,
        )?;
        if new.kind == GrantKind::BreakGlass
            && !settings(&self.operator_kv, &new.org_id)?
                .1
                .break_glass_allowed
        {
            return Err(denied(
                "This organisation has turned operator break-glass off.",
                "Ask an organisation owner to approve support access instead.",
            ));
        }
        let window_start = now
            .checked_sub(REQUEST_WINDOW)
            .map_err(|_| conflict("The request time is out of range.", "Try again."))?;
        let (mut open, mut recent) = (0usize, 0usize);
        for grant in all_grants(&self.operator_kv)?
            .iter()
            .filter(|g| g.record.requested_by == auth.principal_id)
        {
            open = open.saturating_add(usize::from(grant.record.is_pending(now)));
            recent = recent.saturating_add(usize::from(grant.record.requested_at > window_start));
        }
        if open >= usize::try_from(limits.support_pending_per_requester).unwrap_or(usize::MAX) {
            return Err(conflict(
                format!("You already have {open} support requests waiting for a decision."),
                "Withdraw a request you no longer need, or wait for a decision.",
            ));
        }
        if recent
            >= usize::try_from(limits.support_requests_per_requester_day).unwrap_or(usize::MAX)
        {
            return Err(conflict(
                format!("You have asked for support access {recent} times in the last 24 hours."),
                "Use a grant you already hold, or ask again tomorrow.",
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
            lifecycle: GrantLifecycle::Pending {
                until: add_hours(now, limits.support_pending_hours)?,
            },
            reads: Default::default(),
        };
        let kind = format!("{}.requested", grant.kind.audit_prefix());
        let notice = (grant.kind == GrantKind::BreakGlass).then_some("requested");
        let grant = self
            .try_commit(Change {
                stored: None,
                next: grant,
                kind,
                actor: &auth.principal_id,
                notice,
            })
            .await?
            .ok_or_else(raced)?;
        let retention = SignedDuration::from_hours(
            i64::from(limits.support_record_retention_days).saturating_mul(24),
        );
        if let Ok(cutoff) = now.checked_sub(retention) {
            drop_grants_ended_before(&self.operator_kv, cutoff, now)?;
        }
        Ok(grant.to_proto(now))
    }

    pub(crate) async fn approve_break_glass(
        &self,
        call: OperatorCall<'_>,
        grant_id: &str,
    ) -> Result<SupportGrant, ApiError> {
        let auth = call.auth;
        require_named_operator(auth)?;
        let opened = self
            .decide_grant(grant_id, &auth.principal_id, |grant, now| {
                if grant.kind != GrantKind::BreakGlass || !grant.is_pending(now) {
                    return Err(conflict(
                        "Only a pending break-glass request can be opened.",
                        "Reload the support access list.",
                    ));
                }
                authorize(
                    auth,
                    call.caller,
                    SupportAction::ApproveBreakGlass,
                    &grant.org_id,
                    Some(grant),
                    now,
                )?;
                if !settings(&self.operator_kv, &grant.org_id)?
                    .1
                    .break_glass_allowed
                {
                    return Err(denied(
                        "This organisation has turned operator break-glass off.",
                        "Ask an organisation owner to approve support access instead.",
                    ));
                }
                Ok(Some(Planned {
                    lifecycle: GrantLifecycle::Active(Approval {
                        by: auth.principal_id.clone(),
                        at: now,
                        expires_at: add_hours(now, grant.duration_hours)?,
                    }),
                    kind: "support.break_glass.opened".into(),
                    notice: Some("opened"),
                }))
            })
            .await?;
        Ok(opened.to_proto(Timestamp::now()))
    }

    /// The holder withdraws a request or ends access early.
    pub(crate) async fn end_support_access(
        &self,
        call: OperatorCall<'_>,
        grant_id: &str,
    ) -> Result<SupportGrant, ApiError> {
        self.end_grant(call, grant_id, None).await
    }

    /// The break-glass approver or security on-call ends break-glass access.
    pub(crate) async fn revoke_break_glass(
        &self,
        call: OperatorCall<'_>,
        grant_id: &str,
    ) -> Result<SupportGrant, ApiError> {
        self.end_grant(call, grant_id, Some(GrantKind::BreakGlass))
            .await
    }

    async fn end_grant(
        &self,
        call: OperatorCall<'_>,
        grant_id: &str,
        only: Option<GrantKind>,
    ) -> Result<SupportGrant, ApiError> {
        let auth = call.auth;
        require_named_operator(auth)?;
        let ended = self
            .decide_grant(grant_id, &auth.principal_id, |grant, now| {
                if only.is_some_and(|kind| kind != grant.kind) {
                    return Err(conflict(
                        "Only break-glass grants are ended this way.",
                        "Ask the organisation to revoke support access, or the holder to end it.",
                    ));
                }
                authorize(
                    auth,
                    call.caller,
                    SupportAction::End,
                    &grant.org_id,
                    Some(grant),
                    now,
                )?;
                plan_end(grant, &auth.principal_id, now).map(Some)
            })
            .await?;
        Ok(ended.to_proto(Timestamp::now()))
    }

    pub(crate) async fn list_support_grants(
        &self,
        auth: &AuthContext,
    ) -> Result<ListSupportGrantsResponse, ApiError> {
        require_named_operator(auth)?;
        let now = Timestamp::now();
        let grants = all_grants(&self.operator_kv)?;
        let activity: Vec<_> = self
            .operator_audit_entries()?
            .into_iter()
            .filter(|record| record.kind.starts_with("support."))
            .take(OPERATOR_LOG_PAGE)
            .map(|record| AuditEntry {
                id: record.id,
                timestamp: record.recorded_at,
                kind: record.kind,
                actor: record.actor,
                summary: record.summary,
                target: record.target,
            })
            .collect();
        Ok(ListSupportGrantsResponse {
            grants: grants.iter().map(|g| g.record.to_proto(now)).collect(),
            activity: activity
                .iter()
                .map(grdr_model::proto_conv::audit_to_proto)
                .collect(),
            served_org_id: self.served_organisation().to_owned(),
            default_hours: self.limits.server.operator.support_grant_default_hours,
            max_hours: self.limits.server.operator.support_grant_max_hours,
            break_glass_hours: self.limits.server.operator.break_glass_hours,
            caller_id: auth.principal_id.clone(),
        })
    }

    /// Checks that the caller may read `what` under the grant now, and counts the read in the
    /// grant's tally for `what`. Until a read of that kind is in both logs, each read writes
    /// one; reads racing the first may each write one, which over-reports rather than hides.
    /// Returns the organisation it reaches.
    pub(crate) async fn use_support_grant(
        &self,
        call: OperatorCall<'_>,
        grant_id: &str,
        what: &str,
    ) -> Result<String, ApiError> {
        let auth = call.auth;
        require_named_operator(auth)?;
        let now = Timestamp::now();
        let stored = find_grant(&self.operator_kv, grant_id)?;
        let grant = &stored.record;
        authorize(
            auth,
            call.caller,
            SupportAction::Read,
            self.served_organisation(),
            Some(grant),
            now,
        )?;
        let tally = count_read(&self.operator_kv, &stored, what, now)?;
        if !tally.recorded {
            let kind = format!("{}.read", grant.kind.audit_prefix());
            let text = summary(&auth.principal_id, "read", grant);
            self.record_support(
                &grant.org_id,
                &kind,
                &auth.principal_id,
                &grant.id,
                text.clone(),
            )
            .await?;
            mark_read_recorded(&self.operator_kv, &stored, what)?;
            self.emit_live(&grant.org_id, LIVE_SCOPE, LIVE_TOPIC, text, None);
        }
        Ok(grant.org_id.clone())
    }
}
