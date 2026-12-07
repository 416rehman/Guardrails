// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Support access lifecycle (design/21 sections 8, 12 and 17). Non-narrowing changes write an
//! operator audit intent first, raise any break-glass Finding, write the grant conditionally, and
//! copy to the organisation's log (aborting on failure). Narrowing changes (revoke, end, deny,
//! withdraw, break-glass off) commit first and never roll back; any missing log entry is queued
//! for delayed delivery and reported. Every read verifies the operator audit chain before reading
//! or counting; once a read of that kind is in both logs, later reads only raise the count.

use grdr_model::AuditEntry;
use grdr_proto::api::operator_support::{ListSupportGrantsResponse, RequestSupportAccessRequest};
use grdr_proto::api::support_access::SupportGrant;
use jiff::{SignedDuration, Timestamp};

use crate::auth::{AuthContext, DEFAULT_TENANT};
use crate::connect_error::ApiError;

use super::AppState;
use super::operator_realm::OperatorAuditRecord;
use super::support_access::{
    Approval, Decision, GrantKind, GrantLifecycle, SupportGrantRecord, add_hours, conflict, denied,
    new_grant_id, require_named_operator, validate_request,
};
use super::support_access_audit::{LIVE_SCOPE, LIVE_TOPIC, org_audit_entry};
use super::support_access_store::{
    RequestQuotaCheck, StoredGrant, all_grants, find_grant, insert_grant, raced, read_tally,
    record_counted_read, release_request_slot, replace_grant, reserve_request_slot, restore_grant,
    settings,
};
use super::support_policy::{Caller, SupportAction, authorize};

const OPERATOR_LOG_PAGE: usize = 200;
/// How often a decision reads the grant again when another decision changed it first. A grant
/// changes state at most a few times, so this is never reached by honest traffic.
const DECISION_ATTEMPTS: usize = 8;
const REQUEST_WINDOW: SignedDuration = SignedDuration::from_hours(24);

/// Whether a grant write rolls back when logging fails (`FailClosed`) or stands regardless (`MustStand`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CommitEffect {
    FailClosed,
    MustStand,
}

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
    effect: CommitEffect,
}

/// What a decision does to a grant as it stands now.
pub(super) struct Planned {
    pub lifecycle: GrantLifecycle,
    pub kind: String,
    pub notice: Option<&'static str>,
    pub effect: CommitEffect,
}

/// Verified grant and timestamp held between pre-read authorisation and post-audit commit.
pub(crate) struct PreparedSupportRead {
    stored: StoredGrant,
    now: Timestamp,
}

impl AppState {
    /// The organisation this server's store holds. A grant reaches records only when it names
    /// this organisation; the support base policy checks that on every read.
    pub(crate) fn served_organisation(&self) -> &'static str {
        DEFAULT_TENANT
    }

    /// Commits a grant change according to its `CommitEffect`. A grant changed since it was read
    /// returns `Ok(None)` without leaving partial records.
    async fn try_commit(&self, change: Change<'_>) -> Result<Option<SupportGrantRecord>, ApiError> {
        let verb = change.kind.rsplit('.').next().unwrap_or("");
        let text = summary(change.actor, verb, &change.next);
        match change.effect {
            CommitEffect::FailClosed => self.commit_fail_closed(change, text).await,
            CommitEffect::MustStand => self.commit_narrowing(change, text).await,
        }
    }

    async fn commit_fail_closed(
        &self,
        change: Change<'_>,
        text: String,
    ) -> Result<Option<SupportGrantRecord>, ApiError> {
        let grant = &change.next;
        let operator = self
            .record_operator_audit(change.actor, &change.kind, &text, &grant.id)
            .await?;
        if let Some(verb) = change.notice
            && let Err(err) = self.raise_break_glass_notice(grant, verb).await
        {
            self.record_operator_abort(&operator).await;
            return Err(err.into());
        }
        let kv = &self.operator_kv;
        let written = match change.stored {
            Some(stored) => match replace_grant(kv, stored, grant) {
                Ok(Some(written)) => written,
                Ok(None) => {
                    self.undo_fail_closed_prefix(grant, change.notice, &operator)
                        .await;
                    return Ok(None);
                }
                Err(err) => {
                    self.undo_fail_closed_prefix(grant, change.notice, &operator)
                        .await;
                    return Err(err);
                }
            },
            None => match insert_grant(kv, grant) {
                Ok(written) => written,
                Err(err) => {
                    self.undo_fail_closed_prefix(grant, change.notice, &operator)
                        .await;
                    return Err(err);
                }
            },
        };
        let copy = org_audit_entry(
            operator.recorded_at,
            &change.kind,
            change.actor,
            &grant.id,
            format!("{text}; operator record {}", operator.id),
        );
        if let Err(err) = self.append_support_audit(copy).await {
            if restore_grant(kv, &written, change.stored.map(|s| &s.record)).is_ok() {
                self.undo_fail_closed_prefix(grant, change.notice, &operator)
                    .await;
            } else {
                tracing::error!(
                    grant = %grant.id,
                    code = %err.code,
                    "support grant change could not be undone after org audit failure; queuing org record"
                );
                self.queue_pending_org_audit(
                    &grant.org_id,
                    &change.kind,
                    change.actor,
                    &grant.id,
                    text,
                    &operator,
                );
            }
            return Err(err.into());
        }
        self.emit_live(&grant.org_id, LIVE_SCOPE, LIVE_TOPIC, text, None);
        Ok(Some(change.next))
    }

    async fn undo_fail_closed_prefix(
        &self,
        grant: &SupportGrantRecord,
        notice: Option<&'static str>,
        operator: &OperatorAuditRecord,
    ) {
        if let Some(verb) = notice {
            self.withdraw_break_glass_notice(grant, verb).await;
        }
        self.record_operator_abort(operator).await;
    }

    async fn commit_narrowing(
        &self,
        change: Change<'_>,
        text: String,
    ) -> Result<Option<SupportGrantRecord>, ApiError> {
        let kv = &self.operator_kv;
        let written = match change.stored {
            Some(stored) => match replace_grant(kv, stored, &change.next)? {
                Some(written) => written,
                None => return Ok(None),
            },
            None => insert_grant(kv, &change.next)?,
        };
        let grant = &written.record;
        let both_logged = self
            .record_narrowing_support(
                &grant.org_id,
                &change.kind,
                change.actor,
                &grant.id,
                text.clone(),
                Timestamp::now(),
            )
            .await;
        if both_logged {
            self.emit_live(&grant.org_id, LIVE_SCOPE, LIVE_TOPIC, text, None);
        }
        Ok(Some(change.next))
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
                effect: planned.effect,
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
        let (_, cfg) = settings(&self.operator_kv, &new.org_id)?;
        authorize(
            auth,
            call.caller,
            SupportAction::Request,
            &new.org_id,
            None,
            cfg.break_glass_allowed,
            now,
        )?;
        if new.kind == GrantKind::BreakGlass && !cfg.break_glass_allowed {
            return Err(denied(
                "This organisation has turned operator break-glass off.",
                "Ask an organisation owner to approve support access instead.",
            ));
        }
        let window_start = now
            .checked_sub(REQUEST_WINDOW)
            .map_err(|_| conflict("The request time is out of range.", "Try again."))?;
        let in_flight_ttl = SignedDuration::from_secs(
            i64::try_from(self.limits.server.rest.idempotency_in_flight_secs).unwrap_or(i64::MAX),
        );
        let check = RequestQuotaCheck {
            now,
            window_start,
            in_flight_ttl,
            max_open: usize::try_from(limits.support_pending_per_requester).unwrap_or(usize::MAX),
            max_daily: usize::try_from(limits.support_requests_per_requester_day)
                .unwrap_or(usize::MAX),
        };
        let grant_id = new_grant_id();
        let grant = {
            let _gate = self.support_request_gate.lock().await;
            reserve_request_slot(&self.operator_kv, &auth.principal_id, &grant_id, &check)?;
            let candidate = SupportGrantRecord {
                id: grant_id.clone(),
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
            let kind = format!("{}.requested", candidate.kind.audit_prefix());
            let notice = (candidate.kind == GrantKind::BreakGlass).then_some("requested");
            let committed = self
                .try_commit(Change {
                    stored: None,
                    next: candidate,
                    kind,
                    actor: &auth.principal_id,
                    notice,
                    effect: CommitEffect::FailClosed,
                })
                .await;
            release_request_slot(&self.operator_kv, &auth.principal_id, &grant_id);
            committed?.ok_or_else(raced)?
        };
        self.prune_expired_support_grants();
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
                let (_, cfg) = settings(&self.operator_kv, &grant.org_id)?;
                if !cfg.break_glass_allowed {
                    return Err(denied(
                        "This organisation has turned operator break-glass off.",
                        "Ask an organisation owner to approve support access instead.",
                    ));
                }
                authorize(
                    auth,
                    call.caller,
                    SupportAction::ApproveBreakGlass,
                    &grant.org_id,
                    Some(grant),
                    cfg.break_glass_allowed,
                    now,
                )?;
                Ok(Some(Planned {
                    lifecycle: GrantLifecycle::Active(Approval {
                        by: auth.principal_id.clone(),
                        at: now,
                        expires_at: add_hours(now, grant.duration_hours)?,
                    }),
                    kind: "support.break_glass.opened".into(),
                    notice: Some("opened"),
                    effect: CommitEffect::FailClosed,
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
                let (_, cfg) = settings(&self.operator_kv, &grant.org_id)?;
                authorize(
                    auth,
                    call.caller,
                    SupportAction::End,
                    &grant.org_id,
                    Some(grant),
                    cfg.break_glass_allowed,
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
        self.prune_support_retention().await;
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

    /// Verifies policy, settings, and the operator audit chain before a grant-scoped read,
    /// returning the grant's customer organisation id alongside the prepared read state.
    pub(crate) fn prepare_support_read(
        &self,
        call: OperatorCall<'_>,
        grant_id: &str,
    ) -> Result<(String, PreparedSupportRead), ApiError> {
        require_named_operator(call.auth)?;
        let now = Timestamp::now();
        let stored = find_grant(&self.operator_kv, grant_id)?;
        let org = stored.record.org_id.clone();
        let (_, cfg) = settings(&self.operator_kv, &org)?;
        authorize(
            call.auth,
            call.caller,
            SupportAction::Read,
            self.served_organisation(),
            Some(&stored.record),
            cfg.break_glass_allowed,
            now,
        )?;
        self.operator_realm
            .verified_ledger(&self.operator_kv)
            .map_err(ApiError::from)?;
        Ok((org, PreparedSupportRead { stored, now }))
    }

    /// Commits first-read logs, read tally, and live event only after access auditing succeeds.
    pub(crate) async fn commit_support_read(
        &self,
        prepared: PreparedSupportRead,
        principal_id: &str,
        what: &str,
    ) -> Result<(), ApiError> {
        let (kv, s, grant) = (&self.operator_kv, &prepared.stored, &prepared.stored.record);
        let first = read_tally(kv, s, what)?.is_none_or(|t| !t.recorded);
        let mut pending_live = None;
        if first {
            let kind = format!("{}.read", grant.kind.audit_prefix());
            let text = summary(principal_id, "read", grant);
            self.record_support(&grant.org_id, &kind, principal_id, &grant.id, text.clone())
                .await?;
            pending_live = Some(text);
        }
        let _ = record_counted_read(kv, s, what, prepared.now, first)?;
        if let Some(text) = pending_live {
            self.emit_live(&grant.org_id, LIVE_SCOPE, LIVE_TOPIC, text, None);
        }
        Ok(())
    }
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
        effect: CommitEffect::MustStand,
    })
}
