// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Support access lifecycle (design/21 sections 8, 12 and 17). A change is written to the
//! grant first; its operator audit record and the organisation's copy follow, and if either
//! cannot be written the grant goes back to what it was, so no change stands without its record.
//! The first read of each kind under a grant is recorded in both logs; later reads only raise the
//! grant's count, so reading costs one record write and cannot crowd other records out.

use grdr_model::{AuditEntry, Finding, FindingClass, FindingLifecycle, FindingSeverity};
use grdr_proto::api::operator_support::{ListSupportGrantsResponse, RequestSupportAccessRequest};
use grdr_proto::api::support_access::SupportGrant;
use jiff::Timestamp;
use uuid::Uuid;

use crate::auth::{AuthContext, DEFAULT_TENANT};
use crate::connect_error::ApiError;

use super::AppState;
use super::operator_audit::{self, NewRecord, Retention};
use super::support_access::{
    Approval, Decision, GrantKind, GrantLifecycle, ReadTally, SupportGrantRecord, add_hours,
    conflict, denied, new_grant_id, require_named_operator, validate_request,
};
use super::support_access_store::{
    StoredGrant, all_grants, bound_grants, find_grant, insert_grant, replace_grant, restore_grant,
    settings,
};
use super::support_policy::{Caller, SupportAction, authorize};

pub(super) const LIVE_SCOPE: &str = "overview:read";
pub(super) const LIVE_TOPIC: &str = "support.access";
const OPERATOR_LOG_PAGE: usize = 200;

/// One operator request: who is calling and how they proved it.
#[derive(Clone, Copy)]
pub(crate) struct OperatorCall<'a> {
    pub auth: &'a AuthContext,
    pub caller: Caller,
}

/// A grant change and how it is recorded.
pub(super) struct Change<'a> {
    pub stored: Option<&'a StoredGrant>,
    pub next: SupportGrantRecord,
    pub kind: String,
    pub actor: &'a str,
}

fn summary(actor: &str, verb: &str, grant: &SupportGrantRecord) -> String {
    format!(
        "{actor} {verb} {} grant {} held by {} for organisation {} (ticket {})",
        grant.kind.as_str(),
        grant.id,
        grant.requested_by,
        grant.org_id,
        grant.ticket_ref
    )
}

fn break_glass_finding(grant: &SupportGrantRecord, verb: &str, now: Timestamp) -> Finding {
    Finding {
        id: format!("support_{}_{verb}", grant.id),
        session_id: "support-access".to_owned(),
        device_id: "server".to_owned(),
        device_name: "server".to_owned(),
        agent_name: "operator support access".to_owned(),
        class: FindingClass::Other,
        finding_class_other: Some("operator_break_glass".to_owned()),
        severity: FindingSeverity::Critical,
        lifecycle: FindingLifecycle::Open,
        rule_id: None,
        title: format!("Operator break-glass access {verb}"),
        summary: format!(
            "{} {verb} break-glass access to this organisation's metadata (grant {}, ticket {}). Review it under Settings, Support access, and revoke it if you did not expect it.",
            grant.approver().unwrap_or(&grant.requested_by),
            grant.id,
            grant.ticket_ref
        ),
        target: grant.id.clone(),
        detected_at: now,
    }
}

impl AppState {
    /// The organisation this server's store holds. A grant reaches records only when it names
    /// this organisation; the support base policy checks that on every read.
    pub(crate) fn served_organisation(&self) -> &'static str {
        DEFAULT_TENANT
    }

    /// Checks every link of the operator audit chain; returns how many records it checked.
    pub(crate) fn verify_operator_audit(&self) -> Result<u64, grdr_model::CodedError> {
        operator_audit::verify(&self.operator_kv)
    }

    fn operator_retention(&self) -> Retention {
        let limits = &self.limits.server.operator;
        Retention {
            days: limits.operator_audit_retention_days,
            prune_batch: limits.operator_audit_prune_batch,
        }
    }

    /// Writes the operator audit record and its copy in the organisation's log, which holds
    /// the actor, operation and resource id and points back at the operator record.
    pub(super) async fn record_support(
        &self,
        org_id: &str,
        kind: &str,
        actor: &str,
        grant_id: &str,
        text: String,
    ) -> Result<(), ApiError> {
        let now = Timestamp::now();
        let cross_ref = format!("aud_{}", Uuid::now_v7().simple());
        let operator = operator_audit::append(
            &self.operator_kv,
            NewRecord {
                entry: AuditEntry {
                    id: format!("opa_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: kind.to_owned(),
                    actor: actor.to_owned(),
                    summary: text.clone(),
                    target: grant_id.to_owned(),
                },
                org_id: org_id.to_owned(),
                cross_ref: cross_ref.clone(),
            },
            self.operator_retention(),
        )?;
        self.append_support_audit(AuditEntry {
            id: cross_ref,
            timestamp: now,
            kind: kind.to_owned(),
            actor: actor.to_owned(),
            summary: format!("{text}; operator record {}", operator.seq),
            target: grant_id.to_owned(),
        })
        .await?;
        Ok(())
    }

    /// Commits a grant change and its records, or neither.
    pub(super) async fn commit(&self, change: Change<'_>) -> Result<SupportGrantRecord, ApiError> {
        let kv = &self.operator_kv;
        let written = match change.stored {
            Some(stored) => replace_grant(kv, stored, &change.next)?,
            None => insert_grant(kv, &change.next)?,
        };
        let grant = &change.next;
        let text = summary(
            change.actor,
            change.kind.rsplit('.').next().unwrap_or(""),
            grant,
        );
        if let Err(err) = self
            .record_support(
                &grant.org_id,
                &change.kind,
                change.actor,
                &grant.id,
                text.clone(),
            )
            .await
        {
            if let Err(undo) = restore_grant(kv, &written, change.stored.map(|s| &s.record)) {
                tracing::error!(grant = %grant.id, error = ?undo, "support grant change could not be undone after its audit write failed");
            }
            return Err(err);
        }
        self.emit_live(&grant.org_id, LIVE_SCOPE, LIVE_TOPIC, text, None);
        Ok(change.next)
    }

    /// Tells the organisation's notification sinks at once: break-glass is used precisely when
    /// no owner is watching the console.
    async fn notify_break_glass(&self, grant: &SupportGrantRecord, verb: &str) {
        let now = Timestamp::now();
        let mut data = self.inner.write().await;
        let finding = break_glass_finding(grant, verb, now);
        if data.findings.iter().any(|f| f.id == finding.id) {
            return;
        }
        data.findings.insert(0, finding);
        if let Err(err) = self.persist_store(&data) {
            tracing::error!(grant = %grant.id, code = %err.code, "break-glass notice could not be stored");
        }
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
        let open = all_grants(&self.operator_kv)?
            .iter()
            .filter(|g| g.record.requested_by == auth.principal_id && g.record.is_pending(now))
            .count();
        if open >= usize::try_from(limits.support_pending_per_requester).unwrap_or(usize::MAX) {
            return Err(conflict(
                format!("You already have {open} support requests waiting for a decision."),
                "Withdraw a request you no longer need, or wait for a decision.",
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
        let grant = self
            .commit(Change {
                stored: None,
                next: grant,
                kind,
                actor: &auth.principal_id,
            })
            .await?;
        bound_grants(&self.operator_kv, limits.support_grant_records, now)?;
        if grant.kind == GrantKind::BreakGlass {
            self.notify_break_glass(&grant, "requested").await;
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
        let now = Timestamp::now();
        let stored = find_grant(&self.operator_kv, grant_id)?;
        let grant = &stored.record;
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
        let mut next = grant.clone();
        next.lifecycle = GrantLifecycle::Active(Approval {
            by: auth.principal_id.clone(),
            at: now,
            expires_at: add_hours(now, grant.duration_hours)?,
        });
        let opened = self
            .commit(Change {
                stored: Some(&stored),
                next,
                kind: "support.break_glass.opened".into(),
                actor: &auth.principal_id,
            })
            .await?;
        self.notify_break_glass(&opened, "opened").await;
        Ok(opened.to_proto(now))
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
        let now = Timestamp::now();
        let stored = find_grant(&self.operator_kv, grant_id)?;
        let grant = &stored.record;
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
        let ended = Decision {
            by: auth.principal_id.clone(),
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

    pub(crate) async fn list_support_grants(
        &self,
        auth: &AuthContext,
    ) -> Result<ListSupportGrantsResponse, ApiError> {
        require_named_operator(auth)?;
        let now = Timestamp::now();
        let grants = all_grants(&self.operator_kv)?;
        let activity = operator_audit::page(&self.operator_kv, None, OPERATOR_LOG_PAGE)?;
        Ok(ListSupportGrantsResponse {
            grants: grants.iter().map(|g| g.record.to_proto(now)).collect(),
            activity: activity
                .iter()
                .map(|record| grdr_model::proto_conv::audit_to_proto(&record.entry))
                .collect(),
            served_org_id: self.served_organisation().to_owned(),
            default_hours: self.limits.server.operator.support_grant_default_hours,
            max_hours: self.limits.server.operator.support_grant_max_hours,
            break_glass_hours: self.limits.server.operator.break_glass_hours,
            caller_id: auth.principal_id.clone(),
        })
    }

    /// Checks that the caller may read `what` under the grant now, and counts the read. The
    /// first read of each kind is recorded in both logs. Returns the organisation it reaches.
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
        let mut next = grant.clone();
        let first = !next.reads.contains_key(what);
        let tally = next.reads.entry(what.to_owned()).or_insert(ReadTally {
            count: 0,
            first_at: now,
            last_at: now,
        });
        tally.count = tally.count.saturating_add(1);
        tally.last_at = now;
        if first {
            self.commit(Change {
                stored: Some(&stored),
                next,
                kind: format!("{}.read", grant.kind.audit_prefix()),
                actor: &auth.principal_id,
            })
            .await?;
        } else {
            replace_grant(&self.operator_kv, &stored, &next)?;
        }
        Ok(grant.org_id.clone())
    }
}
