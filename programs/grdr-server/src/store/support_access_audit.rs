// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Audit resilience and scheduled retention for support access (`design/21` sections 12 and 17):
//! narrowing changes never roll back when an audit log refuses writes, queue their missing
//! records for later delivery, and report the missing record. Ended grants and support audit
//! entries leave by age even without new support activity.

use grdr_model::AuditEntry;
use grdr_ports::operator_namespaces::SUPPORT_PENDING_AUDIT;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::connect_error::ApiError;

use super::AppState;
use super::kv::Expect;
use super::operator_realm::OperatorAuditRecord;
use super::support_access_store::drop_grants_ended_before;

pub(crate) const CODE_SUPPORT_AUDIT_MISSING: &str = "GRDR-OPERATOR-0003";
pub(super) const LIVE_SCOPE: &str = "overview:read";
pub(super) const LIVE_TOPIC: &str = "support.access";

/// Which side(s) of a committed support change still need to be written to an audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PendingAuditTarget {
    Both,
    OperatorOnly,
    OrganisationOnly { operator_record_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingSupportAudit {
    pub id: String,
    pub org_id: String,
    pub kind: String,
    pub actor: String,
    pub target: String,
    pub text: String,
    pub recorded_at: Timestamp,
    pub missing: PendingAuditTarget,
}

impl AppState {
    /// Writes the record to the operator audit chain, then its copy in the organisation's log.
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
        let copy = org_audit_entry(
            org_id,
            operator.recorded_at,
            kind,
            actor,
            target,
            format!("{text}; operator record {}", operator.id),
        );
        if let Err(err) = self.append_support_audit_for(org_id, copy).await {
            self.record_operator_abort(&operator).await;
            tracing::error!(
                org = %org_id,
                code = %err.code,
                "support record could not be copied to the organisation's log"
            );
            return Err(err.into());
        }
        Ok(())
    }

    /// Writes both logs for a narrowing change that has already landed. Returns `true` when both
    /// landed now, or `false` when at least one side failed and was queued/reported as missing.
    pub(super) async fn record_narrowing_support(
        &self,
        org_id: &str,
        kind: &str,
        actor: &str,
        target: &str,
        text: String,
        at: Timestamp,
    ) -> bool {
        let (op_id, recorded_at) =
            match self.record_operator_audit(actor, kind, &text, target).await {
                Ok(operator) => (Some(operator.id), operator.recorded_at),
                Err(err) => {
                    tracing::error!(
                        code = CODE_SUPPORT_AUDIT_MISSING,
                        org = %org_id,
                        target = %target,
                        kind = %kind,
                        chain_code = %err.code,
                        "narrowing support change stood without an operator audit record"
                    );
                    (None, at)
                }
            };
        let summary = match op_id.as_deref() {
            Some(id) => format!("{text}; operator record {id}"),
            None => format!("{text}; operator audit record pending"),
        };
        let copy = org_audit_entry(org_id, recorded_at, kind, actor, target, summary);
        let org_ok = match self.append_support_audit_for(org_id, copy).await {
            Ok(()) => true,
            Err(err) => {
                tracing::error!(
                    code = CODE_SUPPORT_AUDIT_MISSING,
                    org = %org_id,
                    target = %target,
                    kind = %kind,
                    store_code = %err.code,
                    "narrowing support change stood without an organisation audit record"
                );
                false
            }
        };
        let missing = match (op_id, org_ok) {
            (Some(_), true) => return true,
            (None, true) => PendingAuditTarget::OperatorOnly,
            (Some(operator_record_id), false) => {
                PendingAuditTarget::OrganisationOnly { operator_record_id }
            }
            (None, false) => PendingAuditTarget::Both,
        };
        self.save_pending_support_audit(PendingSupportAudit {
            id: format!("pa_{}", Uuid::now_v7().simple()),
            org_id: org_id.to_owned(),
            kind: kind.to_owned(),
            actor: actor.to_owned(),
            target: target.to_owned(),
            text: text.clone(),
            recorded_at,
            missing,
        });
        self.emit_support_live_for(
            org_id,
            LIVE_TOPIC,
            format!("{text} ({CODE_SUPPORT_AUDIT_MISSING}: audit record missing; queued to record later)"),
        );
        false
    }

    /// Queues the organisation audit copy when a failed non-narrowing write could not be undone.
    pub(super) fn queue_pending_org_audit(
        &self,
        org_id: &str,
        kind: &str,
        actor: &str,
        target: &str,
        text: String,
        operator: &OperatorAuditRecord,
    ) {
        self.save_pending_support_audit(PendingSupportAudit {
            id: format!("pa_{}", Uuid::now_v7().simple()),
            org_id: org_id.to_owned(),
            kind: kind.to_owned(),
            actor: actor.to_owned(),
            target: target.to_owned(),
            text,
            recorded_at: operator.recorded_at,
            missing: PendingAuditTarget::OrganisationOnly {
                operator_record_id: operator.id.clone(),
            },
        });
    }

    fn save_pending_support_audit(&self, pending: PendingSupportAudit) {
        if let Err(err) =
            self.operator_kv
                .put(SUPPORT_PENDING_AUDIT, &pending.id, Expect::Absent, &pending)
        {
            tracing::error!(
                code = CODE_SUPPORT_AUDIT_MISSING,
                org = %pending.org_id,
                target = %pending.target,
                kind = %pending.kind,
                error = ?err,
                "could not queue missing support audit record for later delivery"
            );
        }
    }

    /// Best-effort flush of any narrowing support audit records that failed to write earlier.
    pub(crate) async fn flush_pending_support_audits(&self) {
        let _gate = self.support_flush_gate.lock().await;
        let Ok(rows) = self
            .operator_kv
            .list::<PendingSupportAudit>(SUPPORT_PENDING_AUDIT, "")
        else {
            return;
        };
        for (key, stored) in rows {
            self.flush_one_pending_audit(&key, stored.version, stored.value)
                .await;
        }
    }

    async fn flush_one_pending_audit(
        &self,
        key: &str,
        version: u64,
        mut pending: PendingSupportAudit,
    ) {
        let delayed_summary = format!(
            "{} (recorded after delay; occurred at {})",
            pending.text, pending.recorded_at
        );
        match &pending.missing {
            PendingAuditTarget::OperatorOnly => {
                if self
                    .record_operator_audit(
                        &pending.actor,
                        &pending.kind,
                        &delayed_summary,
                        &pending.target,
                    )
                    .await
                    .is_ok()
                {
                    let _ = self
                        .operator_kv
                        .delete_if_version(SUPPORT_PENDING_AUDIT, key, version);
                }
            }
            PendingAuditTarget::OrganisationOnly { operator_record_id } => {
                let copy = org_audit_entry(
                    &pending.org_id,
                    pending.recorded_at,
                    &pending.kind,
                    &pending.actor,
                    &pending.target,
                    format!("{}; operator record {operator_record_id}", pending.text),
                );
                if self
                    .append_support_audit_for(&pending.org_id, copy)
                    .await
                    .is_ok()
                {
                    let _ = self
                        .operator_kv
                        .delete_if_version(SUPPORT_PENDING_AUDIT, key, version);
                }
            }
            PendingAuditTarget::Both => {
                let Ok(operator) = self
                    .record_operator_audit(
                        &pending.actor,
                        &pending.kind,
                        &delayed_summary,
                        &pending.target,
                    )
                    .await
                else {
                    return;
                };
                let copy = org_audit_entry(
                    &pending.org_id,
                    pending.recorded_at,
                    &pending.kind,
                    &pending.actor,
                    &pending.target,
                    format!("{}; operator record {}", pending.text, operator.id),
                );
                if self
                    .append_support_audit_for(&pending.org_id, copy)
                    .await
                    .is_ok()
                {
                    let _ = self
                        .operator_kv
                        .delete_if_version(SUPPORT_PENDING_AUDIT, key, version);
                    return;
                }
                pending.missing = PendingAuditTarget::OrganisationOnly {
                    operator_record_id: operator.id,
                };
                let _ = self.operator_kv.put(
                    SUPPORT_PENDING_AUDIT,
                    key,
                    Expect::Version(version),
                    &pending,
                );
            }
        }
    }

    /// Drops ended grants older than `support_record_retention_days`, logging any failure.
    pub(crate) fn prune_expired_support_grants(&self) {
        let now = Timestamp::now();
        let retention = SignedDuration::from_hours(
            i64::from(self.limits.server.operator.support_record_retention_days).saturating_mul(24),
        );
        if let Ok(cutoff) = now.checked_sub(retention)
            && let Err(err) = drop_grants_ended_before(&self.operator_kv, cutoff, now)
        {
            tracing::warn!(reason = %err.reason(), "support grant retention prune failed");
        }
    }

    /// Flushes queued narrowing audit records and prunes expired grants and organisation audit rows.
    pub(crate) async fn prune_support_retention(&self) {
        self.flush_pending_support_audits().await;
        self.prune_expired_support_grants();
        self.prune_support_audit_across_tenants().await;
    }
}

/// Periodically flushes pending support audit entries and enforces age-based retention even when
/// no new support activity arrives.
pub(crate) async fn run_support_retention(live: super::LiveAppState) {
    let interval_s = live
        .limits_config()
        .server
        .tenancy
        .confirm_interval_s
        .max(1);
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_s));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        match live.resolve().await {
            Ok(state) => state.prune_support_retention().await,
            Err(err) => {
                tracing::warn!(code = %err.code, message = %err.message, "Support retention check skipped while resolving live state");
            }
        }
    }
}

pub(super) fn org_audit_entry(
    org_id: &str,
    timestamp: Timestamp,
    kind: &str,
    actor: &str,
    target: &str,
    summary: String,
) -> AuditEntry {
    AuditEntry {
        organisation: Some(org_id.to_owned()),
        id: format!("aud_{}", Uuid::now_v7().simple()),
        timestamp,
        kind: kind.to_owned(),
        actor: actor.to_owned(),
        summary,
        target: target.to_owned(),
        policy_change: None,
    }
}
