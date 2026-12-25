// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Read-path support access queries and atomic first-read audit accounting (`design/21` sections 8 and 17).

use grdr_model::AuditActorKind;
use grdr_proto::api::operator_support::ListSupportGrantsResponse;
use jiff::Timestamp;

use crate::auth::AuthContext;
use crate::connect_error::ApiError;

use super::support_access::require_named_operator;
use super::support_access_audit::LIVE_TOPIC;
use super::support_access_ops::{OperatorCall, summary};
use super::support_access_store::{
    StoredGrant, all_grants, begin_counted_read, find_grant, mark_read_recorded, settings,
    undo_counted_read,
};
use super::support_policy::{SupportAction, SupportTarget, authorize};
use super::{AppState, AuditActor};

/// Verified grant and timestamp held between pre-read authorisation and post-audit commit.
pub(crate) struct PreparedSupportRead {
    stored: StoredGrant,
    now: Timestamp,
}

impl AppState {
    pub(crate) async fn list_support_grants(
        &self,
        auth: &AuthContext,
    ) -> Result<ListSupportGrantsResponse, ApiError> {
        require_named_operator(auth)?;
        self.prune_support_retention().await;
        let now = Timestamp::now();
        let grants = all_grants(&self.operator_kv)?;
        let activity: Vec<_> = self
            .operator_audit_history()
            .await?
            .iter()
            .filter(|record| record.kind.starts_with("support."))
            .take(self.limits.server.operator.max_audit_entries)
            .map(|record| {
                let mut entry = AuditActor::new(record.actor.clone(), AuditActorKind::Operator)
                    .entry(
                        record.recorded_at,
                        record.kind.clone(),
                        record.target.clone(),
                        record.summary.clone(),
                        None,
                    );
                entry.id = record.id.clone();
                entry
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
            self,
            call.auth,
            call.caller,
            SupportAction::Read,
            SupportTarget {
                org_id: self.served_organisation(),
                grant: Some(&stored.record),
                break_glass_allowed: cfg.break_glass_allowed,
            },
            now,
        )?;
        self.operator_realm
            .verified_history(&self.operator_kv)
            .map_err(ApiError::from)?;
        Ok((org, PreparedSupportRead { stored, now }))
    }

    /// Tallies the read first, writes first-read audit entries if still unrecorded, and marks the
    /// tally recorded; restores the tally cleanly if either audit log or completion fails.
    pub(crate) async fn commit_support_read(
        &self,
        prepared: PreparedSupportRead,
        actor: &AuditActor,
        what: &str,
    ) -> Result<(), ApiError> {
        let (kv, s, grant) = (&self.operator_kv, &prepared.stored, &prepared.stored.record);
        let counted = begin_counted_read(kv, s, what, prepared.now)?;
        if !counted.needs_audit {
            return Ok(());
        }
        let kind = format!("{}.read", grant.kind.audit_prefix());
        let text = summary(&actor.id, "read", grant);
        if let Err(err) = self
            .record_support(&grant.org_id, &kind, actor, &grant.id, text.clone())
            .await
        {
            undo_counted_read(kv, s, what, &counted);
            return Err(err);
        }
        if let Err(err) = mark_read_recorded(kv, s, what) {
            undo_counted_read(kv, s, what, &counted);
            return Err(err);
        }
        self.emit_live(
            &grant.org_id,
            crate::access::perm::OVERVIEW_READ,
            LIVE_TOPIC,
            text,
            None,
        );
        Ok(())
    }
}
