// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Scoped, expiring rule suppressions: the one suppression record the server keeps, applied
//! before a Finding is raised and audited on every change (`D-54`, `docs/design/18`).

use jiff::Timestamp;
use uuid::Uuid;

use grdr_core::detect::suppression::{
    NewSuppressionParams, SuppressionMatchInput, build_suppression, default_suppression_expiry,
    detect_tuning_limits, is_suppression_active, match_and_count_suppression, renew_suppression,
};
use grdr_core::detect::types::DetectError;
use grdr_model::error::CODE_UNAUTHORIZED;
use grdr_model::{AuditEntry, CodedError, Finding, ProtoTimestamp, Suppression, SuppressionScope};

use super::{AppState, StoreData};
use crate::access::perm;
use crate::auth::{AuthContext, AuthPlane};

pub(crate) struct CreateSuppressionInput {
    pub rule_id: String,
    pub scope: SuppressionScope,
    pub justification: String,
    pub expires_at: Option<ProtoTimestamp>,
    pub owner: Option<String>,
    pub approver_id: Option<String>,
}

pub(crate) struct RenewSuppressionInput {
    pub suppression_id: String,
    pub expires_at: Option<ProtoTimestamp>,
    pub justification: String,
    pub approver_id: Option<String>,
}

impl AppState {
    /// Records a scoped suppression for the caller's organisation.
    pub(crate) async fn create_suppression(
        &self,
        auth: &AuthContext,
        input: CreateSuppressionInput,
    ) -> Result<Suppression, CodedError> {
        require_suppression_writer(self, auth)?;
        let now = Timestamp::now();
        let owner = input
            .owner
            .filter(|o| !o.trim().is_empty())
            .unwrap_or_else(|| auth.principal_id.clone());
        let suppression = build_suppression(NewSuppressionParams {
            org_id: auth.tenant_id.clone(),
            rule_id: input.rule_id,
            scope: input.scope,
            owner,
            justification: input.justification,
            expires_at: input.expires_at,
            approver_id: input.approver_id,
            now,
        })?;

        let mut guard = self.inner.write().await;
        prune_expired(&mut guard, now);
        let capacity = detect_tuning_limits().suppression_max_per_org;
        let held = guard
            .respond
            .suppressions
            .iter()
            .filter(|s| s.org_id == auth.tenant_id)
            .count();
        if held >= capacity {
            return Err(DetectError::InvalidSuppression(format!(
                "organisation already holds {capacity} active suppressions"
            ))
            .into());
        }
        if guard
            .respond
            .suppressions
            .iter()
            .any(|s| s.suppression_id == suppression.suppression_id)
        {
            return Err(DetectError::InvalidSuppression(
                "an identical suppression was just recorded".into(),
            )
            .into());
        }
        guard.respond.suppressions.push(suppression.clone());
        push_audit(
            &mut guard,
            auth,
            "suppression.created",
            format!(
                "Suppressed rule `{}` for {} until {}",
                suppression.rule_id,
                describe_scope(&suppression),
                format_expiry(&suppression),
            ),
            &suppression,
            now,
        );
        self.persist_store(&guard)?;
        Ok(suppression)
    }

    /// Lists the caller organisation's suppressions, active ones first by default.
    pub(crate) async fn list_suppressions(
        &self,
        org_id: &str,
        rule_id: Option<&str>,
        include_expired: bool,
    ) -> Vec<Suppression> {
        let now = Timestamp::now();
        let guard = self.inner.read().await;
        let mut found: Vec<Suppression> = guard
            .respond
            .suppressions
            .iter()
            .filter(|s| s.org_id == org_id)
            .filter(|s| rule_id.is_none_or(|r| s.rule_id == r))
            .filter(|s| include_expired || is_suppression_active(s, now))
            .cloned()
            .collect();
        found.sort_by(|a, b| a.suppression_id.cmp(&b.suppression_id));
        found
    }

    /// Extends a suppression's expiry with a fresh bounded date and a recorded reason.
    pub(crate) async fn renew_suppression(
        &self,
        auth: &AuthContext,
        input: RenewSuppressionInput,
    ) -> Result<Suppression, CodedError> {
        require_suppression_writer(self, auth)?;
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        let sup = guard
            .respond
            .suppressions
            .iter_mut()
            .find(|s| s.org_id == auth.tenant_id && s.suppression_id == input.suppression_id)
            .ok_or_else(|| DetectError::SuppressionNotFound(input.suppression_id.clone()))?;
        renew_suppression(
            sup,
            input.expires_at.as_ref(),
            &input.justification,
            input.approver_id.as_deref(),
            now,
        )?;
        let renewed = sup.clone();
        push_audit(
            &mut guard,
            auth,
            "suppression.renewed",
            format!(
                "Renewed suppression `{}` until {}: {}",
                renewed.suppression_id,
                format_expiry(&renewed),
                renewed.justification
            ),
            &renewed,
            now,
        );
        self.persist_store(&guard)?;
        Ok(renewed)
    }

    /// Removes a suppression so later matches raise Findings again.
    pub(crate) async fn delete_suppression(
        &self,
        auth: &AuthContext,
        suppression_id: &str,
        reason: Option<&str>,
    ) -> Result<(), CodedError> {
        require_suppression_writer(self, auth)?;
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        let position = guard
            .respond
            .suppressions
            .iter()
            .position(|s| s.org_id == auth.tenant_id && s.suppression_id == suppression_id)
            .ok_or_else(|| DetectError::SuppressionNotFound(suppression_id.to_owned()))?;
        let removed = guard.respond.suppressions.remove(position);
        let note = reason.map(str::trim).filter(|r| !r.is_empty());
        push_audit(
            &mut guard,
            auth,
            "suppression.removed",
            match note {
                Some(why) => format!("Removed suppression `{}`: {why}", removed.suppression_id),
                None => format!("Removed suppression `{}`", removed.suppression_id),
            },
            &removed,
            now,
        );
        self.persist_store(&guard)?;
        Ok(())
    }

    /// Creates the suppression behind a review queue "suppress" decision, with the default expiry.
    pub(crate) async fn suppress_from_review(
        &self,
        auth: &AuthContext,
        rule_id: &str,
        scope: SuppressionScope,
        justification: &str,
    ) -> Result<Suppression, CodedError> {
        let expires_at = Some(default_suppression_expiry(Timestamp::now()));
        self.create_suppression(
            auth,
            CreateSuppressionInput {
                rule_id: rule_id.to_owned(),
                scope,
                justification: justification.to_owned(),
                expires_at,
                owner: None,
                approver_id: None,
            },
        )
        .await
    }
}

/// Counts and records a match when an active suppression covers `finding`; the Finding is then
/// not raised. Returns whether it was suppressed.
pub(crate) fn finding_is_suppressed(
    data: &mut StoreData,
    org_id: &str,
    finding: &Finding,
    now: Timestamp,
) -> bool {
    let Some(rule_id) = finding.rule_id.as_deref() else {
        return false;
    };
    let input = SuppressionMatchInput {
        org_id,
        rule_id,
        observable: &finding.target,
        agent_type: &finding.agent_name,
        device_id: &finding.device_id,
        group_ids: &[],
        observed_at: now,
    };
    match_and_count_suppression(&mut data.respond.suppressions, &input).is_some()
}

/// Whether the organisation holds an active suppression for this rule on this device and target.
pub(crate) fn has_active_suppression(
    data: &StoreData,
    org_id: &str,
    rule_id: &str,
    device_id: &str,
    observable: &str,
    now: Timestamp,
) -> bool {
    data.respond.suppressions.iter().any(|s| {
        s.org_id == org_id
            && s.rule_id == rule_id
            && is_suppression_active(s, now)
            && s.scope.as_ref().is_some_and(|scope| {
                scope.device_id.as_deref().is_none_or(|d| d == device_id)
                    && scope.observable.as_deref().is_none_or(|o| {
                        grdr_core::detect::suppression::observable_matches(o, observable)
                    })
            })
    })
}

fn prune_expired(data: &mut StoreData, now: Timestamp) {
    data.respond
        .suppressions
        .retain(|s| is_suppression_active(s, now));
}

fn require_suppression_writer(state: &AppState, auth: &AuthContext) -> Result<(), CodedError> {
    if auth.plane != AuthPlane::Console
        || !crate::access::permits(state, auth, perm::FINDING_UPDATE)
    {
        return Err(CodedError::new(
            CODE_UNAUTHORIZED,
            format!(
                "Changing suppressions requires `{}` on the Console plane.",
                perm::FINDING_UPDATE
            ),
            "Authenticate with a principal allowed to triage findings.",
        ));
    }
    Ok(())
}

fn describe_scope(sup: &Suppression) -> String {
    let Some(scope) = sup.scope.as_ref() else {
        return "no scope".into();
    };
    let mut parts = Vec::new();
    if let Some(v) = &scope.observable {
        parts.push(format!("observable `{v}`"));
    }
    if let Some(v) = &scope.agent_type {
        parts.push(format!("agent `{v}`"));
    }
    if let Some(v) = &scope.group_id {
        parts.push(format!("group `{v}`"));
    }
    if let Some(v) = &scope.device_id {
        parts.push(format!("device `{v}`"));
    }
    parts.join(", ")
}

fn format_expiry(sup: &Suppression) -> String {
    sup.expires_at
        .as_ref()
        .and_then(|t| Timestamp::new(t.seconds, t.nanos).ok())
        .map_or_else(|| "an unknown date".into(), |t| t.to_string())
}

fn push_audit(
    data: &mut StoreData,
    auth: &AuthContext,
    kind: &str,
    summary: String,
    sup: &Suppression,
    now: Timestamp,
) {
    data.audit.insert(
        0,
        AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: now,
            kind: kind.into(),
            actor: auth.principal_id.clone(),
            summary: auth.with_confirm_note(summary),
            target: sup.suppression_id.clone(),
            org_id: Some(auth.tenant_id.clone()),
            policy_change: None,
        },
    );
    auth.mark_confirm_audit_recorded();
}
