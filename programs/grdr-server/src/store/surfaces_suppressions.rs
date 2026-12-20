// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Scoped, expiring rule suppressions: the one suppression record the server keeps, applied
//! before a Finding is raised and audited on every change (`D-54`, `docs/design/18`).

use jiff::Timestamp;
use uuid::Uuid;

use grdr_core::detect::suppression::{
    NewSuppressionParams, SuppressionMatchInput, build_suppression, default_suppression_expiry,
    detect_tuning_limits, is_suppression_active, match_and_count_suppression, renew_suppression,
    suppression_matches,
};
use grdr_core::detect::types::DetectError;
use grdr_crypto::domain_sha256_hex;
use grdr_model::error::CODE_UNAUTHORIZED;
use grdr_model::{AuditEntry, CodedError, Finding, ProtoTimestamp, Suppression, SuppressionScope};

use super::{AppState, StoreData};
use crate::access::perm;
use crate::auth::{AuthContext, AuthPlane};

const AUDIT_DIGEST_DOMAIN: &str = "grdr.audit.suppression.v1";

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
        let mut guard = self.inner.write().await;
        let suppression = insert_suppression_in_lock(&mut guard, auth, input, now)?;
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
        let approver = validate_caller_approver(auth, input.approver_id.as_deref())?;
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        let sup = guard
            .respond
            .suppressions
            .iter_mut()
            .find(|s| s.org_id == auth.tenant_id && s.suppression_id == input.suppression_id)
            .ok_or_else(|| DetectError::SuppressionNotFound(input.suppression_id.clone()))?;
        sup.approver_id = None;
        renew_suppression(
            sup,
            input.expires_at.as_ref(),
            &input.justification,
            approver.as_deref(),
            now,
        )?;
        let renewed = sup.clone();
        let note_digest = short_digest(&renewed.justification);
        push_audit(
            &mut guard,
            auth,
            "suppression.renewed",
            format!(
                "Renewed suppression `{}` until {} note_sha256={note_digest}",
                renewed.suppression_id,
                format_expiry(&renewed),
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
                Some(why) => format!(
                    "Removed suppression `{}` note_sha256={}",
                    removed.suppression_id,
                    short_digest(why)
                ),
                None => format!("Removed suppression `{}`", removed.suppression_id),
            },
            &removed,
            now,
        );
        self.persist_store(&guard)?;
        Ok(())
    }
}

/// Inserts a validated suppression inside an already-held write lock so callers like Review Queue
/// commit the suppression and override atomically.
pub(crate) fn insert_suppression_in_lock(
    data: &mut StoreData,
    auth: &AuthContext,
    input: CreateSuppressionInput,
    now: Timestamp,
) -> Result<Suppression, CodedError> {
    if let Some(claimed) = input
        .owner
        .as_deref()
        .map(str::trim)
        .filter(|o| !o.is_empty())
        && claimed != auth.principal_id
    {
        return Err(CodedError::new(
            CODE_UNAUTHORIZED,
            "Suppression owner must match the authenticated principal.",
            "Omit owner or pass your own principal identifier.",
        ));
    }
    let approver_id = validate_caller_approver(auth, input.approver_id.as_deref())?;
    let suppression = build_suppression(NewSuppressionParams {
        org_id: auth.tenant_id.clone(),
        rule_id: input.rule_id,
        scope: input.scope,
        owner: auth.principal_id.clone(),
        justification: input.justification,
        expires_at: input.expires_at,
        approver_id,
        now,
    })?;
    if data.is_baseline_or_locked_rule(&auth.tenant_id, &suppression.rule_id) {
        return Err(DetectError::InvalidSuppression(format!(
            "locked or baseline floor rule `{}` cannot be suppressed",
            suppression.rule_id
        ))
        .into());
    }
    prune_expired(data, &auth.tenant_id, now);
    let capacity = detect_tuning_limits().suppression_max_per_org;
    let held = data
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
    if data.respond.suppressions.iter().any(|s| {
        s.org_id == auth.tenant_id
            && is_suppression_active(s, now)
            && (s.suppression_id == suppression.suppression_id
                || s.scope_digest == suppression.scope_digest)
    }) {
        return Err(DetectError::InvalidSuppression(
            "an active suppression for that exact rule and scope already exists".into(),
        )
        .into());
    }
    data.detections
        .org_tuning_index
        .insert(auth.tenant_id.clone());
    data.respond.suppressions.push(suppression.clone());
    push_audit(
        data,
        auth,
        "suppression.created",
        format!(
            "Suppressed rule `{}` scope_sha256={} until {} note_sha256={}",
            suppression.rule_id,
            short_hex(&suppression.scope_digest),
            format_expiry(&suppression),
            short_digest(&suppression.justification),
        ),
        &suppression,
        now,
    );
    Ok(suppression)
}

/// Default expiry timestamp for suppressions created from Review Queue.
pub(crate) fn review_default_expiry(now: Timestamp) -> ProtoTimestamp {
    default_suppression_expiry(now)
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
    let groups = data.device_groups_for(org_id, &finding.device_id);
    let input = SuppressionMatchInput {
        org_id,
        rule_id,
        observable: &finding.target,
        agent_type: &finding.agent_name,
        device_id: &finding.device_id,
        group_ids: &groups,
        observed_at: now,
    };
    match_and_count_suppression(&mut data.respond.suppressions, &input).is_some()
}

/// Whether the organisation holds an active suppression covering this rule, agent, device, groups, and observable.
pub(crate) fn has_active_suppression(
    data: &StoreData,
    org_id: &str,
    rule_id: &str,
    agent_type: &str,
    device_id: &str,
    observable: &str,
    now: Timestamp,
) -> bool {
    let groups = data.device_groups_for(org_id, device_id);
    let input = SuppressionMatchInput {
        org_id,
        rule_id,
        observable,
        agent_type,
        device_id,
        group_ids: &groups,
        observed_at: now,
    };
    data.respond
        .suppressions
        .iter()
        .any(|s| suppression_matches(s, &input))
}

fn prune_expired(data: &mut StoreData, org_id: &str, now: Timestamp) {
    data.respond
        .suppressions
        .retain(|s| s.org_id != org_id || is_suppression_active(s, now));
}

pub(crate) fn require_suppression_writer(
    state: &AppState,
    auth: &AuthContext,
) -> Result<(), CodedError> {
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

fn validate_caller_approver(
    auth: &AuthContext,
    raw: Option<&str>,
) -> Result<Option<String>, CodedError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if val.eq_ignore_ascii_case(auth.principal_id.trim()) {
        return Err(DetectError::InvalidSuppression(
            "approver_id cannot match the authenticated caller (self-approval refused)".into(),
        )
        .into());
    }
    Ok(Some(val.to_owned()))
}

fn short_hex(hex: &str) -> &str {
    hex.get(..12).unwrap_or(hex)
}

fn short_digest(text: &str) -> String {
    let full = domain_sha256_hex(AUDIT_DIGEST_DOMAIN, text.as_bytes());
    full.get(..12).unwrap_or(&full).to_owned()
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
