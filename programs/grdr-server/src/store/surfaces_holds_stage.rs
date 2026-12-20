// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use jiff::Timestamp;

use grdr_comply::{
    CoApproverQuorumPolicy, Hold, HoldLifecycle, required_quorum_count,
    validate_works_council_quorum,
};
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_POLICY_STEP_UP};
use grdr_ports::{LegalHoldRequest, LegalHoldScope};
use grdr_proto::api::surfaces::LegalHoldEntry;

use crate::auth::AuthContext;

use super::super::surfaces_comply::dsar::cascade::collect_subject_targets;
use super::super::surfaces_comply_helpers::{comply_to_coded, hold_notice_str};
use super::super::surfaces_types::{
    PendingHoldActionKind, PendingHoldActionRecord, QuorumApprovalEvidence,
};
use super::super::{AppState, StoreData};
use super::push_compliance_audit;

pub(super) enum StagedAction {
    Pending(LegalHoldEntry),
    Ready {
        approvers: Vec<String>,
        evidence: Vec<QuorumApprovalEvidence>,
    },
}

pub(super) struct StageParams<'a> {
    pub(super) hold_id: &'a str,
    pub(super) kind: PendingHoldActionKind,
    pub(super) reason: &'a str,
    pub(super) new_review_by: Option<String>,
    pub(super) defer_notice_until: Option<String>,
    pub(super) now: Timestamp,
}

/// Builds a scoped lake hold request from resolved sessions and devices, never emitting a wildcard hold.
pub(super) fn lake_hold_request_for(hold: &Hold, evidence: &StoreData) -> Option<LegalHoldRequest> {
    let mut sessions: BTreeSet<String> = hold
        .scope
        .session_ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let mut devices = BTreeSet::new();
    for ps in &hold.scope.pseudonyms {
        let (_, resolved_sessions) = collect_subject_targets(evidence, ps);
        sessions.extend(resolved_sessions.into_iter().filter(|s| !s.is_empty()));
        for user in &evidence.user_directory {
            if user.id == *ps || user.email == *ps || user.pseudonym_id == *ps {
                for dev in &evidence.devices {
                    if dev.user_id.as_deref() == Some(user.id.as_str()) {
                        devices.insert(dev.id.clone());
                    }
                }
            }
        }
    }
    for att in &evidence.attempts {
        if sessions.contains(&att.session_id) && !att.device_id.is_empty() {
            devices.insert(att.device_id.clone());
        }
    }
    if sessions.is_empty() && devices.is_empty() {
        return None;
    }
    Some(LegalHoldRequest {
        hold_id: hold.hold_id.clone(),
        scope: LegalHoldScope {
            tables: Vec::new(),
            day_start: None,
            day_end: None,
            device_ids: devices.into_iter().collect(),
            root_session_ids: sessions.into_iter().collect(),
        },
        reason: hold.reason.clone(),
        incident_ref: Some(hold.matter_ref.clone()),
        created_by: hold.created_by.clone(),
        created_at_ms: hold.created_at.as_millisecond(),
        expires_at_ms: Some(hold.review_by.as_millisecond()),
    })
}

pub(super) fn resolve_hold_targets(
    data: &StoreData,
    target_ref: &str,
) -> (Vec<String>, Vec<String>) {
    let target = target_ref.trim();
    let mut known_sessions = BTreeSet::new();
    for att in &data.attempts {
        known_sessions.insert(att.session_id.as_str());
    }
    for rcp in &data.receipts {
        known_sessions.insert(rcp.session_id.as_str());
    }
    for apr in &data.approvals {
        known_sessions.insert(apr.session_id.as_str());
    }
    for gr in &data.grants {
        known_sessions.insert(gr.session_id.as_str());
    }
    for f in &data.findings {
        known_sessions.insert(f.session_id.as_str());
    }

    let mut pseudonyms = BTreeSet::new();
    let mut session_ids = BTreeSet::new();
    if known_sessions.contains(target) || target.starts_with("sess") || target.starts_with("ses_") {
        session_ids.insert(target.to_owned());
    }
    for u in &data.user_directory {
        if (u.id == target || u.email == target || u.pseudonym_id == target)
            && !u.pseudonym_id.is_empty()
        {
            pseudonyms.insert(u.pseudonym_id.clone());
        }
    }
    if target.starts_with("prn_") {
        pseudonyms.insert(target.to_owned());
    }
    if pseudonyms.is_empty() && session_ids.is_empty() && !target.is_empty() {
        pseudonyms.insert(target.to_owned());
        session_ids.insert(target.to_owned());
    }
    (
        pseudonyms.into_iter().collect(),
        session_ids.into_iter().collect(),
    )
}

pub(super) fn hold_scope_summary(hold: &Hold) -> String {
    if hold.scope.pseudonyms.is_empty() {
        hold.scope.session_ids.join(", ")
    } else {
        hold.scope.pseudonyms.join(", ")
    }
}

pub(super) fn hold_entry_from(
    hold: &Hold,
    lifecycle: &str,
    approvers: Vec<String>,
) -> LegalHoldEntry {
    LegalHoldEntry {
        hold_id: hold.hold_id.clone(),
        matter_ref: hold.matter_ref.clone(),
        reason: hold.reason.clone(),
        lifecycle: lifecycle.to_owned(),
        created_by: hold.created_by.clone(),
        approvers,
        created_at: hold.created_at.to_string(),
        review_by: hold.review_by.to_string(),
        notice_mode: hold_notice_str(hold.notice).to_owned(),
        scope_summary: hold_scope_summary(hold),
    }
}

pub(super) fn ensure_step_up(auth: &AuthContext) -> Result<(), CodedError> {
    if !auth.confirmation.is_step_up() {
        return Err(CodedError::new(
            CODE_POLICY_STEP_UP,
            "Registered passkey or per-principal step-up proof is required for legal hold actions.",
            "Confirm with your passkey or per-principal step-up proof.",
        ));
    }
    Ok(())
}

pub(super) fn stage_hold_action_approval(
    state: &AppState,
    guard: &mut StoreData,
    auth: &AuthContext,
    params: StageParams<'_>,
) -> Result<StagedAction, CodedError> {
    let ceiling = guard.operator_ceiling();
    let (profile, co_approver_group, target_hold, existing_idx, existing_pending) = {
        let comp = guard.compliance_for(&auth.tenant_id).ok_or_else(|| {
            CodedError::new(CODE_NOT_FOUND, "Compliance state uninitialized.", "Reload.")
        })?;
        let hold = comp
            .legal_holds
            .iter()
            .find(|h| h.hold_id == params.hold_id && h.organisation == auth.tenant_id)
            .cloned()
            .ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Legal hold `{}` was not found.", params.hold_id),
                    "Verify the hold identifier in your organisation.",
                )
            })?;
        if hold.lifecycle == HoldLifecycle::Released {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Cannot modify an already released legal hold.",
                "Select an active or review-overdue hold.",
            ));
        }
        let idx = comp.pending_hold_actions.iter().position(|p| {
            p.organisation == auth.tenant_id && p.hold_id == params.hold_id && p.kind == params.kind
        });
        let pending = idx.and_then(|i| comp.pending_hold_actions.get(i).cloned());
        (
            ceiling.privacy_profile(comp.privacy_profile),
            comp.co_approver_group.iter().cloned().collect(),
            hold,
            idx,
            pending,
        )
    };

    let mut rec = match existing_pending {
        Some(p) => {
            if p.reason != params.reason
                || p.new_review_by != params.new_review_by
                || p.defer_notice_until != params.defer_notice_until
            {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    "Co-approver confirmation parameters must match the staged hold action.",
                    "Submit the exact parameters staged by the first approver.",
                ));
            }
            p
        }
        None => PendingHoldActionRecord {
            hold_id: params.hold_id.to_owned(),
            organisation: auth.tenant_id.clone(),
            kind: params.kind,
            reason: params.reason.to_owned(),
            new_review_by: params.new_review_by,
            defer_notice_until: params.defer_notice_until,
            approvers: Vec::new(),
            quorum_evidence: Vec::new(),
            initiated_at: params.now.to_string(),
        },
    };
    if rec
        .approvers
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&auth.principal_id))
    {
        return Err(CodedError::new(
            CODE_INVALID_INPUT,
            "Duplicate approver: distinct authenticated principals are required.",
            "Ask a separate approver to co-sign this hold action.",
        ));
    }

    let proof_ref = auth
        .confirmation
        .proof_ref()
        .unwrap_or("step-up-verified")
        .to_owned();
    rec.approvers.push(auth.principal_id.clone());
    rec.quorum_evidence.push(QuorumApprovalEvidence {
        principal_id: auth.principal_id.clone(),
        proof_ref: proof_ref.clone(),
        approved_at: params.now.to_string(),
    });

    let required = required_quorum_count(profile);
    let (action_label, pending_lifecycle, audit_kind) = match params.kind {
        PendingHoldActionKind::Release => (
            "release",
            "pending_release",
            "compliance.hold.release_approval_recorded",
        ),
        PendingHoldActionKind::Renew => (
            "renewal",
            "pending_renewal",
            "compliance.hold.renew_approval_recorded",
        ),
    };
    if rec.approvers.len() < required {
        let approvers = rec.approvers.clone();
        let count = approvers.len();
        if let Some(comp) = guard.compliance_mut(&auth.tenant_id) {
            if let Some(idx) = existing_idx
                && let Some(slot) = comp.pending_hold_actions.get_mut(idx)
            {
                *slot = rec;
            } else {
                comp.pending_hold_actions.push(rec);
            }
        }
        push_compliance_audit(
            guard,
            &auth.tenant_id,
            params.now,
            audit_kind,
            auth.principal_id.clone(),
            auth.with_confirm_note(format!(
                "Approval {count}/{required} recorded for legal hold {action_label} {} (proof={proof_ref})",
                params.hold_id
            )),
            params.hold_id.to_owned(),
        );
        state.persist_store(guard)?;
        auth.mark_confirm_audit_recorded();
        return Ok(StagedAction::Pending(hold_entry_from(
            &target_hold,
            pending_lifecycle,
            approvers,
        )));
    }

    let policy = CoApproverQuorumPolicy {
        profile,
        co_approver_group,
    };
    let distinct_approvers = validate_works_council_quorum(params.hold_id, &rec.approvers, &policy)
        .map_err(comply_to_coded)?;
    Ok(StagedAction::Ready {
        approvers: distinct_approvers,
        evidence: rec.quorum_evidence,
    })
}
