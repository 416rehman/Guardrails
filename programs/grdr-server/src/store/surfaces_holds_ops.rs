// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_comply::{
    CoApproverQuorumPolicy, Hold, HoldsLedger, format_utc_quarter, validate_works_council_quorum,
};
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_POLICY_STEP_UP};
use grdr_model::{CodedError, Finding, FindingClass, FindingLifecycle, FindingSeverity};
use grdr_ports::{LegalHold, LegalHoldRequest, LegalHoldScope};
use grdr_proto::api::surfaces::LegalHoldEntry;

use crate::auth::AuthContext;

use super::super::surfaces_comply_helpers::{comply_to_coded, hold_lifecycle_str, hold_notice_str};
use super::super::surfaces_comply_seed::ensure_compliance_seeded_for;
use super::super::surfaces_types::DisclosureRecord;
use super::super::{AppState, StoreData};
use super::push_compliance_audit;

pub(super) fn lake_hold_request_for(hold: &Hold) -> LegalHoldRequest {
    LegalHoldRequest {
        hold_id: hold.hold_id.clone(),
        scope: LegalHoldScope {
            tables: Vec::new(),
            day_start: None,
            day_end: None,
            device_ids: Vec::new(),
            root_session_ids: hold.scope.session_ids.clone(),
        },
        reason: hold.reason.clone(),
        incident_ref: Some(hold.matter_ref.clone()),
        created_by: hold.created_by.clone(),
        created_at_ms: hold.created_at.as_millisecond(),
        expires_at_ms: Some(hold.review_by.as_millisecond()),
    }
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

impl AppState {
    pub(crate) fn place_lake_hold(&self, hold: &LegalHoldRequest) -> Result<LegalHold, CodedError> {
        self.disk_storage("Lake legal hold")?.place_lake_hold(hold)
    }

    pub(crate) fn release_lake_hold(
        &self,
        hold_id: &str,
        now_ms: i64,
    ) -> Result<LegalHold, CodedError> {
        self.disk_storage("Lake legal hold release")?
            .release_lake_hold(hold_id, now_ms)
    }

    #[allow(dead_code)]
    pub async fn renew_legal_hold(
        &self,
        hold_id: &str,
        approvers: &[String],
        new_review_by: Timestamp,
        defer_notice_until: Option<Timestamp>,
        auth: &AuthContext,
    ) -> Result<LegalHoldEntry, CodedError> {
        let now = Timestamp::now();
        let trimmed_id = hold_id.trim();
        if trimmed_id.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Hold identifier is required for renewal.",
                "Provide hold_id and a new review date.",
            ));
        }
        if !approvers
            .iter()
            .any(|a| a.trim().eq_ignore_ascii_case(&auth.principal_id))
        {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Authenticated principal must participate in hold renewal quorum.",
                "Include the active principal and required co-approvers.",
            ));
        }
        if !auth.confirmation.is_step_up() {
            return Err(CodedError::new(
                CODE_POLICY_STEP_UP,
                "Registered passkey or per-principal step-up proof is required to renew a legal hold.",
                "Confirm with your passkey or per-principal step-up proof.",
            ));
        }

        let mut guard = self.inner.write().await;
        ensure_compliance_seeded_for(&mut guard, &auth.tenant_id, now);
        let ceiling = guard.operator_ceiling();
        let (profile, co_approver_group, existing_holds) = {
            let comp = guard.compliance_for(&auth.tenant_id).ok_or_else(|| {
                CodedError::new(CODE_NOT_FOUND, "Compliance state uninitialized.", "Reload.")
            })?;
            (
                ceiling.privacy_profile(comp.privacy_profile),
                comp.co_approver_group.iter().cloned().collect(),
                comp.legal_holds.clone(),
            )
        };
        let quorum_policy = CoApproverQuorumPolicy {
            profile,
            co_approver_group,
        };
        let distinct_approvers =
            validate_works_council_quorum(trimmed_id, approvers, &quorum_policy)
                .map_err(comply_to_coded)?;

        let mut ledger = HoldsLedger {
            holds: existing_holds,
        };
        let renewed = ledger
            .renew_hold(
                &auth.tenant_id,
                trimmed_id,
                &distinct_approvers,
                new_review_by,
                defer_notice_until,
                now,
            )
            .map_err(comply_to_coded)?
            .clone();

        if self.storage.is_some() {
            self.place_lake_hold(&lake_hold_request_for(&renewed))?;
        }

        let scope_summary = if renewed.scope.pseudonyms.is_empty() {
            renewed.scope.session_ids.join(", ")
        } else {
            renewed.scope.pseudonyms.join(", ")
        };
        if let Some(comp) = guard.compliance_mut(&auth.tenant_id) {
            comp.legal_holds = ledger.holds;
            comp.disclosures.insert(
                0,
                DisclosureRecord {
                    id: format!("disc_{}", Uuid::now_v7().simple()),
                    organisation: auth.tenant_id.clone(),
                    kind: "legal_hold_renewed".to_owned(),
                    actor: distinct_approvers.join(" + "),
                    target_ref: scope_summary.clone(),
                    legal_basis: renewed.matter_ref.clone(),
                    timestamp: now.to_string(),
                    quarter: format_utc_quarter(now),
                    summary: format!(
                        "Legal hold {} renewed until {}",
                        renewed.hold_id, renewed.review_by
                    ),
                },
            );
        }
        push_compliance_audit(
            &mut guard,
            &auth.tenant_id,
            now,
            "compliance.hold.renewed",
            distinct_approvers.join(" + "),
            format!(
                "Renewed legal hold {} until {}",
                renewed.hold_id, renewed.review_by
            ),
            renewed.hold_id.clone(),
        );
        self.persist_store(&guard)?;

        Ok(LegalHoldEntry {
            hold_id: renewed.hold_id,
            matter_ref: renewed.matter_ref,
            reason: renewed.reason,
            lifecycle: hold_lifecycle_str(renewed.lifecycle).to_owned(),
            created_by: renewed.created_by,
            approvers: renewed.approvers,
            created_at: renewed.created_at.to_string(),
            review_by: renewed.review_by.to_string(),
            notice_mode: hold_notice_str(renewed.notice).to_owned(),
            scope_summary,
        })
    }

    #[allow(dead_code)]
    pub async fn flag_overdue_legal_holds(
        &self,
        tenant_id: &str,
        now: Timestamp,
    ) -> Result<usize, CodedError> {
        let mut guard = self.inner.write().await;
        let existing_holds = guard
            .compliance_for(tenant_id)
            .map(|c| c.legal_holds.clone())
            .unwrap_or_default();
        if existing_holds.is_empty() {
            return Ok(0);
        }
        let mut ledger = HoldsLedger {
            holds: existing_holds,
        };
        let overdue = ledger.flag_expired_reviews(now);
        if overdue.is_empty() {
            return Ok(0);
        }
        let count = overdue.len();
        if let Some(comp) = guard.compliance_mut(tenant_id) {
            comp.legal_holds = ledger.holds;
        }
        for item in overdue {
            let finding = Finding {
                id: format!("fnd_hold_{}", Uuid::now_v7().simple()),
                session_id: String::new(),
                device_id: String::new(),
                device_name: "privacy-officer".to_owned(),
                agent_name: String::new(),
                class: FindingClass::PolicyViolation,
                finding_class_other: None,
                severity: FindingSeverity::High,
                lifecycle: FindingLifecycle::Open,
                rule_id: Some("compliance.hold.review_overdue".to_owned()),
                title: "Legal hold review overdue".to_owned(),
                summary: format!(
                    "Hold {} (matter {}) passed review_by {}. It remains active until renewed or released.",
                    item.hold_id, item.matter_ref, item.review_by
                ),
                target: item.hold_id.clone(),
                detected_at: now,
            };
            guard.findings.insert(0, finding);
            push_compliance_audit(
                &mut guard,
                tenant_id,
                now,
                "compliance.hold.review_overdue",
                "system".to_owned(),
                item.detail,
                item.hold_id,
            );
        }
        self.persist_store(&guard)?;
        Ok(count)
    }
}
