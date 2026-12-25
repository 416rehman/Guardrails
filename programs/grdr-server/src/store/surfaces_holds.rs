// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use uuid::Uuid;

use grdr_comply::{
    CoApproverQuorumPolicy, HoldNotice, HoldScope, HoldsLedger, PlaceHoldInput, format_utc_quarter,
    required_quorum_count, validate_works_council_quorum,
};
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_POLICY_STEP_UP};
use grdr_proto::api::surfaces::{ApproveLegalHoldRequest, CreateLegalHoldRequest, LegalHoldEntry};
use grdr_strings::sanitize_untrusted_text as sanitize_inert_text;

use crate::auth::AuthContext;

use super::AppState;
use super::AuditActor;
use super::surfaces_comply::dsar::cascade::collect_subject_targets;
use super::surfaces_comply_helpers::comply_to_coded;
use super::surfaces_comply_seed::ensure_compliance_seeded_for;
use super::surfaces_exports::{OutboxMode, tenant_evidence_for_org};
use super::surfaces_types::{DisclosureRecord, PendingLegalHoldRecord, QuorumApprovalEvidence};

#[path = "surfaces_holds_ops.rs"]
mod holds_ops;
#[path = "surfaces_holds_stage.rs"]
mod holds_stage;
#[path = "surfaces_reid.rs"]
mod reid;

use self::holds_stage::{lake_hold_request_for, resolve_hold_targets};

const SECONDS_PER_DAY: i64 = 86_400;

pub(crate) fn push_compliance_audit(
    guard: &mut super::StoreData,
    org_id: &str,
    now: Timestamp,
    kind: &str,
    actor: AuditActor,
    summary: String,
    target: String,
) {
    guard.audit.insert(
        0,
        actor.entry(now, kind, target, summary, Some(org_id.to_owned())),
    );
}

/// Records a quorum decision once per approver, so a history filtered on either approver finds it.
pub(crate) fn push_quorum_audit(
    guard: &mut super::StoreData,
    org_id: &str,
    now: Timestamp,
    kind: &str,
    approvers: &[String],
    summary: &str,
    target: &str,
) {
    for approver in approvers {
        push_compliance_audit(
            guard,
            org_id,
            now,
            kind,
            AuditActor::person(approver),
            summary.to_owned(),
            target.to_owned(),
        );
    }
}

impl AppState {
    pub async fn create_legal_hold(
        &self,
        req: CreateLegalHoldRequest,
        auth: &AuthContext,
    ) -> Result<LegalHoldEntry, CodedError> {
        let now = Timestamp::now();
        let target_ref = sanitize_inert_text(req.pseudonym_or_session.trim());
        let matter_ref = sanitize_inert_text(req.matter_ref.trim());
        let reason = sanitize_inert_text(req.reason.trim());
        if target_ref.is_empty() || matter_ref.is_empty() || reason.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Matter reference, target reference, and rationale are required for legal holds.",
                "Provide matter reference, scope target, and reason before submitting.",
            ));
        }

        let actor = auth.principal_id.clone();
        let review_by =
            Timestamp::from_second(now.as_second().saturating_add(90 * SECONDS_PER_DAY))
                .unwrap_or(now);
        let hold_id = format!("hold_{}", Uuid::now_v7().simple());

        let local = self.outbox_mode() != OutboxMode::Shared;
        let mut guard = self.inner.write().await;
        ensure_compliance_seeded_for(&mut guard, &auth.tenant_id, now);
        let evidence = tenant_evidence_for_org(&guard, &auth.tenant_id, local);
        let (pseudonyms, session_ids) = resolve_hold_targets(&evidence, &target_ref);

        let rec = PendingLegalHoldRecord {
            hold_id: hold_id.clone(),
            organisation: auth.tenant_id.clone(),
            matter_ref: matter_ref.clone(),
            reason: reason.clone(),
            target_ref: target_ref.clone(),
            pseudonyms,
            session_ids,
            created_by: actor.clone(),
            approvers: Vec::new(),
            quorum_evidence: Vec::new(),
            created_at: now.to_string(),
            review_by: review_by.to_string(),
        };

        if let Some(comp) = guard.compliance_mut(&auth.tenant_id) {
            comp.pending_holds.insert(0, rec.clone());
        }
        push_compliance_audit(
            &mut guard,
            &auth.tenant_id,
            now,
            "compliance.hold.proposed",
            AuditActor::from_auth(auth)?,
            auth.with_confirm_note(format!(
                "Proposed legal hold {hold_id} for {target_ref} (0/2 quorum)"
            )),
            hold_id.clone(),
        );
        self.persist_store(&guard)?;
        auth.mark_confirm_audit_recorded();

        Ok(LegalHoldEntry {
            hold_id,
            matter_ref,
            reason,
            lifecycle: "pending_quorum".to_owned(),
            created_by: rec.created_by,
            approvers: rec.approvers,
            created_at: rec.created_at,
            review_by: rec.review_by,
            notice_mode: "immediate".to_owned(),
            scope_summary: target_ref,
        })
    }

    pub async fn approve_legal_hold(
        &self,
        req: ApproveLegalHoldRequest,
        auth: &AuthContext,
    ) -> Result<LegalHoldEntry, CodedError> {
        let now = Timestamp::now();
        let hold_id = req.hold_id.trim();
        if hold_id.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Hold identifier is required.",
                "Select a pending legal hold to co-sign.",
            ));
        }

        if !auth.confirmation.is_step_up() {
            return Err(CodedError::new(
                CODE_POLICY_STEP_UP,
                "Registered passkey or per-principal step-up proof is required to approve a legal hold.",
                "Confirm with your passkey or per-principal step-up proof.",
            ));
        }

        let local = self.outbox_mode() != OutboxMode::Shared;
        let mut guard = self.inner.write().await;
        ensure_compliance_seeded_for(&mut guard, &auth.tenant_id, now);
        let ceiling = guard.operator_ceiling();
        let comp = guard.compliance_for(&auth.tenant_id).ok_or_else(|| {
            CodedError::new(CODE_NOT_FOUND, "Compliance state uninitialized.", "Reload.")
        })?;
        let idx = comp
            .pending_holds
            .iter()
            .position(|h| h.hold_id == hold_id && h.organisation == auth.tenant_id)
            .ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Pending legal hold `{hold_id}` was not found."),
                    "Verify the hold identifier or refresh Compliance.",
                )
            })?;
        let pending =
            comp.pending_holds.get(idx).cloned().ok_or_else(|| {
                CodedError::new(CODE_NOT_FOUND, "Pending hold missing.", "Reload.")
            })?;

        if pending.created_by.eq_ignore_ascii_case(&auth.principal_id)
            || pending
                .approvers
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&auth.principal_id))
        {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Initiator cannot co-sign their own legal hold; two distinct authenticated principals are required.",
                "Have a second distinct approver co-sign this legal hold.",
            ));
        }

        let mut ledger = HoldsLedger {
            holds: comp.legal_holds.clone(),
        };
        let review_ts = pending.review_by.parse::<Timestamp>().unwrap_or_else(|_| {
            Timestamp::from_second(now.as_second().saturating_add(90 * SECONDS_PER_DAY))
                .unwrap_or(now)
        });
        let created_ts = pending.created_at.parse::<Timestamp>().unwrap_or(now);
        let mut approvers = pending.approvers.clone();
        approvers.push(auth.principal_id.clone());
        let mut evidence = pending.quorum_evidence.clone();
        evidence.push(QuorumApprovalEvidence {
            principal_id: auth.principal_id.clone(),
            proof_ref: auth
                .confirmation
                .proof_ref()
                .unwrap_or("step-up-verified")
                .to_owned(),
            approved_at: now.to_string(),
        });
        let required = required_quorum_count(ceiling.privacy_profile(comp.privacy_profile));
        if approvers.len() < required {
            if let Some(comp_mut) = guard.compliance_mut(&auth.tenant_id)
                && let Some(slot) = comp_mut.pending_holds.get_mut(idx)
            {
                slot.approvers = approvers.clone();
                slot.quorum_evidence = evidence.clone();
            }
            push_compliance_audit(
                &mut guard,
                &pending.organisation,
                now,
                "compliance.hold.approval_recorded",
                AuditActor::from_auth(auth)?,
                auth.with_confirm_note(format!(
                    "Approval {}/{required} recorded for legal hold {} (proof={})",
                    approvers.len(),
                    pending.hold_id,
                    evidence
                        .last()
                        .map_or("step-up-verified", |e| e.proof_ref.as_str())
                )),
                pending.hold_id.clone(),
            );
            self.persist_store(&guard)?;
            auth.mark_confirm_audit_recorded();
            return Ok(LegalHoldEntry {
                hold_id: pending.hold_id,
                matter_ref: pending.matter_ref,
                reason: pending.reason,
                lifecycle: "pending_quorum".to_owned(),
                created_by: pending.created_by,
                approvers,
                created_at: pending.created_at,
                review_by: pending.review_by,
                notice_mode: "immediate".to_owned(),
                scope_summary: pending.target_ref,
            });
        }
        let quorum_policy = CoApproverQuorumPolicy {
            profile: ceiling.privacy_profile(comp.privacy_profile),
            co_approver_group: comp.co_approver_group.iter().cloned().collect(),
        };
        let distinct_approvers = validate_works_council_quorum(hold_id, &approvers, &quorum_policy)
            .map_err(comply_to_coded)?;
        let approver_pair = distinct_approvers.join(" + ");
        let evidence_list: Vec<String> = evidence
            .iter()
            .map(|e| format!("{}({})", e.principal_id, e.proof_ref))
            .collect();

        let evidence = tenant_evidence_for_org(&guard, &pending.organisation, local);
        let (live_pseudonyms, live_sessions) = resolve_hold_targets(&evidence, &pending.target_ref);
        let mut pseudonyms = pending.pseudonyms.clone();
        for ps in live_pseudonyms {
            if !pseudonyms.contains(&ps) {
                pseudonyms.push(ps);
            }
        }
        let mut session_ids = pending.session_ids.clone();
        for sid in live_sessions {
            if !session_ids.contains(&sid) {
                session_ids.push(sid);
            }
        }
        for ps in &pseudonyms {
            let (_, resolved_sessions) = collect_subject_targets(&evidence, ps);
            for sid in resolved_sessions {
                if !session_ids.contains(&sid) {
                    session_ids.push(sid);
                }
            }
        }
        if pseudonyms.is_empty() && session_ids.is_empty() {
            pseudonyms.push(pending.target_ref.clone());
            session_ids.push(pending.target_ref.clone());
        }

        let hold = ledger
            .place_hold(PlaceHoldInput {
                organisation: pending.organisation.clone(),
                scope: HoldScope {
                    pseudonyms,
                    session_ids,
                    incident_id: None,
                    classes: vec!["decision".to_owned(), "audit".to_owned()],
                    from: None,
                    to: None,
                },
                matter_ref: pending.matter_ref.clone(),
                reason: pending.reason.clone(),
                created_by: pending.created_by.clone(),
                approvers: distinct_approvers.clone(),
                created_at: created_ts,
                review_by: review_ts,
                notice: HoldNotice::Immediate,
            })
            .map_err(comply_to_coded)?;

        let org_id = grdr_ports::OrgId::new(&pending.organisation)?;
        let lake_req = lake_hold_request_for(&hold, &evidence);
        let placed_in_lake = if self.storage.is_some()
            && let Some(ref req) = lake_req
        {
            self.place_lake_hold(&org_id, req)?;
            true
        } else {
            false
        };

        if let Some(comp_mut) = guard.compliance_mut(&auth.tenant_id) {
            comp_mut.pending_holds.remove(idx);
            comp_mut.legal_holds = ledger.holds;
            if placed_in_lake {
                comp_mut.synced_lake_holds.insert(hold.hold_id.clone());
            }
            comp_mut.disclosures.insert(
                0,
                DisclosureRecord {
                    id: format!("disc_{}", Uuid::now_v7().simple()),
                    organisation: pending.organisation.clone(),
                    kind: "legal_hold".to_owned(),
                    actor: approver_pair.clone(),
                    target_ref: pending.target_ref.clone(),
                    legal_basis: hold.matter_ref.clone(),
                    timestamp: now.to_string(),
                    quarter: format_utc_quarter(now),
                    summary: format!(
                        "Legal hold {} activated by dual approvers [{}]",
                        hold.hold_id,
                        evidence_list.join(", ")
                    ),
                },
            );
        }

        push_quorum_audit(
            &mut guard,
            &pending.organisation,
            now,
            "compliance.hold.created",
            &distinct_approvers,
            &auth.with_confirm_note(format!(
                "Activated legal hold {} on {} [quorum: {}]",
                hold.hold_id,
                pending.target_ref,
                evidence_list.join(", ")
            )),
            &hold.hold_id,
        );
        if let Err(err) = self.persist_store(&guard) {
            if placed_in_lake
                && let Err(rb_err) =
                    self.release_lake_hold(&org_id, &hold.hold_id, now.as_millisecond())
            {
                tracing::error!(
                    hold_id = %hold.hold_id,
                    code = %rb_err.code,
                    "failed to roll back lake legal hold after persist_store error"
                );
            }
            return Err(err);
        }
        auth.mark_confirm_audit_recorded();

        Ok(LegalHoldEntry {
            hold_id: hold.hold_id,
            matter_ref: hold.matter_ref,
            reason: hold.reason,
            lifecycle: "active".to_owned(),
            created_by: hold.created_by,
            approvers: hold.approvers,
            created_at: hold.created_at.to_string(),
            review_by: hold.review_by.to_string(),
            notice_mode: "immediate".to_owned(),
            scope_summary: pending.target_ref,
        })
    }
}
