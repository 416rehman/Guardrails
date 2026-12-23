// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use uuid::Uuid;

use grdr_comply::{
    CoApproverQuorumPolicy, format_utc_quarter, required_quorum_count,
    validate_works_council_quorum,
};
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_POLICY_STEP_UP};
use grdr_proto::api::surfaces::{
    ApproveReidentificationRequest, ReidentificationRequestEntry, RequestReidentificationRequest,
};
use grdr_strings::sanitize_untrusted_text as sanitize_inert_text;

use crate::auth::AuthContext;

use super::super::AppState;
use super::super::surfaces_comply_helpers::{comply_to_coded, reid_to_proto};
use super::super::surfaces_comply_seed::ensure_compliance_seeded_for;
use super::super::surfaces_exports::{OutboxMode, tenant_evidence_for_org};
use super::super::surfaces_types::{DisclosureRecord, ReidLifecycle, ReidentificationRecord};
use super::push_compliance_audit;

impl AppState {
    /// Refuses approving a re-identification the caller asked for (D-55 invariant 2). A request
    /// that does not exist is left to the approval itself to report.
    pub(crate) async fn require_reidentification_decider(
        &self,
        auth: &AuthContext,
        request_id: &str,
    ) -> Result<(), crate::connect_error::ApiError> {
        let requester = self
            .inner
            .read()
            .await
            .compliance_for(&auth.tenant_id)
            .and_then(|c| {
                c.reid_requests
                    .iter()
                    .find(|r| r.request_id == request_id && r.organisation == auth.tenant_id)
                    .map(|r| r.requester.clone())
            });
        let Some(requester) = requester else {
            return Ok(());
        };
        crate::access::require_on(
            self,
            auth,
            crate::access::perm::REIDENTIFY_APPROVE,
            crate::access::Target::Requested {
                id: request_id,
                requester: &requester,
                requester_sponsor: None,
            },
        )
    }

    pub async fn request_reidentification(
        &self,
        req: RequestReidentificationRequest,
        auth: &AuthContext,
    ) -> Result<ReidentificationRequestEntry, CodedError> {
        let now = Timestamp::now();
        let pseudonym = sanitize_inert_text(req.pseudonym_id.trim());
        let requester = auth.principal_id.clone();
        let reason = sanitize_inert_text(req.reason.trim());
        let legal_basis = sanitize_inert_text(req.legal_basis.trim());
        if pseudonym.is_empty() || reason.is_empty() || legal_basis.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Pseudonym, reason, and legal basis are required for re-identification.",
                "Complete all quorum justification fields.",
            ));
        }

        let mut guard = self.inner.write().await;
        ensure_compliance_seeded_for(&mut guard, &auth.tenant_id, now);

        let rec = ReidentificationRecord {
            request_id: format!("reid_{}", Uuid::now_v7().simple()),
            organisation: auth.tenant_id.clone(),
            pseudonym_id: pseudonym.clone(),
            requester: requester.clone(),
            reason,
            legal_basis,
            status: ReidLifecycle::PendingQuorum,
            approvers: Vec::new(),
            quorum_evidence: Vec::new(),
            resolved_identity: None,
            created_at: now.to_string(),
            resolved_at: None,
        };

        if let Some(comp) = guard.compliance_mut(&auth.tenant_id) {
            comp.reid_requests.insert(0, rec.clone());
        }
        push_compliance_audit(
            &mut guard,
            &auth.tenant_id,
            now,
            "privacy.reidentification.requested",
            requester,
            auth.with_confirm_note(format!(
                "Requested two-approver re-identification for {pseudonym}"
            )),
            rec.request_id.clone(),
        );
        let profile = guard.operator_ceiling().privacy_profile(
            guard
                .compliance_for(&auth.tenant_id)
                .map_or(grdr_comply::PrivacyCeilingProfile::Standard, |c| {
                    c.privacy_profile
                }),
        );
        self.persist_store(&guard)?;
        auth.mark_confirm_audit_recorded();
        Ok(reid_to_proto(&rec, profile))
    }

    pub async fn approve_reidentification(
        &self,
        req: ApproveReidentificationRequest,
        auth: &AuthContext,
    ) -> Result<ReidentificationRequestEntry, CodedError> {
        let now = Timestamp::now();
        let req_id = req.request_id.trim();
        let approver = auth.principal_id.clone();
        if req_id.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Request identifier is required.",
                "Supply a valid request ID.",
            ));
        }

        if !auth.confirmation.is_step_up() {
            return Err(CodedError::new(
                CODE_POLICY_STEP_UP,
                "Registered passkey or per-principal step-up proof is required to approve re-identification.",
                "Confirm with your passkey or per-principal step-up proof.",
            ));
        }

        let local = self.outbox_mode() != OutboxMode::Shared;
        let mut guard = self.inner.write().await;
        ensure_compliance_seeded_for(&mut guard, &auth.tenant_id, now);
        let ceiling = guard.operator_ceiling();

        let scoped_evidence = tenant_evidence_for_org(&guard, &auth.tenant_id, local);
        let directory_clone = scoped_evidence.user_directory.clone();
        let vault_keys =
            crate::store::identity_vault::org_vault_keys(&scoped_evidence, &auth.tenant_id)?;
        let sealed_subjects = scoped_evidence.identity_vault_subjects;
        let comp = guard.compliance_mut(&auth.tenant_id).ok_or_else(|| {
            CodedError::new(
                CODE_NOT_FOUND,
                "Compliance workspace not initialized.",
                "Reload settings.",
            )
        })?;
        let idx = comp
            .reid_requests
            .iter()
            .position(|r| r.request_id == req_id && r.organisation == auth.tenant_id)
            .ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Re-identification request `{req_id}` was not found."),
                    "Refresh Settings and retry.",
                )
            })?;

        let existing = comp.reid_requests.get(idx).ok_or_else(|| {
            CodedError::new(CODE_NOT_FOUND, "Missing request record.", "Refresh.")
        })?;
        if approver.eq_ignore_ascii_case(&existing.requester) {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Requester cannot approve their own re-identification request.",
                "Select a separate Security or Legal approver.",
            ));
        }
        if existing
            .approvers
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&approver))
        {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Duplicate approver: two distinct approvers are required.",
                "Ask a second distinct approver to sign off.",
            ));
        }

        let mut updated_rec = existing.clone();
        updated_rec.approvers.push(approver.clone());
        updated_rec
            .quorum_evidence
            .push(crate::store::surfaces_types::QuorumApprovalEvidence {
                principal_id: approver.clone(),
                proof_ref: auth
                    .confirmation
                    .proof_ref()
                    .unwrap_or("step-up-verified")
                    .to_owned(),
                approved_at: now.to_string(),
            });
        let effective_profile = ceiling.privacy_profile(comp.privacy_profile);
        let required = required_quorum_count(effective_profile);
        let mut newly_resolved = false;
        if updated_rec.approvers.len() >= required && updated_rec.status != ReidLifecycle::Approved
        {
            let quorum_policy = CoApproverQuorumPolicy {
                profile: effective_profile,
                co_approver_group: comp.co_approver_group.iter().cloned().collect(),
            };
            validate_works_council_quorum(req_id, &updated_rec.approvers, &quorum_policy)
                .map_err(comply_to_coded)?;
            updated_rec.status = ReidLifecycle::Approved;
            updated_rec.resolved_at = Some(now.to_string());
            let matched = directory_clone.iter().find(|u| {
                let derived = vault_keys.pseudonym_for(&u.id);
                derived == updated_rec.pseudonym_id
            });
            let resolved_identity = match matched {
                Some(u) => {
                    let derived = vault_keys.pseudonym_for(&u.id);
                    let sealed = sealed_subjects
                        .get(&auth.tenant_id)
                        .and_then(|m| m.get(&u.id))
                        .map(String::as_str);
                    let (name, email) = crate::store::identity_vault::open_directory_user_identity(
                        &vault_keys,
                        &auth.tenant_id,
                        &derived,
                        sealed,
                        Some(grdr_identity::VaultUnsealAuth::ApprovedReidentification {
                            request_id: &updated_rec.request_id,
                            requester_id: &updated_rec.requester,
                        }),
                    )?
                    .unwrap_or_else(|| (u.display_name.clone(), u.email.clone()));
                    format!("{name} <{email}>")
                }
                None => format!("Resolved Principal ({})", updated_rec.pseudonym_id),
            };
            updated_rec.resolved_identity = Some(resolved_identity);
            newly_resolved = true;
        }

        if let Some(slot) = comp.reid_requests.get_mut(idx) {
            *slot = updated_rec.clone();
        }
        if newly_resolved {
            comp.disclosures.insert(
                0,
                DisclosureRecord {
                    id: format!("disc_{}", Uuid::now_v7().simple()),
                    organisation: auth.tenant_id.clone(),
                    kind: "reidentification".to_owned(),
                    actor: updated_rec.approvers.join(" + "),
                    target_ref: updated_rec.pseudonym_id.clone(),
                    legal_basis: updated_rec.legal_basis.clone(),
                    timestamp: now.to_string(),
                    quarter: format_utc_quarter(now),
                    summary: format!(
                        "Two-approver quorum completed for {}",
                        updated_rec.pseudonym_id
                    ),
                },
            );
        }

        let evidence_list: Vec<String> = updated_rec
            .quorum_evidence
            .iter()
            .map(|e| format!("{}({})", e.principal_id, e.proof_ref))
            .collect();
        let audit_actor = if newly_resolved {
            updated_rec.approvers.join(" + ")
        } else {
            approver
        };
        push_compliance_audit(
            &mut guard,
            &auth.tenant_id,
            now,
            "privacy.reidentification.approved",
            audit_actor,
            auth.with_confirm_note(format!(
                "Approval {}/{required} recorded for {} [quorum: {}]",
                updated_rec.approvers.len(),
                updated_rec.pseudonym_id,
                evidence_list.join(", ")
            )),
            updated_rec.request_id.clone(),
        );
        self.persist_store(&guard)?;
        auth.mark_confirm_audit_recorded();
        Ok(reid_to_proto(&updated_rec, effective_profile))
    }
}
