// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use uuid::Uuid;

use grdr_comply::{HoldsLedger, format_utc_quarter};
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{CodedError, Finding, FindingClass, FindingLifecycle, FindingSeverity};
use grdr_ports::{LegalHold, LegalHoldRequest, OrgId};
use grdr_proto::api::surfaces::LegalHoldEntry;
use grdr_strings::sanitize_untrusted_text as sanitize_inert_text;

use crate::auth::AuthContext;

use super::super::AppState;
use super::super::surfaces_comply_helpers::{comply_to_coded, hold_lifecycle_str};
use super::super::surfaces_comply_seed::ensure_compliance_seeded_for;
use super::super::surfaces_exports::{OutboxMode, tenant_evidence_for_org};
use super::super::surfaces_types::{DisclosureRecord, PendingHoldActionKind};
use super::holds_stage::{
    StageParams, StagedAction, ensure_step_up, hold_entry_from, hold_scope_summary,
    lake_hold_request_for, stage_hold_action_approval,
};
use super::push_compliance_audit;

impl AppState {
    pub(crate) fn place_lake_hold(
        &self,
        org_id: &OrgId,
        hold: &LegalHoldRequest,
    ) -> Result<LegalHold, CodedError> {
        self.disk_storage("Lake legal hold")?
            .place_lake_hold(org_id, hold)
    }

    pub(crate) fn release_lake_hold(
        &self,
        org_id: &OrgId,
        hold_id: &str,
        now_ms: i64,
    ) -> Result<LegalHold, CodedError> {
        self.disk_storage("Lake legal hold release")?
            .release_lake_hold(org_id, hold_id, now_ms)
    }

    // Awaits W5 proto/RPC surface exposure outside surfaces_holds ownership.
    #[allow(dead_code)]
    pub async fn release_legal_hold(
        &self,
        hold_id: &str,
        reason: &str,
        auth: &AuthContext,
    ) -> Result<(LegalHoldEntry, usize), CodedError> {
        let now = Timestamp::now();
        let trimmed_id = hold_id.trim();
        let clean_reason = sanitize_inert_text(reason.trim());
        if trimmed_id.is_empty() || clean_reason.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Hold identifier and release rationale are required.",
                "Provide hold_id and non-empty release reason.",
            ));
        }
        ensure_step_up(auth)?;

        let mut guard = self.inner.write().await;
        ensure_compliance_seeded_for(&mut guard, &auth.tenant_id, now);
        let (distinct_approvers, evidence) = match stage_hold_action_approval(
            self,
            &mut guard,
            auth,
            StageParams {
                hold_id: trimmed_id,
                kind: PendingHoldActionKind::Release,
                reason: &clean_reason,
                new_review_by: None,
                defer_notice_until: None,
                now,
            },
        )? {
            StagedAction::Pending(entry) => return Ok((entry, 0)),
            StagedAction::Ready {
                approvers,
                evidence,
            } => (approvers, evidence),
        };

        let (existing_holds, was_synced) = guard
            .compliance_for(&auth.tenant_id)
            .map(|c| {
                (
                    c.legal_holds.clone(),
                    c.synced_lake_holds.contains(trimmed_id),
                )
            })
            .unwrap_or_default();
        let local = self.outbox_mode() != OutboxMode::Shared;
        let prior_lake_req = if self.storage.is_some() && was_synced {
            let tenant_evidence =
                tenant_evidence_for_org(&guard, &auth.tenant_id, self.org_id().as_str(), local);
            existing_holds
                .iter()
                .find(|h| h.hold_id == trimmed_id && h.organisation == auth.tenant_id)
                .and_then(|h| lake_hold_request_for(h, &tenant_evidence))
        } else {
            None
        };
        let mut ledger = HoldsLedger {
            holds: existing_holds,
        };
        let released = ledger
            .release_hold(
                &auth.tenant_id,
                trimmed_id,
                &distinct_approvers,
                &clean_reason,
                now,
            )
            .map_err(comply_to_coded)?
            .clone();

        let org_id = OrgId::new(&auth.tenant_id)?;
        let released_from_lake = if self.storage.is_some() && was_synced {
            self.release_lake_hold(&org_id, &released.hold_id, now.as_millisecond())?;
            true
        } else {
            false
        };

        let evidence_list: Vec<String> = evidence
            .iter()
            .map(|e| format!("{}({})", e.principal_id, e.proof_ref))
            .collect();
        let scope_summary = hold_scope_summary(&released);
        if let Some(comp) = guard.compliance_mut(&auth.tenant_id) {
            comp.pending_hold_actions.retain(|p| {
                !(p.organisation == auth.tenant_id
                    && p.hold_id == released.hold_id
                    && p.kind == PendingHoldActionKind::Release)
            });
            comp.legal_holds = ledger.holds.clone();
            comp.synced_lake_holds.remove(&released.hold_id);
            comp.disclosures.insert(
                0,
                DisclosureRecord {
                    id: format!("disc_{}", Uuid::now_v7().simple()),
                    organisation: auth.tenant_id.clone(),
                    kind: "legal_hold_release".to_owned(),
                    actor: distinct_approvers.join(" + "),
                    target_ref: scope_summary,
                    legal_basis: released.matter_ref.clone(),
                    timestamp: now.to_string(),
                    quarter: format_utc_quarter(now),
                    summary: format!(
                        "Legal hold {} released [quorum: {}]",
                        released.hold_id,
                        evidence_list.join(", ")
                    ),
                },
            );
        }
        push_compliance_audit(
            &mut guard,
            &auth.tenant_id,
            now,
            "compliance.hold.released",
            distinct_approvers.join(" + "),
            auth.with_confirm_note(format!(
                "Released legal hold {} [quorum: {}]",
                released.hold_id,
                evidence_list.join(", ")
            )),
            released.hold_id.clone(),
        );
        // Persist released state before cascading erasures so ledger and lake stay idempotent on retry.
        if let Err(err) = self.persist_store(&mut guard) {
            if released_from_lake
                && let Some(ref prior) = prior_lake_req
                && let Err(rb_err) = self.place_lake_hold(&org_id, prior)
            {
                tracing::error!(
                    hold_id = %released.hold_id,
                    code = %rb_err.code,
                    "failed to re-place released lake hold after persist_store error"
                );
            }
            return Err(err);
        }
        auth.mark_confirm_audit_recorded();

        let reprocessed = self
            .reprocess_held_erasures_with_holds(&mut guard, &ledger, auth, now)
            .await?;
        Ok((
            hold_entry_from(&released, "released", released.approvers.clone()),
            reprocessed,
        ))
    }

    #[allow(dead_code)]
    pub async fn renew_legal_hold(
        &self,
        hold_id: &str,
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
        ensure_step_up(auth)?;

        let local = self.outbox_mode() != OutboxMode::Shared;
        let mut guard = self.inner.write().await;
        ensure_compliance_seeded_for(&mut guard, &auth.tenant_id, now);
        let (distinct_approvers, evidence) = match stage_hold_action_approval(
            self,
            &mut guard,
            auth,
            StageParams {
                hold_id: trimmed_id,
                kind: PendingHoldActionKind::Renew,
                reason: "renewal",
                new_review_by: Some(new_review_by.to_string()),
                defer_notice_until: defer_notice_until.map(|ts| ts.to_string()),
                now,
            },
        )? {
            StagedAction::Pending(entry) => return Ok(entry),
            StagedAction::Ready {
                approvers,
                evidence,
            } => (approvers, evidence),
        };

        let (existing_holds, was_synced) = guard
            .compliance_for(&auth.tenant_id)
            .map(|c| {
                (
                    c.legal_holds.clone(),
                    c.synced_lake_holds.contains(trimmed_id),
                )
            })
            .unwrap_or_default();
        let tenant_evidence =
            tenant_evidence_for_org(&guard, &auth.tenant_id, self.org_id().as_str(), local);
        let prior_lake_req = existing_holds
            .iter()
            .find(|h| h.hold_id == trimmed_id && h.organisation == auth.tenant_id)
            .and_then(|h| lake_hold_request_for(h, &tenant_evidence));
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

        let org_id = OrgId::new(&auth.tenant_id)?;
        let next_lake_req = lake_hold_request_for(&renewed, &tenant_evidence);
        let placed_in_lake = if self.storage.is_some()
            && let Some(ref req) = next_lake_req
        {
            self.place_lake_hold(&org_id, req)?;
            true
        } else {
            false
        };

        let evidence_list: Vec<String> = evidence
            .iter()
            .map(|e| format!("{}({})", e.principal_id, e.proof_ref))
            .collect();
        if let Some(comp) = guard.compliance_mut(&auth.tenant_id) {
            comp.pending_hold_actions.retain(|p| {
                !(p.organisation == auth.tenant_id
                    && p.hold_id == renewed.hold_id
                    && p.kind == PendingHoldActionKind::Renew)
            });
            comp.legal_holds = ledger.holds;
            if placed_in_lake {
                comp.synced_lake_holds.insert(renewed.hold_id.clone());
            }
            comp.disclosures.insert(
                0,
                DisclosureRecord {
                    id: format!("disc_{}", Uuid::now_v7().simple()),
                    organisation: auth.tenant_id.clone(),
                    kind: "legal_hold_renewed".to_owned(),
                    actor: distinct_approvers.join(" + "),
                    target_ref: hold_scope_summary(&renewed),
                    legal_basis: renewed.matter_ref.clone(),
                    timestamp: now.to_string(),
                    quarter: format_utc_quarter(now),
                    summary: format!(
                        "Legal hold {} renewed until {} [quorum: {}]",
                        renewed.hold_id,
                        renewed.review_by,
                        evidence_list.join(", ")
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
            auth.with_confirm_note(format!(
                "Renewed legal hold {} until {} [quorum: {}]",
                renewed.hold_id,
                renewed.review_by,
                evidence_list.join(", ")
            )),
            renewed.hold_id.clone(),
        );
        if let Err(err) = self.persist_store(&mut guard) {
            if placed_in_lake {
                let rollback_res = if was_synced && let Some(ref prior) = prior_lake_req {
                    self.place_lake_hold(&org_id, prior)
                } else {
                    self.release_lake_hold(&org_id, &renewed.hold_id, now.as_millisecond())
                };
                if let Err(rb_err) = rollback_res {
                    tracing::error!(
                        hold_id = %renewed.hold_id,
                        code = %rb_err.code,
                        "failed to roll back renewed lake hold after persist_store error"
                    );
                }
            }
            return Err(err);
        }
        auth.mark_confirm_audit_recorded();

        Ok(hold_entry_from(
            &renewed,
            hold_lifecycle_str(renewed.lifecycle),
            renewed.approvers.clone(),
        ))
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
            let safe_hold_id = sanitize_inert_text(&item.hold_id);
            let safe_matter = sanitize_inert_text(&item.matter_ref);
            let finding_id = format!("fnd_hold_{}", Uuid::now_v7().simple());
            let finding = Finding {
                id: finding_id.clone(),
                organisation: Some(tenant_id.to_owned()),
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
                    "Hold {safe_hold_id} (matter {safe_matter}) passed review_by {}. It remains active until renewed or released.",
                    item.review_by
                ),
                target: safe_hold_id.clone(),
                detected_at: now,
            };
            guard
                .respond
                .finding_orgs
                .insert(finding_id, tenant_id.to_owned());
            guard.findings.insert(0, finding);
            push_compliance_audit(
                &mut guard,
                tenant_id,
                now,
                "compliance.hold.review_overdue",
                "system".to_owned(),
                item.detail,
                safe_hold_id,
            );
        }
        self.persist_store(&mut guard)?;
        Ok(count)
    }
}
