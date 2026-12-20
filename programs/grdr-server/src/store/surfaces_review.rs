// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;

use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_POLICY_DENIED};
use grdr_model::{AuditEntry, CodedError, Mode, SuppressionScope, UpdateRuleModeInput};
use grdr_proto::api::surfaces::{
    DecideReviewClusterRequest, ListReviewQueueResponse, ReviewCluster,
};
use grdr_strings::sanitize_untrusted_text as sanitize_inert_text;

use crate::auth::AuthContext;

use super::surfaces_exports::OutboxMode;
use super::surfaces_types::{ReviewDecisionOverride, ReviewDecisionState};
use super::{AppState, is_baseline_rule, resolve_rule_author};

#[path = "surfaces_review_clusters.rs"]
mod clusters;

use clusters::{build_review_clusters, review_override_key, sha256_prefix};

impl AppState {
    pub async fn list_review_queue(
        &self,
        tenant_id: &str,
        bucket_filter: &str,
        search: &str,
    ) -> ListReviewQueueResponse {
        let local = self.outbox_mode() != OutboxMode::Shared;
        let guard = self.inner.read().await;
        let clusters = build_review_clusters(&guard, tenant_id, local);

        let mut worth_a_look_count: u32 = 0;
        let mut routine_count: u32 = 0;
        let mut noise_count: u32 = 0;

        for c in &clusters {
            match c.bucket.as_str() {
                "worth_a_look" => worth_a_look_count = worth_a_look_count.saturating_add(1),
                "routine" => routine_count = routine_count.saturating_add(1),
                _ => noise_count = noise_count.saturating_add(1),
            }
        }

        let bucket_norm = bucket_filter.trim().to_ascii_lowercase();
        let search_norm = search.trim().to_ascii_lowercase();

        let filtered = clusters
            .into_iter()
            .filter(|c| bucket_norm.is_empty() || bucket_norm == "all" || c.bucket == bucket_norm)
            .filter(|c| {
                if search_norm.is_empty() {
                    return true;
                }
                c.rule_title.to_ascii_lowercase().contains(&search_norm)
                    || c.agent_name.to_ascii_lowercase().contains(&search_norm)
                    || c.target_preview.to_ascii_lowercase().contains(&search_norm)
                    || c.device_name.to_ascii_lowercase().contains(&search_norm)
            })
            .collect();

        ListReviewQueueResponse {
            clusters: filtered,
            worth_a_look_count,
            routine_count,
            noise_count,
            revision: None,
        }
    }

    pub async fn decide_review_cluster(
        &self,
        req: DecideReviewClusterRequest,
        auth: &AuthContext,
    ) -> Result<ReviewCluster, CodedError> {
        let cluster_id = req.id.trim();
        if cluster_id.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Review cluster identifier must not be empty.",
                "Select a lineage cluster from Review Queue.",
            ));
        }

        let decision_norm = req.decision.trim().to_ascii_lowercase();
        let target_state = match decision_norm.as_str() {
            "promote" => ReviewDecisionState::Promoted,
            "suppress" => ReviewDecisionState::Suppressed,
            "dismiss" => ReviewDecisionState::Dismissed,
            "escalate" => ReviewDecisionState::Escalated,
            _ => {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    format!("Unsupported review decision `{decision_norm}`."),
                    "Choose promote, suppress, dismiss, or escalate.",
                ));
            }
        };

        let local = self.outbox_mode() != OutboxMode::Shared;
        let (existing, rule_record, rule_author, author_sponsor) = {
            let guard = self.inner.read().await;
            let cluster = build_review_clusters(&guard, &auth.tenant_id, local)
                .into_iter()
                .find(|c| c.id == cluster_id)
                .ok_or_else(|| {
                    CodedError::new(
                        CODE_NOT_FOUND,
                        format!("Review cluster `{cluster_id}` was not found."),
                        "Refresh Review Queue and retry.",
                    )
                })?;
            let found_rule = guard
                .packs_for(&auth.tenant_id)
                .iter()
                .flat_map(|p| p.rules.iter())
                .find(|r| r.id == cluster.rule_id)
                .cloned();
            let (rule_author, author_sponsor) = resolve_rule_author(&guard, &cluster.rule_id);
            (cluster, found_rule, rule_author, author_sponsor)
        };

        if target_state == ReviewDecisionState::Promoted {
            let requested_mode_raw = req
                .target_mode
                .as_deref()
                .unwrap_or(&existing.suggested_mode);
            let next_mode = parse_mode(requested_mode_raw)?;
            let Some(rule) = rule_record else {
                return Err(CodedError::new(
                    CODE_NOT_FOUND,
                    format!(
                        "Cluster rule `{}` is not registered in an editable policy pack.",
                        existing.rule_id
                    ),
                    "Create or select an editable rule before promoting via Review Queue.",
                ));
            };
            if rule.locked {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    format!(
                        "Locked baseline floor rule `{}` cannot be modified via Review Queue.",
                        rule.id
                    ),
                    "Use policy exceptions or create a scoped rule instead.",
                ));
            }
            if mode_rank(next_mode) > mode_rank(Mode::Watch) {
                if rule_author.trim().is_empty() && !is_baseline_rule(&rule.id) {
                    return Err(CodedError::new(
                        CODE_POLICY_DENIED,
                        format!(
                            "Promoting rule `{}` out of Watch to {} requires recorded rule authorship.",
                            rule.id,
                            next_mode.label(),
                        ),
                        "Create or update the rule via an authenticated principal so authorship can be verified.",
                    ));
                }
                crate::access::require_on(
                    self,
                    auth,
                    crate::access::perm::POLICY_CHANGE_APPROVE,
                    crate::access::Target::PolicyChange {
                        id: &existing.id,
                        author: &rule_author,
                        author_sponsor: author_sponsor.as_deref(),
                    },
                )
                .map_err(|err| {
                    CodedError::new(
                        CODE_POLICY_DENIED,
                        format!(
                            "Promoting rule `{}` out of Watch to {} requires `{}` ({}).",
                            rule.id,
                            next_mode.label(),
                            crate::access::perm::POLICY_CHANGE_APPROVE,
                            err.reason(),
                        ),
                        format!(
                            "Authenticate with another principal holding `{}` before promoting rules out of Watch.",
                            crate::access::perm::POLICY_CHANGE_APPROVE,
                        ),
                    )
                })?;
            }
            if mode_rank(next_mode) < mode_rank(rule.mode) && !auth.confirmation.is_step_up() {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    format!(
                        "Weakening rule `{}` from {} to {} requires step-up verification.",
                        rule.id,
                        rule.mode.label(),
                        next_mode.label()
                    ),
                    "Send a step-up proof signed with your registered approval key before weakening.",
                ));
            }
            let replay = self
                .replay_rule(&auth.tenant_id, &existing.rule_id, next_mode)
                .await?;
            let replay_verified = replay.total_scanned > 0 || auth.confirmation.is_step_up();
            if !replay_verified && next_mode == Mode::Block {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    "Promotion to Block requires recorded replay impact or step-up authorization.",
                    "Run rule replay against recent observations before promoting to Block.",
                ));
            }
            let _ = self
                .update_rule_mode(
                    super::policy_ops::PolicyWriter::new(
                        auth,
                        grdr_model::PolicyAuditSource::Console,
                    )?,
                    &existing.rule_id,
                    UpdateRuleModeInput {
                        mode: next_mode,
                        replay_confirmed: Some(replay_verified),
                    },
                )
                .await?;
        }

        let now = Timestamp::now();
        let actor = auth.principal_id.clone();
        let raw_note = req.note.as_deref().map(str::trim).unwrap_or("");
        let note = sanitize_inert_text(if raw_note.is_empty() {
            match target_state {
                ReviewDecisionState::Suppressed => "Suppressed from review queue",
                _ => &decision_norm,
            }
        } else {
            raw_note
        });

        if target_state == ReviewDecisionState::Suppressed {
            super::surfaces_suppressions::require_suppression_writer(self, auth)?;
        }

        let mut guard = self.inner.write().await;
        if target_state == ReviewDecisionState::Suppressed {
            let raw_target = guard
                .receipts
                .iter()
                .find(|r| r.receipt_id == existing.receipt_ref)
                .and_then(|r| guard.attempts.iter().find(|a| a.id == r.attempt_id))
                .map(|a| a.target.clone())
                .filter(|t| !t.trim().is_empty());
            let scope = SuppressionScope {
                observable: raw_target,
                agent_type: Some(existing.agent_name.clone()).filter(|a| !a.trim().is_empty()),
                device_id: Some(existing.device_id.clone()).filter(|d| !d.trim().is_empty()),
                ..SuppressionScope::default()
            };
            let _ = super::surfaces_suppressions::insert_suppression_in_lock(
                &mut guard,
                auth,
                super::surfaces_suppressions::CreateSuppressionInput {
                    rule_id: existing.rule_id.clone(),
                    scope,
                    justification: note.clone(),
                    expires_at: Some(super::surfaces_suppressions::review_default_expiry(now)),
                    owner: None,
                    approver_id: None,
                },
                now,
            )?;
        }
        guard.surfaces.review_overrides.insert(
            review_override_key(&auth.tenant_id, cluster_id),
            ReviewDecisionOverride {
                status: target_state,
                note: note.clone(),
                updated_at: now.to_string(),
            },
        );
        guard.audit.insert(
            0,
            AuditEntry {
                policy_change: None,
                id: format!("aud_rev_{}", sha256_prefix(&format!("{cluster_id}:{now}"))),
                timestamp: now,
                kind: format!("review.{decision_norm}"),
                actor,
                summary: auth.with_confirm_note(format!(
                    "Review cluster `{}` ({}) marked {}",
                    existing.rule_title, existing.observable_digest, decision_norm
                )),
                target: existing.rule_id.clone(),
                org_id: Some(auth.tenant_id.clone()),
            },
        );
        self.persist_store(&guard)?;
        auth.mark_confirm_audit_recorded();

        let updated = build_review_clusters(&guard, &auth.tenant_id, local)
            .into_iter()
            .find(|c| c.id == cluster_id)
            .unwrap_or(existing);
        drop(guard);

        self.emit_live(
            &auth.tenant_id,
            crate::access::perm::POLICY_READ,
            "policy.changed",
            format!("Review triage applied on {}", updated.rule_id),
            None,
        );
        Ok(updated)
    }
}

fn mode_rank(mode: Mode) -> u8 {
    match mode {
        Mode::Off => 0,
        Mode::Watch => 1,
        Mode::Ask => 2,
        Mode::Block => 3,
    }
}

fn parse_mode(raw: &str) -> Result<Mode, CodedError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" => Ok(Mode::Off),
        "watch" => Ok(Mode::Watch),
        "ask" => Ok(Mode::Ask),
        "block" => Ok(Mode::Block),
        _ => Err(CodedError::new(
            CODE_INVALID_INPUT,
            format!("Invalid target mode `{raw}`."),
            "Use off, watch, ask, or block.",
        )),
    }
}
