// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Evaluation loop, bounded MODIFY retries, caching, and grant consumption for `Engine`.

use std::sync::Arc;

use grdr_model::eval::{CacheScope, ObligationKind};
use grdr_model::{ActionAttempt, Grant, GrantScope, Verdict, blocking_for};
use jiff::Timestamp;

use super::caps::{Entropy, Obligation, control_point_caps, control_point_hold};
use super::engine::Engine;
use super::engine_snapshot::{build_receipt, parse_note_epoch};
use super::engine_types::{EngineOutput, verdict_cache_key};
use super::matrix::MAX_MODIFY_RETRIES;
use super::request::{RequestBuildOptions, SessionFreezeState, build_cedar_request_with_options};
use super::session_eval::merge_cedar_with_session;
use super::verdict::{VerdictEvalConfig, resolve_verdict};
use crate::analyze::{classify_target, normalize_attempt_target};

impl Engine {
    pub(crate) fn step_evaluate(
        &mut self,
        attempt: ActionAttempt,
        mut options: RequestBuildOptions,
        host_deadline_ms: Option<u64>,
        entropy: &mut dyn Entropy,
        now: Timestamp,
    ) -> EngineOutput {
        let hold = match control_point_hold(attempt.control_point, host_deadline_ms) {
            Ok(hold) => hold,
            Err(err) => {
                return self.finish_fail_closed(
                    attempt,
                    "policy.limits-error",
                    "system",
                    &err.to_string(),
                    "Install a build with valid policy limits.",
                    &options,
                    now,
                );
            }
        };
        let state_key = options.scoped_session_key(&attempt.session_id).into_owned();
        let lineage = self.resolve_lineage_ids(&state_key, &attempt, &options);
        if !options.dry_run {
            self.sync_lineage_from_parent(&state_key, &lineage, now);
        }
        let session_frozen = self.frozen_sessions.contains(&attempt.session_id)
            || self.frozen_sessions.contains(&state_key)
            || lineage
                .raw_ancestors
                .iter()
                .chain(lineage.scoped_ancestors.iter())
                .any(|id| self.frozen_sessions.contains(id));
        if session_frozen {
            options.session_freeze = SessionFreezeState::Frozen;
        }
        let label_epoch = self
            .session_label_epochs
            .get(&state_key)
            .copied()
            .unwrap_or(0);
        options.label_epoch = label_epoch;
        options.schedule_windows = Some(Arc::clone(&self.schedule_windows));
        // Include event_seq in cache keys only when a rule reads label_epoch dynamically.
        let session_event_seq = if self.compiled.reads_label_epoch {
            self.sessions.get(&state_key).map_or(0, |s| s.event_seq)
        } else {
            0
        };
        let session_has_active_state =
            self.prepare_session_cache_and_labels(&attempt, &mut options);
        let schedule_ctx = self
            .compiled
            .reads_schedule
            .then(|| self.schedule_windows.context_at(now));
        let cache_key = verdict_cache_key(
            &self.compiled.effective_hash,
            label_epoch,
            session_event_seq,
            schedule_ctx.as_ref(),
            &attempt,
            &options,
        );
        let ks_target_session = std::iter::once(attempt.session_id.as_str())
            .chain(std::iter::once(state_key.as_str()))
            .chain(lineage.raw_ancestors.iter().map(String::as_str))
            .chain(lineage.scoped_ancestors.iter().map(String::as_str))
            .find(|sid| blocking_for(&self.containments, sid, &attempt.device_id, now).is_some());
        let ks_active = ks_target_session.is_some();
        let has_local_grant = options
            .eligible_grant_ids
            .as_ref()
            .is_some_and(|ids| !ids.is_empty());
        if !ks_active
            && !has_local_grant
            && !session_frozen
            && !session_has_active_state
            && let Some(cached) = self.verdict_cache.get(&cache_key).cloned()
            && cached.valid_from <= now
            && now < cached.expires_at
            && cached.scope != CacheScope::None
        {
            if !options.dry_run {
                self.cache_lru_counter = self.cache_lru_counter.saturating_add(1);
                if let Some(entry) = self.verdict_cache.get_mut(&cache_key) {
                    entry.last_used_seq = self.cache_lru_counter;
                }
                self.record_session_outcome(
                    &state_key,
                    lineage.immediate_parent_scoped.as_deref(),
                    lineage.root_scoped.as_deref(),
                    &attempt,
                    options.content_sha256.as_deref(),
                    cached.verdict,
                    label_epoch,
                    now,
                );
            }
            let receipt = build_receipt(
                &attempt,
                cached.verdict,
                cached.would_be,
                cached.rule_id,
                cached.pack_id,
                cached.mode_applied,
                None,
                options.claimed_session_id.clone(),
                options.root_session_id.clone(),
                cached.reason,
                cached.next_step,
                now,
            );
            return EngineOutput::Evaluated {
                receipt: Box::new(receipt),
                consumed_grant_ids: Vec::new(),
                executed_verb: cached.executed_verb,
                obligations: vec![Obligation {
                    kind: grdr_model::eval::ObligationKind::Receipt,
                    rule_id: None,
                    detail: "Record signed DecisionReceipt.".into(),
                }],
                retry_token: None,
                required_grade: None,
                local_click_eligible: false,
                modified_attempt: None,
                cache_hit: true,
                session_state_seq: self.session_state_seq,
            };
        }

        let breaker_tripped = self.sessions.get(&state_key).is_some_and(|s| {
            s.effective_breaker_state()
                == crate::session::baseline::MassChangeBreakerState::TrippedPausedForRestore
        });
        let has_quarantined_children = self
            .sessions
            .get(&state_key)
            .is_some_and(|s| !s.taint.quarantined_children.is_empty());
        if !ks_active
            && !session_frozen
            && !breaker_tripped
            && !has_quarantined_children
            && let Some(ref eligible) = options.eligible_grant_ids
            && !eligible.is_empty()
            && let Some(pending) = self.lookup_pending_grant_retry(
                &state_key,
                &attempt,
                &options,
                eligible,
                label_epoch,
                now,
            )
        {
            let mut receipt = build_receipt(
                &attempt,
                Verdict::Allow,
                None,
                pending.rule_id.clone(),
                pending.pack_id.clone(),
                pending.mode_applied,
                pending.grant_id.clone(),
                options.claimed_session_id.clone(),
                options.root_session_id.clone(),
                pending.reason.clone(),
                pending.next_step.clone(),
                now,
            );
            receipt.receipt_id = pending.receipt_id.clone();
            return EngineOutput::Evaluated {
                receipt: Box::new(receipt),
                consumed_grant_ids: pending.consumed_grant_ids.clone(),
                executed_verb: pending.executed_verb,
                obligations: pending.obligations.clone(),
                retry_token: None,
                required_grade: None,
                local_click_eligible: false,
                modified_attempt: None,
                cache_hit: false,
                session_state_seq: self.session_state_seq,
            };
        }

        let active_grants = self.collect_active_grants(&attempt, label_epoch, &options, now);
        let eval_bundle = if let Some(ks_sid) = ks_target_session {
            match self.compile_for_state(ks_sid, &attempt.device_id, now) {
                Ok(b) => Some(b),
                Err(_) => {
                    return self.finish_fail_closed(
                        attempt,
                        "policy.compile-error",
                        "system",
                        "Bundle compilation failed during evaluation (fail-closed).",
                        "Inspect policy rules and retry.",
                        &options,
                        now,
                    );
                }
            }
        } else {
            None
        };
        let bundle_ref = eval_bundle.as_ref().unwrap_or(&self.compiled);
        let caps = control_point_caps(attempt.control_point, hold);

        let mut working_attempt = attempt.clone();
        let mut modify_attempts: u8 = 0;
        let mut first_modify_out: Option<super::verdict::VerdictEvalOutput> = None;
        let resolved = loop {
            let built = match build_cedar_request_with_options(
                &working_attempt,
                &self.effective_packs,
                &bundle_ref.active_rules,
                &active_grants,
                self.sessions.get(&state_key),
                &options,
                now,
            ) {
                Ok(req) => req,
                Err(_) => {
                    return self.finish_fail_closed(
                        attempt,
                        "policy.request-error",
                        "system",
                        "Policy request construction failed (fail-closed).",
                        "Inspect request attributes and retry.",
                        &options,
                        now,
                    );
                }
            };
            let cfg = VerdictEvalConfig {
                host_profile: self.bundle.host_profile,
                device_max_grade: self.bundle.device_max_grade,
                timelock_enabled: self.bundle.user_timelock_enabled,
                observer: options.observer,
                caps: caps.clone(),
                modify_attempts,
            };
            let out = match resolve_verdict(&working_attempt, bundle_ref, &built, &cfg, entropy) {
                Ok(res) => res,
                Err(_) => {
                    return self.finish_fail_closed(
                        attempt,
                        "policy.eval-error",
                        "system",
                        "Policy evaluation failed (fail-closed).",
                        "Inspect rule diagnostics before retrying.",
                        &options,
                        now,
                    );
                }
            };
            if out.verdict == Verdict::Allow
                && let Some(mut mod_out) = first_modify_out.take()
            {
                if let Some(ref mut tr) = mod_out.transform {
                    tr.rewritten_target = working_attempt.target.clone();
                }
                mod_out.hit_session_rule |= out.hit_session_rule;
                for ob in out.obligations {
                    if ob.kind != ObligationKind::Receipt && !mod_out.obligations.contains(&ob) {
                        mod_out.obligations.push(ob);
                    }
                }
                break mod_out;
            }
            if out.verdict == Verdict::Modify
                && let Some(ref tr) = out.transform
                && tr.rewritten_target != working_attempt.target
                && modify_attempts < MAX_MODIFY_RETRIES
            {
                working_attempt.target = tr.rewritten_target.clone();
                modify_attempts = modify_attempts.saturating_add(1);
                if first_modify_out.is_none() {
                    first_modify_out = Some(out);
                } else if let Some(ref mut prev) = first_modify_out
                    && let Some(ref mut prev_tr) = prev.transform
                {
                    prev_tr.rewritten_target = tr.rewritten_target.clone();
                }
                continue;
            }
            break out;
        };

        let (_, working_cmd_status) =
            normalize_attempt_target(working_attempt.action_class, &working_attempt.target);
        let working_analysis =
            classify_target(working_attempt.action_class, &working_attempt.target);
        let merged = merge_cedar_with_session(
            &working_attempt,
            working_cmd_status,
            &working_analysis,
            resolved,
            self.sessions.get(&state_key),
            Some(&self.shared_written_files),
            options.content_sha256.as_deref(),
            options.egress_payload.as_deref(),
            &active_grants,
            options.eligible_grant_ids.as_ref(),
            &caps,
            self.bundle.device_max_grade,
            entropy,
            now,
        );
        let mut resolved = merged.verdict_output;

        if session_frozen && resolved.verdict != Verdict::Deny {
            return self.finish_fail_closed(
                attempt,
                "grdr.approval-streak",
                "base",
                "Session frozen after three consecutive denied or unanswered step-ups.",
                "Ask a human operator to release the session freeze.",
                &options,
                now,
            );
        }
        if !options.dry_run
            && options.eligible_grant_ids.is_none()
            && resolved.verdict == Verdict::Allow
            && !resolved.consumed_grant_ids.is_empty()
            && self
                .consume_evaluated_grants(&resolved.consumed_grant_ids, &attempt.session_id, now)
                .is_err()
        {
            return self.finish_fail_closed(
                attempt,
                "policy.tombstone-capacity",
                "system",
                "Spent once-grant tombstone capacity saturated (fail-closed).",
                "Wait for spent once-grant tombstones to expire before consuming new Once grants.",
                &options,
                now,
            );
        }
        if !options.dry_run
            && merged.declassification_consumed
            && resolved.verdict == Verdict::Allow
            && let Some(sess) = self.sessions.get_mut(&state_key)
        {
            let payload_bytes = options
                .egress_payload
                .as_deref()
                .unwrap_or(working_attempt.target.as_bytes());
            let _ = sess.taint.consume_egress_declassification(
                &sess.session_id,
                working_attempt.action_class,
                payload_bytes,
                working_attempt.target.trim(),
                now.as_millisecond(),
            );
        }
        if !options.dry_run {
            self.record_session_outcome(
                &state_key,
                lineage.immediate_parent_scoped.as_deref(),
                lineage.root_scoped.as_deref(),
                &attempt,
                options.content_sha256.as_deref(),
                resolved.verdict,
                label_epoch,
                now,
            );
        }

        let modified_attempt = if resolved.verdict == Verdict::Modify {
            resolved.transform.take().map(|t| {
                let mut next = attempt.clone();
                next.target = t.rewritten_target;
                next
            })
        } else {
            None
        };

        let receipt = build_receipt(
            &attempt,
            resolved.verdict,
            resolved.would_be,
            resolved.top_rule_id,
            resolved.top_pack_id,
            resolved.mode_applied,
            resolved.grant_id,
            options.claimed_session_id.clone(),
            options.root_session_id.clone(),
            resolved.reason,
            resolved.next_step,
            now,
        );

        let has_extra_obligations = resolved
            .obligations
            .iter()
            .any(|o| o.kind != ObligationKind::Receipt);
        let cacheable = !options.dry_run
            && resolved.verdict == Verdict::Allow
            && !has_local_grant
            && receipt.grant_id.is_none()
            && resolved.consumed_grant_ids.is_empty()
            && !has_extra_obligations
            && !resolved.hit_session_rule
            && !session_has_active_state
            && !merged.matched_session_rule
            && !ks_active;
        if cacheable {
            self.insert_cache_entry(cache_key, &receipt, resolved.executed_verb, now);
        }

        if has_local_grant
            && resolved.verdict == Verdict::Allow
            && !resolved.consumed_grant_ids.is_empty()
        {
            let post_eval_label_epoch = self
                .session_label_epochs
                .get(&state_key)
                .copied()
                .unwrap_or(0);
            let mut grant_epochs = std::collections::BTreeMap::new();
            for gid in &resolved.consumed_grant_ids {
                if let Some(g) = self.grants.iter().find(|g| &g.grant_id == gid)
                    && let Ok(note_ep) = parse_note_epoch(&g.note)
                {
                    let g_ep = self.grant_label_epochs.get(gid).copied().unwrap_or(0);
                    grant_epochs.insert(gid.clone(), (g_ep, note_ep));
                }
            }
            let pending = super::engine::PendingGrantAttempt {
                bundle_hash: self.bundle.bundle_hash.clone(),
                action_class: attempt.action_class,
                control_point: attempt.control_point,
                agent_name: attempt.agent_name.clone(),
                device_id: attempt.device_id.clone(),
                content_sha256: options.content_sha256.clone(),
                egress_payload_digest: options
                    .egress_payload
                    .as_deref()
                    .map(grdr_crypto::sha256_hex),
                local_approval_context: self.local_approval_context(&state_key),
                post_eval_label_epoch,
                grant_epochs,
                target_fingerprint: grdr_model::receipt_target_fingerprint(&attempt.target),
                consumed_grant_ids: resolved.consumed_grant_ids.clone(),
                executed_verb: resolved.executed_verb,
                obligations: resolved.obligations.clone(),
                receipt_id: receipt.receipt_id.clone(),
                rule_id: receipt.rule_id.clone(),
                pack_id: receipt.pack_id.clone(),
                mode_applied: receipt.mode_applied,
                grant_id: receipt.grant_id.clone(),
                reason: receipt.reason.clone(),
                next_step: receipt.next_step.clone(),
            };
            self.record_pending_grant_attempt(state_key, attempt.id.clone(), pending);
        }

        EngineOutput::Evaluated {
            receipt: Box::new(receipt),
            consumed_grant_ids: resolved.consumed_grant_ids,
            executed_verb: resolved.executed_verb,
            obligations: resolved.obligations,
            retry_token: resolved.retry_token,
            required_grade: resolved.required_grade,
            local_click_eligible: resolved.local_click_eligible,
            modified_attempt,
            cache_hit: false,
            session_state_seq: self.session_state_seq,
        }
    }

    fn collect_active_grants(
        &self,
        attempt: &ActionAttempt,
        label_epoch: u64,
        options: &RequestBuildOptions,
        now: Timestamp,
    ) -> Vec<Grant> {
        let approval_context = (options
            .eligible_grant_ids
            .as_ref()
            .is_some_and(|ids| !ids.is_empty()))
        .then(|| self.local_approval_context(&options.scoped_session_key(&attempt.session_id)));
        self.grants
            .iter()
            .filter(|g| {
                if g.grant_id.starts_with(Grant::LOCAL_APPROVAL_PREFIX)
                    && !g
                        .note
                        .split_once(':')
                        .is_some_and(|(_, context)| Some(context) == approval_context.as_deref())
                {
                    return false;
                }
                if self.spent_once_grants.contains_key(&g.grant_id) {
                    return false;
                }
                let Ok(note_epoch) = parse_note_epoch(&g.note) else {
                    return false;
                };
                if let Some(ne) = note_epoch
                    && ne != label_epoch
                {
                    return false;
                }
                let issued_epoch = self
                    .grant_label_epochs
                    .get(&g.grant_id)
                    .copied()
                    .unwrap_or(0);
                let last_taint = self
                    .session_last_taint_at
                    .get(options.scoped_session_key(&attempt.session_id).as_ref())
                    .copied();
                let label_valid = if matches!(g.scope, GrantScope::Once | GrantScope::Session)
                    || g.session_id == attempt.session_id
                {
                    let taint_ok = last_taint.is_none_or(|t| {
                        g.granted_at > t
                            || (g.granted_at == t
                                && note_epoch == Some(label_epoch)
                                && label_epoch > 0)
                    });
                    issued_epoch == label_epoch && taint_ok
                } else {
                    last_taint.is_none_or(|t| g.granted_at > t)
                };
                label_valid && g.is_active(now)
            })
            .cloned()
            .collect()
    }
}
