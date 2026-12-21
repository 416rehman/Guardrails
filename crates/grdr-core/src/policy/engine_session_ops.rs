// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Engine session slot allocation, quarantined child spawning, baseline binding, cache insertion,
//! and grant consumption handlers (`D-28`, `D-54`).

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::eval::{CacheScope, ObligationKind, add_seconds};
use grdr_model::{ActionAttempt, GrantScope, Mode, TimelockAllowance, Verdict};
use jiff::Timestamp;

use super::PolicyError;
use super::caps::{Obligation, control_point_caps_without_hold};
use super::engine::{CachedVerdictEntry, Engine, MAX_PENDING_GRANT_ATTEMPTS, PendingGrantAttempt};
use super::engine_snapshot::{build_receipt, parse_note_epoch};
use super::engine_snapshot_ext::MAX_EXTRA_LABELS_PER_SESSION;
use super::engine_types::EngineOutput;
use super::matrix::degrade_verdict;
use crate::analyze::mcp_content::is_invisible_or_bidi_char;
use crate::session::SessionRuleState;
use crate::session::baseline::{MassChangeBreakerState, WorkspaceBaselineTracker};
use crate::session::file_labels::{
    apply_labels_to_session, collect_enforcing_labels_from_parts,
    extract_file_candidates_from_attempt,
};
use crate::session::taint::{DigestDeclassificationGrant, ReturnFieldSchema, TwoAxisTaintState};

const CACHE_TTL_SECONDS: i64 = 60;
const MAX_CACHE_ENTRIES: usize = 1024;

impl Engine {
    pub fn session_state(&self, session_id: &str) -> Option<&SessionRuleState> {
        self.sessions.get(session_id)
    }

    pub fn shared_written_files(&self) -> &crate::session::file_labels::WrittenFileLabels {
        &self.shared_written_files
    }

    /// The least recently used session that is neither frozen nor carrying active labels.
    fn coldest_evictable_session(&self) -> Option<String> {
        self.sessions
            .iter()
            .filter(|(sid, state)| {
                !self.frozen_sessions.contains(*sid) && !state.carries_active_labels()
            })
            .min_by_key(|(sid, _)| self.session_lru_seq.get(*sid).copied().unwrap_or(0))
            .map(|(sid, _)| sid.clone())
    }

    pub(crate) fn allocate_session_slot(&mut self, session_id: &str, now: Timestamp) -> bool {
        if !self.sessions.contains_key(session_id)
            && self.sessions.len() >= self.max_tracked_sessions
        {
            let Some(oldest) = self.coldest_evictable_session() else {
                let _ = now;
                return false;
            };
            self.sessions.remove(&oldest);
            self.session_lru_seq.remove(&oldest);
            self.session_label_epochs.remove(&oldest);
            self.session_last_taint_at.remove(&oldest);
            self.approval_streaks.remove(&oldest);
            self.grants.retain(|g| {
                !(g.session_id == oldest
                    && matches!(g.scope, GrantScope::Once | GrantScope::Session))
            });
            let live_gids: BTreeSet<&str> =
                self.grants.iter().map(|g| g.grant_id.as_str()).collect();
            self.grant_label_epochs
                .retain(|gid, _| live_gids.contains(gid.as_str()));
        }
        self.lru_counter = self.lru_counter.saturating_add(1);
        self.session_lru_seq
            .insert(session_id.to_owned(), self.lru_counter);
        true
    }

    pub(crate) fn step_spawn_quarantined_child(
        &mut self,
        parent_session_id: String,
        child_session_id: String,
        allowed_return_fields: BTreeMap<String, ReturnFieldSchema>,
        now: Timestamp,
    ) -> Result<EngineOutput, PolicyError> {
        if !self.allocate_session_slot(&parent_session_id, now) {
            return Err(PolicyError::ValidationFailed {
                rule_id: "session.quarantined-child-sink".into(),
                detail: "session table saturated before spawning quarantined child".into(),
            });
        }
        let parent_exists = self.sessions.contains_key(&parent_session_id);
        let child_new = !self.sessions.contains_key(&child_session_id);
        if parent_exists && child_new && self.sessions.len() >= self.max_tracked_sessions {
            let _ = self.allocate_session_slot(&child_session_id, now);
        }
        let sub = {
            let parent = self
                .sessions
                .entry(parent_session_id.clone())
                .or_insert_with(|| SessionRuleState::new(parent_session_id.clone()));
            parent
                .taint
                .spawn_quarantined_child(
                    &parent_session_id,
                    &child_session_id,
                    allowed_return_fields,
                )
                .map_err(|detail| PolicyError::ValidationFailed {
                    rule_id: "session.quarantined-child-sink".into(),
                    detail: detail.into(),
                })?
        };
        if !self.allocate_session_slot(&child_session_id, now) {
            return Err(PolicyError::ValidationFailed {
                rule_id: "session.quarantined-child-sink".into(),
                detail: "session table saturated before registering child session".into(),
            });
        }
        let child_state = self
            .sessions
            .entry(child_session_id.clone())
            .or_insert_with(|| SessionRuleState::new(child_session_id.clone()));
        child_state
            .taint
            .quarantined_children
            .insert(child_session_id.clone(), sub.clone());
        let child_labels = collect_enforcing_labels_from_parts(
            &BTreeSet::new(),
            &BTreeSet::new(),
            &TwoAxisTaintState {
                taint_epoch: sub.inherited_taint_epoch,
                integrity: sub.inherited_integrity.clone(),
                confidentiality: sub.inherited_confidentiality.clone(),
                quarantined_children: BTreeMap::new(),
                declassification_grants: Default::default(),
                consumed_grant_ids: BTreeSet::new(),
                consumed_grant_order: Default::default(),
            },
            MassChangeBreakerState::Normal,
        );
        apply_labels_to_session(
            &child_labels,
            &mut child_state.labels,
            &mut child_state.extra_labels,
            &mut child_state.taint,
        );
        self.bump_session_epoch(&child_session_id, now);
        self.verdict_cache.clear();
        self.session_state_seq = self.session_state_seq.saturating_add(1);
        Ok(EngineOutput::QuarantinedChildSpawned {
            child: Box::new(sub),
            session_state_seq: self.session_state_seq,
        })
    }

    pub(crate) fn step_bind_workspace_baseline(
        &mut self,
        session_id: String,
        tracker: WorkspaceBaselineTracker,
        now: Timestamp,
    ) -> Result<EngineOutput, PolicyError> {
        if !self.allocate_session_slot(&session_id, now) {
            return Err(PolicyError::ValidationFailed {
                rule_id: "grdr.destructive.mass-change".into(),
                detail: "session table saturated before binding baseline".into(),
            });
        }
        let entry = self
            .sessions
            .entry(session_id.clone())
            .or_insert_with(|| SessionRuleState::new(session_id.clone()));
        entry.bind_workspace_baseline(tracker);
        if entry.breaker_state == MassChangeBreakerState::TrippedPausedForRestore {
            self.bump_session_epoch(&session_id, now);
        }
        self.verdict_cache.clear();
        self.session_state_seq = self.session_state_seq.saturating_add(1);
        Ok(EngineOutput::StateAdvanced {
            session_state_seq: self.session_state_seq,
        })
    }

    pub(crate) fn step_issue_declassification_grant(
        &mut self,
        grant: DigestDeclassificationGrant,
        now: Timestamp,
    ) -> Result<EngineOutput, PolicyError> {
        let sid = grant.session_id.trim().to_owned();
        if sid.is_empty() || !self.allocate_session_slot(&sid, now) {
            return Err(PolicyError::ValidationFailed {
                rule_id: "session.ext.secret-to-sink".into(),
                detail: "invalid session or capacity exhausted for declassification grant".into(),
            });
        }
        let entry = self
            .sessions
            .entry(sid.clone())
            .or_insert_with(|| SessionRuleState::new(sid));
        entry
            .taint
            .issue_declassification_grant(grant)
            .map_err(|detail| PolicyError::ValidationFailed {
                rule_id: "session.ext.secret-to-sink".into(),
                detail: detail.into(),
            })?;
        self.verdict_cache.clear();
        self.session_state_seq = self.session_state_seq.saturating_add(1);
        Ok(EngineOutput::StateAdvanced {
            session_state_seq: self.session_state_seq,
        })
    }

    pub(crate) fn step_record_session_labels(
        &mut self,
        session_id: String,
        labels: BTreeSet<String>,
        now: Timestamp,
    ) -> Result<EngineOutput, PolicyError> {
        let sid = session_id.trim().to_owned();
        if sid.is_empty() || sid.len() > 512 || !self.allocate_session_slot(&sid, now) {
            return Err(PolicyError::ValidationFailed {
                rule_id: "session.mcp-observation".into(),
                detail: "invalid session or capacity exhausted".into(),
            });
        }
        let mut normalized = BTreeSet::new();
        for raw in labels {
            let lbl = raw.trim().to_ascii_lowercase().replace('_', "-");
            if lbl.is_empty()
                || lbl.len() > 128
                || !lbl.starts_with("untrusted-")
                || lbl.len() <= "untrusted-".len()
                || lbl
                    .chars()
                    .any(|c| c.is_control() || is_invisible_or_bidi_char(c))
            {
                return Err(PolicyError::ValidationFailed {
                    rule_id: "session.mcp-observation".into(),
                    detail: "observation label must be a bounded untrusted-* label".into(),
                });
            }
            normalized.insert(lbl);
        }
        let changed = {
            let entry = self
                .sessions
                .entry(sid.clone())
                .or_insert_with(|| SessionRuleState::new(sid.clone()));
            if entry.extra_labels.len().saturating_add(normalized.len())
                > MAX_EXTRA_LABELS_PER_SESSION
            {
                return Err(PolicyError::ValidationFailed {
                    rule_id: "session.mcp-observation".into(),
                    detail: "session extra_labels capacity exceeded".into(),
                });
            }
            let labels_before = entry.effective_labels();
            let extra_before = entry.effective_extra_labels();
            let taint_epoch_before = entry.taint.taint_epoch;
            apply_labels_to_session(
                &normalized,
                &mut entry.labels,
                &mut entry.extra_labels,
                &mut entry.taint,
            );
            for lbl in &normalized {
                entry.extra_labels.insert(lbl.clone());
                entry.extra_labels.insert("untrusted-input".into());
            }
            entry.effective_labels() != labels_before
                || entry.effective_extra_labels() != extra_before
                || entry.taint.taint_epoch != taint_epoch_before
        };
        if changed {
            self.bump_session_epoch(&sid, now);
            self.verdict_cache.clear();
        }
        self.session_state_seq = self.session_state_seq.saturating_add(1);
        Ok(EngineOutput::StateAdvanced {
            session_state_seq: self.session_state_seq,
        })
    }

    pub(crate) fn record_pending_grant_attempt(
        &mut self,
        state_key: String,
        attempt_id: String,
        entry: PendingGrantAttempt,
    ) {
        let key = (state_key, attempt_id);
        if !self.pending_grant_attempts.contains_key(&key) {
            while self.pending_grant_attempts.len() >= MAX_PENDING_GRANT_ATTEMPTS {
                let Some(oldest) = self.pending_grant_order.pop_front() else {
                    break;
                };
                self.pending_grant_attempts.remove(&oldest);
            }
            self.pending_grant_order.push_back(key.clone());
        }
        self.pending_grant_attempts.insert(key, entry);
    }

    pub(crate) fn lookup_pending_grant_retry(
        &self,
        state_key: &str,
        attempt: &ActionAttempt,
        options: &super::request::RequestBuildOptions,
        eligible_grant_ids: &BTreeSet<String>,
        current_label_epoch: u64,
        now: Timestamp,
    ) -> Option<&PendingGrantAttempt> {
        let key = (state_key.to_owned(), attempt.id.clone());
        let pending = self.pending_grant_attempts.get(&key)?;
        if pending.bundle_hash != self.bundle.bundle_hash
            || pending.post_eval_label_epoch != current_label_epoch
            || pending.action_class != attempt.action_class
            || pending.control_point != attempt.control_point
            || pending.agent_name != attempt.agent_name
            || pending.device_id != attempt.device_id
            || pending.content_sha256 != options.content_sha256
            || pending.egress_payload_digest
                != options
                    .egress_payload
                    .as_deref()
                    .map(grdr_crypto::sha256_hex)
            || pending.local_approval_context != self.local_approval_context(state_key)
        {
            return None;
        }
        let fp = grdr_model::receipt_target_fingerprint(&attempt.target);
        if pending.target_fingerprint != fp {
            return None;
        }
        let all_valid = pending.consumed_grant_ids.iter().all(|gid| {
            eligible_grant_ids.contains(gid)
                && !self.spent_once_grants.contains_key(gid)
                && self.grants.iter().any(|g| {
                    if &g.grant_id != gid || !g.is_active(now) {
                        return false;
                    }
                    let Ok(note_ep) = parse_note_epoch(&g.note) else {
                        return false;
                    };
                    let g_ep = self.grant_label_epochs.get(gid).copied().unwrap_or(0);
                    pending.grant_epochs.get(gid) == Some(&(g_ep, note_ep))
                })
        });
        all_valid.then_some(pending)
    }

    pub(crate) fn bump_session_epoch(&mut self, session_id: &str, now: Timestamp) {
        let next_epoch = self
            .session_label_epochs
            .get(session_id)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.session_label_epochs
            .insert(session_id.to_owned(), next_epoch);
        self.session_last_taint_at
            .entry(session_id.to_owned())
            .and_modify(|prev| *prev = (*prev).max(now))
            .or_insert(now);
    }

    pub(crate) fn prepare_session_cache_and_labels(
        &self,
        attempt: &ActionAttempt,
        options: &mut super::request::RequestBuildOptions,
    ) -> bool {
        let state_key = options.scoped_session_key(&attempt.session_id);
        if !self.shared_written_files.paths.is_empty()
            || !self.shared_written_files.digests.is_empty()
        {
            let analysis =
                crate::analyze::classify_attempt_with_cwd(attempt, options.cwd.as_deref());
            let baseline_ref = self
                .sessions
                .get(state_key.as_ref())
                .and_then(|s| s.baseline.as_ref());
            let candidates = extract_file_candidates_from_attempt(attempt, &analysis, baseline_ref);
            let shared_labels = self
                .shared_written_files
                .lookup_for_candidates(&candidates, options.content_sha256.as_deref());
            options.extra_session_labels.extend(shared_labels);
        }
        self.sessions.get(state_key.as_ref()).is_some_and(|s| {
            !s.labels.is_empty()
                || !s.inherited_labels.is_empty()
                || !s.extra_labels.is_empty()
                || !s.inherited_extra_labels.is_empty()
                || !s.taint.integrity.is_empty()
                || !s.taint.confidentiality.is_empty()
                || s.breaker_state == MassChangeBreakerState::TrippedPausedForRestore
                || s.baseline.as_ref().is_some_and(|b| {
                    b.breaker_state == MassChangeBreakerState::TrippedPausedForRestore
                })
                || s.taint
                    .quarantined_children
                    .contains_key(&attempt.session_id)
                || s.taint
                    .quarantined_children
                    .contains_key(state_key.as_ref())
                || !s.taint.declassification_grants.is_empty()
        }) || !options.extra_session_labels.is_empty()
            || matches!(
                attempt.action_class,
                grdr_model::ActionClass::FileWrite
                    | grdr_model::ActionClass::FileDelete
                    | grdr_model::ActionClass::CredUse
                    | grdr_model::ActionClass::NetRequest
                    | grdr_model::ActionClass::NetConnect
                    | grdr_model::ActionClass::McpCall
                    | grdr_model::ActionClass::DataFlow
                    | grdr_model::ActionClass::LlmRequest
            )
    }

    pub(crate) fn consume_evaluated_grants(
        &mut self,
        consumed_grant_ids: &[String],
        session_id: &str,
        now: Timestamp,
    ) -> Result<(), PolicyError> {
        self.spent_once_grants.retain(|_, exp| *exp > now);
        let pending_once_spends = consumed_grant_ids
            .iter()
            .filter(|gid| {
                self.grants.iter().any(|g| {
                    g.grant_id == **gid
                        && g.scope == GrantScope::Once
                        && g.remaining_uses.is_none_or(|n| n <= 1)
                }) && !self.spent_once_grants.contains_key(*gid)
            })
            .count();
        if self
            .spent_once_grants
            .len()
            .saturating_add(pending_once_spends)
            > super::engine::MAX_SPENT_TOMBSTONES
        {
            return Err(PolicyError::ValidationFailed {
                rule_id: "policy.tombstone-capacity".into(),
                detail: "Spent once-grant tombstone capacity saturated (fail-closed).".into(),
            });
        }
        for used_gid in consumed_grant_ids {
            if let Some(idx) = self.grants.iter().position(|g| g.grant_id == *used_gid)
                && let Some(grant) = self.grants.get_mut(idx)
            {
                grant.consume_use();
                let exhausted_once =
                    grant.scope == GrantScope::Once && grant.remaining_uses == Some(0);
                if exhausted_once {
                    let spent = self.grants.remove(idx);
                    self.grant_label_epochs.remove(&spent.grant_id);
                    let exp = spent
                        .expires_at
                        .unwrap_or_else(|| add_seconds(now, 86_400 * 365 * 10));
                    self.spent_once_grants.insert(spent.grant_id, exp);
                }
            }
        }
        let _ = session_id;
        Ok(())
    }

    pub(crate) fn insert_cache_entry(
        &mut self,
        cache_key: String,
        receipt: &grdr_model::DecisionReceipt,
        executed_verb: grdr_model::ExecutedVerb,
        now: Timestamp,
    ) {
        if self.verdict_cache.len() >= MAX_CACHE_ENTRIES {
            self.verdict_cache.retain(|_, v| v.expires_at > now);
            if self.verdict_cache.len() >= MAX_CACHE_ENTRIES
                && let Some(lru_key) = self
                    .verdict_cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used_seq)
                    .map(|(k, _)| k.clone())
            {
                self.verdict_cache.remove(&lru_key);
            }
        }
        self.cache_lru_counter = self.cache_lru_counter.saturating_add(1);
        let ttl_end = add_seconds(now, CACHE_TTL_SECONDS);
        let expires_at = if self.compiled.reads_schedule {
            self.schedule_windows
                .first_change_in(now, ttl_end)
                .unwrap_or(ttl_end)
        } else {
            ttl_end
        };
        self.verdict_cache.insert(
            cache_key,
            CachedVerdictEntry {
                scope: CacheScope::Session,
                valid_from: now,
                expires_at,
                last_used_seq: self.cache_lru_counter,
                verdict: receipt.verdict,
                would_be: receipt.would_be,
                rule_id: receipt.rule_id.clone(),
                pack_id: receipt.pack_id.clone(),
                mode_applied: receipt.mode_applied,
                reason: receipt.reason.clone(),
                next_step: receipt.next_step.clone(),
                executed_verb,
            },
        );
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "fail-closed terminal receipt preserves caller request lineage and scoped session key"
    )]
    pub(crate) fn finish_fail_closed(
        &mut self,
        attempt: ActionAttempt,
        rule_id: &str,
        pack_id: &str,
        reason: &str,
        next_step: &str,
        options: &super::request::RequestBuildOptions,
        now: Timestamp,
    ) -> EngineOutput {
        let state_key = options.scoped_session_key(&attempt.session_id).into_owned();
        let lineage = self.resolve_lineage_ids(&state_key, &attempt, options);
        self.sync_lineage_from_parent(&state_key, &lineage, now);
        let label_epoch = self
            .session_label_epochs
            .get(&state_key)
            .copied()
            .unwrap_or(0);
        self.record_session_outcome(
            &state_key,
            lineage.immediate_parent_scoped.as_deref(),
            lineage.root_scoped.as_deref(),
            &attempt,
            options.cwd.as_deref(),
            options.content_sha256.as_deref(),
            Verdict::Deny,
            label_epoch,
            now,
        );
        let caps = control_point_caps_without_hold(attempt.control_point);
        let executed_verb =
            degrade_verdict(Verdict::Deny, &caps, false, TimelockAllowance::Unavailable);
        let receipt = build_receipt(
            &attempt,
            Verdict::Deny,
            None,
            Some(rule_id.into()),
            Some(pack_id.into()),
            Some(Mode::Block),
            None,
            options.claimed_session_id.clone(),
            options.root_session_id.clone(),
            reason.into(),
            next_step.into(),
            now,
        );
        EngineOutput::Evaluated {
            receipt: Box::new(receipt),
            consumed_grant_ids: Vec::new(),
            executed_verb,
            obligations: vec![Obligation {
                kind: ObligationKind::Receipt,
                rule_id: Some(rule_id.into()),
                detail: "Record fail-closed DecisionReceipt.".into(),
            }],
            retry_token: None,
            required_grade: None,
            local_click_eligible: false,
            modified_attempt: None,
            cache_hit: false,
            session_state_seq: self.session_state_seq,
        }
    }
}
