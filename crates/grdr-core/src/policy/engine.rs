// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Sans-IO Policy `Engine::{load, step, interest, snapshot, restore}` (`docs/design/03`, `D-05`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use grdr_model::eval::CacheScope;
use grdr_model::{
    ActionClass, ContainmentRecord, ControlPoint, ExecutedVerb, Grant, GrantScope, Mode,
    PolicyPack, Verdict,
};
use grdr_schema::limits::EndpointSessionJoinLimits;
use jiff::Timestamp;

use super::PolicyError;
use super::caps::{Entropy, Obligation};
use super::compiler::{CompileOptions, CompiledPolicyBundle, compile_packs_with_options};
use super::engine_bundle::{
    CompiledBundleParts, compile_verified_bundle, profile_layer, verify_grant_signature_for_bundle,
};
use super::engine_snapshot::{
    compute_snapshot_mac, parse_note_epoch, validate_containments, validate_snapshot_envelope,
};
use super::engine_types::{
    EngineInput, EngineOutput, EngineSnapshot, InterestSet, SessionSnapshotEntry, VerifiedBundle,
};
use super::layers::EffectiveLayerRule;
use super::schedule::ScheduleWindowCatalog;
use crate::analyze::content_sources::OrgContentPolicy;
use crate::session::SessionRuleState;
use crate::session::baseline::WorkspaceBaselineTracker;
use crate::session::file_labels::WrittenFileLabels;
use crate::session::rules::SessionRuleSet;

pub(crate) const MAX_ACTIVE_GRANTS: usize = 1024;
pub(crate) const MAX_SPENT_TOMBSTONES: usize = 4096;
pub(crate) const MAX_PENDING_GRANT_ATTEMPTS: usize = 256;

#[derive(Debug, Clone)]
pub(crate) struct PendingGrantAttempt {
    pub(crate) bundle_hash: String,
    pub(crate) action_class: ActionClass,
    pub(crate) control_point: ControlPoint,
    pub(crate) agent_name: String,
    pub(crate) device_id: String,
    pub(crate) content_sha256: Option<String>,
    pub(crate) egress_payload_digest: Option<String>,
    pub(crate) local_approval_context: String,
    pub(crate) post_eval_label_epoch: u64,
    pub(crate) grant_epochs: BTreeMap<String, (u64, Option<u64>)>,
    pub(crate) target_fingerprint: String,
    pub(crate) consumed_grant_ids: Vec<String>,
    pub(crate) executed_verb: ExecutedVerb,
    pub(crate) obligations: Vec<Obligation>,
    pub(crate) receipt_id: String,
    pub(crate) rule_id: Option<String>,
    pub(crate) pack_id: Option<String>,
    pub(crate) mode_applied: Option<Mode>,
    pub(crate) grant_id: Option<String>,
    pub(crate) reason: String,
    pub(crate) next_step: String,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedVerdictEntry {
    pub(crate) scope: CacheScope,
    pub(crate) valid_from: Timestamp,
    pub(crate) expires_at: Timestamp,
    pub(crate) last_used_seq: u64,
    pub(crate) verdict: Verdict,
    pub(crate) would_be: Option<Verdict>,
    pub(crate) rule_id: Option<String>,
    pub(crate) pack_id: Option<String>,
    pub(crate) mode_applied: Option<Mode>,
    pub(crate) reason: String,
    pub(crate) next_step: String,
    pub(crate) executed_verb: ExecutedVerb,
}

#[derive(Debug)]
pub struct Engine {
    pub(crate) bundle: VerifiedBundle,
    pub(crate) effective_packs: Vec<PolicyPack>,
    pub(crate) compiled: CompiledPolicyBundle,
    pub(crate) layer_overrides: BTreeMap<String, EffectiveLayerRule>,
    pub(crate) schedule_windows: Arc<ScheduleWindowCatalog>,
    pub(crate) interest: InterestSet,
    pub(crate) snapshot_key: [u8; 32],
    pub(crate) containments: Vec<ContainmentRecord>,
    pub(crate) grants: Vec<Grant>,
    pub(crate) grant_label_epochs: BTreeMap<String, u64>,
    pub(crate) session_label_epochs: BTreeMap<String, u64>,
    pub(crate) session_last_taint_at: BTreeMap<String, Timestamp>,
    pub(crate) spent_once_grants: BTreeMap<String, Timestamp>,
    pub(crate) max_tracked_sessions: usize,
    pub(crate) sessions: BTreeMap<String, SessionRuleState>,
    pub(crate) session_rules: Option<Arc<SessionRuleSet>>,
    pub(crate) session_lru_seq: BTreeMap<String, u64>,
    pub(crate) lru_counter: u64,
    pub(crate) cache_lru_counter: u64,
    pub(crate) approval_streaks: BTreeMap<String, u32>,
    pub(crate) frozen_sessions: BTreeSet<String>,
    pub(crate) shared_written_files: WrittenFileLabels,
    pub(crate) session_state_seq: u64,
    pub(crate) verdict_cache: BTreeMap<String, CachedVerdictEntry>,
    pub(crate) session_join_limits: EndpointSessionJoinLimits,
    pub(crate) org_content_policy: OrgContentPolicy,
    pub(crate) pending_grant_attempts: BTreeMap<(String, String), PendingGrantAttempt>,
    pub(crate) pending_grant_order: VecDeque<(String, String)>,
}

impl Engine {
    pub fn load(
        bundle: VerifiedBundle,
        snapshot_key: [u8; 32],
        now: Timestamp,
    ) -> Result<Self, PolicyError> {
        let session_join_limits = load_session_join_limits()?;
        Self::load_with_session_join_limits(bundle, snapshot_key, session_join_limits, now)
    }

    pub(crate) fn load_with_session_join_limits(
        bundle: VerifiedBundle,
        snapshot_key: [u8; 32],
        session_join_limits: EndpointSessionJoinLimits,
        now: Timestamp,
    ) -> Result<Self, PolicyError> {
        if snapshot_key == [0u8; 32] {
            return Err(PolicyError::ValidationFailed {
                rule_id: bundle.bundle_id.clone(),
                detail: "snapshot_key must not be all zeros".into(),
            });
        }
        let max_tracked_sessions = tracked_sessions_limit()?;
        let CompiledBundleParts {
            effective_packs,
            compiled,
            interest,
            layer_overrides,
            schedule_windows,
        } = compile_verified_bundle(&bundle, now)?;
        Ok(Self {
            bundle,
            effective_packs,
            compiled,
            layer_overrides,
            schedule_windows: Arc::new(schedule_windows),
            interest,
            snapshot_key,
            containments: Vec::new(),
            grants: Vec::new(),
            grant_label_epochs: BTreeMap::new(),
            session_label_epochs: BTreeMap::new(),
            session_last_taint_at: BTreeMap::new(),
            spent_once_grants: BTreeMap::new(),
            max_tracked_sessions,
            sessions: BTreeMap::new(),
            session_rules: None,
            session_lru_seq: BTreeMap::new(),
            lru_counter: 0,
            cache_lru_counter: 0,
            approval_streaks: BTreeMap::new(),
            frozen_sessions: BTreeSet::new(),
            shared_written_files: WrittenFileLabels::default(),
            session_state_seq: 0,
            verdict_cache: BTreeMap::new(),
            session_join_limits,
            org_content_policy: OrgContentPolicy::from_embedded_catalog(),
            pending_grant_attempts: BTreeMap::new(),
            pending_grant_order: VecDeque::new(),
        })
    }

    pub fn set_org_content_policy(&mut self, policy: OrgContentPolicy) {
        self.org_content_policy = policy;
        self.verdict_cache.clear();
    }

    /// Applies the session rules resolved for this device's organisation, groups and device.
    /// Existing and future sessions evaluate and count against these rules.
    pub fn set_session_rules(&mut self, rules: Option<SessionRuleSet>) {
        let shared = rules.map(Arc::new);
        for state in self.sessions.values_mut() {
            state.tuned_rules.clone_from(&shared);
        }
        self.session_rules = shared;
    }

    pub(crate) fn session_entry(&mut self, key: impl Into<String>) -> &mut SessionRuleState {
        let key = key.into();
        let rules = self.session_rules.clone();
        self.sessions
            .entry(key.clone())
            .or_insert_with(|| SessionRuleState::with_rules(key, rules))
    }

    pub fn interest(&self) -> &InterestSet {
        &self.interest
    }

    pub fn containments(&self) -> &[ContainmentRecord] {
        &self.containments
    }

    pub fn effective_hash(&self) -> &str {
        &self.compiled.effective_hash
    }

    pub fn local_approval_context(&self, session_id: &str) -> String {
        let label_epoch = self
            .session_label_epochs
            .get(session_id)
            .copied()
            .unwrap_or(0);
        let last_taint = self
            .session_last_taint_at
            .get(session_id)
            .map_or_else(String::new, |time| time.as_nanosecond().to_string());
        let context = format!("{}:{label_epoch}:{last_taint}", self.effective_hash());
        grdr_crypto::domain_sha256_hex("grdr.local.approval.context.v1", context.as_bytes())
    }

    pub fn session_state_seq(&self) -> u64 {
        self.session_state_seq
    }

    #[must_use]
    pub fn is_mcp_approval_rule(&self, rule_id: &str) -> bool {
        use super::request::ContextField;
        self.compiled.active_rules.iter().any(|meta| {
            meta.rule_id == rule_id
                && meta.mode == Mode::Block
                && (meta.reads.contains(&ContextField::McpServerApproval)
                    || meta.reads.contains(&ContextField::McpToolPin))
        })
    }

    pub fn step(
        &mut self,
        input: EngineInput,
        _entropy: &mut dyn Entropy,
        now: Timestamp,
    ) -> Result<EngineOutput, PolicyError> {
        match input {
            EngineInput::ReloadBundle { bundle } => {
                let prev_effective_hash = self.compiled.effective_hash.clone();
                let parts = compile_verified_bundle(&bundle, now)?;
                self.bundle = bundle;
                self.effective_packs = parts.effective_packs;
                self.compiled = parts.compiled;
                self.layer_overrides = parts.layer_overrides;
                self.schedule_windows = Arc::new(parts.schedule_windows);
                self.interest = parts.interest;
                let keys = &self.bundle.trusted_keys;
                let active = &self.compiled.active_rules;
                self.grants.retain(|g| {
                    verify_grant_signature_for_bundle(g, keys).is_ok()
                        && active.iter().any(|m| {
                            m.rule_id == g.rule_id
                                && !m.is_final
                                && if g.grant_id.starts_with(Grant::LOCAL_APPROVAL_PREFIX) {
                                    m.mode == Mode::Ask
                                } else {
                                    m.mode >= Mode::Ask
                                }
                        })
                });
                let live_ids: BTreeSet<&str> =
                    self.grants.iter().map(|g| g.grant_id.as_str()).collect();
                self.grant_label_epochs
                    .retain(|gid, _| live_ids.contains(gid.as_str()));
                if self.compiled.effective_hash != prev_effective_hash {
                    self.pending_grant_attempts.clear();
                    self.pending_grant_order.clear();
                } else {
                    self.pending_grant_attempts.retain(|_, p| {
                        p.consumed_grant_ids
                            .iter()
                            .all(|id| live_ids.contains(id.as_str()))
                    });
                    self.pending_grant_order
                        .retain(|k| self.pending_grant_attempts.contains_key(k));
                }
                self.verdict_cache.clear();
                self.session_state_seq = self.session_state_seq.saturating_add(1);
                Ok(EngineOutput::BundleLoaded {
                    bundle_hash: self.bundle.bundle_hash.clone(),
                    effective_hash: self.compiled.effective_hash.clone(),
                    rule_count: self.compiled.active_rules.len(),
                    session_state_seq: self.session_state_seq,
                })
            }
            EngineInput::UpdateContainments { containments } => {
                let limits = load_containment_limits()?;
                validate_containments(&containments, limits.0, limits.1, limits.2)?;
                self.containments = containments;
                self.verdict_cache.clear();
                self.session_state_seq = self.session_state_seq.saturating_add(1);
                Ok(EngineOutput::StateAdvanced {
                    session_state_seq: self.session_state_seq,
                })
            }
            EngineInput::Tick { now: tick_now } => {
                self.grants.retain(|g| g.is_active(tick_now));
                let live_ids: BTreeSet<&str> =
                    self.grants.iter().map(|g| g.grant_id.as_str()).collect();
                self.grant_label_epochs
                    .retain(|gid, _| live_ids.contains(gid.as_str()));
                self.spent_once_grants.retain(|_, exp| *exp > tick_now);
                self.verdict_cache.retain(|_, v| v.expires_at > tick_now);
                Ok(EngineOutput::StateAdvanced {
                    session_state_seq: self.session_state_seq,
                })
            }
            EngineInput::IssueGrant { grant } => self.step_issue_grant(grant, now),
            EngineInput::ApprovalOutcome {
                session_id,
                approved,
                at,
            } => self.step_approval_outcome(session_id, approved, at),
            EngineInput::Evaluate {
                attempt,
                options,
                host_deadline_ms,
            } => Ok(self.step_evaluate(attempt, *options, host_deadline_ms, _entropy, now)),
            EngineInput::SpawnQuarantinedChild {
                parent_session_id,
                child_session_id,
                allowed_return_fields,
            } => self.step_spawn_quarantined_child(
                parent_session_id,
                child_session_id,
                allowed_return_fields,
                now,
            ),
            EngineInput::BindWorkspaceBaseline {
                session_id,
                snapshot_id,
                workspace_root,
                os,
                volume_case,
                files,
            } => {
                let tracker = WorkspaceBaselineTracker::from_snapshot_in_workspace_with_profile(
                    snapshot_id,
                    workspace_root,
                    os,
                    volume_case,
                    files,
                );
                self.step_bind_workspace_baseline(session_id, tracker, now)
            }
            EngineInput::IssueDeclassificationGrant { grant } => {
                self.step_issue_declassification_grant(grant, now)
            }
            EngineInput::RecordSessionLabels { session_id, labels } => {
                self.step_record_session_labels(session_id, labels, now)
            }
        }
    }

    pub fn snapshot(&self) -> EngineSnapshot {
        let sessions = self
            .sessions
            .values()
            .map(|s| SessionSnapshotEntry {
                session_id: s.session_id.clone(),
                labels: s.labels.clone(),
                inherited_labels: s.inherited_labels.clone(),
                inherited_extra_labels: s.inherited_extra_labels.clone(),
                parent_session_id: s.parent_session_id.clone(),
                root_session_id: s.root_session_id.clone(),
                extra_labels: s.extra_labels.clone(),
                advisory_labels: s.advisory_labels.clone(),
                taint: s.taint.clone(),
                baseline: s.baseline.clone(),
                breaker_state: s.breaker_state,
                written_files: s.written_files.clone(),
                action_history: s.action_history.clone(),
                bulk_mutations: s.bulk_mutations.clone(),
                latest_ts_sec: s.latest_ts_sec,
                pending_future_ts: s.pending_future_ts,
                denial_count: s.denial_count,
                step_up_count: s.step_up_count,
                event_seq: s.event_seq,
                approval_streak: self
                    .approval_streaks
                    .get(&s.session_id)
                    .copied()
                    .unwrap_or(0),
            })
            .collect();
        let mut snap = EngineSnapshot {
            bundle_hash: self.bundle.bundle_hash.clone(),
            effective_hash: self.compiled.effective_hash.clone(),
            session_state_seq: self.session_state_seq,
            containments: self.containments.clone(),
            grants: self.grants.clone(),
            grant_label_epochs: self.grant_label_epochs.clone(),
            session_label_epochs: self.session_label_epochs.clone(),
            session_last_taint_at: self.session_last_taint_at.clone(),
            spent_once_grants: self.spent_once_grants.clone(),
            approval_streaks: self.approval_streaks.clone(),
            frozen_sessions: self.frozen_sessions.clone(),
            sessions,
            shared_written_files: self.shared_written_files.clone(),
            snapshot_mac: String::new(),
        };
        snap.snapshot_mac = compute_snapshot_mac(&snap, &self.snapshot_key);
        snap
    }

    pub fn restore(
        bundle: VerifiedBundle,
        snapshot: EngineSnapshot,
        snapshot_key: &[u8; 32],
        now: Timestamp,
    ) -> Result<Self, PolicyError> {
        let session_join_limits = load_session_join_limits()?;
        let containment_limits = load_containment_limits()?;
        validate_snapshot_envelope(
            &bundle,
            &snapshot,
            snapshot_key,
            MAX_ACTIVE_GRANTS,
            tracked_sessions_limit()?,
            MAX_SPENT_TOMBSTONES,
            containment_limits,
        )?;
        let mut engine =
            Self::load_with_session_join_limits(bundle, *snapshot_key, session_join_limits, now)?;
        if engine.compiled.effective_hash != snapshot.effective_hash {
            return Err(PolicyError::SnapshotCorrupt {
                detail: format!(
                    "effective policy hash mismatch: expected {}, got {}",
                    engine.compiled.effective_hash, snapshot.effective_hash
                ),
            });
        }
        engine.containments = snapshot.containments;
        engine.grants = snapshot
            .grants
            .into_iter()
            .filter(|g| !snapshot.spent_once_grants.contains_key(&g.grant_id) && g.is_active(now))
            .collect();
        let live_gids: BTreeSet<&str> = engine.grants.iter().map(|g| g.grant_id.as_str()).collect();
        engine.grant_label_epochs = snapshot
            .grant_label_epochs
            .into_iter()
            .filter(|(gid, _)| live_gids.contains(gid.as_str()))
            .collect();
        engine.session_label_epochs = snapshot.session_label_epochs;
        engine.session_last_taint_at = snapshot.session_last_taint_at;
        engine.spent_once_grants = snapshot
            .spent_once_grants
            .into_iter()
            .filter(|(_, exp)| *exp > now)
            .collect();
        engine.approval_streaks = snapshot.approval_streaks;
        engine.frozen_sessions = snapshot.frozen_sessions;
        engine.shared_written_files = snapshot.shared_written_files;
        engine.session_state_seq = snapshot.session_state_seq;
        for (idx, entry) in snapshot.sessions.into_iter().enumerate() {
            engine.session_lru_seq.insert(
                entry.session_id.clone(),
                u64::try_from(idx).unwrap_or(u64::MAX),
            );
            engine.lru_counter = engine
                .lru_counter
                .max(u64::try_from(idx.saturating_add(1)).unwrap_or(u64::MAX));
            engine.shared_written_files.merge_from(&entry.written_files);
            engine.sessions.insert(
                entry.session_id.clone(),
                SessionRuleState {
                    session_id: entry.session_id,
                    parent_session_id: entry.parent_session_id,
                    root_session_id: entry.root_session_id,
                    labels: entry.labels,
                    inherited_labels: entry.inherited_labels,
                    inherited_extra_labels: entry.inherited_extra_labels,
                    extra_labels: entry.extra_labels,
                    advisory_labels: entry.advisory_labels,
                    taint: entry.taint,
                    action_history: entry.action_history,
                    bulk_mutations: entry.bulk_mutations,
                    latest_ts_sec: entry.latest_ts_sec,
                    pending_future_ts: entry.pending_future_ts,
                    baseline: entry.baseline,
                    breaker_state: entry.breaker_state,
                    written_files: entry.written_files,
                    denial_count: entry.denial_count,
                    step_up_count: entry.step_up_count,
                    event_seq: entry.event_seq,
                    ..SessionRuleState::default()
                },
            );
        }
        Ok(engine)
    }

    pub fn record_advisory_label(&mut self, session_id: &str, raw_label: &str) -> bool {
        let Some(state) = self.sessions.get_mut(session_id) else {
            return false;
        };
        let inserted = state.record_advisory_label(raw_label);
        if inserted {
            self.session_state_seq = self.session_state_seq.saturating_add(1);
        }
        inserted
    }

    pub(crate) fn compile_for_state(
        &self,
        session_id: &str,
        device_id: &str,
        now: Timestamp,
    ) -> Result<CompiledPolicyBundle, PolicyError> {
        compile_packs_with_options(
            &self.effective_packs,
            &self.containments,
            session_id,
            device_id,
            &CompileOptions {
                identity_mode: self.bundle.identity_mode,
                pack_layer: profile_layer(self.bundle.host_profile),
                layer_overrides: self.layer_overrides.clone(),
            },
            now,
        )
    }

    pub(crate) fn step_issue_grant(
        &mut self,
        grant: Grant,
        now: Timestamp,
    ) -> Result<EngineOutput, PolicyError> {
        if self.spent_once_grants.contains_key(&grant.grant_id) {
            return Err(PolicyError::ValidationFailed {
                rule_id: grant.rule_id,
                detail: format!("spent Once grant `{}` cannot be replayed", grant.grant_id),
            });
        }
        if self.grants.iter().any(|g| g.grant_id == grant.grant_id) {
            return Err(PolicyError::ValidationFailed {
                rule_id: grant.rule_id,
                detail: format!("duplicate grant id `{}`", grant.grant_id),
            });
        }
        verify_grant_signature_for_bundle(&grant, &self.bundle.trusted_keys).map_err(|_| {
            PolicyError::ValidationFailed {
                rule_id: grant.rule_id.clone(),
                detail: "grant cryptographic signature invalid or key untrusted".into(),
            }
        })?;
        if grant.scope == GrantScope::Once {
            self.spent_once_grants.retain(|_, exp| *exp > now);
            if self.spent_once_grants.len() >= MAX_SPENT_TOMBSTONES {
                return Err(PolicyError::ValidationFailed {
                    rule_id: grant.rule_id,
                    detail: "spent Once grant tombstone table is saturated".into(),
                });
            }
        }
        if grant.scope == GrantScope::OneHour && grant.expires_at.is_none() {
            return Err(PolicyError::ValidationFailed {
                rule_id: grant.rule_id,
                detail: "OneHour grant must specify expires_at".into(),
            });
        }
        if !grant.is_active(now) || grant.granted_at > now {
            return Err(PolicyError::ValidationFailed {
                rule_id: grant.rule_id,
                detail: "expired, exhausted, or future-dated grant rejected".into(),
            });
        }
        let epoch = self
            .session_label_epochs
            .get(&grant.session_id)
            .copied()
            .unwrap_or(0);
        let note_epoch = parse_note_epoch(&grant.note)?;
        if let Some(ne) = note_epoch
            && ne != epoch
        {
            return Err(PolicyError::ValidationFailed {
                rule_id: grant.rule_id,
                detail: format!("grant note epoch {ne} != current epoch {epoch}"),
            });
        }
        if let Some(&last_taint) = self.session_last_taint_at.get(&grant.session_id)
            && (grant.granted_at < last_taint
                || (grant.granted_at == last_taint && !(note_epoch == Some(epoch) && epoch > 0)))
        {
            return Err(PolicyError::ValidationFailed {
                rule_id: grant.rule_id,
                detail: "grant issued before or without post-taint epoch is stale".into(),
            });
        }
        let grant_id = grant.grant_id.clone();
        if self.grants.len() >= MAX_ACTIVE_GRANTS {
            self.grants.retain(|g| g.is_active(now));
            if self.grants.len() >= MAX_ACTIVE_GRANTS {
                self.grants.remove(0);
            }
            let live_gids: BTreeSet<&str> =
                self.grants.iter().map(|g| g.grant_id.as_str()).collect();
            self.grant_label_epochs
                .retain(|gid, _| live_gids.contains(gid.as_str()));
        }
        self.grant_label_epochs.insert(grant_id.clone(), epoch);
        self.grants.push(grant);
        self.verdict_cache.clear();
        self.session_state_seq = self.session_state_seq.saturating_add(1);
        Ok(EngineOutput::GrantRecorded {
            grant_id,
            session_state_seq: self.session_state_seq,
        })
    }
}

fn tracked_sessions_limit() -> Result<usize, PolicyError> {
    Ok(super::caps::cached_limits()?
        .endpoint
        .session
        .hot_tracked_sessions)
}

fn load_session_join_limits() -> Result<EndpointSessionJoinLimits, PolicyError> {
    Ok(super::caps::cached_limits()?.endpoint.session_join.clone())
}

fn load_containment_limits() -> Result<(usize, usize, usize), PolicyError> {
    let m = &super::caps::cached_limits()?.model.max_repeated_items;
    Ok((
        usize::try_from(m.containment_records).unwrap_or(usize::MAX),
        usize::try_from(m.containment_record_acks).unwrap_or(usize::MAX),
        usize::try_from(m.containment_id_bytes).unwrap_or(usize::MAX),
    ))
}
