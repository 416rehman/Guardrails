// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Live session reconciliation and lineage tracking backed by `grdr-session-join`
//! (`docs/design/06`). Hosts `LineageGraph` on `SessionSpillDb` (or `RefuseSpill` if unavailable),
//! records short-TTL hook expectations and OS sensor observations, and periodically emits
//! `Finding` records for `HookDark`, `HookSilent`, `UndeclaredActivity`, and `EffectMismatch`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use grdr_crypto::sha256_hex;
use grdr_model::{ApprovalGrade, Finding, FindingClass, FindingLifecycle, FindingSeverity};
use grdr_session_join::graph::{EdgeKind, GraphNodeKind, LineageEdge, LineageGraph};
use grdr_session_join::lifecycle::{
    ClaimClosureState, LineageDepthConstraints, SessionLifecyclePhase, SessionRecord, StartBasis,
};
use grdr_session_join::reconcile::{
    DivergenceKind, HookObservation, HousekeepingCalibration, ReconciliationFinding,
    ReconciliationInput, ReconciliationV2Input, SensorObservation, reconcile_session_evidence_v2,
};
use grdr_store_local::session_spill::SessionSpillDb;
use jiff::Timestamp;

use crate::p8_scrub::scrub_p8_text;

pub(crate) const DEFAULT_HOOK_DARK_THRESHOLD_MS: u64 = 30_000;

pub(crate) fn monotonic_ms_now() -> u64 {
    grdr_os_clock::Clock::boot_uptime(&grdr_os_clock::SystemClock::new())
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
const OBSERVATION_WINDOW_MS: u64 = 120_000;
const MAX_RECENT_SENSORS: usize = 512;
const MAX_EMITTED_DEDUPE_KEYS: usize = 2_048;
const SESSION_SPILL_FILE: &str = "session-spill.db";

pub(crate) struct SessionReconciler {
    boot_id: String,
    hook_dark_threshold_ms: u64,
    observation_window_ms: u64,
    max_sessions: usize,
    default_child_max_depth: u8,
    graph: LineageGraph,
    sessions: BTreeMap<String, SessionRecord>,
    session_last_seen: BTreeMap<String, u64>,
    hooks: BTreeMap<String, HookObservation>,
    sensors: VecDeque<SensorObservation>,
    emitted: BTreeSet<(DivergenceKind, String)>,
    emitted_order: VecDeque<(DivergenceKind, String)>,
}

impl SessionReconciler {
    pub(crate) fn open(data_dir: &Path, boot_id: &str) -> Self {
        let graph = build_lineage_graph(data_dir);
        let (max_sessions, default_child_max_depth) = match grdr_model::session_join_limits() {
            Ok(limits) => (limits.max_tracked_sessions, limits.default_child_max_depth),
            Err(err) => {
                tracing::warn!(%err, "session_join limits unavailable; using conservative bounds");
                (
                    graph.limits().max_tracked_sessions,
                    graph.limits().default_child_max_depth,
                )
            }
        };
        Self {
            boot_id: boot_id.to_owned(),
            hook_dark_threshold_ms: DEFAULT_HOOK_DARK_THRESHOLD_MS,
            observation_window_ms: OBSERVATION_WINDOW_MS,
            max_sessions: max_sessions.max(1),
            default_child_max_depth,
            graph,
            sessions: BTreeMap::new(),
            session_last_seen: BTreeMap::new(),
            hooks: BTreeMap::new(),
            sensors: VecDeque::new(),
            emitted: BTreeSet::new(),
            emitted_order: VecDeque::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_threshold_for_test(
        data_dir: &Path,
        boot_id: &str,
        hook_dark_threshold_ms: u64,
    ) -> Self {
        let mut rec = Self::open(data_dir, boot_id);
        rec.hook_dark_threshold_ms = hook_dark_threshold_ms;
        rec
    }

    pub(crate) fn record_hook_decision(
        &mut self,
        session_id: &str,
        claimed_session_id: Option<&str>,
        parent_session_id: Option<&str>,
        agent_id: &str,
        target: &str,
        observed_at_ms: u64,
    ) {
        let sid = session_id.trim();
        if sid.is_empty() {
            return;
        }
        self.prune_expired(observed_at_ms);
        self.ensure_session_record(sid, agent_id, observed_at_ms);

        if let Some(parent) = parent_session_id
            .map(str::trim)
            .filter(|p| !p.is_empty() && *p != sid)
        {
            let edge = LineageEdge {
                from_id: parent.to_owned(),
                from_kind: GraphNodeKind::Session,
                to_id: sid.to_owned(),
                to_kind: GraphNodeKind::Subagent,
                kind: EdgeKind::ChildSession,
                grade: ApprovalGrade::G2,
                observed_at_ms,
            };
            if let Err(err) = self.graph.add_edge(edge) {
                tracing::warn!(%err, "failed to record lineage edge in session reconciler");
            }
        }

        let target_digest = (!target.is_empty()).then(|| sha256_hex(target.as_bytes()));
        let claimed = claimed_session_id
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(ToOwned::to_owned);
        let entry = self
            .hooks
            .entry(sid.to_owned())
            .or_insert_with(|| HookObservation {
                session_id: sid.to_owned(),
                claimed_session_id: claimed.clone(),
                target_digest: target_digest.clone(),
                last_hook_ms: Some(observed_at_ms),
                hook_calls_count: 0,
            });
        entry.claimed_session_id = claimed.or_else(|| entry.claimed_session_id.clone());
        entry.target_digest = target_digest.or_else(|| entry.target_digest.clone());
        entry.last_hook_ms = Some(
            entry
                .last_hook_ms
                .map_or(observed_at_ms, |prev| prev.max(observed_at_ms)),
        );
        entry.hook_calls_count = entry.hook_calls_count.saturating_add(1);
    }

    pub(crate) fn record_sensor_event(
        &mut self,
        attributed_session_id: Option<&str>,
        target: &str,
        looks_like_agent_process: bool,
        observed_at_ms: u64,
    ) {
        self.prune_expired(observed_at_ms);
        if self.sensors.len() >= MAX_RECENT_SENSORS {
            let _ = self.sensors.pop_front();
        }
        let sid = attributed_session_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if let Some(ref s) = sid
            && let Some(last) = self.session_last_seen.get_mut(s)
        {
            *last = (*last).max(observed_at_ms);
        }
        let effect_digest = (!target.is_empty()).then(|| sha256_hex(target.as_bytes()));
        self.sensors.push_back(SensorObservation {
            attributed_session_id: sid,
            observed_at_ms,
            effect_digest,
            socket_tag_owner_sessions: Vec::new(),
            via_unregistered_hop: false,
            looks_like_agent_process,
        });
    }

    #[cfg(test)]
    pub(crate) fn open_session_for_test(
        &mut self,
        session_id: &str,
        agent_id: &str,
        opened_at_ms: u64,
    ) {
        self.ensure_session_record(session_id, agent_id, opened_at_ms);
    }

    pub(crate) fn reconcile(
        &mut self,
        device_id: &str,
        device_name: &str,
        now_ms: u64,
        now_wall: Timestamp,
    ) -> Vec<Finding> {
        self.prune_expired(now_ms);
        if self.sensors.is_empty() && self.hooks.is_empty() {
            return Vec::new();
        }
        let input = ReconciliationV2Input {
            base: ReconciliationInput {
                now_ms,
                hook_dark_threshold_ms: self.hook_dark_threshold_ms,
                sessions: self.sessions.values().cloned().collect(),
                hooks: self.hooks.values().cloned().collect(),
                sensors: self.sensors.iter().cloned().collect(),
            },
            housekeeping: HousekeepingCalibration::Calibrated,
            anomalies: Vec::new(),
        };
        let raw_findings = reconcile_session_evidence_v2(&input);
        let mut out = Vec::new();
        for item in raw_findings {
            let key = (item.kind, item.session_id.clone());
            if !self.emitted.insert(key.clone()) {
                continue;
            }
            if self.emitted_order.len() >= MAX_EMITTED_DEDUPE_KEYS
                && let Some(evicted) = self.emitted_order.pop_front()
            {
                self.emitted.remove(&evicted);
            }
            self.emitted_order.push_back(key);
            out.push(to_daemon_finding(&item, device_id, device_name, now_wall));
        }
        out
    }

    fn ensure_session_record(&mut self, session_id: &str, agent_id: &str, opened_at_ms: u64) {
        if self.sessions.contains_key(session_id) {
            let last = self
                .session_last_seen
                .entry(session_id.to_owned())
                .or_insert(opened_at_ms);
            *last = (*last).max(opened_at_ms);
            return;
        }
        if self.sessions.len() >= self.max_sessions
            && let Some(oldest_key) = self
                .session_last_seen
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
        {
            self.sessions.remove(&oldest_key);
            self.session_last_seen.remove(&oldest_key);
            self.hooks.remove(&oldest_key);
        }
        self.session_last_seen
            .insert(session_id.to_owned(), opened_at_ms);
        self.sessions.insert(
            session_id.to_owned(),
            SessionRecord {
                session_id: session_id.to_owned(),
                boot_id: self.boot_id.clone(),
                agent_id: agent_id.to_owned(),
                phase: SessionLifecyclePhase::Active,
                start_basis: StartBasis::ObservedExec,
                claim_state: ClaimClosureState::Open,
                started_before_install: false,
                resumed_from_session_id: None,
                depth: LineageDepthConstraints::root(self.default_child_max_depth),
                opened_at_ms,
                ended_at_ms: None,
            },
        );
    }

    fn prune_expired(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(self.observation_window_ms);
        while self
            .sensors
            .front()
            .is_some_and(|obs| obs.observed_at_ms < cutoff)
        {
            let _ = self.sensors.pop_front();
        }
        self.hooks
            .retain(|_, obs| obs.last_hook_ms.is_none_or(|last_ms| last_ms >= cutoff));
        let mut idle_sessions = Vec::new();
        for (sid, &last_ms) in &self.session_last_seen {
            if last_ms < cutoff && !self.hooks.contains_key(sid) {
                idle_sessions.push(sid.clone());
            }
        }
        for sid in idle_sessions {
            self.session_last_seen.remove(&sid);
            self.sessions.remove(&sid);
        }
    }
}

fn build_lineage_graph(data_dir: &Path) -> LineageGraph {
    if let Ok(all_limits) = grdr_schema::limits::load_embedded_limits() {
        let spill_path = data_dir.join(SESSION_SPILL_FILE);
        match SessionSpillDb::open_fresh(&spill_path, &all_limits.endpoint.session) {
            Ok(db) => {
                match LineageGraph::with_cold_store(&all_limits.endpoint.session, Box::new(db)) {
                    Ok(graph) => return graph,
                    Err(err) => {
                        tracing::warn!(%err, "failed to attach SessionSpillDb to LineageGraph; using RefuseSpill");
                    }
                }
            }
            Err(err) => {
                tracing::warn!(%err, "failed to open session-spill.db; using RefuseSpill");
            }
        }
    }
    match LineageGraph::new() {
        Ok(graph) => graph,
        Err(err) => {
            tracing::warn!(%err, "embedded session_join limits unavailable; using minimal RefuseSpill graph");
            let fallback = grdr_schema::limits::EndpointSessionJoinLimits {
                max_tracked_sessions: 64,
                default_child_max_depth: 4,
                lineage_walk_max_hops: 16,
                max_graph_edges: 256,
                min_attribution_grade_session_exclusive: 1,
                min_attribution_grade_shared_host: 2,
                min_attribution_grade_multiplexer: 3,
            };
            LineageGraph::with_limits(fallback)
        }
    }
}

fn to_daemon_finding(
    item: &ReconciliationFinding,
    device_id: &str,
    device_name: &str,
    detected_at: Timestamp,
) -> Finding {
    let class = match item.kind {
        DivergenceKind::HookDark
        | DivergenceKind::HookSilent
        | DivergenceKind::EffectMismatch
        | DivergenceKind::SessionClaimMismatch
        | DivergenceKind::TagConflict => FindingClass::Tamper,
        DivergenceKind::UncalibratedCrossCheck => FindingClass::CoverageGap,
        _ => FindingClass::PolicyViolation,
    };
    let severity = match item.recommended_grade {
        ApprovalGrade::G3 => FindingSeverity::Critical,
        ApprovalGrade::G2 => FindingSeverity::High,
        ApprovalGrade::G1 => FindingSeverity::Medium,
        ApprovalGrade::G0 => FindingSeverity::Low,
    };
    let title = format_divergence_title(item.kind);
    Finding {
        id: format!("find-reconcile-{}-{}", title, uuid::Uuid::now_v7().simple()),
        session_id: item.session_id.clone(),
        device_id: device_id.to_owned(),
        device_name: device_name.to_owned(),
        agent_name: String::new(),
        class,
        finding_class_other: None,
        severity,
        lifecycle: FindingLifecycle::Open,
        rule_id: Some(item.detection_rule_id.to_owned()),
        title: title.to_owned(),
        summary: scrub_p8_text(&item.detail),
        target: item.session_id.clone(),
        detected_at,
    }
}

const fn format_divergence_title(kind: DivergenceKind) -> &'static str {
    match kind {
        DivergenceKind::HookDark => "hook_dark",
        DivergenceKind::HookSilent => "hook_silent",
        DivergenceKind::UndeclaredActivity => "undeclared_activity",
        DivergenceKind::ClaimWithoutEffect => "claim_without_effect",
        DivergenceKind::EffectMismatch => "effect_mismatch",
        DivergenceKind::SessionClaimMismatch => "session_claim_mismatch",
        DivergenceKind::TagConflict => "tag_conflict",
        DivergenceKind::UndeclaredHop => "undeclared_hop",
        DivergenceKind::CanaryMissed => "canary_missed",
        DivergenceKind::HookTimeoutOpen => "hook_timeout_open",
        DivergenceKind::BypassFlag => "bypass_flag",
        DivergenceKind::TelemetryModelTrafficUndeclared => "telemetry_model_traffic_undeclared",
        DivergenceKind::TelemetryProxyBypassed => "telemetry_proxy_bypassed",
        DivergenceKind::TelemetryClaimUnsupported => "telemetry_claim_unsupported",
        DivergenceKind::AttributionLate => "attribution_late",
        DivergenceKind::PostSessionActivity => "post_session_activity",
        DivergenceKind::UncalibratedCrossCheck => "uncalibrated_cross_check",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconciler_emits_hook_dark_hook_silent_undeclared_and_effect_mismatch_findings() {
        let dir = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!("grdr-reconcile-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut rec = SessionReconciler::with_threshold_for_test(&dir, "boot-1", 1_000);
        let now_wall = Timestamp::UNIX_EPOCH;

        // 1. HookDark: hook at t=100, sensor at t=2_000 (>1_000ms silent) with matching digest -> HookDark + no duplicate.
        rec.record_hook_decision("sess-dark", None, None, "claude-code", "echo ok", 100);
        rec.record_sensor_event(Some("sess-dark"), "echo ok", true, 2_000);

        // 2. EffectMismatch: hook claimed "echo safe", sensor observed "curl evil" at t=2_100.
        rec.record_hook_decision(
            "sess-mismatch",
            None,
            Some("sess-dark"),
            "claude-code",
            "echo safe",
            2_050,
        );
        rec.record_sensor_event(Some("sess-mismatch"), "curl evil", true, 2_100);

        // 3. HookSilent: active session opened at t=0 with zero hook calls, sensor effect at t=2_200.
        rec.open_session_for_test("sess-silent", "codex", 0);
        rec.record_sensor_event(Some("sess-silent"), "ls -la", true, 2_200);

        // 4. UndeclaredActivity: unattributed agent-looking process.
        rec.record_sensor_event(None, "/usr/bin/claude", true, 2_300);

        let findings = rec.reconcile("dev-1", "box", 2_300, now_wall);
        let titles: BTreeSet<&str> = findings.iter().map(|f| f.title.as_str()).collect();
        assert!(
            titles.contains("hook_dark"),
            "missing hook_dark: {titles:?}"
        );
        assert!(
            titles.contains("hook_silent"),
            "missing hook_silent: {titles:?}"
        );
        assert!(
            titles.contains("undeclared_activity"),
            "missing undeclared_activity: {titles:?}"
        );
        assert!(
            titles.contains("effect_mismatch"),
            "missing effect_mismatch: {titles:?}"
        );

        // Repeating reconcile without new divergence kinds must deduplicate already-emitted keys.
        assert!(rec.reconcile("dev-1", "box", 2_400, now_wall).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
