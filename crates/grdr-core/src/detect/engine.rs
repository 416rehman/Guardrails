// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `SigmaDetectionEngine` implementing `DetectionEngine` with bounded state, precompiled rules,
//! built-in telemetry tamper/gap detectors, and deterministic SHA-256 deduplication (`D-09`, `D-54`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use jiff::Timestamp;

use grdr_model::Mode;
use grdr_schema::limits::load_embedded_limits;

use crate::detect::builtins::{
    emit_detect_lag_finding, emit_state_overflow_finding, evaluate_builtin_rules,
    insert_bounded_dedup_key, validate_restored_state,
};
use crate::detect::corr::{
    compute_scoped_dedup_key, correlation_container_key, derive_hit_rule_key,
    record_and_evaluate_correlation,
};
use crate::detect::eval::{
    CompiledSigmaRule, compile_sigma_rule, evaluate_compiled_rule, scope_permits_rule,
};
use crate::detect::modes::{
    FindingDisposition, build_rule_finding, classify_finding_notification,
    experimental_disposition, resolve_rule_effective_mode,
};
use crate::detect::pack_sig::load_signed_detection_pack_from_dir;
use crate::detect::response::{ResponseBreakerState, ResponseExecutor, ResponsePlanRequest};
use crate::detect::sigma::parse_sigma_rule_for_pack;
use crate::detect::types::{
    DetectError, DetectOutput, DetectState, DetectionEngine, EventView, HostProfile, LoadReport,
    MAX_ENGINE_LINEAGES, SigmaRule, SigmaStatus, SkippedRule, VerifiedDetectionContent,
};

/// `SkippedRule::reason` of a rule whose placement does not match the host that loaded it.
pub const SKIP_REASON_PLACEMENT: &str = "could not evaluate: host placement scope mismatch";

const JUDGE_PROBE_WINDOW_SECS: i64 = 600;
const BYTES_PER_MIB: usize = 1_048_576;
const DEFAULT_SINGLE_DEDUP_BUCKET_SECS: i64 = 60;

pub struct SigmaDetectionEngine {
    rules: Vec<CompiledSigmaRule>,
    loaded_ids: BTreeSet<String>,
    pack_mode: Mode,
    rule_overrides: BTreeMap<String, Mode>,
    experimental_hits: BTreeMap<String, u64>,
    host: HostProfile,
    state: DetectState,
    executor: ResponseExecutor,
    fleet_active_devices: usize,
    max_rule_timespan_secs: i64,
}

fn detections_max_mb_cached() -> usize {
    static MAX_MB: OnceLock<usize> = OnceLock::new();
    *MAX_MB.get_or_init(|| {
        load_embedded_limits()
            .ok()
            .and_then(|l| usize::try_from(l.packs.detections_max_mb).ok())
            .unwrap_or(4)
    })
}

impl SigmaDetectionEngine {
    pub fn loaded_rules(&self) -> impl Iterator<Item = &SigmaRule> {
        self.rules.iter().map(|compiled| &compiled.rule)
    }

    #[must_use]
    pub const fn pack_mode(&self) -> Mode {
        self.pack_mode
    }

    pub fn set_rule_overrides(&mut self, rule_overrides: BTreeMap<String, Mode>) {
        self.rule_overrides = rule_overrides;
    }

    #[must_use]
    pub fn effective_rule_mode(&self, rule_id: &str) -> Option<Mode> {
        self.rules
            .iter()
            .find(|c| c.rule.rule_id == rule_id)
            .map(|c| resolve_rule_effective_mode(&c.rule, self.pack_mode, &self.rule_overrides))
    }

    #[must_use]
    pub fn experimental_hits(&self) -> &BTreeMap<String, u64> {
        &self.experimental_hits
    }

    /// Position of a loaded rule, for `evaluate_rule_at`.
    #[must_use]
    pub fn rule_position(&self, rule_id: &str) -> Option<usize> {
        self.rules.iter().position(|c| c.rule.rule_id == rule_id)
    }

    /// Evaluates the rule at `position` against one event the way `on_event` does, without the built-in rules or any other rule.
    ///
    /// The authoring latency benchmark measures each rule on its own against the per-rule p99 targets.
    pub fn evaluate_rule_at(
        &mut self,
        position: usize,
        ev: &EventView<'_>,
        out: &mut DetectOutput,
    ) {
        let Some(compiled) = self.rules.get(position) else {
            return;
        };
        if resolve_rule_effective_mode(&compiled.rule, self.pack_mode, &self.rule_overrides)
            != Mode::Off
            && evaluate_compiled_rule(compiled, ev)
        {
            let compiled = compiled.clone();
            self.process_matched_rule(&compiled, ev, out);
        }
    }

    /// Clears deduplication, correlation, and circuit-breaker state between fixture executions.
    pub fn reset_runtime_state(&mut self) {
        self.experimental_hits.clear();
        self.state = DetectState::default();
        self.executor = ResponseExecutor::default();
    }

    /// Loads a pack with explicit per-rule mode overrides from organisation layer settings.
    pub fn load_with_overrides(
        content: &VerifiedDetectionContent,
        rule_overrides: BTreeMap<String, Mode>,
        host: &HostProfile,
    ) -> Result<(Self, LoadReport), DetectError> {
        Self::load_internal(content, rule_overrides, host, None, false)
    }

    /// Loads a verified pack including `deprecated` rules solely for historical replay.
    pub fn load_for_replay(
        content: &VerifiedDetectionContent,
        rule_overrides: BTreeMap<String, Mode>,
        host: &HostProfile,
    ) -> Result<(Self, LoadReport), DetectError> {
        Self::load_internal(content, rule_overrides, host, None, true)
    }

    /// Loads and cryptographically verifies a signed detection pack directory directly from disk (`P14`).
    pub fn load_signed_pack(
        pack_dir: &std::path::Path,
        trust_roots_path: &std::path::Path,
        expected_pack_id: &str,
        pack_mode: Mode,
        host: &HostProfile,
    ) -> Result<(Self, LoadReport), DetectError> {
        Self::load_signed_pack_with_overrides(
            pack_dir,
            trust_roots_path,
            expected_pack_id,
            pack_mode,
            BTreeMap::new(),
            host,
        )
    }

    /// Loads and verifies a signed detection pack directory with per-rule layer overrides.
    pub fn load_signed_pack_with_overrides(
        pack_dir: &std::path::Path,
        trust_roots_path: &std::path::Path,
        expected_pack_id: &str,
        pack_mode: Mode,
        rule_overrides: BTreeMap<String, Mode>,
        host: &HostProfile,
    ) -> Result<(Self, LoadReport), DetectError> {
        let (content, verified) = load_signed_detection_pack_from_dir(
            pack_dir,
            trust_roots_path,
            expected_pack_id,
            pack_mode,
        )?;
        Self::load_internal(
            &content,
            rule_overrides,
            host,
            Some(&verified.verified_rule_sha256s),
            false,
        )
    }

    pub(super) fn load_internal(
        content: &VerifiedDetectionContent,
        rule_overrides: BTreeMap<String, Mode>,
        host: &HostProfile,
        verified_rule_digests: Option<&BTreeSet<String>>,
        include_deprecated: bool,
    ) -> Result<(Self, LoadReport), DetectError> {
        let max_mb = detections_max_mb_cached();
        let max_bytes = max_mb.saturating_mul(BYTES_PER_MIB);
        let total_bytes: usize = content.raw_rules_yaml.iter().map(String::len).sum();
        if total_bytes > max_bytes {
            return Err(DetectError::InvalidRule(format!(
                "detection pack size ({total_bytes} bytes) exceeds schema limit {max_bytes} bytes"
            )));
        }

        let mut rules = Vec::new();
        let mut loaded_ids = BTreeSet::new();
        let mut report = LoadReport::default();
        let mut max_span: i64 = 3_600;

        for (idx, raw) in content.raw_rules_yaml.iter().enumerate() {
            match parse_sigma_rule_for_pack(raw, &content.pack_id, verified_rule_digests) {
                Ok(rule) => {
                    if rule.status == SigmaStatus::Deprecated && !include_deprecated {
                        report.skipped_rules.push(SkippedRule {
                            rule_id: rule.rule_id,
                            reason: "could not evaluate: deprecated rules are replay-only".into(),
                        });
                        continue;
                    }
                    if !scope_permits_rule(host.scope, rule.scope) {
                        report.skipped_rules.push(SkippedRule {
                            rule_id: rule.rule_id,
                            reason: SKIP_REASON_PLACEMENT.into(),
                        });
                        continue;
                    }
                    if !loaded_ids.insert(rule.rule_id.clone()) {
                        report.skipped_rules.push(SkippedRule {
                            rule_id: rule.rule_id,
                            reason: "could not evaluate: duplicate rule_id".into(),
                        });
                        continue;
                    }
                    match compile_sigma_rule(&rule, host) {
                        Ok(compiled) => {
                            if let Some(corr) = &compiled.rule.correlation {
                                let span_i64 =
                                    i64::try_from(corr.timespan_secs).unwrap_or(i64::MAX);
                                max_span = max_span.max(span_i64);
                            }
                            report.loaded_rules.push(compiled.rule.rule_id.clone());
                            rules.push(compiled);
                        }
                        Err(err) => {
                            loaded_ids.remove(&rule.rule_id);
                            report.skipped_rules.push(SkippedRule {
                                rule_id: rule.rule_id,
                                reason: format!("could not evaluate: {err}"),
                            });
                        }
                    }
                }
                Err(err) => {
                    report.skipped_rules.push(SkippedRule {
                        rule_id: format!("rule-index-{idx}"),
                        reason: format!("could not evaluate: {err}"),
                    });
                }
            }
        }

        Ok((
            Self {
                rules,
                loaded_ids,
                pack_mode: content.pack_mode,
                rule_overrides,
                experimental_hits: BTreeMap::new(),
                host: host.clone(),
                state: DetectState::default(),
                executor: ResponseExecutor::default(),
                fleet_active_devices: 1,
                max_rule_timespan_secs: max_span,
            },
            report,
        ))
    }

    pub fn set_fleet_active_devices(&mut self, count: usize) {
        self.fleet_active_devices = count.max(1);
    }

    pub fn record_backlog_metrics(
        &self,
        queued_events: usize,
        lag_ms: i64,
        observed_at: Timestamp,
        out: &mut DetectOutput,
    ) {
        emit_detect_lag_finding(
            &self.host.device_id,
            &self.host.device_name,
            queued_events,
            lag_ms,
            observed_at,
            out,
        );
    }

    fn process_matched_rule(
        &mut self,
        compiled: &CompiledSigmaRule,
        ev: &EventView<'_>,
        out: &mut DetectOutput,
    ) {
        let rule = &compiled.rule;
        let Some(corr) = &rule.correlation else {
            let bucket = ev
                .observed_at
                .as_second()
                .checked_div(DEFAULT_SINGLE_DEDUP_BUCKET_SECS)
                .unwrap_or(0);
            let grp = format!(
                "{}:{}:{}:{}",
                ev.session_id.len(),
                ev.session_id,
                ev.target.len(),
                ev.target
            );
            let dedup_key =
                compute_scoped_dedup_key(ev.organisation_id, &rule.rule_id, &grp, bucket);
            if insert_bounded_dedup_key(&mut self.state, dedup_key.clone()) {
                self.emit_rule_finding(compiled, ev, &dedup_key, out);
            }
            return;
        };

        let container_key = correlation_container_key(corr, &rule.rule_id, ev);
        if !self.state.by_lineage.contains_key(&container_key)
            && self.state.by_lineage.len() >= MAX_ENGINE_LINEAGES
            && let Some(oldest) = self
                .state
                .by_lineage
                .iter()
                .min_by_key(|(_, lin)| {
                    lin.entries
                        .iter()
                        .map(|e| e.observed_sec)
                        .max()
                        .unwrap_or(i64::MIN)
                })
                .map(|(k, _)| k.clone())
        {
            self.state.by_lineage.remove(&oldest);
        }
        let hit_rule_key = derive_hit_rule_key(compiled, ev);
        let outcome = {
            let lineage_state = self
                .state
                .by_lineage
                .entry(container_key.clone())
                .or_default();
            record_and_evaluate_correlation(lineage_state, &rule.rule_id, hit_rule_key, corr, ev)
        };
        if outcome.overflow_triggered_now {
            emit_state_overflow_finding(&mut self.state, ev, &rule.rule_id, &container_key, out);
        }
        if outcome.matched {
            let win = i64::try_from(corr.timespan_secs.max(1)).unwrap_or(1);
            let bucket = ev.observed_at.as_second().checked_div(win).unwrap_or(0);
            let dedup_key = compute_scoped_dedup_key(
                ev.organisation_id,
                &rule.rule_id,
                &outcome.group_key,
                bucket,
            );
            if insert_bounded_dedup_key(&mut self.state, dedup_key.clone()) {
                self.emit_rule_finding(compiled, ev, &dedup_key, out);
            }
        }
    }

    fn emit_rule_finding(
        &mut self,
        compiled: &CompiledSigmaRule,
        ev: &EventView<'_>,
        dedup_key: &str,
        out: &mut DetectOutput,
    ) {
        let rule = &compiled.rule;
        let effective_mode =
            resolve_rule_effective_mode(rule, self.pack_mode, &self.rule_overrides);
        out.dedup_keys.push(dedup_key.to_owned());
        if rule.status == SigmaStatus::Experimental {
            let count = self
                .experimental_hits
                .get(&rule.rule_id)
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            self.experimental_hits.insert(rule.rule_id.clone(), count);
            let delta = out
                .experimental_hits
                .entry(rule.rule_id.clone())
                .or_insert(0);
            *delta = delta.saturating_add(1);
            out.finding_dispositions
                .push(experimental_disposition(rule, effective_mode));
            return;
        }

        let finding = build_rule_finding(rule, ev, dedup_key, effective_mode);
        let finding_id = finding.id.clone();
        out.findings.push(finding);

        let mut response_simulated = true;
        if let Some(binding) = &rule.response {
            let effective_ceiling = rule.ceiling.clamp_by_origin(rule.status, rule.origin);
            let external_remediate_approved = self
                .host
                .remediate_approvers
                .get(&rule.rule_id)
                .is_some_and(|approver| {
                    let trimmed = approver.trim();
                    !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(rule.author.trim())
                });
            if let Ok(plan) = self.executor.evaluate_binding(&ResponsePlanRequest {
                rule_id: &rule.rule_id,
                dedup_key,
                binding,
                ceiling: effective_ceiling,
                pack_mode: effective_mode,
                device_id: ev.device_id,
                fleet_active_devices: self.fleet_active_devices,
                now_sec: ev.observed_at.as_second(),
                external_remediate_approved,
            }) {
                if plan.breaker_state == ResponseBreakerState::TrippedFleetShare {
                    out.coverage_gaps
                        .push("response.fleet-share-breaker".into());
                }
                response_simulated = plan.intent.simulated;
                out.response_intents.push(plan.intent);
            }
        }
        out.finding_dispositions.push(FindingDisposition {
            finding_id: Some(finding_id),
            rule_id: rule.rule_id.clone(),
            status: rule.status,
            finding_class: rule.finding_class,
            mode_applied: effective_mode,
            notification: classify_finding_notification(
                rule.status,
                rule.finding_class,
                effective_mode,
            ),
            response_simulated,
        });
    }
}

impl DetectionEngine for SigmaDetectionEngine {
    fn load(
        content: &VerifiedDetectionContent,
        host: &HostProfile,
    ) -> Result<(Self, LoadReport), DetectError> {
        Self::load_internal(content, BTreeMap::new(), host, None, false)
    }

    fn on_event(&mut self, ev: &EventView<'_>, out: &mut DetectOutput) {
        evaluate_builtin_rules(
            &mut self.state,
            &self.loaded_ids,
            self.pack_mode != Mode::Off,
            ev,
            out,
        );
        if self.pack_mode == Mode::Off && self.rule_overrides.is_empty() {
            return;
        }
        let matching_indices: Vec<usize> = self
            .rules
            .iter()
            .enumerate()
            .filter(|(_, compiled)| {
                resolve_rule_effective_mode(&compiled.rule, self.pack_mode, &self.rule_overrides)
                    != Mode::Off
                    && evaluate_compiled_rule(compiled, ev)
            })
            .map(|(i, _)| i)
            .collect();
        for idx in matching_indices {
            if let Some(compiled) = self.rules.get(idx).cloned() {
                self.process_matched_rule(&compiled, ev, out);
            }
        }
    }

    fn on_tick(&mut self, now: Timestamp, _out: &mut DetectOutput) {
        let now_sec = now.as_second();
        let cutoff = now_sec.saturating_sub(self.max_rule_timespan_secs);
        self.state.by_lineage.retain(|_, lineage| {
            lineage.entries.retain(|e| e.observed_sec >= cutoff);
            !lineage.entries.is_empty()
        });
        let probe_cutoff = now_sec.saturating_sub(JUDGE_PROBE_WINDOW_SECS);
        self.state.judge_probe_history.retain(|_, list| {
            list.retain(|(ts, _, _)| *ts >= probe_cutoff);
            !list.is_empty()
        });
        self.state
            .judge_probe_pending_future_sec
            .retain(|k, _| self.state.judge_probe_history.contains_key(k));
    }

    fn snapshot(&self) -> DetectState {
        let mut snap = self.state.clone();
        snap.breaker_hourly_devices = self.executor.snapshot_devices();
        snap
    }

    fn restore(&mut self, s: &DetectState) -> Result<(), DetectError> {
        validate_restored_state(s)?;
        let mut restored_exec = self.executor.clone();
        restored_exec.restore_devices(&s.breaker_hourly_devices)?;
        self.state = s.clone();
        self.executor = restored_exec;
        Ok(())
    }
}
