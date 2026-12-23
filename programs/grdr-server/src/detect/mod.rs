// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The server detect stage: it runs the signed detection pack over every action the server
//! ingests, whatever its verdict, and raises a Finding for each rule that matches
//! (`docs/design/13` section 7, `D-09`, `D-33`).

mod facts;
mod pack;
mod state;

#[cfg(test)]
mod rpc_tests;
#[cfg(test)]
mod tests;

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Mutex, PoisonError};

use jiff::Timestamp;

use grdr_core::analyze::classify_target;
use grdr_core::analyze::content::redact_sensitive_text;
use grdr_core::detect::engine::{SKIP_REASON_PLACEMENT, SigmaDetectionEngine};
use grdr_core::detect::modes::ResolvedDetectionPackModes;
use grdr_core::detect::types::{
    CODE_DETECT_STATE_RESTORE, DeploymentScope, DetectOutput, DetectionEngine as _, HostProfile,
    SkippedRule,
};
use grdr_core::session::SessionRuleState;
use grdr_crypto::sha256_hex;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_UNAUTHORIZED};
use grdr_model::proto_conv::is_valid_event_id;
use grdr_model::{
    ActionAttempt, BatchEventsInput, CodedError, DecisionReceipt, Finding, FindingClass,
    FindingLifecycle, FindingSeverity, Verdict, is_target_fingerprint, receipt_target_fingerprint,
    strip_control_and_bidi,
};
use grdr_schema::limits::ServerDetectLimits;

use self::facts::EventFacts;
pub(crate) use self::facts::ObservedAction;
use self::pack::ShippedPack;
use self::state::EventDecision;
pub(crate) use self::state::OrgDetectState;
use crate::auth::DEFAULT_TENANT;
use crate::store::{AppState, SERVER_ACTOR, StoreData, org_owns_record, receipt_matches_attempt};

/// Which rules of the shipped pack this server runs, and why it skips the others.
#[derive(Debug)]
pub(crate) struct DetectCoverage {
    pub(crate) pack_id: String,
    pub(crate) version: String,
    /// SHA-256 of the signed manifest payload (`manifest_sha256`).
    pub(crate) digest: String,
    pub(crate) loaded_rules: Vec<String>,
    /// Rules placed on the device only, because they read content the server never sees.
    pub(crate) device_only_rules: Vec<String>,
    /// Rules that could not run, with the engine's reason: a gap in coverage.
    pub(crate) gaps: Vec<SkippedRule>,
}

/// The time a batch is judged at, and how far ahead of it a device clock is believed.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DetectClock {
    pub(crate) now: Timestamp,
    pub(crate) max_future_skew_secs: u64,
}

/// Corrupt per-organisation detection state set aside for operator inspection before reset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QuarantinedDetectState {
    pub(crate) org_id: String,
    pub(crate) digest: String,
    pub(crate) encoded: String,
}

/// Outcome of evaluating one batch inside the caller's verified organisation.
#[derive(Debug, Default)]
pub(crate) struct DetectEvalReport {
    pub(crate) findings_created: usize,
    pub(crate) quarantined: Vec<QuarantinedDetectState>,
}

pub(crate) struct DetectHost {
    pack: ShippedPack,
    facts: EventFacts,
    limits: ServerDetectLimits,
    coverage: DetectCoverage,
    engines: Mutex<EngineCache>,
}

#[derive(Default)]
struct EngineCache {
    tick: u64,
    by_org: BTreeMap<String, CachedEngine>,
}

struct CachedEngine {
    modes: ResolvedDetectionPackModes,
    engine: SigmaDetectionEngine,
    last_used: u64,
}

impl DetectHost {
    pub(crate) fn load(limits: &ServerDetectLimits) -> Result<Self, CodedError> {
        let pack = ShippedPack::load()?;
        let facts = EventFacts::embedded()?;
        let (_, report) = SigmaDetectionEngine::load_with_overrides(
            &pack.content,
            BTreeMap::new(),
            &host_profile(DEFAULT_TENANT),
        )
        .map_err(CodedError::from)?;
        let (device_only, gaps): (Vec<_>, Vec<_>) = report
            .skipped_rules
            .into_iter()
            .partition(|skipped| skipped.reason == SKIP_REASON_PLACEMENT);
        let coverage = DetectCoverage {
            pack_id: pack.content.pack_id.clone(),
            version: pack.content.version.clone(),
            digest: pack.digest.clone(),
            loaded_rules: report.loaded_rules,
            device_only_rules: device_only.into_iter().map(|s| s.rule_id).collect(),
            gaps,
        };
        let host = Self {
            pack,
            facts,
            limits: limits.clone(),
            coverage,
            engines: Mutex::new(EngineCache::default()),
        };
        host.report_coverage();
        Ok(host)
    }

    fn report_coverage(&self) {
        let coverage = &self.coverage;
        for gap in &coverage.gaps {
            tracing::warn!(rule = %gap.rule_id, reason = %gap.reason, "Detection rule cannot run on this server");
        }
        tracing::info!(
            pack = %coverage.pack_id,
            version = %coverage.version,
            digest = %coverage.digest,
            loaded = coverage.loaded_rules.len(),
            device_only = coverage.device_only_rules.len(),
            gaps = coverage.gaps.len(),
            "Detection pack loaded"
        );
    }

    /// Judges `actions` strictly inside the verified `org_id` in session order and stores the
    /// Findings they raise in `data`. Rejects any action belonging to another organisation (or
    /// unbound when `!local`) before mutating state.
    pub(crate) fn evaluate(
        &self,
        data: &mut StoreData,
        org_id: &str,
        local: bool,
        mut actions: Vec<ObservedAction>,
        clock: DetectClock,
    ) -> Result<DetectEvalReport, CodedError> {
        if org_id.trim().is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Detection evaluation requires a non-empty organisation ID.",
                "Specify the verified caller organisation ID.",
            ));
        }
        for action in &actions {
            let attempt = &action.attempt;
            if !org_owns_record(data, org_id, &attempt.session_id, &attempt.device_id, local) {
                return Err(CodedError::new(
                    CODE_UNAUTHORIZED,
                    "Detection action does not belong to the caller organisation.",
                    "Submit actions strictly within the authenticated tenant organisation.",
                ));
            }
            self.validate_action_ids(attempt)?;
        }
        actions.sort_by_key(|action| action.attempt.timestamp);
        self.evaluate_org(data, org_id, &actions, clock)
    }

    fn validate_action_ids(&self, attempt: &ActionAttempt) -> Result<(), CodedError> {
        if !is_valid_event_id(&attempt.id, self.limits.max_id_bytes) {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Detection event ID is empty, too long, or contains disallowed characters.",
                "Provide a valid attempt ID within server.detect.max_id_bytes.",
            ));
        }
        if attempt.device_id.is_empty() || attempt.device_id.len() > self.limits.max_id_bytes {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Detection device ID is empty or exceeds server.detect.max_id_bytes.",
                "Provide a bounded device ID.",
            ));
        }
        if attempt.session_id.is_empty()
            || attempt.session_id.len() > self.limits.max_session_id_bytes
        {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Detection session ID is empty or exceeds server.detect.max_session_id_bytes.",
                "Provide a bounded session ID.",
            ));
        }
        Ok(())
    }

    fn evaluate_org(
        &self,
        data: &mut StoreData,
        org_id: &str,
        actions: &[ObservedAction],
        clock: DetectClock,
    ) -> Result<DetectEvalReport, CodedError> {
        let pack_id = self.pack.content.pack_id.as_str();
        let modes = data.detections.resolved_modes(org_id, pack_id)?;
        let mut org = data
            .detections
            .detect
            .get(org_id)
            .cloned()
            .unwrap_or_default();
        let mut cache = self.engines.lock().unwrap_or_else(PoisonError::into_inner);
        cache.tick = cache.tick.saturating_add(1);
        let stamp = cache.tick;
        let cached = match cache.by_org.entry(org_id.to_owned()) {
            Entry::Occupied(entry) => {
                let cached = entry.into_mut();
                if cached.modes != modes {
                    *cached = self.compile(org_id, modes, stamp)?;
                } else {
                    cached.last_used = stamp;
                }
                cached
            }
            Entry::Vacant(_) => {
                let compiled = self.compile(org_id, modes, stamp)?;
                let max_entries = self.limits.max_engines_cache;
                while cache.by_org.len() >= max_entries {
                    let Some(oldest) = cache
                        .by_org
                        .iter()
                        .min_by_key(|(_, entry)| entry.last_used)
                        .map(|(id, _)| id.clone())
                    else {
                        break;
                    };
                    cache.by_org.remove(&oldest);
                }
                cache.by_org.insert(org_id.to_owned(), compiled);
                match cache.by_org.get_mut(org_id) {
                    Some(slot) => slot,
                    None => {
                        return Err(CodedError::new(
                            CODE_DETECT_STATE_RESTORE,
                            "Detection engine cache entry missing after insertion.",
                            "Retry detection evaluation.",
                        ));
                    }
                }
            }
        };

        let mut report = DetectEvalReport::default();
        let mut raised: Vec<Finding> = Vec::new();
        if let Some((quarantined, finding)) = restore_org_state(
            &mut cached.engine,
            &mut org,
            org_id,
            &self.limits,
            clock.now,
        )? {
            report.quarantined.push(quarantined);
            raised.push(finding);
        }

        let org_suppressions: Vec<grdr_model::Suppression> = data
            .respond
            .suppressions
            .iter()
            .filter(|s| s.org_id == org_id)
            .cloned()
            .collect();
        let org_tunables: Vec<grdr_core::detect::tunables::TunableLayerOverride> = data
            .detections
            .tunable_overrides
            .iter()
            .filter(|o| o.org_id == org_id)
            .cloned()
            .collect();
        let org_device_groups = data.all_device_groups_for_org(org_id);
        {
            let tuning = cached.engine.tuning_mut();
            tuning.set_clock_now(clock.now);
            tuning.set_suppressions(org_suppressions);
            tuning.set_tunable_overrides(org_tunables);
            tuning.device_groups = org_device_groups;
        }

        let latest_believed = clock
            .now
            .as_second()
            .saturating_add(i64::try_from(clock.max_future_skew_secs).unwrap_or(i64::MAX));
        let mut sessions: BTreeMap<String, SessionRuleState> = BTreeMap::new();
        for action in actions {
            let attempt = &action.attempt;
            let decision = org.claim_event(
                &attempt.device_id,
                &attempt.id,
                action.verdict,
                &self.limits,
            );
            if decision == EventDecision::Skip {
                continue;
            }
            let observed_at =
                Timestamp::from_second(attempt.timestamp.as_second().min(latest_believed))
                    .unwrap_or(clock.now);
            let analysis = classify_target(attempt.action_class, &attempt.target);
            let session = sessions
                .entry(attempt.session_id.clone())
                .or_insert_with(|| org.session_state(&attempt.session_id));
            let labels = session_labels(session);
            let event = self
                .facts
                .event(org_id, action, &labels, &analysis, observed_at);
            let mut out = DetectOutput::default();
            cached.engine.on_event(&event.view(), &mut out);
            raised.extend(
                std::mem::take(&mut out.findings)
                    .into_iter()
                    .map(|finding| self.attribute(finding, &attempt.id)),
            );
            data.detections
                .record_output(org_id, pack_id, observed_at, &out);
            if matches!(decision, EventDecision::Evaluate { finalized: true })
                && let Some(verdict) = action.verdict
            {
                session.record_outcome_with_context(attempt, &analysis, verdict, None, None, false);
            }
        }
        let mut tick = DetectOutput::default();
        cached.engine.on_tick(clock.now, &mut tick);

        for updated in &cached.engine.tuning().suppressions {
            if let Some(slot) =
                data.respond.suppressions.iter_mut().find(|s| {
                    s.org_id == updated.org_id && s.suppression_id == updated.suppression_id
                })
            {
                slot.suppressed_count = slot.suppressed_count.max(updated.suppressed_count);
                if updated.last_matched_at.is_some() {
                    slot.last_matched_at = updated.last_matched_at;
                }
            }
        }

        org.engine = cached.engine.snapshot();
        let now_sec = clock.now.as_second();
        for (session_id, session) in &sessions {
            org.remember_session(session_id, session, now_sec, &self.limits);
        }
        data.detections.detect.insert(org_id.to_owned(), org);
        report.findings_created = store_findings(data, raised);
        Ok(report)
    }

    fn compile(
        &self,
        org_id: &str,
        modes: ResolvedDetectionPackModes,
        last_used: u64,
    ) -> Result<CachedEngine, CodedError> {
        let content = grdr_core::detect::types::VerifiedDetectionContent {
            pack_mode: modes.pack_mode,
            ..self.pack.content.clone()
        };
        let (engine, _) = SigmaDetectionEngine::load_with_overrides(
            &content,
            modes.rule_modes.clone(),
            &host_profile(org_id),
        )
        .map_err(CodedError::from)?;
        Ok(CachedEngine {
            modes,
            engine,
            last_used,
        })
    }

    /// Names the pack and sanitized event behind a Finding, and names its target by fingerprint:
    /// detection reads content the capture level seals, so no Finding may carry it.
    fn attribute(&self, mut finding: Finding, event_id: &str) -> Finding {
        let safe_event_id = safe_summary_event_id(event_id, self.limits.max_id_bytes);
        finding.summary = format!(
            "{} pack={}@{} event={safe_event_id}",
            finding.summary, self.pack.content.pack_id, self.pack.content.version
        );
        if !finding.target.is_empty() && !is_target_fingerprint(&finding.target) {
            finding.target = receipt_target_fingerprint(&finding.target);
        }
        finding
    }
}

impl AppState {
    pub(crate) fn detect_clock(&self, now: Timestamp) -> DetectClock {
        DetectClock {
            now,
            max_future_skew_secs: self.limits.server.ingest.max_skew_seconds,
        }
    }
}

/// The actions a device's batch carries: each attempt with the verdict of its receipt, and each
/// receipt whose attempt did not come with it (recovering stored attempts when available).
/// Rejects duplicate `attempt_id` receipts carrying conflicting verdicts in the same batch.
pub(crate) fn observe_batch(
    batch: &BatchEventsInput,
    existing_attempts: &[ActionAttempt],
    device_name: &str,
) -> Result<Vec<ObservedAction>, CodedError> {
    let mut verdicts: BTreeMap<&str, Verdict> = BTreeMap::new();
    for receipt in &batch.receipts {
        if let Some(previous) = verdicts.insert(receipt.attempt_id.as_str(), receipt.verdict)
            && previous != receipt.verdict
        {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Batch contains conflicting receipt verdicts for the same attempt ID.",
                "Send one consistent verdict per attempt ID.",
            ));
        }
    }
    let attempt_ids: BTreeSet<&str> = batch.attempts.iter().map(|a| a.id.as_str()).collect();
    let named = |mut attempt: ActionAttempt| {
        if attempt.device_name.is_empty() {
            device_name.clone_into(&mut attempt.device_name);
        }
        attempt
    };
    let attempts = batch.attempts.iter().map(|attempt| {
        let verdict = verdicts.get(attempt.id.as_str()).copied();
        ObservedAction::from_attempt(named(attempt.clone()), verdict)
    });
    let receipts = batch
        .receipts
        .iter()
        .filter(|receipt| !attempt_ids.contains(receipt.attempt_id.as_str()))
        .map(|receipt| {
            let stored = existing_attempts
                .iter()
                .find(|attempt| receipt_matches_attempt(attempt, receipt));
            match stored {
                Some(attempt) => {
                    ObservedAction::from_attempt(named(attempt.clone()), Some(receipt.verdict))
                }
                None => ObservedAction::from_receipt(receipt, device_name),
            }
        });
    Ok(attempts.chain(receipts).collect())
}

/// The action the server itself decided for a local Evaluate call.
pub(crate) fn observe_decision(
    attempt: &ActionAttempt,
    receipt: &DecisionReceipt,
) -> Vec<ObservedAction> {
    vec![ObservedAction::from_attempt(
        attempt.clone(),
        Some(receipt.verdict),
    )]
}

fn safe_summary_event_id(event_id: &str, max_chars: usize) -> String {
    let redacted = redact_sensitive_text(event_id);
    strip_control_and_bidi(&redacted, max_chars)
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect()
}

/// Validates and restores the engine windows and state kept for `org_id`. When invalid,
/// quarantines the corrupt blob, emits a Tamper finding, and resets state cleanly.
fn restore_org_state(
    engine: &mut SigmaDetectionEngine,
    org: &mut OrgDetectState,
    org_id: &str,
    limits: &ServerDetectLimits,
    now: Timestamp,
) -> Result<Option<(QuarantinedDetectState, Finding)>, CodedError> {
    let reason = match org.validate(limits) {
        Ok(()) => match engine.restore(&org.engine) {
            Ok(()) => return Ok(None),
            Err(err) => err.to_string(),
        },
        Err(err) => err.to_string(),
    };
    let encoded = serde_json::to_string(org).unwrap_or_else(|_| "{}".to_owned());
    let digest = sha256_hex(encoded.as_bytes());
    tracing::error!(org = %org_id, digest = %digest, error = %reason, "Detection state failed integrity check; quarantined and reset");
    *org = OrgDetectState::default();
    engine.restore(&org.engine).map_err(CodedError::from)?;
    let quarantined = QuarantinedDetectState {
        org_id: org_id.to_owned(),
        digest: digest.clone(),
        encoded,
    };
    let finding = Finding {
        id: format!("fnd_detect_corrupt_{digest}"),
        session_id: String::new(),
        device_id: SERVER_ACTOR.to_owned(),
        device_name: SERVER_ACTOR.to_owned(),
        agent_name: String::new(),
        class: FindingClass::Tamper,
        finding_class_other: None,
        severity: FindingSeverity::High,
        lifecycle: FindingLifecycle::Open,
        rule_id: None,
        title: "Detection state reset after integrity failure".into(),
        summary: format!(
            "{CODE_DETECT_STATE_RESTORE} Corrupt detection state was quarantined before reset."
        ),
        target: digest,
        detected_at: now,
    };
    Ok(Some((quarantined, finding)))
}

fn host_profile(org_id: &str) -> HostProfile {
    HostProfile {
        device_id: SERVER_ACTOR.to_owned(),
        device_name: SERVER_ACTOR.to_owned(),
        organisation_id: org_id.to_owned(),
        scope: DeploymentScope::Server,
        provenance_grade: 0,
        expand_vars: BTreeMap::new(),
        model_audit_passed: false,
        remediate_approvers: BTreeMap::new(),
    }
}

fn session_labels(session: &SessionRuleState) -> BTreeSet<String> {
    let mut labels = session.enforcing_cedar_labels();
    labels.extend(session.effective_extra_labels());
    labels
}

fn store_findings(data: &mut StoreData, findings: Vec<Finding>) -> usize {
    let mut existing: HashSet<String> = data.findings.iter().map(|f| f.id.clone()).collect();
    let mut stored = 0_usize;
    for finding in findings {
        if !existing.insert(finding.id.clone()) {
            continue;
        }
        data.findings.insert(0, finding);
        stored = stored.saturating_add(1);
    }
    stored
}
