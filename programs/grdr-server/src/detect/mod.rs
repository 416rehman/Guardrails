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
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use jiff::Timestamp;

use grdr_core::analyze::classify_target;
use grdr_core::analyze::content::redact_sensitive_text;
use grdr_core::detect::engine::{SKIP_REASON_PLACEMENT, SigmaDetectionEngine};
use grdr_core::detect::modes::ResolvedDetectionPackModes;
use grdr_core::detect::types::{
    DeploymentScope, DetectOutput, DetectState, DetectionEngine as _, HostProfile, SkippedRule,
};
use grdr_core::session::SessionRuleState;
use grdr_model::{ActionAttempt, BatchEventsInput, CodedError, DecisionReceipt, Finding, Verdict};

use self::facts::EventFacts;
pub(crate) use self::facts::ObservedAction;
use self::pack::ShippedPack;
pub(crate) use self::state::OrgDetectState;
use crate::auth::DEFAULT_TENANT;
use crate::store::{AppState, SERVER_ACTOR, StoreData};

/// Which rules of the shipped pack this server runs, and why it skips the others.
#[derive(Debug)]
pub(crate) struct DetectCoverage {
    pub(crate) pack_id: String,
    pub(crate) version: String,
    /// SHA-256 of the signed manifest, equal on every server and device carrying the same pack.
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

pub(crate) struct DetectHost {
    pack: ShippedPack,
    facts: EventFacts,
    coverage: DetectCoverage,
    engines: Mutex<BTreeMap<String, CachedEngine>>,
}

struct CachedEngine {
    modes: ResolvedDetectionPackModes,
    engine: SigmaDetectionEngine,
}

impl DetectHost {
    pub(crate) fn load() -> Result<Self, CodedError> {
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
            coverage,
            engines: Mutex::new(BTreeMap::new()),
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

    /// Judges `actions` in session order and stores the Findings they raise in `data`.
    /// Returns how many new Findings were raised. `data` is changed only on success.
    pub(crate) fn evaluate(
        &self,
        data: &mut StoreData,
        actions: Vec<ObservedAction>,
        clock: DetectClock,
    ) -> Result<usize, CodedError> {
        let mut by_org: BTreeMap<String, Vec<ObservedAction>> = BTreeMap::new();
        for action in actions {
            let attempt = &action.attempt;
            let org_id = data
                .org_for_record(&attempt.session_id, &attempt.device_id)
                .to_owned();
            by_org.entry(org_id).or_default().push(action);
        }
        let mut raised = 0_usize;
        for (org_id, mut org_actions) in by_org {
            org_actions.sort_by_key(|action| action.attempt.timestamp);
            raised =
                raised.saturating_add(self.evaluate_org(data, &org_id, &org_actions, clock)?);
        }
        Ok(raised)
    }

    fn evaluate_org(
        &self,
        data: &mut StoreData,
        org_id: &str,
        actions: &[ObservedAction],
        clock: DetectClock,
    ) -> Result<usize, CodedError> {
        let pack_id = self.pack.content.pack_id.as_str();
        let modes = data.detections.resolved_modes(org_id, pack_id)?;
        let mut org = data
            .detections
            .detect
            .get(org_id)
            .cloned()
            .unwrap_or_default();
        let mut engines = self.engines.lock().unwrap_or_else(PoisonError::into_inner);
        let cached = match engines.entry(org_id.to_owned()) {
            Entry::Occupied(entry) => {
                let cached = entry.into_mut();
                if cached.modes != modes {
                    *cached = self.compile(org_id, modes)?;
                }
                cached
            }
            Entry::Vacant(entry) => entry.insert(self.compile(org_id, modes)?),
        };
        restore_windows(&mut cached.engine, &mut org, org_id)?;

        let latest_believed = clock
            .now
            .as_second()
            .saturating_add(i64::try_from(clock.max_future_skew_secs).unwrap_or(i64::MAX));
        let mut sessions: BTreeMap<String, SessionRuleState> = BTreeMap::new();
        let mut raised: Vec<Finding> = Vec::new();
        let mut newest = Timestamp::MIN;
        for action in actions {
            let attempt = &action.attempt;
            if !org.first_sight(&attempt.id) {
                continue;
            }
            let observed_at =
                Timestamp::from_second(attempt.timestamp.as_second().min(latest_believed))
                    .unwrap_or(clock.now);
            newest = newest.max(observed_at);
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
            session.record_outcome_with_context(
                attempt,
                &analysis,
                action.verdict.unwrap_or(Verdict::StepUp),
                None,
                None,
                action.verdict.is_none(),
            );
        }
        let mut tick = DetectOutput::default();
        cached.engine.on_tick(newest, &mut tick);

        org.engine = cached.engine.snapshot();
        for (session_id, session) in &sessions {
            org.remember_session(session_id, session, newest.as_second());
        }
        data.detections.detect.insert(org_id.to_owned(), org);
        Ok(store_findings(data, raised))
    }

    fn compile(
        &self,
        org_id: &str,
        modes: ResolvedDetectionPackModes,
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
        Ok(CachedEngine { modes, engine })
    }

    /// Names the pack and the event behind a Finding, and keeps secrets out of its target.
    fn attribute(&self, mut finding: Finding, event_id: &str) -> Finding {
        finding.summary = format!(
            "{} pack={}@{} event={event_id}",
            finding.summary, self.pack.content.pack_id, self.pack.content.version
        );
        finding.target = redact_sensitive_text(&finding.target);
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
/// receipt whose attempt did not come with it.
pub(crate) fn observe_batch(batch: &BatchEventsInput, device_name: &str) -> Vec<ObservedAction> {
    let verdicts: BTreeMap<&str, Verdict> = batch
        .receipts
        .iter()
        .map(|receipt| (receipt.attempt_id.as_str(), receipt.verdict))
        .collect();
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
        .map(|receipt| ObservedAction::from_receipt(receipt, device_name));
    attempts.chain(receipts).collect()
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

/// Hands the engine the windows kept for the organisation. Windows the store cannot restore are
/// logged and start afresh, so one corrupt snapshot cannot stop an organisation's ingest.
fn restore_windows(
    engine: &mut SigmaDetectionEngine,
    org: &mut OrgDetectState,
    org_id: &str,
) -> Result<(), CodedError> {
    let Err(err) = engine.restore(&org.engine) else {
        return Ok(());
    };
    tracing::error!(org = %org_id, error = %err, "Detection windows could not be restored; they start afresh");
    org.engine = DetectState::default();
    engine.restore(&org.engine).map_err(CodedError::from)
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
    let mut stored = 0_usize;
    for finding in findings {
        if data
            .findings
            .iter()
            .any(|existing| existing.id == finding.id)
        {
            continue;
        }
        data.findings.insert(0, finding);
        stored = stored.saturating_add(1);
    }
    stored
}
