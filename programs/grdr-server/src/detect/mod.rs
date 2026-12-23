// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The server detect stage: it runs the signed detection pack over every action the server
//! ingests, whatever its verdict, and raises a Finding for each rule that matches
//! (`docs/design/13` section 7, `D-09`, `D-33`).

mod evaluate;
mod facts;
mod pack;
mod state;

#[cfg(test)]
mod rpc_tests;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Mutex;

use jiff::Timestamp;

use grdr_core::analyze::content::redact_sensitive_text;
use grdr_core::detect::engine::{SKIP_REASON_PLACEMENT, SigmaDetectionEngine};
use grdr_core::detect::modes::ResolvedDetectionPackModes;
use grdr_core::detect::types::{
    CODE_DETECT_STATE_RESTORE, DeploymentScope, DetectionEngine as _, HostProfile, SkippedRule,
};
use grdr_core::session::SessionRuleState;
use grdr_crypto::sha256_hex;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{
    ActionAttempt, BatchEventsInput, CodedError, DecisionReceipt, Finding, FindingClass,
    FindingLifecycle, FindingSeverity, Verdict, strip_control_and_bidi,
};
use grdr_schema::limits::ServerDetectLimits;

use self::facts::EventFacts;
pub(crate) use self::facts::ObservedAction;
use self::pack::ShippedPack;
pub(crate) use self::state::OrgDetectState;
use crate::auth::DEFAULT_TENANT;
use crate::store::{AppState, SERVER_ACTOR, StoreData, receipt_matches_attempt};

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

    /// Names the pack and sanitized event behind a Finding, and keeps secrets out of its target.
    fn attribute(&self, mut finding: Finding, event_id: &str) -> Finding {
        let safe_event_id = safe_summary_event_id(event_id, self.limits.max_id_bytes);
        finding.summary = format!(
            "{} pack={}@{} event={safe_event_id}",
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
