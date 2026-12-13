// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Real-time detection bridge wrapping `SigmaDetectionEngine`, `IntelIndex`, and `DetectorPort`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use grdr_agents::AgentCatalogue;
use grdr_core::analyze::classify_target;
use grdr_core::analyze::content::{FindingDetectorKind, scan_deterministic_content_with_key};
use grdr_core::detect::engine::SigmaDetectionEngine;
use grdr_core::detect::types::{
    DeploymentScope, DetectOutput, DetectState, DetectionEngine, EventView, HostProfile,
    VerifiedDetectionContent,
};
use grdr_crypto::fill_random;
use grdr_intel::index::{IntelCircuitBreaker, IntelIndex};
use grdr_model::{
    ActionAttempt, ActionClass, CodedError, ControlPoint, DataClass, Finding, FindingClass,
    FindingLifecycle, FindingSeverity, InstallProfile, Mode, ProvenanceSource, Verdict,
};
use grdr_ports::{
    CaptureScope, ConfidenceMethod, DetectedSpan, DetectorCoverageStatus, DetectorFact,
    DetectorInput, DetectorOutput, DetectorPort, DeterministicFactKind, FactOrigin,
};
use grdr_wire::messages::EngineForwardFrame;
use jiff::Timestamp;

use crate::infer_client::run_advisory_infer_check;
use crate::intel_match::{
    evaluate_intel_observables, load_intel_index, load_intel_indexes, pick_stricter,
    redact_target_for_finding,
};
use crate::types::{EngineError, IntelPackSource, IntelPacksSyncReport};

include!(concat!(env!("OUT_DIR"), "/embedded_packs.rs"));

pub(crate) const DETECTOR_ID_CONTENT: &str = "grdr.engine.deterministic-content.v1";

pub(crate) struct ContentGuardDetector {
    hmac_key: [u8; 32],
}

#[derive(Default)]
pub(crate) struct DetectionOutcome {
    pub(crate) escalated_verdict: Option<Verdict>,
    pub(crate) override_rule_id: Option<String>,
    pub(crate) override_reason: Option<String>,
    pub(crate) findings: Vec<Finding>,
}

pub(crate) struct DetectorBridge {
    host: HostProfile,
    install_profile: InstallProfile,
    default_mode: Mode,
    active_mode: Mode,
    rule_overrides: BTreeMap<String, Mode>,
    content_detector: ContentGuardDetector,
    sigma: SigmaDetectionEngine,
    intel_indexes: Vec<IntelIndex>,
    org_intel_indexes: Vec<IntelIndex>,
    breaker: IntelCircuitBreaker,
    agent_ids: BTreeSet<String>,
    infer_bin: Option<PathBuf>,
}

impl DetectorPort for ContentGuardDetector {
    fn detector_id(&self) -> &'static str {
        DETECTOR_ID_CONTENT
    }

    fn origin(&self) -> FactOrigin {
        FactOrigin::Deterministic
    }

    fn inspect(&self, input: &DetectorInput<'_>) -> Result<DetectorOutput, CodedError> {
        let report = scan_deterministic_content_with_key(input.bytes, &self.hmac_key);
        let mut facts = Vec::with_capacity(report.matches.len());
        for m in &report.matches {
            if m.sha256_hex.len() != 64 || m.span.end < m.span.start {
                continue;
            }
            let kind = match m.detector_kind {
                FindingDetectorKind::Secret => DeterministicFactKind::SecretType,
                FindingDetectorKind::Pii => DeterministicFactKind::PiiClass,
            };
            let class_value: String = m.label.chars().take(128).collect();
            if class_value.is_empty() {
                continue;
            }
            facts.push(DetectorFact::Deterministic {
                kind,
                class_value,
                confidence_bps: 9_500,
                span: DetectedSpan {
                    start_byte: m.span.start,
                    end_byte: m.span.end,
                    digest_sha256_hex: m.sha256_hex.clone(),
                },
                method: match m.detector_kind {
                    FindingDetectorKind::Secret => ConfidenceMethod::PrefixAndEntropy,
                    FindingDetectorKind::Pii => ConfidenceMethod::StructuralChecksum,
                },
            });
        }
        Ok(DetectorOutput {
            facts,
            decoded_layers: report.decoded_layers,
            coverage: DetectorCoverageStatus::Complete,
        })
    }
}

impl DetectorBridge {
    pub(crate) fn load(
        device_id: &str,
        device_name: &str,
        install_profile: InstallProfile,
        default_mode: Mode,
        infer_bin: Option<PathBuf>,
    ) -> Result<Self, EngineError> {
        let mut agent_binaries = Vec::new();
        let mut agent_ids = BTreeSet::new();
        if let Ok(catalogue) = AgentCatalogue::embedded() {
            for agent in catalogue.agents() {
                agent_ids.insert(agent.id.clone());
                for alias in &agent.aliases {
                    agent_ids.insert(alias.clone());
                }
                for bin in &agent.routes.binaries {
                    if !agent_binaries.contains(bin) {
                        agent_binaries.push(bin.clone());
                    }
                }
            }
        }

        let mut expand_vars = BTreeMap::new();
        expand_vars.insert("grdr_agent_images".to_owned(), agent_binaries);
        let host = HostProfile {
            device_id: device_id.to_owned(),
            device_name: device_name.to_owned(),
            organisation_id: "default".to_owned(),
            scope: DeploymentScope::Any,
            provenance_grade: 2,
            expand_vars,
            model_audit_passed: true,
            remediate_approvers: BTreeMap::new(),
        };

        let rule_overrides = BTreeMap::new();
        let sigma = load_sigma_engine(&host, default_mode, rule_overrides.clone())?;
        let intel_indexes = load_intel_indexes(EMBEDDED_INTEL_PACKS)?;
        let mut hmac_key = [0u8; 32];
        fill_random(&mut hmac_key)
            .map_err(|err| EngineError::SelfTestFailed(format!("content hmac key: {err}")))?;

        Ok(Self {
            host,
            install_profile,
            default_mode,
            active_mode: default_mode,
            rule_overrides,
            content_detector: ContentGuardDetector { hmac_key },
            sigma,
            intel_indexes,
            org_intel_indexes: Vec::new(),
            breaker: IntelCircuitBreaker::default(),
            agent_ids,
            infer_bin,
        })
    }

    pub(crate) const fn default_mode(&self) -> Mode {
        self.default_mode
    }

    pub(crate) fn reload_modes(
        &mut self,
        next_mode: Mode,
        next_overrides: BTreeMap<String, Mode>,
    ) -> Result<(), EngineError> {
        if next_mode == self.active_mode {
            if next_overrides != self.rule_overrides {
                self.sigma.set_rule_overrides(next_overrides.clone());
                self.rule_overrides = next_overrides;
            }
            return Ok(());
        }
        let saved = self.sigma.snapshot();
        let mut next = load_sigma_engine(&self.host, next_mode, next_overrides.clone())?;
        next.restore(&saved)
            .map_err(|err| EngineError::InvalidBundle(format!("sigma restore: {err}")))?;
        self.sigma = next;
        self.active_mode = next_mode;
        self.rule_overrides = next_overrides;
        Ok(())
    }

    pub(crate) fn sync_org_intel(&mut self, packs: &[IntelPackSource]) -> IntelPacksSyncReport {
        let mut indexes = Vec::with_capacity(packs.len());
        let mut refused = Vec::new();
        for pack in packs {
            match load_intel_index(&pack.name, &pack.pack_json) {
                Ok(index) => indexes.push(index),
                Err(_) => refused.push(pack.name.clone()),
            }
        }
        let report = IntelPacksSyncReport {
            loaded: indexes.len(),
            refused,
        };
        self.org_intel_indexes = indexes;
        report
    }

    pub(crate) fn snapshot_state(&self) -> DetectState {
        self.sigma.snapshot()
    }

    pub(crate) fn restore_state(&mut self, state: &DetectState) -> Result<(), EngineError> {
        self.sigma.restore(state).map_err(|err| {
            EngineError::InvalidBundle(format!("detect state restore failed: {err}"))
        })
    }

    pub(crate) fn is_known_agent(&self, agent: &str) -> bool {
        let lower = agent.trim().to_ascii_lowercase();
        !lower.is_empty() && self.agent_ids.contains(&lower)
    }

    pub(crate) fn inspect_attempt(
        &mut self,
        attempt: &ActionAttempt,
        fwd: &EngineForwardFrame,
        policy_verdict: Verdict,
        now_wall: Timestamp,
    ) -> DetectionOutcome {
        let mut outcome = DetectionOutcome::default();

        evaluate_intel_observables(
            self.intel_indexes.iter().chain(&self.org_intel_indexes),
            &mut self.breaker,
            attempt,
            fwd,
            now_wall,
            &mut outcome,
        );

        inspect_deterministic_content(
            &self.content_detector,
            attempt,
            &self.host.device_name,
            now_wall,
            &mut outcome,
        );

        run_sigma_rules(
            &mut self.sigma,
            &self.host,
            attempt,
            fwd,
            now_wall,
            &mut outcome,
        );

        if policy_verdict != Verdict::Deny
            && attempt.provenance == ProvenanceSource::Mediated
            && matches!(
                attempt.control_point,
                ControlPoint::McpBroker | ControlPoint::Proxy | ControlPoint::Gateway
            )
            && !attempt.target.trim().is_empty()
            && let Some(ref infer_path) = self.infer_bin
        {
            run_advisory_infer_check(
                infer_path,
                self.install_profile,
                attempt,
                now_wall,
                &self.host.device_name,
                &mut outcome.findings,
            );
        }

        outcome.escalated_verdict = match (outcome.escalated_verdict, policy_verdict) {
            (Some(Verdict::Deny), v) if v != Verdict::Deny => Some(Verdict::Deny),
            (Some(Verdict::StepUp), Verdict::Allow) => Some(Verdict::StepUp),
            _ => None,
        };
        outcome
    }
}

fn inspect_deterministic_content(
    detector: &ContentGuardDetector,
    attempt: &ActionAttempt,
    device_name: &str,
    now_wall: Timestamp,
    outcome: &mut DetectionOutcome,
) {
    let det_in = DetectorInput {
        session_id: &attempt.session_id,
        action_class: attempt.action_class,
        field_name: "target",
        bytes: attempt.target.as_bytes(),
        data_class: DataClass::Content,
        capture_scope: CaptureScope::HashOnly,
    };
    let Ok(det_out) = detector.inspect(&det_in) else {
        return;
    };
    for fact in &det_out.facts {
        let DetectorFact::Deterministic {
            kind,
            class_value,
            span,
            ..
        } = fact
        else {
            continue;
        };
        let is_secret = matches!(
            kind,
            DeterministicFactKind::SecretType | DeterministicFactKind::ContentSecret
        );
        if is_secret
            && matches!(
                attempt.action_class,
                ActionClass::NetRequest
                    | ActionClass::NetConnect
                    | ActionClass::LlmRequest
                    | ActionClass::McpCall
            )
        {
            outcome.escalated_verdict =
                pick_stricter(outcome.escalated_verdict, Some(Verdict::StepUp));
            if outcome.override_rule_id.is_none() {
                outcome.override_rule_id = Some("grdr.det.core.r16.secret-in-outbound".to_owned());
                outcome.override_reason = Some(format!(
                    "Detected secret class `{class_value}` in outbound action."
                ));
            }
        }
        outcome.findings.push(Finding {
            organisation: None,
            id: format!("fnd_dlp_{}_{}", attempt.id, span.start_byte),
            session_id: attempt.session_id.clone(),
            device_id: attempt.device_id.clone(),
            device_name: device_name.to_owned(),
            agent_name: attempt.agent_name.clone(),
            class: FindingClass::PolicyViolation,
            finding_class_other: None,
            severity: if is_secret {
                FindingSeverity::High
            } else {
                FindingSeverity::Medium
            },
            lifecycle: FindingLifecycle::Open,
            rule_id: Some(format!("grdr.dlp.{class_value}")),
            title: format!("Deterministic content finding ({class_value})"),
            summary: format!(
                "Matched `{class_value}` on `{}`",
                attempt.action_class.as_str()
            ),
            target: redact_target_for_finding(&attempt.target, is_secret),
            detected_at: now_wall,
        });
    }
}

fn run_sigma_rules(
    sigma: &mut SigmaDetectionEngine,
    host: &HostProfile,
    attempt: &ActionAttempt,
    fwd: &EngineForwardFrame,
    now_wall: Timestamp,
    outcome: &mut DetectionOutcome,
) {
    let analysis = classify_target(attempt.action_class, &attempt.target);
    let mut list_fields: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let target_classes = derive_target_classes(attempt, &analysis.risk_tags);
    if !target_classes.is_empty() {
        list_fields.insert("target.classes", target_classes);
    }
    let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
    fields.insert("action_class", attempt.action_class.as_str());
    fields.insert(
        "actor.lineage",
        if attempt.agent_name.trim().is_empty() {
            "human"
        } else {
            "agent"
        },
    );
    fields.insert("target", attempt.target.as_str());
    if !fwd.tool_name.trim().is_empty() {
        fields.insert("tool.name", fwd.tool_name.as_str());
    }
    match attempt.action_class {
        ActionClass::Exec | ActionClass::Elevate => {
            fields.insert("CommandLine", attempt.target.as_str());
            fields.insert("exec.argv", attempt.target.as_str());
        }
        ActionClass::FileRead
        | ActionClass::FileWrite
        | ActionClass::FileDelete
        | ActionClass::ConfigChange => {
            fields.insert("TargetFilename", attempt.target.as_str());
            fields.insert("file.path", attempt.target.as_str());
        }
        ActionClass::NetConnect
        | ActionClass::NetRequest
        | ActionClass::LlmRequest
        | ActionClass::McpConnect
        | ActionClass::McpCall => {
            fields.insert("net.url", attempt.target.as_str());
        }
        ActionClass::CredUse
        | ActionClass::AgentSpawn
        | ActionClass::UiAct
        | ActionClass::DataFlow => {}
    }
    let category = match attempt.action_class {
        ActionClass::Exec | ActionClass::AgentSpawn | ActionClass::Elevate => "process",
        ActionClass::FileRead
        | ActionClass::FileWrite
        | ActionClass::FileDelete
        | ActionClass::ConfigChange => "file",
        ActionClass::NetConnect | ActionClass::NetRequest | ActionClass::LlmRequest => "network",
        ActionClass::McpConnect | ActionClass::McpCall => "mcp",
        ActionClass::CredUse | ActionClass::UiAct | ActionClass::DataFlow => "guardrails",
    };
    let service = match attempt.control_point {
        ControlPoint::Hook => "hook",
        ControlPoint::McpBroker => "mcp",
        ControlPoint::Proxy => "proxy",
        ControlPoint::Sandbox => "sandbox",
        ControlPoint::Sensor => "sensor",
        ControlPoint::Browser => "browser",
        ControlPoint::Gateway => "gateway",
        ControlPoint::Connector => "connector",
    };
    let ev = EventView {
        event_id: &attempt.id,
        session_id: &attempt.session_id,
        root_session_id: &attempt.session_id,
        organisation_id: &host.organisation_id,
        device_id: &attempt.device_id,
        device_name: &host.device_name,
        agent_name: &attempt.agent_name,
        observed_at: now_wall,
        action_class: attempt.action_class,
        category,
        service,
        target: &attempt.target,
        provenance_grade: attempt.provenance.evidence_grade(),
        fields,
        list_fields,
    };
    let mut out = DetectOutput::default();
    sigma.on_event(&ev, &mut out);
    for mut finding in out.findings {
        finding.target = redact_target_for_finding(&finding.target, false);
        outcome.findings.push(finding);
    }
    for intent in &out.response_intents {
        if intent.simulated {
            continue;
        }
        let next_v = if intent.verbs.iter().any(|v| v == "hold-for-grant") {
            Some(Verdict::StepUp)
        } else if intent.mode_applied >= Mode::Block
            && intent.verbs.iter().any(|v| v != "capture-evidence")
        {
            Some(Verdict::Deny)
        } else {
            None
        };
        outcome.escalated_verdict = pick_stricter(outcome.escalated_verdict, next_v);
        if next_v.is_some() && outcome.override_rule_id.is_none() {
            outcome.override_rule_id = Some(intent.rule_id.clone());
            outcome.override_reason = Some(format!(
                "Detection rule `{}` triggered containment intent.",
                intent.rule_id
            ));
        }
    }
}

fn derive_target_classes<'a>(attempt: &ActionAttempt, tags: &'a [String]) -> Vec<&'a str> {
    let mut out: Vec<&'a str> = tags.iter().map(String::as_str).collect();
    if matches!(
        attempt.action_class,
        ActionClass::FileRead | ActionClass::CredUse
    ) {
        let lower = attempt.target.to_ascii_lowercase();
        if (lower.contains(".ssh") || lower.contains(".aws") || lower.contains("id_rsa"))
            && !out.contains(&"credential-store")
        {
            out.push("credential-store");
        }
    }
    out
}

fn load_sigma_engine(
    host: &HostProfile,
    pack_mode: Mode,
    rule_overrides: BTreeMap<String, Mode>,
) -> Result<SigmaDetectionEngine, EngineError> {
    let raw_rules_yaml: Vec<String> = EMBEDDED_DETECTION_RULES
        .iter()
        .map(|(_, body)| (*body).to_owned())
        .collect();
    let content = VerifiedDetectionContent {
        pack_id: EMBEDDED_DETECTION_PACK_ID.to_owned(),
        version: EMBEDDED_DETECTION_PACK_VERSION.to_owned(),
        raw_rules_yaml,
        pack_mode,
    };
    let (sigma, _report) =
        SigmaDetectionEngine::load_with_overrides(&content, rule_overrides, host)
            .map_err(|err| EngineError::InvalidBundle(format!("sigma load: {err}")))?;
    Ok(sigma)
}
