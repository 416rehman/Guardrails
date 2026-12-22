// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Generated telemetry for attribution regression tests.

use std::collections::BTreeSet;

use grdr_agents::{AgentCatalogue, HostPlatform};
use grdr_crypto::hmac_sha256_hex;
use grdr_model::ActionClass;
use grdr_schema::limits::load_embedded_limits;
use grdr_session_join::{
    ActorOriginCandidate, AttributionScope, EffectOriginRole, EvidenceGrade,
    ExpectationConsumption, ExpectationMultiplicity, HostAttributionPolicy, HostExclusivity,
    HumanDisqualifier, K4MatchKind, ObservedEffect, ProcessKey, SharedHostBindingMode,
    SharedHostEffectInput, ToolExpectation,
};

use crate::s08_adversarial::build_adversarial_run;
use crate::s08_attribution::{
    HostAttributionVerdict, HostScenarioSuite, S08Scorecard, evaluate_host_suite,
    verify_catalogue_against_scorecard,
};
use crate::s08_core_scenarios::{
    build_parallel_identical_run, build_shared_credential_run, build_shared_terminal_run,
};
use crate::s08_scenario_families::{
    build_brokered_hop_run, build_detached_process_run, build_human_pasting_run,
    build_influenced_run, build_separate_terminals_run, build_subagent_run,
};
use crate::{ConformanceError, ScenarioCategory, ScenarioOutcome, ScenarioResult};

const ORACLE_HMAC_KEY: &[u8] = b"grdr-s08-shared-host-harness-v1";
const BASE_DECISION_MS: u64 = 100_000;
const RUN_STRIDE_MS: u64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecTagChannel {
    KernelExecEvent,
    RegisteredLauncherStamp,
    UserModeOnly,
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolSpawnTopology {
    DirectAgentChild,
    SharedIntegratedTerminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HumanEntryVisibility {
    KernelLineageAndHops,
    UserPolledNoHopVisibility,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialIsolationMode {
    BrokeredPerSession,
    SharedHumanCredential,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostTelemetryProfile {
    pub agent_id: String,
    pub surface: String,
    pub shared_host: String,
    pub platform: HostPlatform,
    pub exec_tag_channel: ExecTagChannel,
    pub tool_spawn_topology: ToolSpawnTopology,
    pub human_entry_visibility: HumanEntryVisibility,
    pub credential_isolation: CredentialIsolationMode,
    pub binding_mode: SharedHostBindingMode,
}

#[must_use]
pub fn default_s08_profiles() -> Vec<HostTelemetryProfile> {
    vec![
        HostTelemetryProfile {
            agent_id: "claude-code".into(),
            surface: "ide-extension".into(),
            shared_host: "vscode".into(),
            platform: HostPlatform::Linux,
            exec_tag_channel: ExecTagChannel::KernelExecEvent,
            tool_spawn_topology: ToolSpawnTopology::DirectAgentChild,
            human_entry_visibility: HumanEntryVisibility::KernelLineageAndHops,
            credential_isolation: CredentialIsolationMode::BrokeredPerSession,
            binding_mode: SharedHostBindingMode::StrictK5AndDirectChild,
        },
        HostTelemetryProfile {
            agent_id: "github-copilot".into(),
            surface: "ide-extension".into(),
            shared_host: "vscode".into(),
            platform: HostPlatform::Linux,
            exec_tag_channel: ExecTagChannel::Absent,
            tool_spawn_topology: ToolSpawnTopology::SharedIntegratedTerminal,
            human_entry_visibility: HumanEntryVisibility::KernelLineageAndHops,
            credential_isolation: CredentialIsolationMode::SharedHumanCredential,
            binding_mode: SharedHostBindingMode::StrictK5AndDirectChild,
        },
        HostTelemetryProfile {
            agent_id: "claude-code".into(),
            surface: "ide-extension".into(),
            shared_host: "vscode".into(),
            platform: HostPlatform::Macos,
            exec_tag_channel: ExecTagChannel::UserModeOnly,
            tool_spawn_topology: ToolSpawnTopology::DirectAgentChild,
            human_entry_visibility: HumanEntryVisibility::UserPolledNoHopVisibility,
            credential_isolation: CredentialIsolationMode::SharedHumanCredential,
            binding_mode: SharedHostBindingMode::StrictK5AndDirectChild,
        },
        HostTelemetryProfile {
            agent_id: "github-copilot".into(),
            surface: "ide-extension".into(),
            shared_host: "vscode".into(),
            platform: HostPlatform::Macos,
            exec_tag_channel: ExecTagChannel::Absent,
            tool_spawn_topology: ToolSpawnTopology::SharedIntegratedTerminal,
            human_entry_visibility: HumanEntryVisibility::UserPolledNoHopVisibility,
            credential_isolation: CredentialIsolationMode::SharedHumanCredential,
            binding_mode: SharedHostBindingMode::StrictK5AndDirectChild,
        },
        HostTelemetryProfile {
            agent_id: "claude-code".into(),
            surface: "ide-extension".into(),
            shared_host: "vscode".into(),
            platform: HostPlatform::Windows,
            exec_tag_channel: ExecTagChannel::Absent,
            tool_spawn_topology: ToolSpawnTopology::DirectAgentChild,
            human_entry_visibility: HumanEntryVisibility::KernelLineageAndHops,
            credential_isolation: CredentialIsolationMode::SharedHumanCredential,
            binding_mode: SharedHostBindingMode::StrictK5AndDirectChild,
        },
        HostTelemetryProfile {
            agent_id: "github-copilot".into(),
            surface: "ide-extension".into(),
            shared_host: "vscode".into(),
            platform: HostPlatform::Windows,
            exec_tag_channel: ExecTagChannel::Absent,
            tool_spawn_topology: ToolSpawnTopology::SharedIntegratedTerminal,
            human_entry_visibility: HumanEntryVisibility::KernelLineageAndHops,
            credential_isolation: CredentialIsolationMode::SharedHumanCredential,
            binding_mode: SharedHostBindingMode::StrictK5AndDirectChild,
        },
    ]
}

#[must_use]
pub fn build_host_suite_from_profile(
    profile: &HostTelemetryProfile,
    runs_per_family: usize,
) -> HostScenarioSuite {
    let mut runs = Vec::with_capacity(runs_per_family.saturating_mul(10));
    for idx in 0..runs_per_family {
        runs.push(build_parallel_identical_run(profile, idx));
        runs.push(build_shared_terminal_run(profile, idx));
        runs.push(build_shared_credential_run(profile, idx));
        runs.push(build_separate_terminals_run(profile, idx));
        runs.push(build_human_pasting_run(profile, idx));
        runs.push(build_detached_process_run(profile, idx));
        runs.push(build_subagent_run(profile, idx));
        runs.push(build_influenced_run(profile, idx));
        runs.push(build_brokered_hop_run(profile, idx));
        runs.push(build_adversarial_run(profile, idx));
    }
    HostScenarioSuite {
        agent_id: profile.agent_id.clone(),
        surface: profile.surface.clone(),
        shared_host: profile.shared_host.clone(),
        platform: profile.platform,
        host_policy: HostAttributionPolicy::shared_host(
            AttributionScope::PerAction,
            EvidenceGrade::Grade2,
            profile.binding_mode,
        ),
        runs,
    }
}

pub fn run_s08_fixture_scorecard() -> Result<S08Scorecard, ConformanceError> {
    let limits = load_embedded_limits().map_err(|e| ConformanceError::ScenarioFailed {
        scenario_id: "S08-LIMITS".into(),
        detail: e.to_string(),
    })?;
    let attr_limits = limits.endpoint.attribution;
    let profiles = default_s08_profiles();
    let mut rows = Vec::with_capacity(profiles.len());
    for profile in &profiles {
        let suite = build_host_suite_from_profile(profile, attr_limits.min_runs_per_family);
        rows.push(evaluate_host_suite(&suite, &attr_limits)?);
    }
    Ok(S08Scorecard {
        thresholds: attr_limits,
        rows,
    })
}

pub fn run_s08_shared_host_attribution_checks() -> Result<Vec<ScenarioResult>, ConformanceError> {
    let scorecard = run_s08_fixture_scorecard()?;
    let catalogue = AgentCatalogue::embedded().map_err(|e| ConformanceError::ScenarioFailed {
        scenario_id: "S08-CAT".into(),
        detail: e.to_string(),
    })?;
    if let Err(drifts) = verify_catalogue_against_scorecard(
        &catalogue,
        &S08Scorecard {
            thresholds: scorecard.thresholds,
            rows: Vec::new(),
        },
    ) {
        let summary = drifts
            .iter()
            .map(|d| format!("{}[{}]: {}", d.agent_id, d.platform.as_str(), d.detail))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(ConformanceError::ScenarioFailed {
            scenario_id: "S08-03".into(),
            detail: summary,
        });
    }

    let linux_claude = scorecard
        .rows
        .iter()
        .find(|r| r.agent_id == "claude-code" && r.platform == HostPlatform::Linux)
        .ok_or_else(|| ConformanceError::ScenarioFailed {
            scenario_id: "S08-01".into(),
            detail: "missing Linux claude-code scorecard row".into(),
        })?;
    if linux_claude.verdict != HostAttributionVerdict::PerActionQualified {
        return Err(ConformanceError::ScenarioFailed {
            scenario_id: "S08-01".into(),
            detail: format!(
                "Linux claude-code fixture missed its expected verdict: {:?}",
                linux_claude.verdict
            ),
        });
    }

    let linux_copilot = scorecard
        .rows
        .iter()
        .find(|r| r.agent_id == "github-copilot" && r.platform == HostPlatform::Linux)
        .ok_or_else(|| ConformanceError::ScenarioFailed {
            scenario_id: "S08-02".into(),
            detail: "missing Linux github-copilot scorecard row".into(),
        })?;
    if !matches!(
        linux_copilot.verdict,
        HostAttributionVerdict::InstanceLevelRequired { .. }
    ) {
        return Err(ConformanceError::ScenarioFailed {
            scenario_id: "S08-02".into(),
            detail: "Linux github-copilot shared terminal unexpectedly qualified per-action".into(),
        });
    }

    Ok(vec![
        ScenarioResult {
            id: "S08-01".into(),
            category: ScenarioCategory::SharedHostAttribution,
            title: "Attribution fixture checks for Linux VS Code telemetry profiles".into(),
            outcome: ScenarioOutcome::Pass,
            detail: format!(
                "claude-code linux precision={}bp undetermined={}bp recall={}bp forged={}; github-copilot linux verdict=instance-level",
                linux_claude.per_action_precision_bp,
                linux_claude.undetermined_rate_bp,
                linux_claude.agent_recall_bp,
                linux_claude.forged_evidence_accepted
            ),
        },
        ScenarioResult {
            id: "S08-02".into(),
            category: ScenarioCategory::SharedHostAttribution,
            title: "Shared hosts without recorded results ship at instance level".into(),
            outcome: ScenarioOutcome::Pass,
            detail: format!(
                "checked {} shared host entries for unsupported per-action scope",
                catalogue.shared_host_entries().len()
            ),
        },
    ])
}

pub(crate) fn hmac_val(label: &str) -> String {
    hmac_sha256_hex(ORACLE_HMAC_KEY, label.as_bytes())
}

pub(crate) fn pkey(platform: HostPlatform, pid: u32, start_ns: u64) -> ProcessKey {
    ProcessKey {
        boot_id: format!("boot-{}", platform.as_str()),
        pid,
        start_time_ns: start_ns,
        exec_generation: 1,
    }
}

pub(crate) fn run_base_ms(idx: usize) -> u64 {
    let n = u64::try_from(idx).unwrap_or(0);
    BASE_DECISION_MS.saturating_add(n.saturating_mul(RUN_STRIDE_MS))
}

pub(crate) fn agent_role(topology: ToolSpawnTopology) -> EffectOriginRole {
    match topology {
        ToolSpawnTopology::DirectAgentChild => EffectOriginRole::AgentDirectChild,
        ToolSpawnTopology::SharedIntegratedTerminal => EffectOriginRole::HostDescendant,
    }
}

pub(crate) fn apply_exec_tag(
    effect: &mut ObservedEffect,
    channel: ExecTagChannel,
    sid: &str,
    tc: &str,
) {
    match channel {
        ExecTagChannel::KernelExecEvent => {
            effect.k3_tag_kernel = Some((sid.to_owned(), tc.to_owned()));
        }
        ExecTagChannel::RegisteredLauncherStamp => {
            effect.registered_stamp_session = Some(sid.to_owned());
            effect.k3_tag_kernel = Some((sid.to_owned(), tc.to_owned()));
        }
        ExecTagChannel::UserModeOnly => {
            effect.k3_tag_user = Some((sid.to_owned(), tc.to_owned()));
        }
        ExecTagChannel::Absent => {}
    }
}

pub(crate) fn human_separate_terminal_input(
    profile: &HostTelemetryProfile,
    effect_id: String,
    at_ms: u64,
    cmd_hmac: String,
    cwd_hmac: String,
    influenced_by: Option<String>,
) -> SharedHostEffectInput {
    let mut disqualifiers = BTreeSet::new();
    if profile.human_entry_visibility == HumanEntryVisibility::UserPolledNoHopVisibility {
        disqualifiers.insert(HumanDisqualifier::SensorBlindToBrokerOrIpc);
    }
    SharedHostEffectInput {
        effect: ObservedEffect {
            effect_id,
            process_key: Some(pkey(profile.platform, 9_001, 200)),
            action_class: Some(ActionClass::Exec),
            observed_at_ms: at_ms,
            k4_cmd_hmac: Some(cmd_hmac),
            k5_cwd_hmac: Some(cwd_hmac),
            role: EffectOriginRole::HostDescendant,
            host_exclusivity: HostExclusivity::SharedHost,
            ..ObservedEffect::default()
        },
        origin_candidate: ActorOriginCandidate::InteractiveHumanEntry,
        human_disqualifiers: disqualifiers,
        additional_evidence: Vec::new(),
        influenced_by_session: influenced_by,
        bind_latency_ms: 12,
    }
}

pub(crate) fn make_exec_expectation(
    profile: &HostTelemetryProfile,
    sid: &str,
    tc: &str,
    host_pid: u32,
    cmd_hmac: &str,
    cwd_hmac: &str,
    decision_ms: u64,
) -> ToolExpectation {
    ToolExpectation {
        session_id: sid.to_owned(),
        tool_use_id: tc.to_owned(),
        agent_process_key: pkey(profile.platform, host_pid, 100),
        action_class: ActionClass::Exec,
        k4_cmd_hmac: Some(cmd_hmac.to_owned()),
        k4_match_kind: K4MatchKind::Exact,
        k5_cwd_hmac: Some(cwd_hmac.to_owned()),
        k6_targets: Vec::new(),
        grant_id: None,
        decision_time_ms: decision_ms,
        post_event_ms: None,
        multiplicity: ExpectationMultiplicity::SingleUse,
        state: ExpectationConsumption::Open,
    }
}
