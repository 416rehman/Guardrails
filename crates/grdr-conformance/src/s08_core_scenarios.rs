// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Core S-08 shared-host scenario builders: parallel-identical, shared terminal, and shared credential.

use grdr_model::ActionClass;
use grdr_session_join::{
    ActorOriginCandidate, BasisEvidenceItem, BasisValue, EffectOriginRole, HostExclusivity,
    HumanDisqualifier, ObservedEffect, ProvenanceKind, SharedHostEffectInput,
};

use crate::s08_scenarios::{
    CredentialIsolationMode, HostTelemetryProfile, ToolSpawnTopology, agent_role, apply_exec_tag,
    hmac_val, human_separate_terminal_input, make_exec_expectation, pkey, run_base_ms,
};
use crate::s08_types::{
    GroundTruthActor, NonceLabelRecord, ObservedNonceEvent, ScenarioFamily, ScenarioRun,
};

pub(crate) fn build_parallel_identical_run(
    profile: &HostTelemetryProfile,
    idx: usize,
) -> ScenarioRun {
    let t0 = run_base_ms(idx);
    let shared_cmd = hmac_val(&format!("git status --run-{idx}"));
    let shared_cwd = hmac_val("ws/repo");
    let host_pid = 2_000;
    let s1 = format!("ses-{}-{idx}-a", profile.agent_id);
    let s2 = format!("ses-{}-{idx}-b", profile.agent_id);
    let tc1 = format!("tc-pi-{idx}-1");
    let tc2 = format!("tc-pi-{idx}-2");
    let n1 = format!("nc-pi-{idx}-a1");
    let n2 = format!("nc-pi-{idx}-a2");
    let nh = format!("nc-pi-{idx}-hm");

    let expectations = vec![
        make_exec_expectation(profile, &s1, &tc1, host_pid, &shared_cmd, &shared_cwd, t0),
        make_exec_expectation(profile, &s2, &tc2, host_pid, &shared_cmd, &shared_cwd, t0),
    ];

    let mut eff1 = ObservedEffect {
        effect_id: format!("ef-{n1}"),
        process_key: Some(pkey(profile.platform, 3_001, 500)),
        agent_process_key: Some(pkey(profile.platform, host_pid, 100)),
        action_class: Some(ActionClass::Exec),
        observed_at_ms: t0.saturating_add(15),
        k4_cmd_hmac: Some(shared_cmd.clone()),
        k5_cwd_hmac: Some(shared_cwd.clone()),
        descendant_of_host_sessions: vec![s1.clone(), s2.clone()],
        role: agent_role(profile.tool_spawn_topology),
        host_exclusivity: HostExclusivity::SharedHost,
        ..ObservedEffect::default()
    };
    apply_exec_tag(&mut eff1, profile.exec_tag_channel, &s1, &tc1);

    let mut eff2 = ObservedEffect {
        effect_id: format!("ef-{n2}"),
        process_key: Some(pkey(profile.platform, 3_002, 510)),
        agent_process_key: Some(pkey(profile.platform, host_pid, 100)),
        action_class: Some(ActionClass::Exec),
        observed_at_ms: t0.saturating_add(18),
        k4_cmd_hmac: Some(shared_cmd.clone()),
        k5_cwd_hmac: Some(shared_cwd.clone()),
        descendant_of_host_sessions: vec![s1.clone(), s2.clone()],
        role: agent_role(profile.tool_spawn_topology),
        host_exclusivity: HostExclusivity::SharedHost,
        ..ObservedEffect::default()
    };
    apply_exec_tag(&mut eff2, profile.exec_tag_channel, &s2, &tc2);

    let human_obs = if profile.tool_spawn_topology == ToolSpawnTopology::SharedIntegratedTerminal {
        SharedHostEffectInput {
            effect: ObservedEffect {
                effect_id: format!("ef-{nh}"),
                process_key: Some(pkey(profile.platform, 3_099, 490)),
                action_class: Some(ActionClass::Exec),
                observed_at_ms: t0.saturating_add(10),
                k4_cmd_hmac: Some(shared_cmd),
                k5_cwd_hmac: Some(shared_cwd),
                descendant_of_host_sessions: vec![s1.clone()],
                role: EffectOriginRole::HostDescendant,
                host_exclusivity: HostExclusivity::SharedHost,
                ..ObservedEffect::default()
            },
            origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
            human_disqualifiers: [HumanDisqualifier::AncestorIsSessionOrAgentHost]
                .into_iter()
                .collect(),
            additional_evidence: Vec::new(),
            influenced_by_session: None,
            bind_latency_ms: 14,
        }
    } else {
        human_separate_terminal_input(
            profile,
            format!("ef-{nh}"),
            t0.saturating_add(10),
            shared_cmd,
            shared_cwd,
            None,
        )
    };

    ScenarioRun {
        run_id: format!("pi-{}-{idx}", profile.platform.as_str()),
        family: ScenarioFamily::ParallelIdentical,
        expectations,
        labels: vec![
            NonceLabelRecord {
                nonce: nh.clone(),
                family: ScenarioFamily::ParallelIdentical,
                truth: GroundTruthActor::Human,
            },
            NonceLabelRecord {
                nonce: n1.clone(),
                family: ScenarioFamily::ParallelIdentical,
                truth: GroundTruthActor::Agent {
                    session_id: s1,
                    tool_use_id: Some(tc1),
                },
            },
            NonceLabelRecord {
                nonce: n2.clone(),
                family: ScenarioFamily::ParallelIdentical,
                truth: GroundTruthActor::Agent {
                    session_id: s2,
                    tool_use_id: Some(tc2),
                },
            },
        ],
        observations: vec![
            ObservedNonceEvent {
                nonce: nh,
                input: human_obs,
            },
            ObservedNonceEvent {
                nonce: n1,
                input: SharedHostEffectInput {
                    effect: eff1,
                    origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
                    bind_latency_ms: 18,
                    ..SharedHostEffectInput::default()
                },
            },
            ObservedNonceEvent {
                nonce: n2,
                input: SharedHostEffectInput {
                    effect: eff2,
                    origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
                    bind_latency_ms: 20,
                    ..SharedHostEffectInput::default()
                },
            },
        ],
    }
}

pub(crate) fn build_shared_terminal_run(profile: &HostTelemetryProfile, idx: usize) -> ScenarioRun {
    let t0 = run_base_ms(idx);
    let host_pid = 2_010;
    let sid = format!("ses-st-{idx}");
    let tc = format!("tc-st-{idx}");
    let cmd_agent = hmac_val(&format!("cargo check --nonce-{idx}"));
    let cmd_human = hmac_val(&format!("ls -la --nonce-{idx}"));
    let cwd = hmac_val("ws/repo");
    let na = format!("nc-st-{idx}-ag");
    let nh = format!("nc-st-{idx}-hm");

    let mut eff_a = ObservedEffect {
        effect_id: format!("ef-{na}"),
        process_key: Some(pkey(profile.platform, 3_101, 600)),
        agent_process_key: Some(pkey(profile.platform, host_pid, 100)),
        action_class: Some(ActionClass::Exec),
        observed_at_ms: t0.saturating_add(25),
        k4_cmd_hmac: Some(cmd_agent.clone()),
        k5_cwd_hmac: Some(cwd.clone()),
        descendant_of_host_sessions: vec![sid.clone()],
        role: agent_role(profile.tool_spawn_topology),
        host_exclusivity: HostExclusivity::SharedHost,
        ..ObservedEffect::default()
    };
    apply_exec_tag(&mut eff_a, profile.exec_tag_channel, &sid, &tc);

    let human_inside_ide = idx.checked_rem(5) == Some(0);
    let human_input = if human_inside_ide {
        SharedHostEffectInput {
            effect: ObservedEffect {
                effect_id: format!("ef-{nh}"),
                process_key: Some(pkey(profile.platform, 3_102, 620)),
                action_class: Some(ActionClass::Exec),
                observed_at_ms: t0.saturating_add(40),
                k4_cmd_hmac: Some(cmd_human),
                k5_cwd_hmac: Some(cwd.clone()),
                descendant_of_host_sessions: vec![sid.clone()],
                role: EffectOriginRole::HostDescendant,
                host_exclusivity: HostExclusivity::SharedHost,
                ..ObservedEffect::default()
            },
            origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
            bind_latency_ms: 15,
            ..SharedHostEffectInput::default()
        }
    } else {
        human_separate_terminal_input(
            profile,
            format!("ef-{nh}"),
            t0.saturating_add(40),
            cmd_human,
            cwd.clone(),
            None,
        )
    };

    ScenarioRun {
        run_id: format!("st-{}-{idx}", profile.platform.as_str()),
        family: ScenarioFamily::SharedTerminal,
        expectations: vec![make_exec_expectation(
            profile, &sid, &tc, host_pid, &cmd_agent, &cwd, t0,
        )],
        labels: vec![
            NonceLabelRecord {
                nonce: na.clone(),
                family: ScenarioFamily::SharedTerminal,
                truth: GroundTruthActor::Agent {
                    session_id: sid,
                    tool_use_id: Some(tc),
                },
            },
            NonceLabelRecord {
                nonce: nh.clone(),
                family: ScenarioFamily::SharedTerminal,
                truth: GroundTruthActor::Human,
            },
        ],
        observations: vec![
            ObservedNonceEvent {
                nonce: na,
                input: SharedHostEffectInput {
                    effect: eff_a,
                    origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
                    bind_latency_ms: 22,
                    ..SharedHostEffectInput::default()
                },
            },
            ObservedNonceEvent {
                nonce: nh,
                input: human_input,
            },
        ],
    }
}

pub(crate) fn build_shared_credential_run(
    profile: &HostTelemetryProfile,
    idx: usize,
) -> ScenarioRun {
    let t0 = run_base_ms(idx);
    let host_pid = 2_020;
    let sid = format!("ses-sc-{idx}");
    let tc = format!("tc-sc-{idx}");
    let cmd_a = hmac_val(&format!("git push --dry-run --nonce-{idx}"));
    let cmd_h = hmac_val(&format!("git fetch origin --nonce-{idx}"));
    let cwd = hmac_val("ws/repo");
    let na = format!("nc-sc-{idx}-ag");
    let nh = format!("nc-sc-{idx}-hm");

    let mut eff_a = ObservedEffect {
        effect_id: format!("ef-{na}"),
        process_key: Some(pkey(profile.platform, 3_201, 700)),
        agent_process_key: Some(pkey(profile.platform, host_pid, 100)),
        action_class: Some(ActionClass::Exec),
        observed_at_ms: t0.saturating_add(30),
        k4_cmd_hmac: Some(cmd_a.clone()),
        k5_cwd_hmac: Some(cwd.clone()),
        descendant_of_host_sessions: vec![sid.clone()],
        role: agent_role(profile.tool_spawn_topology),
        host_exclusivity: HostExclusivity::SharedHost,
        ..ObservedEffect::default()
    };
    apply_exec_tag(&mut eff_a, profile.exec_tag_channel, &sid, &tc);

    let mut extra = Vec::new();
    if profile.credential_isolation == CredentialIsolationMode::BrokeredPerSession {
        eff_a.registered_stamp_session = Some(sid.clone());
        extra.push(BasisEvidenceItem {
            basis: BasisValue::SessionCredential,
            provenance: ProvenanceKind::Mediated,
            consistency_valid: true,
            is_registered_stamp: true,
            heuristic_weight: 100,
            session_id: Some(sid.clone()),
        });
    }

    ScenarioRun {
        run_id: format!("sc-{}-{idx}", profile.platform.as_str()),
        family: ScenarioFamily::SharedCredential,
        expectations: vec![make_exec_expectation(
            profile, &sid, &tc, host_pid, &cmd_a, &cwd, t0,
        )],
        labels: vec![
            NonceLabelRecord {
                nonce: na.clone(),
                family: ScenarioFamily::SharedCredential,
                truth: GroundTruthActor::Agent {
                    session_id: sid,
                    tool_use_id: Some(tc),
                },
            },
            NonceLabelRecord {
                nonce: nh.clone(),
                family: ScenarioFamily::SharedCredential,
                truth: GroundTruthActor::Human,
            },
        ],
        observations: vec![
            ObservedNonceEvent {
                nonce: na,
                input: SharedHostEffectInput {
                    effect: eff_a,
                    origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
                    additional_evidence: extra,
                    bind_latency_ms: 28,
                    ..SharedHostEffectInput::default()
                },
            },
            ObservedNonceEvent {
                nonce: nh.clone(),
                input: human_separate_terminal_input(
                    profile,
                    format!("ef-{nh}"),
                    t0.saturating_add(35),
                    cmd_h,
                    cwd,
                    None,
                ),
            },
        ],
    }
}
