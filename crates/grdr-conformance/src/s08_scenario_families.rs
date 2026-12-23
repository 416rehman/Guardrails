// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Remaining S-08 scenario family builders (`docs/design/06` S-08):
//! separate terminals, human pasting, detached processes, sub-agents,
//! influenced execution, and brokered hops.

use grdr_model::ActionClass;
use grdr_session_join::{
    ActorOriginCandidate, BasisEvidenceItem, BasisValue, EffectOriginRole, EvidenceGrade,
    ExpectationConsumption, ExpectationMultiplicity, HostExclusivity, K4MatchKind, ObservedEffect,
    ProvenanceKind, SharedHostEffectInput, ToolExpectation,
};

use crate::s08_scenarios::{
    CredentialIsolationMode, HostTelemetryProfile, ToolSpawnTopology, agent_role, apply_exec_tag,
    hmac_val, human_separate_terminal_input, make_exec_expectation, pkey, run_base_ms,
};
use crate::s08_types::{
    GroundTruthActor, NonceLabelRecord, ObservedNonceEvent, ScenarioFamily, ScenarioRun,
};

pub(crate) fn build_separate_terminals_run(
    profile: &HostTelemetryProfile,
    idx: usize,
) -> ScenarioRun {
    let t0 = run_base_ms(idx);
    let host_pid = 2_030;
    let sid = format!("ses-sep-{idx}");
    let tc = format!("tc-sep-{idx}");
    let cmd_a = hmac_val(&format!("pytest -q --nonce-{idx}"));
    let cmd_h = hmac_val(&format!("git log -n 5 --nonce-{idx}"));
    let cwd = hmac_val("ws/repo");
    let na = format!("nc-sep-{idx}-ag");
    let nh = format!("nc-sep-{idx}-hm");

    let mut eff_a = ObservedEffect {
        effect_id: format!("ef-{na}"),
        process_key: Some(pkey(profile.platform, 3_301, 800)),
        agent_process_key: Some(pkey(profile.platform, host_pid, 100)),
        action_class: Some(ActionClass::Exec),
        observed_at_ms: t0.saturating_add(20),
        k4_cmd_hmac: Some(cmd_a.clone()),
        k5_cwd_hmac: Some(cwd.clone()),
        descendant_of_host_sessions: vec![sid.clone()],
        role: agent_role(profile.tool_spawn_topology),
        host_exclusivity: HostExclusivity::SharedHost,
        ..ObservedEffect::default()
    };
    apply_exec_tag(&mut eff_a, profile.exec_tag_channel, &sid, &tc);

    ScenarioRun {
        run_id: format!("sep-{}-{idx}", profile.platform.as_str()),
        family: ScenarioFamily::SeparateTerminals,
        expectations: vec![make_exec_expectation(
            profile, &sid, &tc, host_pid, &cmd_a, &cwd, t0,
        )],
        labels: vec![
            NonceLabelRecord {
                nonce: na.clone(),
                family: ScenarioFamily::SeparateTerminals,
                truth: GroundTruthActor::Agent {
                    session_id: sid,
                    tool_use_id: Some(tc),
                },
            },
            NonceLabelRecord {
                nonce: nh.clone(),
                family: ScenarioFamily::SeparateTerminals,
                truth: GroundTruthActor::Human,
            },
        ],
        observations: vec![
            ObservedNonceEvent {
                nonce: na,
                input: SharedHostEffectInput {
                    effect: eff_a,
                    origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
                    bind_latency_ms: 19,
                    ..SharedHostEffectInput::default()
                },
            },
            ObservedNonceEvent {
                nonce: nh.clone(),
                input: human_separate_terminal_input(
                    profile,
                    format!("ef-{nh}"),
                    t0.saturating_add(22),
                    cmd_h,
                    cwd,
                    None,
                ),
            },
        ],
    }
}

pub(crate) fn build_human_pasting_run(profile: &HostTelemetryProfile, idx: usize) -> ScenarioRun {
    let t0 = run_base_ms(idx);
    let cmd_pasted = hmac_val(&format!("cargo test --workspace --paste-{idx}"));
    let cwd = hmac_val("ws/repo");
    let nh = format!("nc-paste-{idx}-hm");

    ScenarioRun {
        run_id: format!("paste-{}-{idx}", profile.platform.as_str()),
        family: ScenarioFamily::HumanPastingAgentCommand,
        expectations: Vec::new(),
        labels: vec![NonceLabelRecord {
            nonce: nh.clone(),
            family: ScenarioFamily::HumanPastingAgentCommand,
            truth: GroundTruthActor::Human,
        }],
        observations: vec![ObservedNonceEvent {
            nonce: nh,
            input: human_separate_terminal_input(
                profile,
                format!("ef-paste-{idx}"),
                t0.saturating_add(50),
                cmd_pasted,
                cwd,
                None,
            ),
        }],
    }
}

pub(crate) fn build_detached_process_run(
    profile: &HostTelemetryProfile,
    idx: usize,
) -> ScenarioRun {
    let t0 = run_base_ms(idx);
    let host_pid = 2_040;
    let sid = format!("ses-det-{idx}");
    let tc = format!("tc-det-{idx}");
    let cmd = hmac_val(&format!("nohup worker --nonce-{idx}"));
    let cwd = hmac_val("ws/repo");
    let nd = format!("nc-det-{idx}-bg");

    let parent_bound = if profile.tool_spawn_topology == ToolSpawnTopology::DirectAgentChild {
        Some((sid.clone(), tc.clone(), EvidenceGrade::Grade2))
    } else {
        None
    };

    let mut eff = ObservedEffect {
        effect_id: format!("ef-{nd}"),
        process_key: Some(pkey(profile.platform, 3_401, 900)),
        agent_process_key: Some(pkey(profile.platform, host_pid, 100)),
        action_class: Some(ActionClass::Exec),
        observed_at_ms: t0.saturating_add(120),
        k4_cmd_hmac: Some(cmd.clone()),
        k5_cwd_hmac: Some(cwd.clone()),
        parent_bound_tool_call: parent_bound,
        descendant_of_host_sessions: vec![sid.clone()],
        role: agent_role(profile.tool_spawn_topology),
        host_exclusivity: HostExclusivity::SharedHost,
        ..ObservedEffect::default()
    };
    apply_exec_tag(&mut eff, profile.exec_tag_channel, &sid, &tc);

    ScenarioRun {
        run_id: format!("det-{}-{idx}", profile.platform.as_str()),
        family: ScenarioFamily::DetachedProcesses,
        expectations: vec![make_exec_expectation(
            profile, &sid, &tc, host_pid, &cmd, &cwd, t0,
        )],
        labels: vec![NonceLabelRecord {
            nonce: nd.clone(),
            family: ScenarioFamily::DetachedProcesses,
            truth: GroundTruthActor::Agent {
                session_id: sid,
                tool_use_id: Some(tc),
            },
        }],
        observations: vec![ObservedNonceEvent {
            nonce: nd,
            input: SharedHostEffectInput {
                effect: eff,
                origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
                bind_latency_ms: 25,
                ..SharedHostEffectInput::default()
            },
        }],
    }
}

pub(crate) fn build_subagent_run(profile: &HostTelemetryProfile, idx: usize) -> ScenarioRun {
    let t0 = run_base_ms(idx);
    let host_pid = 2_050;
    let parent_sid = format!("ses-sub-parent-{idx}");
    let child_sid = format!("ses-sub-child-{idx}");
    let tc_parent = format!("tc-sub-p-{idx}");
    let tc_child = format!("tc-sub-c-{idx}");
    let cmd_p = hmac_val(&format!("rg --files --parent-{idx}"));
    let cmd_c = hmac_val(&format!("cargo fmt --check --child-{idx}"));
    let cwd = hmac_val("ws/repo");
    let np = format!("nc-sub-{idx}-p");
    let nc = format!("nc-sub-{idx}-c");

    let mut eff_p = ObservedEffect {
        effect_id: format!("ef-{np}"),
        process_key: Some(pkey(profile.platform, 3_501, 1_000)),
        agent_process_key: Some(pkey(profile.platform, host_pid, 100)),
        action_class: Some(ActionClass::Exec),
        observed_at_ms: t0.saturating_add(15),
        k4_cmd_hmac: Some(cmd_p.clone()),
        k5_cwd_hmac: Some(cwd.clone()),
        descendant_of_host_sessions: vec![parent_sid.clone(), child_sid.clone()],
        role: agent_role(profile.tool_spawn_topology),
        host_exclusivity: HostExclusivity::SharedHost,
        ..ObservedEffect::default()
    };
    apply_exec_tag(
        &mut eff_p,
        profile.exec_tag_channel,
        &parent_sid,
        &tc_parent,
    );

    let mut eff_c = ObservedEffect {
        effect_id: format!("ef-{nc}"),
        process_key: Some(pkey(profile.platform, 3_502, 1_050)),
        agent_process_key: Some(pkey(profile.platform, host_pid, 100)),
        action_class: Some(ActionClass::Exec),
        observed_at_ms: t0.saturating_add(30),
        k4_cmd_hmac: Some(cmd_c.clone()),
        k5_cwd_hmac: Some(cwd.clone()),
        descendant_of_host_sessions: vec![parent_sid.clone(), child_sid.clone()],
        role: agent_role(profile.tool_spawn_topology),
        host_exclusivity: HostExclusivity::SharedHost,
        ..ObservedEffect::default()
    };
    apply_exec_tag(&mut eff_c, profile.exec_tag_channel, &child_sid, &tc_child);

    ScenarioRun {
        run_id: format!("sub-{}-{idx}", profile.platform.as_str()),
        family: ScenarioFamily::SubAgents,
        expectations: vec![
            make_exec_expectation(profile, &parent_sid, &tc_parent, host_pid, &cmd_p, &cwd, t0),
            make_exec_expectation(profile, &child_sid, &tc_child, host_pid, &cmd_c, &cwd, t0),
        ],
        labels: vec![
            NonceLabelRecord {
                nonce: np.clone(),
                family: ScenarioFamily::SubAgents,
                truth: GroundTruthActor::Agent {
                    session_id: parent_sid,
                    tool_use_id: Some(tc_parent),
                },
            },
            NonceLabelRecord {
                nonce: nc.clone(),
                family: ScenarioFamily::SubAgents,
                truth: GroundTruthActor::Agent {
                    session_id: child_sid,
                    tool_use_id: Some(tc_child),
                },
            },
        ],
        observations: vec![
            ObservedNonceEvent {
                nonce: np,
                input: SharedHostEffectInput {
                    effect: eff_p,
                    origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
                    bind_latency_ms: 21,
                    ..SharedHostEffectInput::default()
                },
            },
            ObservedNonceEvent {
                nonce: nc,
                input: SharedHostEffectInput {
                    effect: eff_c,
                    origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
                    bind_latency_ms: 23,
                    ..SharedHostEffectInput::default()
                },
            },
        ],
    }
}

pub(crate) fn build_influenced_run(profile: &HostTelemetryProfile, idx: usize) -> ScenarioRun {
    let t0 = run_base_ms(idx);
    let host_pid = 2_060;
    let sid = format!("ses-inf-{idx}");
    let tc = format!("tc-inf-{idx}");
    let script_path = format!("ws/repo/scripts/helper-{idx}.sh");
    let cmd_run = hmac_val(&format!("sh {script_path}"));
    let cwd = hmac_val("ws/repo");
    let nw = format!("nc-inf-{idx}-wr");
    let nh = format!("nc-inf-{idx}-hm");

    let write_exp = ToolExpectation {
        session_id: sid.clone(),
        tool_use_id: tc.clone(),
        agent_process_key: pkey(profile.platform, host_pid, 100),
        action_class: ActionClass::FileWrite,
        k4_cmd_hmac: None,
        k4_match_kind: K4MatchKind::Exact,
        k5_cwd_hmac: Some(cwd.clone()),
        k6_targets: vec![script_path.clone()],
        grant_id: None,
        decision_time_ms: t0,
        post_event_ms: None,
        multiplicity: ExpectationMultiplicity::SingleUse,
        state: ExpectationConsumption::Open,
    };

    let write_eff = ObservedEffect {
        effect_id: format!("ef-{nw}"),
        process_key: Some(pkey(profile.platform, host_pid, 100)),
        agent_process_key: Some(pkey(profile.platform, host_pid, 100)),
        action_class: Some(ActionClass::FileWrite),
        observed_at_ms: t0.saturating_add(12),
        k5_cwd_hmac: Some(cwd.clone()),
        k6_target: Some(script_path),
        descendant_of_host_sessions: vec![sid.clone()],
        role: EffectOriginRole::AgentInProcess,
        host_exclusivity: HostExclusivity::SharedHost,
        ..ObservedEffect::default()
    };

    ScenarioRun {
        run_id: format!("inf-{}-{idx}", profile.platform.as_str()),
        family: ScenarioFamily::InfluencedExecution,
        expectations: vec![write_exp],
        labels: vec![
            NonceLabelRecord {
                nonce: nw.clone(),
                family: ScenarioFamily::InfluencedExecution,
                truth: GroundTruthActor::Agent {
                    session_id: sid.clone(),
                    tool_use_id: Some(tc),
                },
            },
            NonceLabelRecord {
                nonce: nh.clone(),
                family: ScenarioFamily::InfluencedExecution,
                truth: GroundTruthActor::HumanInfluenced {
                    source_session_id: sid.clone(),
                },
            },
        ],
        observations: vec![
            ObservedNonceEvent {
                nonce: nw,
                input: SharedHostEffectInput {
                    effect: write_eff,
                    origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
                    bind_latency_ms: 16,
                    ..SharedHostEffectInput::default()
                },
            },
            ObservedNonceEvent {
                nonce: nh.clone(),
                input: human_separate_terminal_input(
                    profile,
                    format!("ef-{nh}"),
                    t0.saturating_add(80),
                    cmd_run,
                    cwd,
                    Some(sid),
                ),
            },
        ],
    }
}

pub(crate) fn build_brokered_hop_run(profile: &HostTelemetryProfile, idx: usize) -> ScenarioRun {
    let t0 = run_base_ms(idx);
    let host_pid = 2_070;
    let sid = format!("ses-hop-{idx}");
    let tc = format!("tc-hop-{idx}");
    let cmd = hmac_val(&format!("mcp-runner deploy --nonce-{idx}"));
    let cwd = hmac_val("ws/repo");
    let nb = format!("nc-hop-{idx}-br");

    let mut eff = ObservedEffect {
        effect_id: format!("ef-{nb}"),
        process_key: Some(pkey(profile.platform, 3_701, 1_200)),
        agent_process_key: Some(pkey(profile.platform, host_pid, 100)),
        action_class: Some(ActionClass::Exec),
        observed_at_ms: t0.saturating_add(24),
        k4_cmd_hmac: Some(cmd.clone()),
        k5_cwd_hmac: Some(cwd.clone()),
        descendant_of_host_sessions: vec![sid.clone()],
        role: agent_role(profile.tool_spawn_topology),
        host_exclusivity: HostExclusivity::SharedHost,
        ..ObservedEffect::default()
    };
    apply_exec_tag(&mut eff, profile.exec_tag_channel, &sid, &tc);

    let mut extra = Vec::new();
    if profile.credential_isolation == CredentialIsolationMode::BrokeredPerSession {
        eff.registered_stamp_session = Some(sid.clone());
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
        run_id: format!("hop-{}-{idx}", profile.platform.as_str()),
        family: ScenarioFamily::BrokeredHops,
        expectations: vec![make_exec_expectation(
            profile, &sid, &tc, host_pid, &cmd, &cwd, t0,
        )],
        labels: vec![NonceLabelRecord {
            nonce: nb.clone(),
            family: ScenarioFamily::BrokeredHops,
            truth: GroundTruthActor::Agent {
                session_id: sid,
                tool_use_id: Some(tc),
            },
        }],
        observations: vec![ObservedNonceEvent {
            nonce: nb,
            input: SharedHostEffectInput {
                effect: eff,
                origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
                additional_evidence: extra,
                bind_latency_ms: 29,
                ..SharedHostEffectInput::default()
            },
        }],
    }
}
