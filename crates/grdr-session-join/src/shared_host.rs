// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared-host attribution policy enforcement (`docs/design/06` sections 5, 9, Q1, S-08).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::hops::{
    ActorOriginCandidate, ActorResolutionInput, BasisEvidenceItem, BasisValue, HumanDisqualifier,
    determine_actor_kind, provenance_floor_met, resolve_basis_grade,
};
use super::join::{EvidenceGrade, SessionActorKind};
use super::k_join::{
    EffectJoinOutcome, EffectOriginRole, HostExclusivity, ObservedEffect, ToolExpectation,
    resolve_effect_join,
};
use super::shared_host_join::{
    ExtraEvidenceSummary, SharedHostExpectationIndex, collect_bounded_candidates,
    evidence_matches_bound_session, has_brokered_grade4_session, has_tag_conflict,
    max_candidate_sessions, resolve_shared_host_join,
};

struct JoinSummary {
    bound_session_id: Option<String>,
    bound_tool_use_id: Option<String>,
    basis: Option<BasisValue>,
    grade: EvidenceGrade,
    binding_ambiguous: bool,
    tag_conflict: bool,
    candidates: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttributionScope {
    PerAction,
    #[default]
    InstanceLevel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SharedHostBindingMode {
    SharedTerminalK4,
    #[default]
    StrictK5AndDirectChild,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAttributionPolicy {
    pub host_exclusivity: HostExclusivity,
    pub attribution_scope: AttributionScope,
    pub min_attribution_grade: EvidenceGrade,
    pub binding_mode: SharedHostBindingMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedHostEffectInput {
    pub effect: ObservedEffect,
    pub origin_candidate: ActorOriginCandidate,
    pub human_disqualifiers: BTreeSet<HumanDisqualifier>,
    pub additional_evidence: Vec<BasisEvidenceItem>,
    pub influenced_by_session: Option<String>,
    pub bind_latency_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionEvaluationResult {
    pub actor_kind: SessionActorKind,
    pub session_id: Option<String>,
    pub tool_use_id: Option<String>,
    pub basis: Option<BasisValue>,
    pub grade: EvidenceGrade,
    pub effective_scope: AttributionScope,
    pub binding_ambiguous: bool,
    pub tag_conflict: bool,
    pub forged_evidence_rejected: usize,
    pub influenced_by_session: Option<String>,
    pub candidate_sessions_local: Vec<String>,
}

impl AttributionScope {
    #[must_use]
    pub fn parse_yaml_str(raw: &str) -> Option<Self> {
        match raw.trim() {
            "per-action" => Some(Self::PerAction),
            "instance-level" => Some(Self::InstanceLevel),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerAction => "per-action",
            Self::InstanceLevel => "instance-level",
        }
    }
}

impl HostAttributionPolicy {
    #[must_use]
    pub const fn session_exclusive(min_attribution_grade: EvidenceGrade) -> Self {
        Self {
            host_exclusivity: HostExclusivity::SessionExclusive,
            attribution_scope: AttributionScope::PerAction,
            min_attribution_grade,
            binding_mode: SharedHostBindingMode::StrictK5AndDirectChild,
        }
    }

    #[must_use]
    pub const fn shared_host(
        attribution_scope: AttributionScope,
        min_attribution_grade: EvidenceGrade,
        binding_mode: SharedHostBindingMode,
    ) -> Self {
        Self {
            host_exclusivity: HostExclusivity::SharedHost,
            attribution_scope,
            min_attribution_grade,
            binding_mode,
        }
    }
}

impl Default for HostAttributionPolicy {
    fn default() -> Self {
        Self::shared_host(
            AttributionScope::InstanceLevel,
            EvidenceGrade::Grade2,
            SharedHostBindingMode::StrictK5AndDirectChild,
        )
    }
}

impl Default for SharedHostEffectInput {
    fn default() -> Self {
        Self {
            effect: ObservedEffect::default(),
            origin_candidate: ActorOriginCandidate::Other,
            human_disqualifiers: BTreeSet::new(),
            additional_evidence: Vec::new(),
            influenced_by_session: None,
            bind_latency_ms: 0,
        }
    }
}

pub fn evaluate_effect_attribution(
    input: &SharedHostEffectInput,
    policy: &HostAttributionPolicy,
    expectations: &mut [ToolExpectation],
) -> AttributionEvaluationResult {
    evaluate_effect_attribution_inner(input, policy, expectations, None)
}

pub fn evaluate_effect_attribution_indexed(
    input: &SharedHostEffectInput,
    policy: &HostAttributionPolicy,
    expectations: &mut [ToolExpectation],
    index: &SharedHostExpectationIndex,
) -> AttributionEvaluationResult {
    evaluate_effect_attribution_inner(input, policy, expectations, Some(index))
}

fn evaluate_effect_attribution_inner(
    input: &SharedHostEffectInput,
    policy: &HostAttributionPolicy,
    expectations: &mut [ToolExpectation],
    index: Option<&SharedHostExpectationIndex>,
) -> AttributionEvaluationResult {
    let forged_rejected = input
        .additional_evidence
        .iter()
        .filter(|item| !provenance_floor_met(item))
        .count();
    let (extra_grade, extra_basis, _) = resolve_basis_grade(&input.additional_evidence);
    let extra = ExtraEvidenceSummary {
        grade: extra_grade,
        basis: extra_basis,
        forged_rejected,
    };

    let mut effect = input.effect.clone();
    effect.host_exclusivity = policy.host_exclusivity;

    let in_shared_host_scope = is_in_shared_host_scope(input, policy);
    let cap = max_candidate_sessions();

    if policy.host_exclusivity == HostExclusivity::SharedHost
        && policy.attribution_scope == AttributionScope::InstanceLevel
        && in_shared_host_scope
    {
        return evaluate_instance_level_only(input, &effect, &extra, cap);
    }

    let join_outcome = match policy.host_exclusivity {
        HostExclusivity::SessionExclusive => resolve_effect_join(&effect, expectations),
        HostExclusivity::SharedHost => {
            resolve_shared_host_join(&effect, expectations, index, policy.binding_mode)
        }
    };

    let summary = summarize_join_outcome(
        join_outcome,
        input,
        &effect,
        &extra,
        in_shared_host_scope,
        cap,
    );
    finalize_attribution_result(
        input,
        &effect,
        policy,
        summary,
        &extra,
        in_shared_host_scope,
        cap,
    )
}

fn has_agent_signal(input: &SharedHostEffectInput) -> bool {
    input.origin_candidate == ActorOriginCandidate::SessionOrAgentHost
        || input
            .human_disqualifiers
            .contains(&HumanDisqualifier::AncestorIsSessionOrAgentHost)
        || !input.effect.descendant_of_host_sessions.is_empty()
        || input.effect.k2_session_id.is_some()
        || input.effect.registered_stamp_session.is_some()
        || input.effect.k3_tag_kernel.is_some()
        || input.effect.parent_bound_tool_call.is_some()
        || input.effect.agent_process_key.is_some()
        || matches!(
            input.effect.role,
            EffectOriginRole::AgentDirectChild | EffectOriginRole::AgentInProcess
        )
}

fn is_in_shared_host_scope(input: &SharedHostEffectInput, policy: &HostAttributionPolicy) -> bool {
    if policy.host_exclusivity != HostExclusivity::SharedHost {
        return false;
    }
    let pure_human_or_system = matches!(
        input.origin_candidate,
        ActorOriginCandidate::InteractiveHumanEntry | ActorOriginCandidate::ServiceOrComponent
    ) && !has_agent_signal(input);
    if policy.attribution_scope == AttributionScope::InstanceLevel {
        !pure_human_or_system
    } else {
        has_agent_signal(input)
    }
}

fn is_agent_supporting_basis(basis: BasisValue) -> bool {
    matches!(
        basis,
        BasisValue::OsPrincipal
            | BasisValue::SessionCredential
            | BasisValue::SessionContainer
            | BasisValue::ExecTag
            | BasisValue::DeclaredMatched
    )
}

fn evaluate_instance_level_only(
    input: &SharedHostEffectInput,
    effect: &ObservedEffect,
    extra: &ExtraEvidenceSummary,
    cap: usize,
) -> AttributionEvaluationResult {
    let tag_conflict = has_tag_conflict(effect);
    if let Some(session_id) = has_brokered_grade4_session(effect, input, extra) {
        return AttributionEvaluationResult {
            actor_kind: SessionActorKind::Agent,
            session_id: Some(session_id),
            tool_use_id: None,
            basis: extra.basis,
            grade: EvidenceGrade::Grade4,
            effective_scope: AttributionScope::PerAction,
            binding_ambiguous: false,
            tag_conflict: false,
            forged_evidence_rejected: extra.forged_rejected,
            influenced_by_session: input.influenced_by_session.clone(),
            candidate_sessions_local: Vec::new(),
        };
    }

    let candidates = collect_bounded_candidates(effect, cap);
    let has_lineage = !candidates.is_empty();
    AttributionEvaluationResult {
        actor_kind: SessionActorKind::Undetermined,
        session_id: None,
        tool_use_id: None,
        basis: has_lineage.then_some(BasisValue::Lineage),
        grade: if has_lineage {
            EvidenceGrade::Grade1
        } else {
            EvidenceGrade::Grade0
        },
        effective_scope: AttributionScope::InstanceLevel,
        binding_ambiguous: false,
        tag_conflict,
        forged_evidence_rejected: extra.forged_rejected,
        influenced_by_session: input.influenced_by_session.clone(),
        candidate_sessions_local: candidates,
    }
}

fn summarize_join_outcome(
    join_outcome: EffectJoinOutcome,
    input: &SharedHostEffectInput,
    effect: &ObservedEffect,
    extra: &ExtraEvidenceSummary,
    in_shared_host_scope: bool,
    cap: usize,
) -> JoinSummary {
    match join_outcome {
        EffectJoinOutcome::Bound {
            session_id,
            tool_use_id,
            basis,
            grade,
            binding_ambiguous,
            tag_conflict,
            ..
        } => JoinSummary {
            bound_session_id: Some(session_id.clone()),
            bound_tool_use_id: tool_use_id,
            basis: Some(basis),
            grade,
            binding_ambiguous,
            tag_conflict,
            candidates: vec![session_id],
        },
        EffectJoinOutcome::Unbound {
            session_id,
            candidate_sessions,
            ..
        } => {
            if let Some(broker_sid) = has_brokered_grade4_session(effect, input, extra) {
                return JoinSummary {
                    bound_session_id: Some(broker_sid.clone()),
                    bound_tool_use_id: None,
                    basis: extra.basis,
                    grade: EvidenceGrade::Grade4,
                    binding_ambiguous: false,
                    tag_conflict: false,
                    candidates: vec![broker_sid],
                };
            }
            let mut cands = candidate_sessions;
            if let Some(sid) = session_id
                && !cands.contains(&sid)
            {
                cands.insert(0, sid);
            }
            cands.truncate(cap);
            let grade = if in_shared_host_scope && !cands.is_empty() {
                EvidenceGrade::Grade1
            } else {
                EvidenceGrade::Grade0
            };
            let basis = (grade >= EvidenceGrade::Grade1).then_some(BasisValue::Lineage);
            JoinSummary {
                bound_session_id: None,
                bound_tool_use_id: None,
                basis,
                grade,
                binding_ambiguous: false,
                tag_conflict: has_tag_conflict(effect),
                candidates: cands,
            }
        }
    }
}

fn finalize_attribution_result(
    input: &SharedHostEffectInput,
    effect: &ObservedEffect,
    policy: &HostAttributionPolicy,
    summary: JoinSummary,
    extra: &ExtraEvidenceSummary,
    in_shared_host_scope: bool,
    cap: usize,
) -> AttributionEvaluationResult {
    let mut disqualifiers = input.human_disqualifiers.clone();
    if effect.k2_session_id.is_some()
        || !effect.descendant_of_host_sessions.is_empty()
        || effect.parent_bound_tool_call.is_some()
    {
        disqualifiers.insert(HumanDisqualifier::AncestorIsSessionOrAgentHost);
    }
    if effect.k3_tag_kernel.is_some() || effect.registered_stamp_session.is_some() {
        disqualifiers.insert(HumanDisqualifier::CarriesExecTag);
    }

    let extra_session_ok = if matches!(
        extra.basis,
        Some(BasisValue::SessionCredential | BasisValue::OsPrincipal)
    ) {
        summary
            .bound_session_id
            .as_deref()
            .is_some_and(|sid| evidence_matches_bound_session(&input.additional_evidence, sid))
    } else {
        true
    };
    let extra_counts_for_agent = summary.bound_session_id.is_some()
        && !summary.tag_conflict
        && extra_session_ok
        && extra.basis.is_some_and(is_agent_supporting_basis)
        && extra.grade > summary.grade;
    let (effective_grade, effective_basis) = if extra_counts_for_agent {
        (extra.grade, extra.basis)
    } else {
        (summary.grade, summary.basis)
    };

    let det_candidates = match &summary.bound_session_id {
        Some(sid) => vec![sid.clone()],
        None => Vec::new(),
    };
    let det = determine_actor_kind(&ActorResolutionInput {
        attribution_grade: effective_grade,
        min_attribution_grade: policy.min_attribution_grade,
        origin_candidate: input.origin_candidate,
        human_disqualifiers: disqualifiers,
        candidate_sessions: det_candidates,
    });

    match det.actor_kind {
        SessionActorKind::Agent => AttributionEvaluationResult {
            actor_kind: SessionActorKind::Agent,
            session_id: summary.bound_session_id,
            tool_use_id: summary.bound_tool_use_id,
            basis: effective_basis,
            grade: effective_grade,
            effective_scope: AttributionScope::PerAction,
            binding_ambiguous: summary.binding_ambiguous,
            tag_conflict: summary.tag_conflict,
            forged_evidence_rejected: extra.forged_rejected,
            influenced_by_session: input.influenced_by_session.clone(),
            candidate_sessions_local: Vec::new(),
        },
        SessionActorKind::Human => AttributionEvaluationResult {
            actor_kind: SessionActorKind::Human,
            session_id: None,
            tool_use_id: None,
            basis: det.added_basis.or(Some(BasisValue::HumanEntry)),
            grade: EvidenceGrade::Grade3,
            effective_scope: AttributionScope::PerAction,
            binding_ambiguous: false,
            tag_conflict: summary.tag_conflict,
            forged_evidence_rejected: extra.forged_rejected,
            influenced_by_session: input.influenced_by_session.clone(),
            candidate_sessions_local: Vec::new(),
        },
        SessionActorKind::System => AttributionEvaluationResult {
            actor_kind: SessionActorKind::System,
            session_id: None,
            tool_use_id: None,
            basis: det.added_basis.or(Some(BasisValue::SystemPrincipal)),
            grade: EvidenceGrade::Grade3,
            effective_scope: AttributionScope::PerAction,
            binding_ambiguous: false,
            tag_conflict: summary.tag_conflict,
            forged_evidence_rejected: extra.forged_rejected,
            influenced_by_session: input.influenced_by_session.clone(),
            candidate_sessions_local: Vec::new(),
        },
        SessionActorKind::Undetermined => AttributionEvaluationResult {
            actor_kind: SessionActorKind::Undetermined,
            session_id: None,
            tool_use_id: None,
            basis: effective_basis,
            grade: effective_grade,
            effective_scope: if in_shared_host_scope {
                AttributionScope::InstanceLevel
            } else {
                policy.attribution_scope
            },
            binding_ambiguous: summary.binding_ambiguous,
            tag_conflict: summary.tag_conflict,
            forged_evidence_rejected: extra.forged_rejected,
            influenced_by_session: input.influenced_by_session.clone(),
            candidate_sessions_local: summary.candidates.into_iter().take(cap).collect(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::join::ProvenanceKind;
    use crate::k_join::{
        EffectOriginRole, ExpectationConsumption, ExpectationMultiplicity, K4MatchKind, ProcessKey,
    };
    use grdr_model::ActionClass;

    fn pkey(pid: u32) -> ProcessKey {
        ProcessKey {
            boot_id: "boot-1".into(),
            pid,
            start_time_ns: 1_000,
            exec_generation: 1,
        }
    }

    fn exec_expectation(sid: &str, tc: &str, pid: u32, k4: &str, k5: &str) -> ToolExpectation {
        ToolExpectation {
            session_id: sid.into(),
            tool_use_id: tc.into(),
            agent_process_key: pkey(pid),
            action_class: ActionClass::Exec,
            k4_cmd_hmac: Some(k4.into()),
            k4_match_kind: K4MatchKind::Exact,
            k5_cwd_hmac: Some(k5.into()),
            k6_targets: Vec::new(),
            grant_id: None,
            decision_time_ms: 10_000,
            post_event_ms: None,
            multiplicity: ExpectationMultiplicity::SingleUse,
            state: ExpectationConsumption::Open,
        }
    }

    #[test]
    fn instance_level_shared_host_refuses_per_action_k4_guessing() {
        let policy = HostAttributionPolicy::shared_host(
            AttributionScope::InstanceLevel,
            EvidenceGrade::Grade2,
            SharedHostBindingMode::StrictK5AndDirectChild,
        );
        let mut exps = vec![exec_expectation("ses-1", "tc-1", 400, "cmd-h", "cwd-h")];
        let input = SharedHostEffectInput {
            effect: ObservedEffect {
                effect_id: "ef-1".into(),
                process_key: Some(pkey(401)),
                agent_process_key: Some(pkey(400)),
                action_class: Some(ActionClass::Exec),
                observed_at_ms: 10_050,
                k4_cmd_hmac: Some("cmd-h".into()),
                k5_cwd_hmac: Some("cwd-h".into()),
                descendant_of_host_sessions: vec!["ses-1".into(), "ses-2".into()],
                role: EffectOriginRole::AgentDirectChild,
                host_exclusivity: HostExclusivity::SharedHost,
                ..ObservedEffect::default()
            },
            origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
            ..SharedHostEffectInput::default()
        };
        let res = evaluate_effect_attribution(&input, &policy, &mut exps);
        assert_eq!(res.actor_kind, SessionActorKind::Undetermined);
        assert!(res.session_id.is_none());
        assert!(res.tool_use_id.is_none());
        assert_eq!(res.effective_scope, AttributionScope::InstanceLevel);
        assert_eq!(res.candidate_sessions_local, vec!["ses-1", "ses-2"]);
        assert_eq!(exps[0].state, ExpectationConsumption::Open);
    }

    #[test]
    fn strict_k5_and_direct_child_blocks_parallel_identical_shared_terminal_hijack() {
        let policy = HostAttributionPolicy::shared_host(
            AttributionScope::PerAction,
            EvidenceGrade::Grade2,
            SharedHostBindingMode::StrictK5AndDirectChild,
        );
        let mut exps = vec![exec_expectation("ses-a", "tc-1", 500, "cmd-dup", "cwd-ws")];
        let human_in_shared_term = SharedHostEffectInput {
            effect: ObservedEffect {
                effect_id: "ef-human".into(),
                process_key: Some(pkey(601)),
                action_class: Some(ActionClass::Exec),
                observed_at_ms: 10_040,
                k4_cmd_hmac: Some("cmd-dup".into()),
                k5_cwd_hmac: Some("cwd-ws".into()),
                descendant_of_host_sessions: vec!["ses-a".into()],
                role: EffectOriginRole::HostDescendant,
                host_exclusivity: HostExclusivity::SharedHost,
                ..ObservedEffect::default()
            },
            origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
            ..SharedHostEffectInput::default()
        };
        let human_res = evaluate_effect_attribution(&human_in_shared_term, &policy, &mut exps);
        assert_eq!(human_res.actor_kind, SessionActorKind::Undetermined);
        assert_eq!(exps[0].state, ExpectationConsumption::Open);

        let agent_direct = SharedHostEffectInput {
            effect: ObservedEffect {
                effect_id: "ef-agent".into(),
                process_key: Some(pkey(501)),
                agent_process_key: Some(pkey(500)),
                action_class: Some(ActionClass::Exec),
                observed_at_ms: 10_050,
                k4_cmd_hmac: Some("cmd-dup".into()),
                k5_cwd_hmac: Some("cwd-ws".into()),
                descendant_of_host_sessions: vec!["ses-a".into()],
                role: EffectOriginRole::AgentDirectChild,
                host_exclusivity: HostExclusivity::SharedHost,
                ..ObservedEffect::default()
            },
            origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
            ..SharedHostEffectInput::default()
        };
        let agent_res = evaluate_effect_attribution(&agent_direct, &policy, &mut exps);
        assert_eq!(agent_res.actor_kind, SessionActorKind::Agent);
        assert_eq!(agent_res.session_id.as_deref(), Some("ses-a"));
        assert_eq!(agent_res.tool_use_id.as_deref(), Some("tc-1"));
        assert_eq!(agent_res.grade, EvidenceGrade::Grade2);
    }

    #[test]
    fn forged_user_mode_exec_tag_is_rejected_and_influenced_preserves_human() {
        let policy = HostAttributionPolicy::shared_host(
            AttributionScope::PerAction,
            EvidenceGrade::Grade2,
            SharedHostBindingMode::StrictK5AndDirectChild,
        );
        let mut exps = Vec::new();
        let forged = SharedHostEffectInput {
            effect: ObservedEffect {
                effect_id: "ef-forged".into(),
                k3_tag_user: Some(("ses-victim".into(), "tc-1".into())),
                descendant_of_host_sessions: vec!["ses-attacker".into()],
                host_exclusivity: HostExclusivity::SharedHost,
                ..ObservedEffect::default()
            },
            origin_candidate: ActorOriginCandidate::InteractiveHumanEntry,
            additional_evidence: vec![BasisEvidenceItem {
                basis: BasisValue::ExecTag,
                provenance: ProvenanceKind::ObservedUser,
                consistency_valid: true,
                is_registered_stamp: false,
                heuristic_weight: 95,
                session_id: None,
            }],
            ..SharedHostEffectInput::default()
        };
        let res = evaluate_effect_attribution(&forged, &policy, &mut exps);
        assert_eq!(res.forged_evidence_rejected, 1);
        assert_eq!(res.actor_kind, SessionActorKind::Undetermined);

        let influenced_human = SharedHostEffectInput {
            effect: ObservedEffect {
                effect_id: "ef-script".into(),
                host_exclusivity: HostExclusivity::SharedHost,
                ..ObservedEffect::default()
            },
            origin_candidate: ActorOriginCandidate::InteractiveHumanEntry,
            influenced_by_session: Some("ses-writer".into()),
            ..SharedHostEffectInput::default()
        };
        let inf_res = evaluate_effect_attribution(&influenced_human, &policy, &mut exps);
        assert_eq!(inf_res.actor_kind, SessionActorKind::Human);
        assert_eq!(inf_res.influenced_by_session.as_deref(), Some("ses-writer"));
        assert!(inf_res.session_id.is_none());
    }

    #[test]
    fn instance_level_covers_agent_process_key_and_direct_child_roles() {
        let policy = HostAttributionPolicy::shared_host(
            AttributionScope::InstanceLevel,
            EvidenceGrade::Grade2,
            SharedHostBindingMode::StrictK5AndDirectChild,
        );
        let mut exps = vec![exec_expectation("ses-a", "tc-1", 42, "cmd-1", "cwd-1")];
        let input = SharedHostEffectInput {
            effect: ObservedEffect {
                effect_id: "ef-apk".into(),
                process_key: Some(pkey(99)),
                agent_process_key: Some(pkey(42)),
                action_class: Some(ActionClass::Exec),
                observed_at_ms: 10_050,
                k4_cmd_hmac: Some("cmd-1".into()),
                k5_cwd_hmac: Some("cwd-1".into()),
                role: EffectOriginRole::AgentDirectChild,
                host_exclusivity: HostExclusivity::SharedHost,
                ..ObservedEffect::default()
            },
            origin_candidate: ActorOriginCandidate::Other,
            ..SharedHostEffectInput::default()
        };
        let res = evaluate_effect_attribution(&input, &policy, &mut exps);
        assert_eq!(res.actor_kind, SessionActorKind::Undetermined);
        assert_eq!(res.effective_scope, AttributionScope::InstanceLevel);
        assert_eq!(exps[0].state, ExpectationConsumption::Open);
    }

    #[test]
    fn grade4_rejects_tag_conflict_and_unbound_or_mismatched_session() {
        let policy = HostAttributionPolicy::shared_host(
            AttributionScope::InstanceLevel,
            EvidenceGrade::Grade2,
            SharedHostBindingMode::StrictK5AndDirectChild,
        );
        let mut exps = Vec::new();
        let make = |k2: Option<&str>, ev_sid: Option<&str>| SharedHostEffectInput {
            effect: ObservedEffect {
                effect_id: "ef-g4".into(),
                registered_stamp_session: Some("ses-a".into()),
                k2_session_id: k2.map(str::to_owned),
                descendant_of_host_sessions: vec!["ses-a".into()],
                host_exclusivity: HostExclusivity::SharedHost,
                ..ObservedEffect::default()
            },
            origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
            additional_evidence: vec![BasisEvidenceItem {
                basis: BasisValue::SessionCredential,
                provenance: ProvenanceKind::Mediated,
                consistency_valid: true,
                is_registered_stamp: true,
                heuristic_weight: 100,
                session_id: ev_sid.map(str::to_owned),
            }],
            ..SharedHostEffectInput::default()
        };
        let conflict =
            evaluate_effect_attribution(&make(Some("ses-b"), Some("ses-a")), &policy, &mut exps);
        assert_eq!(conflict.actor_kind, SessionActorKind::Undetermined);
        assert!(conflict.tag_conflict);

        let unbound = evaluate_effect_attribution(&make(None, None), &policy, &mut exps);
        assert_eq!(unbound.actor_kind, SessionActorKind::Undetermined);

        let mismatch = evaluate_effect_attribution(&make(None, Some("ses-b")), &policy, &mut exps);
        assert_eq!(mismatch.actor_kind, SessionActorKind::Undetermined);
    }

    #[test]
    fn shared_host_join_fails_closed_on_tag_conflict_tie_user_k3_and_descendant_mismatch() {
        let policy = HostAttributionPolicy::shared_host(
            AttributionScope::PerAction,
            EvidenceGrade::Grade2,
            SharedHostBindingMode::StrictK5AndDirectChild,
        );

        let mut conflict_exps = vec![exec_expectation("ses-a", "tc-1", 42, "cmd-1", "cwd-1")];
        let conflict_in = SharedHostEffectInput {
            effect: ObservedEffect {
                effect_id: "ef-c".into(),
                process_key: Some(pkey(99)),
                agent_process_key: Some(pkey(42)),
                action_class: Some(ActionClass::Exec),
                observed_at_ms: 10_050,
                k2_session_id: Some("ses-a".into()),
                k3_tag_user: Some(("ses-b".into(), "tc-spoof".into())),
                k4_cmd_hmac: Some("cmd-1".into()),
                k5_cwd_hmac: Some("cwd-1".into()),
                role: EffectOriginRole::AgentDirectChild,
                ..ObservedEffect::default()
            },
            origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
            ..SharedHostEffectInput::default()
        };
        let c_res = evaluate_effect_attribution(&conflict_in, &policy, &mut conflict_exps);
        assert_eq!(c_res.actor_kind, SessionActorKind::Undetermined);
        assert!(c_res.tag_conflict);
        assert_eq!(conflict_exps[0].state, ExpectationConsumption::Open);

        let mut tie_exps = vec![
            exec_expectation("ses-a", "tc-1", 42, "cmd-tie", "cwd-1"),
            exec_expectation("ses-a", "tc-2", 42, "cmd-tie", "cwd-1"),
        ];
        let tie_in = SharedHostEffectInput {
            effect: ObservedEffect {
                effect_id: "ef-tie".into(),
                process_key: Some(pkey(99)),
                agent_process_key: Some(pkey(42)),
                action_class: Some(ActionClass::Exec),
                observed_at_ms: 10_050,
                k2_session_id: Some("ses-a".into()),
                k3_tag_user: Some(("ses-a".into(), "tc-2".into())),
                k4_cmd_hmac: Some("cmd-tie".into()),
                k5_cwd_hmac: Some("cwd-1".into()),
                role: EffectOriginRole::AgentDirectChild,
                ..ObservedEffect::default()
            },
            origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
            ..SharedHostEffectInput::default()
        };
        let t_res = evaluate_effect_attribution(&tie_in, &policy, &mut tie_exps);
        assert_eq!(t_res.actor_kind, SessionActorKind::Undetermined);
        assert_eq!(tie_exps[0].state, ExpectationConsumption::Open);
        assert_eq!(tie_exps[1].state, ExpectationConsumption::Open);

        let mut desc_exps = vec![exec_expectation("ses-a", "tc-1", 42, "cmd-d", "cwd-1")];
        let desc_in = SharedHostEffectInput {
            effect: ObservedEffect {
                effect_id: "ef-desc".into(),
                process_key: Some(pkey(99)),
                agent_process_key: Some(pkey(42)),
                action_class: Some(ActionClass::Exec),
                observed_at_ms: 10_050,
                k4_cmd_hmac: Some("cmd-d".into()),
                k5_cwd_hmac: Some("cwd-1".into()),
                descendant_of_host_sessions: vec!["ses-other".into()],
                role: EffectOriginRole::AgentDirectChild,
                ..ObservedEffect::default()
            },
            origin_candidate: ActorOriginCandidate::SessionOrAgentHost,
            ..SharedHostEffectInput::default()
        };
        let d_res = evaluate_effect_attribution(&desc_in, &policy, &mut desc_exps);
        assert_eq!(d_res.actor_kind, SessionActorKind::Undetermined);
        assert_eq!(desc_exps[0].state, ExpectationConsumption::Open);
    }

    #[test]
    fn instance_level_covers_host_descendant_stamp_kernel_tag_and_parent_call() {
        let policy = HostAttributionPolicy::shared_host(
            AttributionScope::InstanceLevel,
            EvidenceGrade::Grade2,
            SharedHostBindingMode::SharedTerminalK4,
        );
        let cases = [
            SharedHostEffectInput {
                effect: ObservedEffect {
                    effect_id: "ef-hd".into(),
                    action_class: Some(ActionClass::Exec),
                    observed_at_ms: 10_050,
                    k4_cmd_hmac: Some("cmd-1".into()),
                    role: EffectOriginRole::HostDescendant,
                    ..ObservedEffect::default()
                },
                origin_candidate: ActorOriginCandidate::Other,
                ..SharedHostEffectInput::default()
            },
            SharedHostEffectInput {
                effect: ObservedEffect {
                    effect_id: "ef-stamp".into(),
                    action_class: Some(ActionClass::Exec),
                    observed_at_ms: 10_050,
                    registered_stamp_session: Some("ses-a".into()),
                    k4_cmd_hmac: Some("cmd-1".into()),
                    role: EffectOriginRole::HostDescendant,
                    ..ObservedEffect::default()
                },
                origin_candidate: ActorOriginCandidate::InteractiveHumanEntry,
                ..SharedHostEffectInput::default()
            },
            SharedHostEffectInput {
                effect: ObservedEffect {
                    effect_id: "ef-k3".into(),
                    action_class: Some(ActionClass::Exec),
                    observed_at_ms: 10_050,
                    k3_tag_kernel: Some(("ses-a".into(), "tc-1".into())),
                    k4_cmd_hmac: Some("cmd-1".into()),
                    role: EffectOriginRole::HostDescendant,
                    ..ObservedEffect::default()
                },
                origin_candidate: ActorOriginCandidate::InteractiveHumanEntry,
                ..SharedHostEffectInput::default()
            },
            SharedHostEffectInput {
                effect: ObservedEffect {
                    effect_id: "ef-parent".into(),
                    action_class: Some(ActionClass::Exec),
                    observed_at_ms: 10_050,
                    parent_bound_tool_call: Some((
                        "ses-a".into(),
                        "tc-1".into(),
                        EvidenceGrade::Grade3,
                    )),
                    k4_cmd_hmac: Some("cmd-1".into()),
                    role: EffectOriginRole::HostDescendant,
                    ..ObservedEffect::default()
                },
                origin_candidate: ActorOriginCandidate::InteractiveHumanEntry,
                ..SharedHostEffectInput::default()
            },
        ];
        for input in cases {
            let mut exps = vec![exec_expectation("ses-a", "tc-1", 42, "cmd-1", "cwd-1")];
            let res = evaluate_effect_attribution(&input, &policy, &mut exps);
            assert_eq!(
                res.actor_kind,
                SessionActorKind::Undetermined,
                "{}",
                input.effect.effect_id
            );
            assert_eq!(
                res.effective_scope,
                AttributionScope::InstanceLevel,
                "{}",
                input.effect.effect_id
            );
            assert_eq!(
                exps[0].state,
                ExpectationConsumption::Open,
                "{}",
                input.effect.effect_id
            );
        }
    }
}
