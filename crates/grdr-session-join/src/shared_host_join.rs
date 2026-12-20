// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared-host K4/K5 matching and candidate bounding helpers (`docs/design/06` Q1, S-08).

use std::collections::BTreeSet;
use std::sync::OnceLock;

use grdr_model::ActionClass;
use grdr_schema::limits::load_embedded_limits;

use super::hops::BasisValue;
use super::join::EvidenceGrade;
use super::k_join::{
    EffectJoinOutcome, EffectOriginRole, ExpectationConsumption, ExpectationMultiplicity,
    K4MatchKind, ObservedEffect, ToolExpectation, UnboundEffectClass, resolve_effect_join,
};
use super::shared_host::SharedHostBindingMode;

static MAX_CANDIDATE_SESSIONS: OnceLock<usize> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SharedK4Rank(u8, u8, u8, u64);

pub(super) fn max_candidate_sessions() -> usize {
    *MAX_CANDIDATE_SESSIONS.get_or_init(|| {
        load_embedded_limits().map_or(1, |limits| {
            limits.endpoint.attribution.max_candidate_sessions
        })
    })
}

pub(super) fn collect_bounded_candidates(effect: &ObservedEffect, cap: usize) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for sid in effect
        .k2_session_id
        .iter()
        .chain(effect.descendant_of_host_sessions.iter())
    {
        if !sid.trim().is_empty() && seen.insert(sid.as_str()) {
            out.push(sid.clone());
            if out.len() >= cap {
                break;
            }
        }
    }
    out
}

pub(super) fn has_tag_conflict(effect: &ObservedEffect) -> bool {
    let resolved = effect
        .k2_session_id
        .as_deref()
        .or(effect.registered_stamp_session.as_deref());
    let inherited = effect
        .parent_bound_tool_call
        .as_ref()
        .map(|(s, _, _)| s.as_str());
    let tag = effect
        .k3_tag_kernel
        .as_ref()
        .or(effect.k3_tag_user.as_ref())
        .map(|(s, _)| s.as_str());

    if let (Some(r), Some(i)) = (resolved, inherited)
        && r != i
    {
        return true;
    }
    if let (Some(r), Some(t)) = (resolved, tag)
        && r != t
    {
        return true;
    }
    if let (Some(i), Some(t)) = (inherited, tag)
        && i != t
    {
        return true;
    }
    false
}

pub(super) fn resolve_shared_host_join(
    effect: &ObservedEffect,
    expectations: &mut [ToolExpectation],
    mode: SharedHostBindingMode,
) -> EffectJoinOutcome {
    if effect.role == EffectOriginRole::AgentInProcess {
        return resolve_effect_join(effect, expectations);
    }
    if effect.parent_bound_tool_call.is_some() || effect.k3_tag_kernel.is_some() {
        let mut without_k4 = effect.clone();
        without_k4.k4_cmd_hmac = None;
        let pre_outcome = resolve_effect_join(&without_k4, expectations);
        if matches!(pre_outcome, EffectJoinOutcome::Bound { .. }) {
            return pre_outcome;
        }
    }
    match_shared_host_exec_k4(effect, expectations, mode)
}

fn match_shared_host_exec_k4(
    effect: &ObservedEffect,
    expectations: &mut [ToolExpectation],
    mode: SharedHostBindingMode,
) -> EffectJoinOutcome {
    let resolved_session = effect
        .k2_session_id
        .clone()
        .or_else(|| effect.registered_stamp_session.clone())
        .or_else(|| effect.k3_tag_kernel.as_ref().map(|(sid, _)| sid.clone()));

    let eligible_role = match mode {
        SharedHostBindingMode::StrictK5AndDirectChild => {
            effect.role == EffectOriginRole::AgentDirectChild
        }
        SharedHostBindingMode::SharedTerminalK4 => matches!(
            effect.role,
            EffectOriginRole::AgentDirectChild | EffectOriginRole::HostDescendant
        ),
    };
    let Some(eff_k4) = effect.k4_cmd_hmac.as_deref() else {
        return unbound_shared(resolved_session, effect);
    };
    if !eligible_role {
        return unbound_shared(resolved_session, effect);
    }

    let indices = collect_shared_k4_indices(
        effect,
        expectations,
        eff_k4,
        resolved_session.as_deref(),
        mode,
    );
    if indices.is_empty() || has_cross_session_ambiguity(&indices, expectations, &resolved_session)
    {
        return unbound_shared(resolved_session, effect);
    }

    let Some((winner_idx, ambiguous, shared_grant)) =
        pick_shared_k4_winner(&indices, effect, expectations)
    else {
        return unbound_shared(resolved_session, effect);
    };
    let Some(winner) = expectations.get_mut(winner_idx) else {
        return unbound_shared(resolved_session, effect);
    };
    if winner.multiplicity == ExpectationMultiplicity::SingleUse {
        winner.state = ExpectationConsumption::Consumed;
    }
    EffectJoinOutcome::Bound {
        session_id: winner.session_id.clone(),
        tool_use_id: Some(winner.tool_use_id.clone()),
        basis: BasisValue::DeclaredMatched,
        grade: EvidenceGrade::Grade2,
        binding_ambiguous: ambiguous,
        honored_grant_id: shared_grant,
        tag_conflict: has_tag_conflict(effect),
    }
}

fn collect_shared_k4_indices(
    effect: &ObservedEffect,
    expectations: &[ToolExpectation],
    eff_k4: &str,
    resolved_sid: Option<&str>,
    mode: SharedHostBindingMode,
) -> Vec<usize> {
    let want_action = effect.action_class.unwrap_or(ActionClass::Exec);
    let mut out = Vec::new();
    for (idx, exp) in expectations.iter().enumerate() {
        if exp.state != ExpectationConsumption::Open
            || exp.action_class != want_action
            || !exp.contains_time(effect.observed_at_ms)
            || exp.k4_cmd_hmac.as_deref() != Some(eff_k4)
        {
            continue;
        }
        if !session_matches_shared_effect(effect, exp, resolved_sid, mode) {
            continue;
        }
        if !process_key_matches_shared_effect(effect, exp, mode) {
            continue;
        }
        if mode == SharedHostBindingMode::StrictK5AndDirectChild
            && (effect.k5_cwd_hmac.is_none() || exp.k5_cwd_hmac != effect.k5_cwd_hmac)
        {
            continue;
        }
        out.push(idx);
    }
    out
}

fn session_matches_shared_effect(
    effect: &ObservedEffect,
    exp: &ToolExpectation,
    resolved_sid: Option<&str>,
    mode: SharedHostBindingMode,
) -> bool {
    if let Some(sid) = resolved_sid {
        return exp.session_id == sid;
    }
    if mode == SharedHostBindingMode::SharedTerminalK4
        && !effect.descendant_of_host_sessions.is_empty()
    {
        return effect
            .descendant_of_host_sessions
            .iter()
            .any(|sid| sid == &exp.session_id);
    }
    effect.agent_process_key.is_some()
}

fn process_key_matches_shared_effect(
    effect: &ObservedEffect,
    exp: &ToolExpectation,
    mode: SharedHostBindingMode,
) -> bool {
    if mode == SharedHostBindingMode::StrictK5AndDirectChild
        && let Some(ref apk) = effect.agent_process_key
        && apk != &exp.agent_process_key
    {
        return false;
    }
    if let Some(ref pkey) = effect.process_key
        && (pkey.boot_id != exp.agent_process_key.boot_id
            || pkey.start_time_ns < exp.agent_process_key.start_time_ns)
    {
        return false;
    }
    true
}

fn has_cross_session_ambiguity(
    indices: &[usize],
    expectations: &[ToolExpectation],
    resolved_sid: &Option<String>,
) -> bool {
    if resolved_sid.is_some() || indices.len() <= 1 {
        return false;
    }
    let sessions: BTreeSet<&str> = indices
        .iter()
        .filter_map(|&i| expectations.get(i).map(|e| e.session_id.as_str()))
        .collect();
    sessions.len() > 1
}

fn pick_shared_k4_winner(
    indices: &[usize],
    effect: &ObservedEffect,
    expectations: &[ToolExpectation],
) -> Option<(usize, bool, Option<String>)> {
    let rank_of = |exp: &ToolExpectation| -> SharedK4Rank {
        let exact_k4 = u8::from(exp.k4_match_kind == K4MatchKind::Exact);
        let k5_eq = u8::from(effect.k5_cwd_hmac.is_some() && effect.k5_cwd_hmac == exp.k5_cwd_hmac);
        let user_k3 = u8::from(
            effect
                .k3_tag_user
                .as_ref()
                .is_some_and(|(s, tc)| s == &exp.session_id && tc == &exp.tool_use_id),
        );
        SharedK4Rank(
            exact_k4,
            k5_eq,
            user_k3,
            u64::MAX.saturating_sub(exp.decision_time_ms),
        )
    };
    let mut ranked: Vec<(usize, SharedK4Rank)> = indices
        .iter()
        .filter_map(|&idx| expectations.get(idx).map(|e| (idx, rank_of(e))))
        .collect();
    ranked.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    let (best_idx, best_rank) = *ranked.first()?;
    let tied: Vec<usize> = ranked
        .iter()
        .filter(|(_, r)| *r == best_rank)
        .map(|(i, _)| *i)
        .collect();
    let ambiguous = tied.len() > 1;
    let first_grant = expectations.get(best_idx).and_then(|e| e.grant_id.clone());
    let shared_grant = if !ambiguous {
        first_grant
    } else {
        first_grant.filter(|g| {
            tied.iter()
                .all(|&i| expectations.get(i).and_then(|e| e.grant_id.as_ref()) == Some(g))
        })
    };
    Some((best_idx, ambiguous, shared_grant))
}

fn unbound_shared(resolved_session: Option<String>, effect: &ObservedEffect) -> EffectJoinOutcome {
    EffectJoinOutcome::Unbound {
        session_id: resolved_session,
        classification: UnboundEffectClass::Undetermined,
        candidate_sessions: collect_bounded_candidates(effect, max_candidate_sessions()),
    }
}
