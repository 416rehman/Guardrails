// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Expectation matching, tie-breaking, and unbound effect classification for K1-K6 effect joins.

use std::collections::BTreeSet;

use grdr_model::ActionClass;

use super::k_join::{
    EffectJoinOutcome, ExpectationConsumption, HostExclusivity, K4MatchKind, ObservedEffect,
    ToolExpectation, UnboundEffectClass,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct TieBreakRank(u8, u8, u8, u8, u64);

pub(crate) fn check_tag_conflict(
    resolved_sid: Option<&str>,
    inherited_sid: Option<&str>,
    tag: Option<&(String, String)>,
) -> bool {
    if let (Some(rsid), Some(isid)) = (resolved_sid, inherited_sid)
        && rsid != isid
    {
        return true;
    }
    let Some((tag_sid, _)) = tag else {
        return false;
    };
    if let Some(sid) = resolved_sid
        && sid != tag_sid
    {
        return true;
    }
    if let Some(inh) = inherited_sid
        && inh != tag_sid
    {
        return true;
    }
    false
}

pub(crate) fn collect_matching_exec_indices(
    effect: &ObservedEffect,
    expectations: &[ToolExpectation],
    eff_k4: &str,
    resolved_sid: Option<&str>,
) -> Vec<usize> {
    if resolved_sid.is_none() && effect.agent_process_key.is_none() {
        return Vec::new();
    }
    let want_action = effect.action_class.unwrap_or(ActionClass::Exec);
    let mut out = Vec::new();
    for (idx, exp) in expectations.iter().enumerate() {
        if exp.state != ExpectationConsumption::Open
            || exp.action_class != want_action
            || !exp.contains_time(effect.observed_at_ms)
        {
            continue;
        }
        if let Some(sid) = resolved_sid
            && exp.session_id != sid
        {
            continue;
        }
        if let Some(ref apk) = effect.agent_process_key
            && apk != &exp.agent_process_key
        {
            continue;
        }
        if let Some(ref pkey) = effect.process_key
            && (pkey.boot_id != exp.agent_process_key.boot_id
                || pkey.start_time_ns < exp.agent_process_key.start_time_ns)
        {
            continue;
        }
        if exp.k4_cmd_hmac.as_deref() == Some(eff_k4) {
            out.push(idx);
        }
    }
    out
}

pub(crate) fn collect_in_process_indices(
    effect: &ObservedEffect,
    expectations: &[ToolExpectation],
    target: &str,
    resolved_sid: Option<&str>,
) -> Vec<usize> {
    if resolved_sid.is_none() && effect.agent_process_key.is_none() && effect.process_key.is_none()
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (idx, exp) in expectations.iter().enumerate() {
        if exp.state != ExpectationConsumption::Open || !exp.contains_time(effect.observed_at_ms) {
            continue;
        }
        if effect.action_class.is_some_and(|ac| exp.action_class != ac) {
            continue;
        }
        if let Some(sid) = resolved_sid
            && exp.session_id != sid
        {
            continue;
        }
        if let Some(ref apk) = effect.agent_process_key
            && apk != &exp.agent_process_key
        {
            continue;
        }
        if let Some(ref pkey) = effect.process_key
            && pkey != &exp.agent_process_key
        {
            continue;
        }
        if exp.k6_targets.iter().any(|t| t == target) {
            out.push(idx);
        }
    }
    out
}

pub(crate) fn is_cross_session_ambiguous(
    indices: &[usize],
    expectations: &[ToolExpectation],
    resolved_sid: Option<&str>,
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

pub(crate) fn pick_tie_broken_winner(
    indices: &[usize],
    effect: &ObservedEffect,
    expectations: &[ToolExpectation],
) -> Option<(usize, bool, Option<String>)> {
    if indices.is_empty() {
        return None;
    }
    let rank_tuple = |exp: &ToolExpectation| -> TieBreakRank {
        let exact_k4 = u8::from(exp.k4_match_kind == K4MatchKind::Exact);
        let k5_eq = u8::from(effect.k5_cwd_hmac.is_some() && effect.k5_cwd_hmac == exp.k5_cwd_hmac);
        let user_k3 = u8::from(
            effect
                .k3_tag_user
                .as_ref()
                .is_some_and(|(s, tc)| s == &exp.session_id && tc == &exp.tool_use_id),
        );
        let unconsumed = u8::from(exp.state == ExpectationConsumption::Open);
        TieBreakRank(
            exact_k4,
            k5_eq,
            user_k3,
            unconsumed,
            u64::MAX.saturating_sub(exp.decision_time_ms),
        )
    };

    let mut ranked: Vec<(usize, TieBreakRank)> = indices
        .iter()
        .filter_map(|&idx| expectations.get(idx).map(|e| (idx, rank_tuple(e))))
        .collect();
    ranked.sort_by_key(|a| std::cmp::Reverse(a.1));
    let (best_idx, best_rank) = *ranked.first()?;
    let tied: Vec<usize> = ranked
        .iter()
        .filter(|(_, r)| *r == best_rank)
        .map(|(idx, _)| *idx)
        .collect();
    let ambiguous = tied.len() > 1;
    let first_grant = expectations
        .get(best_idx)
        .and_then(|e| e.grant_id.as_ref())
        .cloned();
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

pub(crate) fn unbound_outcome(
    resolved_session: Option<String>,
    effect: &ObservedEffect,
) -> EffectJoinOutcome {
    let classification = match effect.unbound_hint {
        Some(
            h @ (UnboundEffectClass::Housekeeping
            | UnboundEffectClass::DeclaredService
            | UnboundEffectClass::HumanDirect),
        ) => h,
        _ => match effect.host_exclusivity {
            HostExclusivity::SharedHost => UnboundEffectClass::Undetermined,
            HostExclusivity::SessionExclusive => UnboundEffectClass::Undeclared,
        },
    };
    let candidates = effect
        .descendant_of_host_sessions
        .iter()
        .take(3)
        .cloned()
        .collect();
    EffectJoinOutcome::Unbound {
        session_id: resolved_session,
        classification,
        candidate_sessions: candidates,
    }
}
