// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared-host K4/K5 matching and candidate bounding helpers (`docs/design/06` Q1, S-08).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use grdr_model::ActionClass;
use grdr_schema::limits::load_embedded_limits;

use super::hops::{BasisEvidenceItem, BasisValue, provenance_floor_met};
use super::join::EvidenceGrade;
use super::k_join::{
    EffectJoinOutcome, EffectOriginRole, ExpectationConsumption, ExpectationMultiplicity,
    K4MatchKind, ObservedEffect, ToolExpectation, UnboundEffectClass, resolve_effect_join,
};
use super::shared_host::{SharedHostBindingMode, SharedHostEffectInput};

static MAX_CANDIDATE_SESSIONS: OnceLock<usize> = OnceLock::new();

pub(super) struct ExtraEvidenceSummary {
    pub(super) grade: EvidenceGrade,
    pub(super) basis: Option<BasisValue>,
    pub(super) forged_rejected: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SharedK4Rank(u8, u8, u64);

#[derive(Debug, Default)]
pub struct SharedHostExpectationIndex {
    by_action_k4: BTreeMap<(&'static str, String), Vec<usize>>,
}

impl SharedHostExpectationIndex {
    #[must_use]
    pub fn build(expectations: &[ToolExpectation]) -> Self {
        let mut by_action_k4: BTreeMap<(&'static str, String), Vec<usize>> = BTreeMap::new();
        for (idx, exp) in expectations.iter().enumerate() {
            if let Some(k4) = exp.k4_cmd_hmac.as_ref() {
                by_action_k4
                    .entry((exp.action_class.as_str(), k4.clone()))
                    .or_default()
                    .push(idx);
            }
        }
        Self { by_action_k4 }
    }

    fn candidates(&self, action: ActionClass, k4: &str) -> &[usize] {
        self.by_action_k4
            .get(&(action.as_str(), k4.to_owned()))
            .map_or(&[], Vec::as_slice)
    }
}

pub(super) fn evidence_matches_bound_session(
    items: &[BasisEvidenceItem],
    target_sid: &str,
) -> bool {
    let mut matched = false;
    for item in items {
        if !provenance_floor_met(item)
            || !matches!(
                item.basis,
                BasisValue::SessionCredential | BasisValue::OsPrincipal
            )
        {
            continue;
        }
        match item.session_id.as_deref().map(str::trim) {
            Some(sid) if !sid.is_empty() && sid == target_sid => matched = true,
            _ => return false,
        }
    }
    matched
}

pub(super) fn has_brokered_grade4_session(
    effect: &ObservedEffect,
    input: &SharedHostEffectInput,
    extra: &ExtraEvidenceSummary,
) -> Option<String> {
    if has_tag_conflict(effect) || extra.grade != EvidenceGrade::Grade4 {
        return None;
    }
    if !matches!(
        extra.basis,
        Some(BasisValue::SessionCredential | BasisValue::OsPrincipal)
    ) {
        return None;
    }
    let target_sid = effect
        .registered_stamp_session
        .as_deref()
        .or(effect.k2_session_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    evidence_matches_bound_session(&input.additional_evidence, target_sid)
        .then(|| target_sid.to_owned())
}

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
    let sources = [
        effect.k2_session_id.as_deref(),
        effect.registered_stamp_session.as_deref(),
        effect
            .parent_bound_tool_call
            .as_ref()
            .map(|(s, _, _)| s.as_str()),
        effect.k3_tag_kernel.as_ref().map(|(s, _)| s.as_str()),
        effect.k3_tag_user.as_ref().map(|(s, _)| s.as_str()),
    ];
    let mut first: Option<&str> = None;
    for sid in sources.into_iter().flatten() {
        if let Some(prev) = first {
            if prev != sid {
                return true;
            }
        } else {
            first = Some(sid);
        }
    }
    false
}

pub(super) fn resolve_shared_host_join(
    effect: &ObservedEffect,
    expectations: &mut [ToolExpectation],
    index: Option<&SharedHostExpectationIndex>,
    mode: SharedHostBindingMode,
) -> EffectJoinOutcome {
    if has_tag_conflict(effect) {
        let resolved_session = effect
            .k2_session_id
            .clone()
            .or_else(|| effect.registered_stamp_session.clone())
            .or_else(|| effect.k3_tag_kernel.as_ref().map(|(sid, _)| sid.clone()));
        return unbound_shared(resolved_session, effect);
    }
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
    match_shared_host_exec_k4(effect, expectations, index, mode)
}

fn match_shared_host_exec_k4(
    effect: &ObservedEffect,
    expectations: &mut [ToolExpectation],
    index: Option<&SharedHostExpectationIndex>,
    mode: SharedHostBindingMode,
) -> EffectJoinOutcome {
    let resolved_session = effect
        .k2_session_id
        .clone()
        .or_else(|| effect.registered_stamp_session.clone())
        .or_else(|| effect.k3_tag_kernel.as_ref().map(|(sid, _)| sid.clone()));

    if has_tag_conflict(effect) {
        return unbound_shared(resolved_session, effect);
    }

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
        index,
        eff_k4,
        resolved_session.as_deref(),
        mode,
    );
    if indices.is_empty() || has_cross_session_ambiguity(&indices, expectations, &resolved_session)
    {
        return unbound_shared(resolved_session, effect);
    }

    let Some((winner_idx, shared_grant)) = pick_shared_k4_winner(&indices, effect, expectations)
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
        binding_ambiguous: false,
        honored_grant_id: shared_grant,
        tag_conflict: false,
    }
}

fn collect_shared_k4_indices(
    effect: &ObservedEffect,
    expectations: &[ToolExpectation],
    index: Option<&SharedHostExpectationIndex>,
    eff_k4: &str,
    resolved_sid: Option<&str>,
    mode: SharedHostBindingMode,
) -> Vec<usize> {
    let want_action = effect.action_class.unwrap_or(ActionClass::Exec);
    let descendants: BTreeSet<&str> = effect
        .descendant_of_host_sessions
        .iter()
        .map(String::as_str)
        .collect();
    let owned_index;
    let bucket = match index {
        Some(idx) => idx.candidates(want_action, eff_k4),
        None => {
            owned_index = SharedHostExpectationIndex::build(expectations);
            owned_index.candidates(want_action, eff_k4)
        }
    };
    let mut out = Vec::new();
    for &idx in bucket {
        let Some(exp) = expectations.get(idx) else {
            continue;
        };
        if exp.state != ExpectationConsumption::Open
            || exp.action_class != want_action
            || !exp.contains_time(effect.observed_at_ms)
            || exp.k4_cmd_hmac.as_deref() != Some(eff_k4)
        {
            continue;
        }
        if !session_matches_shared_effect(effect, exp, resolved_sid, &descendants) {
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
    descendants: &BTreeSet<&str>,
) -> bool {
    if let Some(sid) = resolved_sid {
        return exp.session_id == sid;
    }
    if !descendants.is_empty() {
        return descendants.contains(exp.session_id.as_str());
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
) -> Option<(usize, Option<String>)> {
    let rank_of = |exp: &ToolExpectation| -> SharedK4Rank {
        let exact_k4 = u8::from(exp.k4_match_kind == K4MatchKind::Exact);
        let k5_eq = u8::from(effect.k5_cwd_hmac.is_some() && effect.k5_cwd_hmac == exp.k5_cwd_hmac);
        SharedK4Rank(
            exact_k4,
            k5_eq,
            u64::MAX.saturating_sub(exp.decision_time_ms),
        )
    };
    let mut ranked: Vec<(usize, SharedK4Rank)> = indices
        .iter()
        .filter_map(|&idx| expectations.get(idx).map(|e| (idx, rank_of(e))))
        .collect();
    ranked.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    let (best_idx, best_rank) = *ranked.first()?;
    let tied_count = ranked.iter().filter(|(_, r)| *r == best_rank).count();
    if tied_count > 1 {
        return None;
    }
    let grant = expectations.get(best_idx).and_then(|e| e.grant_id.clone());
    Some((best_idx, grant))
}

fn unbound_shared(resolved_session: Option<String>, effect: &ObservedEffect) -> EffectJoinOutcome {
    EffectJoinOutcome::Unbound {
        session_id: resolved_session,
        classification: UnboundEffectClass::Undetermined,
        candidate_sessions: collect_bounded_candidates(effect, max_candidate_sessions()),
    }
}
