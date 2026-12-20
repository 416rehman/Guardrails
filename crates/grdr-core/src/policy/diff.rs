// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Structural policy pack diff and conservative narrowing/widening classification (`D-11`).

use std::collections::BTreeMap;

use grdr_model::{Mode, PolicyPack, PolicyRule};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDiffEffect {
    Narrowing,
    Neutral,
    Widening,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyRuleChangeKind {
    Added,
    Removed,
    ModeChanged,
    Modified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRuleDiffEntry {
    pub pack_id: String,
    pub rule_id: String,
    pub change_kind: PolicyRuleChangeKind,
    pub previous_mode: Option<Mode>,
    pub candidate_mode: Option<Mode>,
    pub effect: PolicyDiffEffect,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyPackDiff {
    pub effect: PolicyDiffEffect,
    pub is_widening: bool,
    pub promotes_enforcement: bool,
    pub entries: Vec<PolicyRuleDiffEntry>,
    pub risk_reasons: Vec<String>,
}

/// Classifies a single rule mode transition on the `Off < Watch < Ask < Block` ladder.
#[must_use]
pub const fn classify_mode_change(previous: Mode, next: Mode) -> PolicyDiffEffect {
    let prev = mode_rank(previous);
    let cand = mode_rank(next);
    if cand < prev {
        PolicyDiffEffect::Widening
    } else if cand > prev {
        PolicyDiffEffect::Narrowing
    } else {
        PolicyDiffEffect::Neutral
    }
}

/// Computes the deterministic structural diff between `current` and `candidate` policy pack sets.
#[must_use]
pub fn diff_policy_packs(current: &[PolicyPack], candidate: &[PolicyPack]) -> PolicyPackDiff {
    let mut entries = Vec::new();
    let mut risk_reasons = Vec::new();
    let mut is_widening = false;
    let mut promotes_enforcement = false;

    let (before_map, before_dups) = index_rules(current);
    let (after_map, after_dups) = index_rules(candidate);
    for dup in before_dups.into_iter().chain(after_dups) {
        is_widening = true;
        risk_reasons.push(format!("Duplicate rule id `{dup}`"));
    }

    for (rule_id, (pack_id, prev)) in &before_map {
        match after_map.get(rule_id) {
            None => {
                is_widening = true;
                risk_reasons.push(format!("Removed rule `{rule_id}` from pack `{pack_id}`"));
                entries.push(PolicyRuleDiffEntry {
                    pack_id: (*pack_id).to_owned(),
                    rule_id: (*rule_id).to_owned(),
                    change_kind: PolicyRuleChangeKind::Removed,
                    previous_mode: Some(prev.mode),
                    candidate_mode: None,
                    effect: PolicyDiffEffect::Widening,
                    summary: format!("Removed rule `{rule_id}` (was {:?})", prev.mode),
                });
            }
            Some((next_pack_id, next)) => {
                if let Some(entry) = diff_existing_rule(
                    next_pack_id,
                    rule_id,
                    prev,
                    next,
                    &mut is_widening,
                    &mut promotes_enforcement,
                    &mut risk_reasons,
                ) {
                    entries.push(entry);
                }
            }
        }
    }

    for (rule_id, (pack_id, next)) in &after_map {
        if before_map.contains_key(rule_id) {
            continue;
        }
        let promotes = next.enabled && matches!(next.mode, Mode::Ask | Mode::Block);
        if promotes {
            promotes_enforcement = true;
            risk_reasons.push(format!(
                "New enforcing rule `{rule_id}` in {:?} mode",
                next.mode
            ));
        }
        entries.push(PolicyRuleDiffEntry {
            pack_id: (*pack_id).to_owned(),
            rule_id: (*rule_id).to_owned(),
            change_kind: PolicyRuleChangeKind::Added,
            previous_mode: None,
            candidate_mode: Some(next.mode),
            effect: PolicyDiffEffect::Narrowing,
            summary: format!("Added rule `{rule_id}` in {:?} mode", next.mode),
        });
    }

    let effect = if is_widening {
        PolicyDiffEffect::Widening
    } else if entries.is_empty() {
        PolicyDiffEffect::Neutral
    } else {
        PolicyDiffEffect::Narrowing
    };

    PolicyPackDiff {
        effect,
        is_widening,
        promotes_enforcement,
        entries,
        risk_reasons,
    }
}

fn diff_existing_rule(
    pack_id: &str,
    rule_id: &str,
    prev: &PolicyRule,
    next: &PolicyRule,
    is_widening: &mut bool,
    promotes_enforcement: &mut bool,
    risk_reasons: &mut Vec<String>,
) -> Option<PolicyRuleDiffEntry> {
    let body_changed = prev.cedar != next.cedar
        || prev.matcher != next.matcher
        || prev.min_grade != next.min_grade
        || prev.enabled != next.enabled
        || prev.locked != next.locked;
    let mode_changed = prev.mode != next.mode;
    if !body_changed && !mode_changed {
        return None;
    }

    let mode_effect = classify_mode_change(prev.mode, next.mode);
    let disabled = prev.enabled && !next.enabled;
    let grade_lowered = next.min_grade < prev.min_grade;
    let unlocked = prev.locked && !next.locked;
    let widening = mode_effect == PolicyDiffEffect::Widening
        || disabled
        || grade_lowered
        || unlocked
        || prev.cedar != next.cedar
        || prev.matcher != next.matcher;
    let effect = if widening {
        *is_widening = true;
        if unlocked {
            risk_reasons.push(format!("Unlocked rule `{rule_id}`"));
        } else {
            risk_reasons.push(format!(
                "Widening change on `{rule_id}` ({:?} -> {:?})",
                prev.mode, next.mode
            ));
        }
        PolicyDiffEffect::Widening
    } else if mode_effect == PolicyDiffEffect::Narrowing || (!prev.enabled && next.enabled) {
        if next.enabled && matches!(next.mode, Mode::Ask | Mode::Block) {
            *promotes_enforcement = true;
        }
        PolicyDiffEffect::Narrowing
    } else {
        PolicyDiffEffect::Neutral
    };

    let change_kind = if body_changed {
        PolicyRuleChangeKind::Modified
    } else {
        PolicyRuleChangeKind::ModeChanged
    };
    let summary = if body_changed {
        format!(
            "Modified rule `{rule_id}` ({:?} -> {:?})",
            prev.mode, next.mode
        )
    } else {
        format!(
            "Changed mode of `{rule_id}`: {:?} -> {:?}",
            prev.mode, next.mode
        )
    };

    Some(PolicyRuleDiffEntry {
        pack_id: pack_id.to_owned(),
        rule_id: rule_id.to_owned(),
        change_kind,
        previous_mode: Some(prev.mode),
        candidate_mode: Some(next.mode),
        effect,
        summary,
    })
}

fn index_rules(packs: &[PolicyPack]) -> (BTreeMap<&str, (&str, &PolicyRule)>, Vec<String>) {
    let mut map = BTreeMap::new();
    let mut duplicates = Vec::new();
    for pack in packs {
        for rule in &pack.rules {
            if map
                .insert(rule.id.as_str(), (pack.id.as_str(), rule))
                .is_some()
            {
                duplicates.push(rule.id.clone());
            }
        }
    }
    (map, duplicates)
}

const fn mode_rank(mode: Mode) -> u8 {
    match mode {
        Mode::Off => 0,
        Mode::Watch => 1,
        Mode::Ask => 2,
        Mode::Block => 3,
    }
}
