// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! How a change to a policy reads: whether it widens what an agent may do, narrows it or leaves
//! it as it was. The server's reviewed change path and the offline verifier read a change the same
//! way because both call these functions.

use std::collections::BTreeMap;

use grdr_model::{ApprovalGrade, Mode, PolicyPack, PolicyRule};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeEffect {
    Narrowing,
    Neutral,
    Widening,
}

/// How one rule changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDelta {
    pub effect: ChangeEffect,
    pub promotes_enforcement: bool,
    pub reason: Option<String>,
}

/// How a whole policy changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDelta {
    pub effect: ChangeEffect,
    pub promotes_enforcement: bool,
    pub reasons: Vec<String>,
}

pub fn mode_rank(mode: Mode) -> u8 {
    match mode {
        Mode::Off => 0,
        Mode::Watch => 1,
        Mode::Ask => 2,
        Mode::Block => 3,
    }
}

fn grade_rank(grade: ApprovalGrade) -> u8 {
    match grade {
        ApprovalGrade::G0 => 0,
        ApprovalGrade::G1 => 1,
        ApprovalGrade::G2 => 2,
        ApprovalGrade::G3 => 3,
    }
}

fn enforced_rank(rule: &PolicyRule) -> u8 {
    if rule.enabled {
        mode_rank(rule.mode)
    } else {
        0
    }
}

pub fn classify_rule_delta(prev: &PolicyRule, next: &PolicyRule) -> RuleDelta {
    let prev_effective = enforced_rank(prev);
    let next_effective = enforced_rank(next);
    let promotes = next_effective > prev_effective && matches!(next.mode, Mode::Ask | Mode::Block);
    let widening = |promotes_enforcement: bool, reason: String| RuleDelta {
        effect: ChangeEffect::Widening,
        promotes_enforcement,
        reason: Some(reason),
    };

    if next_effective < prev_effective {
        return widening(
            false,
            format!(
                "Rule {} weakened from {:?} (enabled={}) to {:?} (enabled={})",
                next.id, prev.mode, prev.enabled, next.mode, next.enabled
            ),
        );
    }
    if grade_rank(next.min_grade) < grade_rank(prev.min_grade) {
        return widening(
            promotes,
            format!(
                "Rule {} approval grade weakened from {:?} to {:?}",
                next.id, prev.min_grade, next.min_grade
            ),
        );
    }
    if prev.locked && !next.locked {
        return widening(
            promotes,
            format!("Rule {} unlocked from locked=true to locked=false", next.id),
        );
    }
    if prev.cedar != next.cedar || prev.matcher != next.matcher {
        return widening(
            promotes,
            format!("Rule {} predicate or Cedar source modified", next.id),
        );
    }
    RuleDelta {
        effect: if next_effective > prev_effective {
            ChangeEffect::Narrowing
        } else {
            ChangeEffect::Neutral
        },
        promotes_enforcement: promotes,
        reason: None,
    }
}

/// Compares two sets of packs rule by rule. A rule that is gone and was enforcing, or that was
/// weakened or rewritten, widens; a new enforcing rule or a stricter mode narrows.
pub fn classify_policy_change(before: &[PolicyPack], after: &[PolicyPack]) -> PolicyDelta {
    let before_rules = index_rules(before);
    let after_rules = index_rules(after);
    let mut delta = PolicyDelta {
        effect: ChangeEffect::Neutral,
        promotes_enforcement: false,
        reasons: Vec::new(),
    };
    for (key, prev) in &before_rules {
        let step = match after_rules.get(key) {
            Some(next) => classify_rule_delta(prev, next),
            None if enforced_rank(prev) > 0 => RuleDelta {
                effect: ChangeEffect::Widening,
                promotes_enforcement: false,
                reason: Some(format!("Rule {} was removed from pack {}", key.1, key.0)),
            },
            None => continue,
        };
        absorb(&mut delta, step);
    }
    for (_, next) in after_rules
        .iter()
        .filter(|(key, _)| !before_rules.contains_key(*key))
    {
        let enforcing = enforced_rank(next) > 0;
        absorb(
            &mut delta,
            RuleDelta {
                effect: if enforcing {
                    ChangeEffect::Narrowing
                } else {
                    ChangeEffect::Neutral
                },
                promotes_enforcement: enforcing && matches!(next.mode, Mode::Ask | Mode::Block),
                reason: None,
            },
        );
    }
    delta
}

fn absorb(delta: &mut PolicyDelta, step: RuleDelta) {
    delta.promotes_enforcement |= step.promotes_enforcement;
    delta.reasons.extend(step.reason);
    delta.effect = match (delta.effect, step.effect) {
        (ChangeEffect::Widening, _) | (_, ChangeEffect::Widening) => ChangeEffect::Widening,
        (ChangeEffect::Narrowing, _) | (_, ChangeEffect::Narrowing) => ChangeEffect::Narrowing,
        _ => ChangeEffect::Neutral,
    };
}

fn index_rules(packs: &[PolicyPack]) -> BTreeMap<(&str, &str), &PolicyRule> {
    packs
        .iter()
        .flat_map(|pack| {
            pack.rules
                .iter()
                .map(move |rule| ((pack.id.as_str(), rule.id.as_str()), rule))
        })
        .collect()
}
