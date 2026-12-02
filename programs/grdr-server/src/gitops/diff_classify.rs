// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! How one rule's change is read: whether it widens what an agent may do, promotes enforcement
//! or leaves the effect as it was.

use grdr_model::{ApprovalGrade, Mode, PolicyRule};

use super::types::DiffEffect;

pub(super) fn mode_rank(mode: Mode) -> u8 {
    match mode {
        Mode::Off => 0,
        Mode::Watch => 1,
        Mode::Ask => 2,
        Mode::Block => 3,
    }
}

pub(super) fn grade_rank(grade: ApprovalGrade) -> u8 {
    match grade {
        ApprovalGrade::G0 => 0,
        ApprovalGrade::G1 => 1,
        ApprovalGrade::G2 => 2,
        ApprovalGrade::G3 => 3,
    }
}

pub(super) fn classify_rule_delta(
    prev: &PolicyRule,
    next: &PolicyRule,
) -> (DiffEffect, bool, Option<String>) {
    let prev_effective = if prev.enabled {
        mode_rank(prev.mode)
    } else {
        0
    };
    let next_effective = if next.enabled {
        mode_rank(next.mode)
    } else {
        0
    };
    let cedar_changed = prev.cedar != next.cedar;
    let matcher_changed = prev.matcher != next.matcher;
    let grade_weakened = grade_rank(next.min_grade) < grade_rank(prev.min_grade);
    let promo = next_effective > prev_effective && matches!(next.mode, Mode::Ask | Mode::Block);

    if next_effective < prev_effective {
        return (
            DiffEffect::Widening,
            false,
            Some(format!(
                "Rule {} weakened from {:?} (enabled={}) to {:?} (enabled={})",
                next.id, prev.mode, prev.enabled, next.mode, next.enabled
            )),
        );
    }
    if grade_weakened {
        return (
            DiffEffect::Widening,
            promo,
            Some(format!(
                "Rule {} approval grade weakened from {:?} to {:?}",
                next.id, prev.min_grade, next.min_grade
            )),
        );
    }
    if cedar_changed || matcher_changed {
        return (
            DiffEffect::Widening,
            promo,
            Some(format!(
                "Rule {} predicate or Cedar source modified",
                next.id
            )),
        );
    }
    if next_effective > prev_effective {
        (DiffEffect::Narrowing, promo, None)
    } else {
        (DiffEffect::Neutral, false, None)
    }
}

pub fn locked_rule_unchanged(prev: &PolicyRule, next: &PolicyRule) -> bool {
    prev.mode == next.mode
        && prev.min_grade == next.min_grade
        && prev.enabled == next.enabled
        && prev.locked == next.locked
        && prev.matcher == next.matcher
        && prev.cedar == next.cedar
}
