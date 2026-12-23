// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! How one rule's change is read: whether it widens what an agent may do, promotes enforcement
//! or leaves the effect as it was. The reading itself lives in `grdr-core`, shared with the
//! offline verifier.

use grdr_core::policy::classify_rule_delta as classify_core;
use grdr_model::PolicyRule;

pub(super) use grdr_core::policy::mode_rank;

use super::types::DiffEffect;

pub(super) fn classify_rule_delta(
    prev: &PolicyRule,
    next: &PolicyRule,
) -> (DiffEffect, bool, Option<String>) {
    let delta = classify_core(prev, next);
    (delta.effect, delta.promotes_enforcement, delta.reason)
}

pub fn locked_rule_unchanged(prev: &PolicyRule, next: &PolicyRule) -> bool {
    prev.mode == next.mode
        && prev.min_grade == next.min_grade
        && prev.enabled == next.enabled
        && prev.locked == next.locked
        && prev.matcher == next.matcher
        && prev.cedar == next.cedar
}
