// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pure validation, ownership, locked-floor, and widening-grade checks for local policy revisions.

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::{
    ApprovalGrade, PolicyPack, PolicyRule, is_reserved_local_rule_id, is_reserved_policy_pack_id,
};

use crate::state::{DaemonData, FleetEnrollment};

pub(super) fn preflight_draft_packs(
    guard: &DaemonData,
    current_packs: &[PolicyPack],
    draft_packs: &[PolicyPack],
) -> Result<Vec<String>, String> {
    if let Some(reason) = guard.lifecycle.recovery_reason_string() {
        return Err(reason);
    }
    if guard.fleet == FleetEnrollment::Enrolled {
        return Err(
            "GRDR-DAEM-0004: local policy drafts are disabled while enrolled in a fleet".to_owned(),
        );
    }
    let own_key_id = guard.signing_key.key_id();
    let mut applied_pack_ids = Vec::with_capacity(draft_packs.len());
    for pack in draft_packs {
        if pack.key_id.is_some() || pack.signature.is_some() {
            return Err(
                "GRDR-DAEM-0004: local draft packs must not carry client-supplied key_id or signature"
                    .to_owned(),
            );
        }
        if is_reserved_policy_pack_id(&pack.id) {
            return Err(format!(
                "GRDR-DAEM-0004: reserved vendor pack `{}` cannot be overwritten by a local draft",
                pack.id
            ));
        }
        if let Some(existing) = current_packs.iter().find(|p| p.id == pack.id)
            && existing.key_id.as_deref() != Some(own_key_id)
        {
            return Err(format!(
                "GRDR-DAEM-0004: pack `{}` is signed by a foreign key and cannot be overwritten locally",
                pack.id
            ));
        }
        for rule in &pack.rules {
            if is_reserved_local_rule_id(&rule.id) {
                return Err(format!(
                    "GRDR-DAEM-0004: reserved rule prefix in `{}` is forbidden in local drafts",
                    rule.id
                ));
            }
            if let Some(owner_pack) = current_packs
                .iter()
                .find(|p| p.id != pack.id && p.rules.iter().any(|r| r.id == rule.id))
            {
                return Err(format!(
                    "GRDR-DAEM-0004: rule `{}` already belongs to pack `{}`",
                    rule.id, owner_pack.id
                ));
            }
        }
        applied_pack_ids.push(pack.id.clone());
    }
    Ok(applied_pack_ids)
}

fn index_rules(packs: &[PolicyPack]) -> BTreeMap<&str, &PolicyRule> {
    let mut map = BTreeMap::new();
    for pack in packs {
        for rule in &pack.rules {
            map.insert(rule.id.as_str(), rule);
        }
    }
    map
}

pub(super) fn check_locked_floor_preserved(
    current: &[PolicyPack],
    candidate: &[PolicyPack],
    forced_deny: &BTreeSet<String>,
) -> Result<(), String> {
    let before = index_rules(current);
    let after = index_rules(candidate);
    for (rule_id, prev_rule) in before {
        let locked = prev_rule.locked || forced_deny.contains(rule_id);
        if !locked {
            continue;
        }
        let Some(next_rule) = after.get(rule_id) else {
            return Err(format!(
                "GRDR-DAEM-0004: locked rule `{rule_id}` cannot be removed"
            ));
        };
        if !next_rule.enabled
            || !next_rule.locked
            || next_rule.mode < prev_rule.mode
            || next_rule.min_grade < prev_rule.min_grade
            || prev_rule.cedar != next_rule.cedar
            || prev_rule.matcher != next_rule.matcher
        {
            return Err(format!(
                "GRDR-DAEM-0004: locked rule `{rule_id}` cannot be weakened"
            ));
        }
    }
    Ok(())
}

pub(super) fn required_widening_grade(
    current: &[PolicyPack],
    candidate: &[PolicyPack],
) -> Option<ApprovalGrade> {
    let before = index_rules(current);
    let after = index_rules(candidate);
    let mut required: Option<ApprovalGrade> = None;
    for (rule_id, prev_rule) in before {
        let widened = match after.get(rule_id) {
            None => true,
            Some(next_rule) => {
                let disabled = prev_rule.enabled && !next_rule.enabled;
                let unlocked = prev_rule.locked && !next_rule.locked;
                let mode_lowered = next_rule.mode < prev_rule.mode;
                let grade_lowered = next_rule.min_grade < prev_rule.min_grade;
                let body_changed =
                    prev_rule.cedar != next_rule.cedar || prev_rule.matcher != next_rule.matcher;
                disabled || unlocked || mode_lowered || grade_lowered || body_changed
            }
        };
        if widened {
            let grade = prev_rule.min_grade.max(ApprovalGrade::G2);
            required = Some(required.map_or(grade, |cur| cur.max(grade)));
        }
    }
    required
}
