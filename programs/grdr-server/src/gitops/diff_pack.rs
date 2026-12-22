// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! How a pack's rules change when the pack is replaced, and what replacing every organisation
//! pack at once changes.

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::{Mode, PolicyPack, PolicyRule};

use super::diff::{is_reserved_base_pack, validate_candidate_rule};
use super::diff_classify::{classify_rule_delta, locked_rule_unchanged};
use super::pack_edit::index_pack_rules;
use super::types::{DiffEffect, PolicyDiffEntry};

/// What one or more operations found: the rule-level entries, the problems that fail the check
/// and whether the result widens or promotes enforcement.
#[derive(Debug, Default)]
pub(super) struct PackDelta {
    pub entries: Vec<PolicyDiffEntry>,
    pub check_errors: Vec<String>,
    pub risk_reasons: Vec<String>,
    pub is_widening: bool,
    pub promotes_enforcement: bool,
}

impl PackDelta {
    pub fn absorb(&mut self, other: Self) {
        self.entries.extend(other.entries);
        self.check_errors.extend(other.check_errors);
        self.risk_reasons.extend(other.risk_reasons);
        self.is_widening |= other.is_widening;
        self.promotes_enforcement |= other.promotes_enforcement;
    }
}

pub(super) fn invalid_rule_messages(pack_id: &str, pack: &PolicyPack) -> Vec<String> {
    pack.rules
        .iter()
        .filter_map(|rule| {
            validate_candidate_rule(pack_id, rule)
                .err()
                .map(|msg| format!("{}: {msg}", rule.id))
        })
        .collect()
}

pub(super) fn diff_pack_rules(
    pack_id: &str,
    before: &BTreeMap<String, PolicyRule>,
    after: &BTreeMap<String, PolicyRule>,
) -> PackDelta {
    let mut delta = PackDelta::default();
    for (rid, prev_rule) in before {
        match after.get(rid) {
            Some(next_rule) => {
                if prev_rule.locked && !locked_rule_unchanged(prev_rule, next_rule) {
                    delta.check_errors.push(format!(
                        "{rid}: locked rule cannot be modified in pack {pack_id}"
                    ));
                }
                let (effect, promo, widen_reason) = classify_rule_delta(prev_rule, next_rule);
                if effect == DiffEffect::Widening {
                    delta.is_widening = true;
                    delta.risk_reasons.extend(widen_reason);
                }
                delta.promotes_enforcement |= promo;
                delta.entries.push(PolicyDiffEntry {
                    pack_id: pack_id.to_owned(),
                    rule_id: rid.clone(),
                    change_kind: "replace_pack_rule".into(),
                    previous_mode: Some(prev_rule.mode),
                    candidate_mode: Some(next_rule.mode),
                    effect,
                    summary: format!("Synchronized rule {rid} in pack {pack_id}"),
                });
            }
            None => {
                if prev_rule.locked {
                    delta.check_errors.push(format!(
                        "{rid}: locked rule cannot be deleted from pack {pack_id}"
                    ));
                }
                let active = prev_rule.enabled && prev_rule.mode != Mode::Off;
                if active {
                    delta.is_widening = true;
                    delta
                        .risk_reasons
                        .push(format!("Bundle removes active rule {rid}"));
                }
                delta.entries.push(PolicyDiffEntry {
                    pack_id: pack_id.to_owned(),
                    rule_id: rid.clone(),
                    change_kind: "delete_rule".into(),
                    previous_mode: Some(prev_rule.mode),
                    candidate_mode: None,
                    effect: if active {
                        DiffEffect::Widening
                    } else {
                        DiffEffect::Neutral
                    },
                    summary: format!("Removed rule {rid} from pack {pack_id}"),
                });
            }
        }
    }
    for (rid, next_rule) in after.iter().filter(|(rid, _)| !before.contains_key(*rid)) {
        delta.promotes_enforcement |=
            matches!(next_rule.mode, Mode::Ask | Mode::Block) && next_rule.enabled;
        delta.entries.push(PolicyDiffEntry {
            pack_id: pack_id.to_owned(),
            rule_id: rid.clone(),
            change_kind: "create_rule".into(),
            previous_mode: None,
            candidate_mode: Some(next_rule.mode),
            effect: DiffEffect::Narrowing,
            summary: format!("Added rule {rid} to pack {pack_id}"),
        });
    }
    delta
}

/// Makes `incoming` the organisation's packs: a pack the bundle lacks is removed, and the
/// reserved base pack is never touched or accepted.
pub(super) fn replace_all_packs(
    current: &[PolicyPack],
    incoming: &[PolicyPack],
) -> Result<(PackDelta, Vec<PolicyPack>), Vec<String>> {
    let mut errors = Vec::new();
    let mut seen = BTreeSet::new();
    for pack in incoming {
        if is_reserved_base_pack(&pack.id) {
            errors.push(format!(
                "pack `{}` is reserved and cannot be replaced",
                pack.id
            ));
        }
        if !seen.insert(pack.id.as_str()) {
            errors.push(format!("pack `{}` appears twice in the bundle", pack.id));
        }
        errors.extend(invalid_rule_messages(&pack.id, pack));
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let current_ids = current
        .iter()
        .filter(|pack| !is_reserved_base_pack(&pack.id))
        .map(|pack| pack.id.as_str());
    let affected: BTreeSet<&str> = current_ids.chain(seen.iter().copied()).collect();
    let mut delta = PackDelta::default();
    for pack_id in affected {
        let before = index_pack_rules(current, pack_id);
        let after = index_pack_rules(incoming, pack_id);
        delta.absorb(diff_pack_rules(pack_id, &before, &after));
    }
    let mut replaced: Vec<PolicyPack> = current
        .iter()
        .filter_map(|pack| {
            if is_reserved_base_pack(&pack.id) {
                return Some(pack.clone());
            }
            incoming.iter().find(|next| next.id == pack.id).cloned()
        })
        .collect();
    replaced.extend(
        incoming
            .iter()
            .filter(|next| !current.iter().any(|pack| pack.id == next.id))
            .cloned(),
    );
    Ok((delta, replaced))
}
