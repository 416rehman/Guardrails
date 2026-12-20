// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Edits to a candidate copy of the policy packs, one operation at a time.

use std::collections::BTreeMap;

use grdr_model::{Mode, PolicyPack, PolicyRule};

pub(super) fn index_pack_rules(
    packs: &[PolicyPack],
    pack_id: &str,
) -> BTreeMap<String, PolicyRule> {
    let mut map = BTreeMap::new();
    for pack in packs {
        if pack.id == pack_id {
            for rule in &pack.rules {
                map.insert(rule.id.clone(), rule.clone());
            }
        }
    }
    map
}

pub(super) fn upsert_rule_into_packs(packs: &mut Vec<PolicyPack>, pack_id: &str, rule: PolicyRule) {
    if let Some(pack) = packs.iter_mut().find(|p| p.id == pack_id) {
        if let Some(slot) = pack.rules.iter_mut().find(|r| r.id == rule.id) {
            *slot = rule;
        } else {
            pack.rules.push(rule);
        }
        return;
    }
    packs.push(PolicyPack {
        id: pack_id.to_owned(),
        name: pack_id.to_owned(),
        description: "GitOps managed policy pack".into(),
        version: "1.0.0".into(),
        channel: "gitops".into(),
        rules: vec![rule],
        declared_reads: Default::default(),
        key_id: None,
        signature: None,
    });
}

pub(super) fn set_rule_mode(packs: &mut [PolicyPack], rule_id: &str, mode: Mode) {
    for pack in packs {
        for rule in &mut pack.rules {
            if rule.id == rule_id {
                rule.mode = mode;
            }
        }
    }
}

pub(super) fn delete_rule_from_packs(packs: &mut [PolicyPack], rule_id: &str) {
    for pack in packs {
        pack.rules.retain(|r| r.id != rule_id);
    }
}

pub(super) fn replace_pack(packs: &mut Vec<PolicyPack>, replacement: PolicyPack) {
    if let Some(slot) = packs.iter_mut().find(|p| p.id == replacement.id) {
        *slot = replacement;
    } else {
        packs.push(replacement);
    }
}
