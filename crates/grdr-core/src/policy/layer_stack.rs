// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Effective policy for one device: the packs' own modes resolved under the layer documents that
//! apply to it (design 12 section 7, steps 2 and 4). Pure, so the server and a reference model
//! compute the same result.

use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::domain_sha256_hex;
use grdr_model::{
    EffectiveRuleSetting, LayerKind, LayerLock, LayerSettings, LayerViolation, Mode, PolicyPack,
    SettingSource,
};

use super::PolicyError;
use super::layers::{LayerRuleEntry, PolicyLayerSpec, merge_policy_layers_reporting};

const EFFECTIVE_PACKS_DOMAIN: &str = "grdr.policy-layers.effective-packs.v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerStack {
    /// The packs with every rule's mode and lock resolved; unchanged packs keep their signature.
    pub packs: Vec<PolicyPack>,
    /// Ids of the packs whose rules changed, so their signatures no longer hold.
    pub modified_pack_ids: BTreeSet<String>,
    pub rules: Vec<EffectiveRuleSetting>,
    pub violations: Vec<LayerViolation>,
    pub effective_hash: String,
}

/// Resolves `packs` under `layers`. `layers` holds only the documents that apply to the device,
/// in any order; broader layers win first and ids are taken in text order within a kind.
pub fn compile_layer_stack(
    packs: &[PolicyPack],
    layers: &[LayerSettings],
) -> Result<LayerStack, PolicyError> {
    let mut documents: Vec<&LayerSettings> = layers.iter().collect();
    documents.sort_by(|a, b| a.scope.cmp(&b.scope));

    let mut specs = vec![pack_seed_spec(packs)];
    specs.extend(documents.iter().map(|doc| document_spec(doc)));
    let reported = merge_policy_layers_reporting(&specs)?;

    let dropped: BTreeSet<(usize, &str)> = reported
        .dropped
        .iter()
        .map(|d| (d.layer_index, d.rule_id.as_str()))
        .collect();
    let sources = setting_sources(&specs, &documents, &dropped);

    let violations = reported
        .dropped
        .iter()
        .filter_map(|d| {
            let document = documents.get(d.layer_index.checked_sub(1)?)?;
            let attempted = document
                .rules
                .iter()
                .find(|r| r.rule_id == d.rule_id)
                .map(|r| r.mode)?;
            Some(LayerViolation {
                scope: document.scope.clone(),
                rule_id: d.rule_id.clone(),
                attempted,
                detail: d.detail.clone(),
            })
        })
        .collect();

    let mut effective_packs = packs.to_vec();
    let mut modified_pack_ids = BTreeSet::new();
    let mut rules = Vec::new();
    for pack in &mut effective_packs {
        for rule in &mut pack.rules {
            let Some(resolved) = reported.merged.rules.get(&rule.id) else {
                continue;
            };
            let locked = resolved.lock == LayerLock::Locked;
            let base_mode = if rule.enabled { rule.mode } else { Mode::Off };
            if base_mode != resolved.mode || rule.locked != locked {
                modified_pack_ids.insert(pack.id.clone());
                rule.mode = resolved.mode;
                rule.enabled = resolved.mode != Mode::Off;
                rule.locked = locked;
            }
            rules.push(EffectiveRuleSetting {
                rule_id: rule.id.clone(),
                pack_id: pack.id.clone(),
                mode: resolved.mode,
                lock: resolved.lock,
                source: sources
                    .get(&rule.id)
                    .cloned()
                    .unwrap_or(SettingSource::Pack),
            });
        }
    }
    let effective_hash = effective_packs_hash(&effective_packs);
    Ok(LayerStack {
        packs: effective_packs,
        modified_pack_ids,
        rules,
        violations,
        effective_hash,
    })
}

/// The packs' own settings, as the broadest layer: a pack rule's mode is its default.
fn pack_seed_spec(packs: &[PolicyPack]) -> PolicyLayerSpec {
    let entries = packs
        .iter()
        .flat_map(|pack| &pack.rules)
        .map(|rule| LayerRuleEntry {
            rule_id: rule.id.clone(),
            mode: if rule.enabled { rule.mode } else { Mode::Off },
            lock: if rule.locked {
                LayerLock::Locked
            } else {
                LayerLock::Default
            },
            protect_list: BTreeSet::new(),
            allow_list: BTreeSet::new(),
            timelock_seconds: None,
        })
        .collect();
    PolicyLayerSpec {
        layer: LayerKind::Provider,
        entries,
        schedule_windows: Vec::new(),
    }
}

fn document_spec(document: &LayerSettings) -> PolicyLayerSpec {
    let entries = document
        .rules
        .iter()
        .map(|setting| LayerRuleEntry {
            rule_id: setting.rule_id.clone(),
            mode: setting.mode,
            lock: setting.lock,
            protect_list: BTreeSet::new(),
            allow_list: BTreeSet::new(),
            timelock_seconds: None,
        })
        .collect();
    PolicyLayerSpec {
        layer: document.scope.kind,
        entries,
        schedule_windows: Vec::new(),
    }
}

/// The last layer, in merge order, whose entry for each rule was accepted.
fn setting_sources(
    specs: &[PolicyLayerSpec],
    documents: &[&LayerSettings],
    dropped: &BTreeSet<(usize, &str)>,
) -> BTreeMap<String, SettingSource> {
    let mut order: Vec<usize> = (0..specs.len()).collect();
    order.sort_by_key(|&index| specs.get(index).map(|spec| spec.layer));
    let mut sources = BTreeMap::new();
    for index in order {
        let Some(document) = index.checked_sub(1).and_then(|i| documents.get(i)) else {
            continue;
        };
        for setting in &document.rules {
            if !dropped.contains(&(index, setting.rule_id.as_str())) {
                sources.insert(
                    setting.rule_id.clone(),
                    SettingSource::Layer(document.scope.clone()),
                );
            }
        }
    }
    sources
}

fn effective_packs_hash(packs: &[PolicyPack]) -> String {
    let mut hash_input = String::new();
    for pack in packs {
        push_field(&mut hash_input, &pack.id);
        push_field(&mut hash_input, &pack.version);
        for rule in &pack.rules {
            push_field(&mut hash_input, &rule.id);
            push_field(&mut hash_input, rule.mode.label());
            push_field(&mut hash_input, if rule.enabled { "on" } else { "off" });
            push_field(
                &mut hash_input,
                if rule.locked { "locked" } else { "default" },
            );
            push_field(&mut hash_input, &format!("{:?}", rule.min_grade));
            push_field(&mut hash_input, &format!("{:?}", rule.matcher));
            push_field(&mut hash_input, &rule.reason_template);
            push_field(&mut hash_input, rule.cedar.as_deref().unwrap_or(""));
        }
        hash_input.push('\n');
    }
    domain_sha256_hex(EFFECTIVE_PACKS_DOMAIN, hash_input.as_bytes())
}

fn push_field(buf: &mut String, field: &str) {
    buf.push_str(&field.len().to_string());
    buf.push(':');
    buf.push_str(field);
    buf.push(';');
}
