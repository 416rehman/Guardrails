// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Property test: the effective policy `grdr-core` compiles from a layer stack matches the
//! reference resolution, for generated stacks of packs and layer documents.

use std::collections::BTreeSet;

use grdr_core::policy::compile_layer_stack;
use grdr_model::{
    ApprovalGrade, LayerKind, LayerLock, LayerRuleSetting, LayerScope, LayerSettings, Mode,
    PolicyPack, PolicyRule, RuleMatch,
};
use grdr_policy_ref::{RefBaseRule, ref_resolve_layers};

const STACKS: u64 = 4000;
const RULES_PER_PACK: u64 = 4;
const MODES: [Mode; 4] = [Mode::Off, Mode::Watch, Mode::Ask, Mode::Block];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next().checked_rem(bound).unwrap_or(0)
    }

    fn mode(&mut self) -> Mode {
        let index = usize::try_from(self.below(4)).unwrap_or(0);
        MODES.get(index).copied().unwrap_or(Mode::Off)
    }

    fn lock(&mut self) -> LayerLock {
        if self.below(3) == 0 {
            LayerLock::Locked
        } else {
            LayerLock::Default
        }
    }
}

fn rule(id: &str, mode: Mode, lock: LayerLock) -> PolicyRule {
    PolicyRule {
        id: id.into(),
        title: id.into(),
        description: String::new(),
        mode,
        min_grade: ApprovalGrade::G1,
        enabled: mode != Mode::Off,
        locked: lock == LayerLock::Locked,
        matcher: RuleMatch {
            action_classes: Vec::new(),
            target_prefixes: Vec::new(),
            target_contains: Vec::new(),
            agents: Vec::new(),
        },
        hits: 0,
        would_ask_hits: 0,
        would_block_hits: 0,
        reason_template: String::new(),
        cedar: None,
    }
}

fn pack(rules: Vec<PolicyRule>) -> PolicyPack {
    PolicyPack {
        id: "pack".into(),
        name: "pack".into(),
        description: String::new(),
        version: "1".into(),
        channel: "stable".into(),
        rules,
        declared_reads: BTreeSet::new(),
        key_id: None,
        signature: None,
    }
}

fn scopes() -> Vec<LayerScope> {
    [
        (LayerKind::Provider, None),
        (LayerKind::Org, None),
        (LayerKind::Group, Some("a")),
        (LayerKind::Group, Some("b")),
        (LayerKind::Device, Some("d")),
    ]
    .into_iter()
    .filter_map(|(kind, id)| LayerScope::new(kind, id).ok())
    .collect()
}

#[test]
fn compiled_layer_stack_matches_the_reference_for_generated_stacks() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for seed in 0..STACKS {
        let base: Vec<RefBaseRule> = (0..RULES_PER_PACK)
            .map(|n| RefBaseRule {
                rule_id: format!("r{n}"),
                mode: rng.mode(),
                lock: rng.lock(),
            })
            .collect();
        let mut documents = Vec::new();
        for scope in scopes() {
            if rng.below(3) == 0 {
                continue;
            }
            let mut rules = Vec::new();
            for r in &base {
                if rng.below(2) == 0 {
                    rules.push(LayerRuleSetting {
                        rule_id: r.rule_id.clone(),
                        mode: rng.mode(),
                        lock: rng.lock(),
                    });
                }
            }
            documents.push(LayerSettings { scope, rules });
        }

        let packs = [pack(
            base.iter()
                .map(|r| rule(&r.rule_id, r.mode, r.lock))
                .collect(),
        )];
        let compiled = compile_layer_stack(&packs, &documents).expect("stack compiles");
        let expected = ref_resolve_layers(&base, &documents);

        for effective in &compiled.rules {
            let want = expected
                .rules
                .get(&effective.rule_id)
                .expect("reference rule");
            assert_eq!(effective.mode, want.mode, "mode, stack {seed}");
            assert_eq!(effective.lock, want.lock, "lock, stack {seed}");
            let source = match &effective.source {
                grdr_model::SettingSource::Pack => None,
                grdr_model::SettingSource::Layer(scope) => Some(scope.clone()),
            };
            assert_eq!(source, want.source, "source, stack {seed}");
        }
        assert_eq!(
            compiled.rules.len(),
            expected.rules.len(),
            "rules, stack {seed}"
        );

        let got: BTreeSet<(LayerScope, String)> = compiled
            .violations
            .iter()
            .map(|v| (v.scope.clone(), v.rule_id.clone()))
            .collect();
        let want: BTreeSet<(LayerScope, String)> = expected.dropped.into_iter().collect();
        assert_eq!(got, want, "dropped entries, stack {seed}");
    }
}
