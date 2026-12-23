// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Reference resolution of a layer stack: one rule at a time, no shared code with `grdr-core`.

use std::collections::BTreeMap;

use grdr_model::{LayerLock, LayerScope, LayerSettings, Mode};

/// A rule's own setting in its pack: the default every layer starts from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefBaseRule {
    pub rule_id: String,
    pub mode: Mode,
    pub lock: LayerLock,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefResolvedRule {
    pub mode: Mode,
    pub lock: LayerLock,
    /// The layer whose entry set the mode last; `None` while the pack's own value stands.
    pub source: Option<LayerScope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RefLayerOutcome {
    pub rules: BTreeMap<String, RefResolvedRule>,
    /// `(layer, rule id)` of every entry dropped for widening a locked setting above it.
    pub dropped: Vec<(LayerScope, String)>,
}

/// Resolves each base rule under `documents`, taken broadest layer first and by id within a kind.
pub fn ref_resolve_layers(base: &[RefBaseRule], documents: &[LayerSettings]) -> RefLayerOutcome {
    let mut ordered: Vec<&LayerSettings> = documents.iter().collect();
    ordered.sort_by(|a, b| (a.scope.kind, &a.scope.id).cmp(&(b.scope.kind, &b.scope.id)));

    let mut outcome = RefLayerOutcome::default();
    for rule in base {
        let mut current = RefResolvedRule {
            mode: rule.mode,
            lock: rule.lock,
            source: None,
        };
        for document in &ordered {
            for entry in document.rules.iter().filter(|e| e.rule_id == rule.rule_id) {
                let widens_lock = current.lock == LayerLock::Locked && entry.mode < current.mode;
                if widens_lock {
                    outcome
                        .dropped
                        .push((document.scope.clone(), rule.rule_id.clone()));
                    continue;
                }
                let stays_locked =
                    current.lock == LayerLock::Locked || entry.lock == LayerLock::Locked;
                current = RefResolvedRule {
                    mode: entry.mode,
                    lock: if stays_locked {
                        LayerLock::Locked
                    } else {
                        LayerLock::Default
                    },
                    source: Some(document.scope.clone()),
                };
            }
        }
        outcome.rules.insert(rule.rule_id.clone(), current);
    }
    outcome
}
