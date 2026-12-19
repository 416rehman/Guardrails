// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Lineage label propagation across tracked ancestor, parent, and root session state.

use std::collections::BTreeSet;

use grdr_model::ActionAttempt;
use jiff::Timestamp;

use super::engine::Engine;
use super::request::RequestBuildOptions;
use crate::session::SessionRuleState;

const MAX_LINEAGE_WALK_HOPS: usize = 32;

pub(crate) struct ResolvedLineageIds {
    pub(crate) raw_ancestors: Vec<String>,
    pub(crate) scoped_ancestors: Vec<String>,
    pub(crate) immediate_parent_scoped: Option<String>,
    pub(crate) root_scoped: Option<String>,
}

impl Engine {
    pub(crate) fn resolve_lineage_ids(
        &self,
        state_key: &str,
        attempt: &ActionAttempt,
        options: &RequestBuildOptions,
    ) -> ResolvedLineageIds {
        let mut scoped_ancestors: Vec<String> = Vec::new();
        let mut raw_ancestors: Vec<String> = Vec::new();
        let mut push_pair = |raw: &str, scoped: String| {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed == attempt.session_id || scoped == state_key {
                return;
            }
            if !scoped_ancestors.contains(&scoped) {
                scoped_ancestors.push(scoped);
            }
            if !raw_ancestors.iter().any(|existing| existing == trimmed) {
                raw_ancestors.push(trimmed.to_owned());
            }
        };

        let root_pair = options
            .root_session_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(|id| (id, options.scoped_session_key(id).into_owned()));
        if let Some((raw, ref scoped)) = root_pair {
            push_pair(raw, scoped.clone());
        }
        for anc in &options.ancestor_session_ids {
            let trimmed = anc.trim();
            if !trimmed.is_empty() {
                push_pair(trimmed, options.scoped_session_key(trimmed).into_owned());
            }
        }

        let parent_pair = options
            .parent_session_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty() && *id != attempt.session_id)
            .map(|id| (id, options.scoped_session_key(id).into_owned()));

        let mut walked_rev: Vec<String> = Vec::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        visited.insert(state_key.to_owned());
        let mut cursor = parent_pair.as_ref().map(|(_, scoped)| scoped.clone());
        for _ in 0..MAX_LINEAGE_WALK_HOPS {
            let Some(cur) = cursor.take() else {
                break;
            };
            if !visited.insert(cur.clone()) {
                break;
            }
            walked_rev.push(cur.clone());
            if let Some(state) = self.sessions.get(&cur) {
                cursor = state
                    .parent_session_id
                    .clone()
                    .filter(|p| !p.trim().is_empty())
                    .or_else(|| {
                        state
                            .root_session_id
                            .clone()
                            .filter(|r| !r.trim().is_empty() && r != &cur)
                    });
            }
        }
        for scoped in walked_rev.into_iter().rev() {
            let raw = unscope_session_key(options, &scoped).to_owned();
            push_pair(&raw, scoped);
        }

        if let Some((raw, ref scoped)) = parent_pair {
            push_pair(raw, scoped.clone());
        }

        let immediate_parent_scoped = parent_pair
            .map(|(_, scoped)| scoped)
            .filter(|p| p != state_key)
            .or_else(|| scoped_ancestors.last().cloned());
        let root_scoped = root_pair
            .map(|(_, scoped)| scoped)
            .or_else(|| scoped_ancestors.first().cloned());

        ResolvedLineageIds {
            raw_ancestors,
            scoped_ancestors,
            immediate_parent_scoped,
            root_scoped,
        }
    }

    pub(crate) fn sync_lineage_from_parent(
        &mut self,
        session_id: &str,
        lineage: &ResolvedLineageIds,
        now: Timestamp,
    ) {
        let ancestor_states: Vec<SessionRuleState> = lineage
            .scoped_ancestors
            .iter()
            .filter(|id| id.as_str() != session_id)
            .filter_map(|id| self.sessions.get(id).cloned())
            .collect();
        if ancestor_states.is_empty() {
            return;
        }
        let rules = crate::session::rules::SessionRuleSet::load_default_dynamic();
        if !self.allocate_session_slot(session_id, now) {
            return;
        }
        let child = self
            .sessions
            .entry(session_id.to_owned())
            .or_insert_with(|| SessionRuleState::new(session_id));
        if child.parent_session_id.is_none()
            && let Some(ref parent) = lineage.immediate_parent_scoped
            && parent != session_id
        {
            child.parent_session_id = Some(parent.clone());
        }
        if child.root_session_id.is_none()
            && let Some(ref root) = lineage.root_scoped
        {
            child.root_session_id = Some(root.clone());
        }
        let labels_before = child.effective_labels();
        let extra_before = child.effective_extra_labels();
        let mut metadata_changed = false;
        for ancestor in &ancestor_states {
            metadata_changed |= child.inherit_lineage_labels_from(ancestor, &rules);
        }
        let labels_changed = child.effective_labels() != labels_before
            || child.effective_extra_labels() != extra_before;
        if labels_changed {
            self.bump_session_epoch(session_id, now);
            self.verdict_cache.clear();
        } else if metadata_changed {
            self.verdict_cache.clear();
        }
    }
}

fn unscope_session_key<'a>(options: &RequestBuildOptions, key: &'a str) -> &'a str {
    match options.state_scope_prefix.as_deref() {
        Some(prefix) if !prefix.is_empty() => key
            .strip_prefix("scope:")
            .and_then(|rest| rest.strip_prefix(prefix))
            .and_then(|rest| rest.strip_prefix(':'))
            .unwrap_or(key),
        _ => key,
    }
}
