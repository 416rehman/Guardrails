// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Lineage label propagation across tracked ancestor, parent, and root session state.

use std::collections::BTreeSet;

use grdr_model::ActionAttempt;
use jiff::Timestamp;

use super::engine::Engine;
use super::request::RequestBuildOptions;
use crate::session::SessionRuleState;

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
        for _ in 0..self.session_join_limits.lineage_walk_max_hops {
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

#[cfg(test)]
mod tests {
    use grdr_model::{
        ActionAttempt, ActionClass, ApprovalGrade, ControlPoint, IdentityMode, InstallProfile,
    };
    use grdr_schema::limits::{EMBEDDED_LIMITS_TOML, parse_limits_toml};
    use jiff::Timestamp;

    use super::*;
    use crate::policy::{VerifiedBundle, essentials_pack};

    fn test_bundle() -> VerifiedBundle {
        let packs = vec![essentials_pack()];
        let hash = VerifiedBundle::compute_bundle_hash(
            &packs,
            &[],
            IdentityMode::Named,
            InstallProfile::User,
            false,
            ApprovalGrade::G3,
        );
        VerifiedBundle::new_verified(
            "bundle-lineage".into(),
            hash,
            "1.0.0".into(),
            packs,
            Vec::new(),
            IdentityMode::Named,
            InstallProfile::User,
            false,
            ApprovalGrade::G3,
            Vec::new(),
        )
        .unwrap()
    }

    fn seed_chain(engine: &mut Engine) {
        let mut s1 = SessionRuleState::new("s1");
        s1.parent_session_id = Some("s0".into());
        let mut s2 = SessionRuleState::new("s2");
        s2.parent_session_id = Some("s1".into());
        let mut s3 = SessionRuleState::new("s3");
        s3.parent_session_id = Some("s2".into());
        engine
            .sessions
            .insert("s0".into(), SessionRuleState::new("s0"));
        engine.sessions.insert("s1".into(), s1);
        engine.sessions.insert("s2".into(), s2);
        engine.sessions.insert("s3".into(), s3);
    }

    #[test]
    fn resolve_lineage_ids_respects_parsed_lineage_walk_max_hops() {
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let snap_key = [7u8; 32];
        let attempt = ActionAttempt {
            id: "a-walk".into(),
            session_id: "s4".into(),
            device_id: "dev-1".into(),
            device_name: "host".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "/tmp/file.txt".into(),
            summary: "/tmp/file.txt".into(),
            timestamp: now,
            ..Default::default()
        };
        let options = RequestBuildOptions {
            parent_session_id: Some("s3".into()),
            ..RequestBuildOptions::default()
        };

        let bounded_toml = EMBEDDED_LIMITS_TOML.replacen(
            "lineage_walk_max_hops = 32",
            "lineage_walk_max_hops = 2",
            1,
        );
        let bounded_limits = parse_limits_toml(&bounded_toml)
            .unwrap()
            .endpoint
            .session_join;
        let mut bounded =
            Engine::load_with_session_join_limits(test_bundle(), snap_key, bounded_limits, now)
                .unwrap();
        seed_chain(&mut bounded);
        let walked_2 = bounded.resolve_lineage_ids("s4", &attempt, &options);
        assert_eq!(walked_2.raw_ancestors, vec!["s2", "s3"]);

        let wider_toml = EMBEDDED_LIMITS_TOML.replacen(
            "lineage_walk_max_hops = 32",
            "lineage_walk_max_hops = 4",
            1,
        );
        let wider_limits = parse_limits_toml(&wider_toml)
            .unwrap()
            .endpoint
            .session_join;
        let mut wider =
            Engine::load_with_session_join_limits(test_bundle(), snap_key, wider_limits, now)
                .unwrap();
        seed_chain(&mut wider);
        let walked_4 = wider.resolve_lineage_ids("s4", &attempt, &options);
        assert_eq!(walked_4.raw_ancestors, vec!["s0", "s1", "s2", "s3"]);
    }
}
