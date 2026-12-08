// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Lineage label propagation across tracked parent and root session state.

use jiff::Timestamp;

use super::engine::Engine;
use crate::session::SessionRuleState;

impl Engine {
    pub(crate) fn sync_lineage_from_parent(
        &mut self,
        session_id: &str,
        parent_id: Option<&str>,
        root_id: Option<&str>,
        now: Timestamp,
    ) {
        let root_state = root_id
            .filter(|id| *id != session_id)
            .and_then(|id| self.sessions.get(id).cloned());
        let parent_state = parent_id
            .filter(|id| *id != session_id)
            .and_then(|id| self.sessions.get(id).cloned());
        if root_state.is_none() && parent_state.is_none() {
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
        let labels_before = child.effective_labels();
        let extra_before = child.effective_extra_labels();
        let mut changed = false;
        if let Some(ref root) = root_state {
            changed |= child.inherit_lineage_labels_from(root, &rules);
        }
        if let Some(ref parent) = parent_state {
            changed |= child.inherit_lineage_labels_from(parent, &rules);
        }
        if child.effective_labels() != labels_before
            || child.effective_extra_labels() != extra_before
            || changed
        {
            self.bump_session_epoch(session_id, now);
            self.verdict_cache.clear();
        }
    }
}
