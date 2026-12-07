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
        self.lru_counter = self.lru_counter.saturating_add(1);
        self.session_lru_seq
            .insert(session_id.to_owned(), self.lru_counter);
        let child = self
            .sessions
            .entry(session_id.to_owned())
            .or_insert_with(|| SessionRuleState::new(session_id));
        let labels_before = child.effective_labels();
        let mut changed = false;
        if let Some(ref root) = root_state {
            changed |= child.inherit_lineage_labels_from(root, &rules);
        }
        if let Some(ref parent) = parent_state {
            changed |= child.inherit_lineage_labels_from(parent, &rules);
        }
        if child.effective_labels() != labels_before || changed {
            let next_epoch = self
                .session_label_epochs
                .get(session_id)
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            self.session_label_epochs
                .insert(session_id.to_owned(), next_epoch);
            self.session_last_taint_at
                .entry(session_id.to_owned())
                .and_modify(|prev| *prev = (*prev).max(now))
                .or_insert(now);
        }
    }
}
