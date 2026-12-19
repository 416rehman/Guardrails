// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the detect stage keeps for one organisation, so a restart or a second replica carries on
//! with the same open windows, the same session labels and the same set of judged events.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use grdr_core::detect::types::{DetectState, MAX_ENGINE_DEDUP_KEYS, MAX_ENGINE_LINEAGES};
use grdr_core::session::SessionRuleState;
use grdr_model::SessionLabel;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMemory {
    labels: BTreeSet<SessionLabel>,
    extra_labels: BTreeSet<String>,
    last_seen_sec: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgDetectState {
    pub(super) engine: DetectState,
    sessions: BTreeMap<String, SessionMemory>,
    seen_events: BTreeSet<String>,
    seen_order: VecDeque<String>,
}

impl SessionMemory {
    fn to_state(&self, session_id: &str) -> SessionRuleState {
        let mut state = SessionRuleState::new(session_id);
        state.labels.clone_from(&self.labels);
        state.extra_labels.clone_from(&self.extra_labels);
        state
    }

    fn from_state(state: &SessionRuleState, last_seen_sec: i64) -> Self {
        Self {
            labels: state.effective_labels(),
            extra_labels: state.effective_extra_labels(),
            last_seen_sec,
        }
    }
}

impl OrgDetectState {
    /// Marks `event_id` as judged and says whether it was new. The oldest ids fall out first.
    pub(super) fn first_sight(&mut self, event_id: &str) -> bool {
        if !self.seen_events.insert(event_id.to_owned()) {
            return false;
        }
        self.seen_order.push_back(event_id.to_owned());
        while self.seen_order.len() > MAX_ENGINE_DEDUP_KEYS {
            if let Some(oldest) = self.seen_order.pop_front() {
                self.seen_events.remove(&oldest);
            }
        }
        true
    }

    pub(super) fn session_state(&self, session_id: &str) -> SessionRuleState {
        self.sessions.get(session_id).map_or_else(
            || SessionRuleState::new(session_id),
            |m| m.to_state(session_id),
        )
    }

    /// Keeps the labels of `state`; the least recently seen session goes when the table is full.
    pub(super) fn remember_session(
        &mut self,
        session_id: &str,
        state: &SessionRuleState,
        last_seen_sec: i64,
    ) {
        self.sessions.insert(
            session_id.to_owned(),
            SessionMemory::from_state(state, last_seen_sec),
        );
        while self.sessions.len() > MAX_ENGINE_LINEAGES {
            let Some(stalest) = self
                .sessions
                .iter()
                .min_by_key(|(_, memory)| memory.last_seen_sec)
                .map(|(id, _)| id.clone())
            else {
                break;
            };
            self.sessions.remove(&stalest);
        }
    }
}
