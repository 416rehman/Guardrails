// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the detect stage keeps for one organisation, so a restart or a second replica carries on
//! with the same open windows, the same session labels and the same set of judged events.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use grdr_core::detect::types::{DetectError, DetectState};
use grdr_core::session::SessionRuleState;
use grdr_model::{SessionLabel, Verdict};
use grdr_schema::limits::ServerDetectLimits;

const SCOPED_EVENT_KEY_PREFIX_OVERHEAD: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum EventStage {
    Observed,
    Finalized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EventDecision {
    Skip,
    Evaluate { finalized: bool },
}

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
    seen_events: BTreeMap<String, EventStage>,
    seen_order: VecDeque<String>,
}

impl SessionMemory {
    fn to_state(&self, session_id: &str) -> SessionRuleState {
        let mut state = SessionRuleState::new(session_id);
        state.labels.clone_from(&self.labels);
        state.extra_labels.clone_from(&self.extra_labels);
        state
    }

    fn from_state(
        state: &SessionRuleState,
        last_seen_sec: i64,
        limits: &ServerDetectLimits,
    ) -> Self {
        let extra_labels = state
            .effective_extra_labels()
            .into_iter()
            .filter(|label| label.len() <= limits.max_label_bytes)
            .take(limits.max_labels_per_session)
            .collect();
        Self {
            labels: state.effective_labels(),
            extra_labels,
            last_seen_sec,
        }
    }
}

impl OrgDetectState {
    /// Checks invariants and schema bounds before handing restored state to the engine.
    pub(super) fn validate(&self, limits: &ServerDetectLimits) -> Result<(), DetectError> {
        let max_scoped_key_len = limits
            .max_id_bytes
            .saturating_mul(2)
            .saturating_add(SCOPED_EVENT_KEY_PREFIX_OVERHEAD);
        if self.seen_events.len() > limits.max_seen_events
            || self.seen_order.len() != self.seen_events.len()
            || self.sessions.len() > limits.max_sessions
        {
            return Err(DetectError::StateRestore(
                "organisation detection state exceeds configured bounds".into(),
            ));
        }
        let mut unique_order = BTreeSet::new();
        for key in &self.seen_order {
            if key.len() > max_scoped_key_len
                || !unique_order.insert(key.as_str())
                || !self.seen_events.contains_key(key.as_str())
            {
                return Err(DetectError::StateRestore(
                    "organisation seen_events and seen_order invariants do not hold".into(),
                ));
            }
        }
        for (session_id, memory) in &self.sessions {
            if session_id.is_empty() || session_id.len() > limits.max_session_id_bytes {
                return Err(DetectError::StateRestore(
                    "organisation session key exceeds configured bounds".into(),
                ));
            }
            if memory.extra_labels.len() > limits.max_labels_per_session
                || memory
                    .extra_labels
                    .iter()
                    .any(|label| label.len() > limits.max_label_bytes)
            {
                return Err(DetectError::StateRestore(
                    "organisation session labels exceed configured bounds".into(),
                ));
            }
        }
        Ok(())
    }

    /// Tracks `(device_id, event_id)` separately for unreceipted observation and finalized
    /// verdict so a later verified receipt upgrades and re-evaluates an observed attempt.
    pub(super) fn claim_event(
        &mut self,
        device_id: &str,
        event_id: &str,
        verdict: Option<Verdict>,
        limits: &ServerDetectLimits,
    ) -> EventDecision {
        let key = scoped_event_key(device_id, event_id);
        let stage = if verdict.is_some() {
            EventStage::Finalized
        } else {
            EventStage::Observed
        };
        if let Some(existing) = self.seen_events.get_mut(&key) {
            if *existing == EventStage::Observed && stage == EventStage::Finalized {
                *existing = EventStage::Finalized;
                return EventDecision::Evaluate { finalized: true };
            }
            return EventDecision::Skip;
        }
        self.seen_events.insert(key.clone(), stage);
        self.seen_order.push_back(key);
        while self.seen_order.len() > limits.max_seen_events {
            if let Some(oldest) = self.seen_order.pop_front() {
                self.seen_events.remove(&oldest);
            }
        }
        EventDecision::Evaluate {
            finalized: stage == EventStage::Finalized,
        }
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
        limits: &ServerDetectLimits,
    ) {
        self.sessions.insert(
            session_id.to_owned(),
            SessionMemory::from_state(state, last_seen_sec, limits),
        );
        while self.sessions.len() > limits.max_sessions {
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

pub(super) fn scoped_event_key(device_id: &str, event_id: &str) -> String {
    format!(
        "{}:{}:{}:{}",
        device_id.len(),
        device_id,
        event_id.len(),
        event_id
    )
}
