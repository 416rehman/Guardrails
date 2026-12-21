// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, PoisonError};

use grdr_model::ActionAttempt;

/// Events of every WSL guest, partitioned per session and drained round-robin so one noisy guest
/// cannot starve another or exceed its share of the queue.
pub struct WslEventQueue {
    state: Mutex<QueueState>,
    total_capacity: usize,
    per_session_capacity: usize,
}

struct QueueState {
    by_session: BTreeMap<u32, VecDeque<ActionAttempt>>,
    total_len: usize,
    last_drained_session: Option<u32>,
}

/// The queue had no room, so the newest event was not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueFull;

impl WslEventQueue {
    #[cfg(test)]
    pub fn new(total_capacity: usize) -> Self {
        Self::with_per_session(total_capacity, total_capacity)
    }

    pub fn with_per_session(total_capacity: usize, per_session_capacity: usize) -> Self {
        Self {
            state: Mutex::new(QueueState {
                by_session: BTreeMap::new(),
                total_len: 0,
                last_drained_session: None,
            }),
            total_capacity,
            per_session_capacity: per_session_capacity.min(total_capacity),
        }
    }

    pub fn push(&self, session_id: u32, attempt: ActionAttempt) -> Result<(), QueueFull> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.total_len >= self.total_capacity {
            return Err(QueueFull);
        }
        let session_len = state.by_session.get(&session_id).map_or(0, VecDeque::len);
        if session_len >= self.per_session_capacity {
            return Err(QueueFull);
        }
        state
            .by_session
            .entry(session_id)
            .or_default()
            .push_back(attempt);
        state.total_len = state.total_len.saturating_add(1);
        Ok(())
    }

    /// Takes up to `max` events fairly across sessions, rotating from the last served session.
    pub fn drain(&self, max: usize) -> Vec<ActionAttempt> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let take = max.min(state.total_len);
        let mut out = Vec::with_capacity(take);
        while out.len() < take {
            let next_key = state
                .last_drained_session
                .and_then(|last| {
                    state
                        .by_session
                        .keys()
                        .copied()
                        .find(|session| *session > last)
                })
                .or_else(|| state.by_session.keys().copied().next());
            let Some(session_id) = next_key else {
                break;
            };
            state.last_drained_session = Some(session_id);
            let (popped, empty) = if let Some(queue) = state.by_session.get_mut(&session_id) {
                (queue.pop_front(), queue.is_empty())
            } else {
                (None, false)
            };
            if let Some(attempt) = popped {
                out.push(attempt);
                state.total_len = state.total_len.saturating_sub(1);
            }
            if empty {
                state.by_session.remove(&session_id);
            }
        }
        out
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    use grdr_model::{ActionAttempt, ActionClass, ControlPoint, ProvenanceSource, SpanKind};

    pub(crate) fn attempt(id: &str) -> ActionAttempt {
        ActionAttempt {
            id: id.to_string(),
            session_id: "agent-session".to_string(),
            device_id: String::new(),
            device_name: String::new(),
            agent_name: "claude".to_string(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Sensor,
            target: "ls".to_string(),
            summary: "exec ls".to_string(),
            timestamp: jiff::Timestamp::UNIX_EPOCH,
            user_id: None,
            user_display: None,
            turn_index: 0,
            span_id: None,
            parent_span_id: None,
            span_kind: SpanKind::default(),
            duration_ms: 0,
            provenance: ProvenanceSource::Observed,
            secondary_actions: Vec::new(),
            skill_used: None,
            compaction: false,
            workload: None,
            attributes: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::attempt;
    use super::*;

    #[test]
    fn the_queue_keeps_order_and_refuses_the_newest_when_full() {
        let queue = WslEventQueue::new(2);
        assert_eq!(queue.push(1, attempt("a")), Ok(()));
        assert_eq!(queue.push(1, attempt("b")), Ok(()));
        assert_eq!(queue.push(1, attempt("c")), Err(QueueFull));
        let ids: Vec<String> = queue.drain(10).into_iter().map(|a| a.id).collect();
        assert_eq!(ids, ["a", "b"]);
        assert_eq!(queue.push(1, attempt("d")), Ok(()));
    }

    #[test]
    fn drain_respects_the_batch_size() {
        let queue = WslEventQueue::new(4);
        for id in ["a", "b", "c"] {
            queue.push(1, attempt(id)).expect("room");
        }
        assert_eq!(queue.drain(2).len(), 2);
        assert_eq!(queue.drain(2).len(), 1);
        assert!(queue.drain(2).is_empty());
    }

    #[test]
    fn one_noisy_session_cannot_fill_the_queue_or_starve_another() {
        let queue = WslEventQueue::with_per_session(4, 2);
        assert_eq!(queue.push(1, attempt("a1")), Ok(()));
        assert_eq!(queue.push(1, attempt("a2")), Ok(()));
        assert_eq!(queue.push(1, attempt("a3")), Err(QueueFull));
        assert_eq!(queue.push(2, attempt("b1")), Ok(()));
        assert_eq!(queue.push(2, attempt("b2")), Ok(()));
        let ids: Vec<String> = queue.drain(4).into_iter().map(|a| a.id).collect();
        assert_eq!(ids, ["a1", "b1", "a2", "b2"]);
    }
}
