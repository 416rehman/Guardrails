// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use grdr_model::ActionAttempt;

/// Events of every WSL guest, waiting for the daemon's sensor poll. It never grows past its
/// capacity, so a guest that floods the host fills only this queue.
pub struct WslEventQueue {
    events: Mutex<VecDeque<ActionAttempt>>,
    capacity: usize,
}

/// The queue had no room, so the newest event was not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueFull;

impl WslEventQueue {
    pub fn new(capacity: usize) -> Self {
        Self {
            events: Mutex::new(VecDeque::new()),
            capacity,
        }
    }

    pub fn push(&self, attempt: ActionAttempt) -> Result<(), QueueFull> {
        let mut events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        if events.len() >= self.capacity {
            return Err(QueueFull);
        }
        events.push_back(attempt);
        Ok(())
    }

    /// Takes up to `max` events, oldest first.
    pub fn drain(&self, max: usize) -> Vec<ActionAttempt> {
        let mut events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        let take = max.min(events.len());
        events.drain(..take).collect()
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
        assert_eq!(queue.push(attempt("a")), Ok(()));
        assert_eq!(queue.push(attempt("b")), Ok(()));
        assert_eq!(queue.push(attempt("c")), Err(QueueFull));
        let ids: Vec<String> = queue.drain(10).into_iter().map(|a| a.id).collect();
        assert_eq!(ids, ["a", "b"]);
        assert_eq!(queue.push(attempt("d")), Ok(()));
    }

    #[test]
    fn drain_respects_the_batch_size() {
        let queue = WslEventQueue::new(4);
        for id in ["a", "b", "c"] {
            queue.push(attempt(id)).expect("room");
        }
        assert_eq!(queue.drain(2).len(), 2);
        assert_eq!(queue.drain(2).len(), 1);
        assert!(queue.drain(2).is_empty());
    }
}
