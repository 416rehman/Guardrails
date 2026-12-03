// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Permission events whose answer is still being decided. Each carries its own deadline, so one
//! slow decision never delays the answer to another open.

use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Instant;

use crate::fanotify_broker::{
    FanotifyBrokerStats, FanotifyDecision, FanotifyFailMode, decision_from_answer,
};
use crate::fanotify_sys::{close_event_fd, write_fanotify_response};

struct PendingEvent {
    fd: i32,
    deadline: Instant,
    answer: Receiver<Option<bool>>,
}

#[derive(Default)]
pub(crate) struct PendingEvents {
    items: Vec<PendingEvent>,
}

impl PendingEvents {
    pub(crate) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub(crate) fn hold(&mut self, fd: i32, deadline: Instant, answer: Receiver<Option<bool>>) {
        self.items.push(PendingEvent {
            fd,
            deadline,
            answer,
        });
    }

    /// Answers every event whose decision arrived or whose deadline passed, and returns how many
    /// answers were written. An event fd is closed as soon as it is answered.
    pub(crate) fn resolve(
        &mut self,
        fan_fd: i32,
        fail_mode: FanotifyFailMode,
        stats: &mut FanotifyBrokerStats,
    ) -> usize {
        let now = Instant::now();
        let mut answered = 0usize;
        let mut still_waiting = Vec::with_capacity(self.items.len());
        for event in self.items.drain(..) {
            let answer = match event.answer.try_recv() {
                Ok(answer) => Some(answer),
                Err(TryRecvError::Disconnected) => Some(None),
                Err(TryRecvError::Empty) if now >= event.deadline => Some(None),
                Err(TryRecvError::Empty) => None,
            };
            let Some(answer) = answer else {
                still_waiting.push(event);
                continue;
            };
            let decision = decision_from_answer(answer, fail_mode, stats);
            if !respond(fan_fd, event.fd, decision) {
                stats.response_errors = stats.response_errors.saturating_add(1);
            }
            answered = answered.saturating_add(1);
        }
        self.items = still_waiting;
        answered
    }

    /// Fails every held event, for shutdown: an unanswered permission event blocks its opener.
    pub(crate) fn fail_all(&mut self, fan_fd: i32, fail_mode: FanotifyFailMode) {
        for event in self.items.drain(..) {
            let _ = respond(
                fan_fd,
                event.fd,
                FanotifyDecision::TimeoutFallback(fail_mode),
            );
        }
    }
}

pub(crate) fn respond(fan_fd: i32, event_fd: i32, decision: FanotifyDecision) -> bool {
    let ok = write_fanotify_response(fan_fd, event_fd, decision.to_response_code());
    close_event_fd(event_fd);
    ok
}
