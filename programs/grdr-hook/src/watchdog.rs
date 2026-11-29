// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Shim watchdog wait that keeps the last non-Allow verdict the worker reported, so a deadline
//! can never turn an already-received Block or Ask into an Allow (`docs/design/07`).

use std::sync::mpsc::Receiver;
use std::time::Instant;

/// What the worker thread sends: the verdict to honour if the deadline hits, `Cleared` once nothing
/// restrictive is pending any more, then the final result.
pub enum WorkerMessage<Held, Final> {
    Interim(Held),
    Cleared,
    Done(Final),
}

/// How the wait ended.
pub enum WatchdogWait<Held, Final> {
    Done(Final),
    TimedOutHolding(Held),
    TimedOutEmpty,
}

#[must_use]
pub fn wait_for_worker<Held, Final>(
    rx: &Receiver<WorkerMessage<Held, Final>>,
    deadline: Instant,
) -> WatchdogWait<Held, Final> {
    let mut held = None;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(WorkerMessage::Interim(latest)) => held = Some(latest),
            Ok(WorkerMessage::Cleared) => held = None,
            Ok(WorkerMessage::Done(result)) => return WatchdogWait::Done(result),
            Err(_) => {
                return match held {
                    Some(latest) => WatchdogWait::TimedOutHolding(latest),
                    None => WatchdogWait::TimedOutEmpty,
                };
            }
        }
    }
}
