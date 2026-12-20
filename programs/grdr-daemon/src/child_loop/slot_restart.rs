// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Worker teardown and respawn that must not stall the daemon main loop.
//!
//! A Windows SCM worker stop or start can wait for the service control manager for many seconds.
//! The main loop sends every worker's heartbeat, so that wait would starve the other workers.
//! A slot whose worker is SCM-managed hands the stop and the respawn to one background thread
//! and the loop only polls it.

use std::thread::JoinHandle;

use crate::state::ChildSlot;
use crate::supervisor::scm_worker::use_windows_protected_scm;
use crate::supervisor::{RestartSpec, SupervisedChild, SupervisorError};

/// What a restart thread produced: nothing when it only stopped the old worker.
pub(crate) type Respawned = Option<Result<SupervisedChild, SupervisorError>>;

/// A restart running on its own thread; the slot holds at most one.
pub(crate) struct PendingRestart(JoinHandle<Respawned>);

/// The state of a slot's background restart.
pub(crate) enum RestartPoll {
    /// No restart was started.
    Idle,
    /// The restart thread is still running.
    Running,
    /// The restart finished and its result is handed over once.
    Done(Box<Respawned>),
}

impl PendingRestart {
    /// Runs `job` on a new thread, or `None` when the OS refuses the thread.
    pub(crate) fn start<F>(job: F) -> Option<Self>
    where
        F: FnOnce() -> Respawned + Send + 'static,
    {
        match std::thread::Builder::new()
            .name("grdr-slot-restart".to_owned())
            .spawn(job)
        {
            Ok(handle) => Some(Self(handle)),
            Err(err) => {
                tracing::warn!(error = %err, "could not start the worker restart thread");
                None
            }
        }
    }

    /// Waits for the thread and returns what it produced.
    pub(crate) fn join(self) -> Respawned {
        self.0.join().unwrap_or_else(|_| {
            Some(Err(SupervisorError::ChildError(
                "worker restart thread panicked".to_owned(),
            )))
        })
    }

    fn is_finished(&self) -> bool {
        self.0.is_finished()
    }
}

/// Whether stopping or starting this slot's worker can wait on the OS, so it runs off the loop.
#[must_use]
pub(crate) fn restarts_off_loop(spec: Option<&RestartSpec>) -> bool {
    spec.is_some_and(|spec| use_windows_protected_scm(spec.role, spec.protected_profile))
}

/// Returns the slot's background restart: still running, or finished with its result.
pub(crate) fn poll_restart(slot: &mut ChildSlot) -> RestartPoll {
    match slot.pending_restart.take() {
        None => RestartPoll::Idle,
        Some(pending) if pending.is_finished() => RestartPoll::Done(Box::new(pending.join())),
        Some(pending) => {
            slot.pending_restart = Some(pending);
            RestartPoll::Running
        }
    }
}

/// Stops `old` (if any) on a background thread, then runs `respawn` there.
pub(crate) fn begin_restart<F>(slot: &mut ChildSlot, old: Option<SupervisedChild>, respawn: F)
where
    F: FnOnce() -> Result<SupervisedChild, SupervisorError> + Send + 'static,
{
    slot.pending_restart = PendingRestart::start(move || {
        drop(old);
        Some(respawn())
    });
}

/// Stops `old` on a background thread and respawns nothing.
pub(crate) fn stop_in_background(slot: &mut ChildSlot, old: SupervisedChild) {
    slot.pending_restart = PendingRestart::start(move || {
        drop(old);
        None
    });
}

/// Stops the slot's worker without making the caller wait when the slot restarts off the loop.
pub(crate) fn stop_worker(slot: &mut ChildSlot) {
    if !restarts_off_loop(slot.spec.as_ref()) {
        finish_and_stop(slot);
        return;
    }
    let pending = slot.pending_restart.take();
    let old = slot.child.take();
    if pending.is_none() && old.is_none() {
        return;
    }
    slot.pending_restart = PendingRestart::start(move || {
        drop(pending.map(PendingRestart::join));
        drop(old);
        None
    });
}

/// Stops the slot's worker and waits for any restart in flight, for shutdown.
pub(crate) fn finish_and_stop(slot: &mut ChildSlot) {
    if let Some(Ok(mut child)) = slot.pending_restart.take().and_then(PendingRestart::join) {
        child.kill_and_wait();
    }
    if let Some(mut child) = slot.child.take() {
        child.kill_and_wait();
    }
}
