// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The state a link's callers share with its I/O thread: the link's phase, the heartbeat slot,
//! and the policy queue served ahead of queued requests.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::messages::HeartbeatFrame;

use super::{LinkFault, LinkOp, LinkReply};

pub(super) enum HeartbeatSlot {
    Empty,
    Waiting(Box<LinkOp>),
    InFlight,
}

pub(super) enum LinkPhase {
    Idle,
    InFlight { since: Instant },
    Faulted(LinkFault),
}

pub(super) struct LinkStatus {
    pub(super) phase: LinkPhase,
    pub(super) acked: Option<HeartbeatFrame>,
}

/// Policy for the engine, trust keys and bundles, sent in the order it was placed and ahead of
/// queued requests. It is never refused while the I/O thread runs, so the engine always reaches
/// the daemon's policy unless the link fails and the child is restarted with it.
struct PolicyQueue {
    ops: VecDeque<Box<LinkOp>>,
    /// Cleared, under the same lock, when the I/O thread stops serving the queue, so nothing is
    /// placed where no one will send it.
    open: bool,
}

pub(super) struct LinkShared {
    status: Mutex<LinkStatus>,
    heartbeat: Mutex<HeartbeatSlot>,
    policy: Mutex<PolicyQueue>,
    pub(super) pending: AtomicU32,
    pub(super) wake_queued: AtomicBool,
}

impl LinkShared {
    pub(super) fn new() -> Self {
        Self {
            status: Mutex::new(LinkStatus {
                phase: LinkPhase::Idle,
                acked: None,
            }),
            heartbeat: Mutex::new(HeartbeatSlot::Empty),
            policy: Mutex::new(PolicyQueue {
                ops: VecDeque::new(),
                open: true,
            }),
            pending: AtomicU32::new(0),
            wake_queued: AtomicBool::new(false),
        }
    }

    pub(super) fn status(&self) -> MutexGuard<'_, LinkStatus> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn heartbeat(&self) -> MutexGuard<'_, HeartbeatSlot> {
        self.heartbeat
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn policy(&self) -> MutexGuard<'_, PolicyQueue> {
        self.policy.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn fault(&self) -> Option<LinkFault> {
        match self.status().phase {
            LinkPhase::Faulted(fault) => Some(fault),
            LinkPhase::Idle | LinkPhase::InFlight { .. } => None,
        }
    }

    pub(super) fn set_fault(&self, fault: LinkFault) {
        let mut status = self.status();
        if !matches!(status.phase, LinkPhase::Faulted(_)) {
            status.phase = LinkPhase::Faulted(fault);
        }
    }

    pub(super) fn set_phase_unless_faulted(&self, phase: LinkPhase) {
        let mut status = self.status();
        if !matches!(status.phase, LinkPhase::Faulted(_)) {
            status.phase = phase;
        }
    }

    pub(super) fn take_waiting_heartbeat(&self) -> Option<Box<LinkOp>> {
        let mut slot = self.heartbeat();
        match std::mem::replace(&mut *slot, HeartbeatSlot::InFlight) {
            HeartbeatSlot::Waiting(op) => Some(op),
            other => {
                *slot = other;
                None
            }
        }
    }

    pub(super) fn finish_heartbeat(&self, result: &LinkReply) {
        *self.heartbeat() = HeartbeatSlot::Empty;
        if let Ok(Some(WireFrame {
            payload: Some(WirePayload::Heartbeat(hb)),
            ..
        })) = result
        {
            self.status().acked = Some(hb.clone());
        }
    }

    /// Queues `op` behind the policy already waiting. Bundle callers hold `DaemonState::bundle_push`
    /// and the daemon epoch only grows, so bundles are placed, and sent, in epoch order.
    pub(super) fn place_policy(&self, op: Box<LinkOp>) -> Result<(), LinkFault> {
        let mut policy = self.policy();
        if !policy.open {
            return Err(LinkFault::Closed);
        }
        policy.ops.push_back(op);
        Ok(())
    }

    /// Queues a bundle unless one is already waiting, which carries the same or newer policy.
    /// Returns whether it was queued.
    pub(super) fn place_bundle_if_none_waiting(&self, op: Box<LinkOp>) -> Result<bool, LinkFault> {
        let mut policy = self.policy();
        if !policy.open {
            return Err(LinkFault::Closed);
        }
        let waiting = policy
            .ops
            .iter()
            .any(|queued| matches!(queued.frame.payload, Some(WirePayload::BundleLoad(_))));
        if !waiting {
            policy.ops.push_back(op);
        }
        Ok(!waiting)
    }

    pub(super) fn take_policy(&self) -> Option<Box<LinkOp>> {
        self.policy().ops.pop_front()
    }

    /// Stops accepting policy and returns what was still waiting.
    pub(super) fn close_policy(&self) -> VecDeque<Box<LinkOp>> {
        let mut policy = self.policy();
        policy.open = false;
        std::mem::take(&mut policy.ops)
    }

    pub(super) fn release_pending(&self) {
        self.pending.fetch_sub(1, Ordering::AcqRel);
    }
}
