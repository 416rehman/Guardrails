// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The request channel to a supervised child. One I/O thread owns the child's pipe channel and
//! answers queued requests in order, checking that each reply belongs to its request. A heartbeat
//! waits in its own slot, served before the next queued request, so a long queue never delays
//! supervision (design 11 section 1: heartbeats bypass credit). Callers wait only on their own
//! reply.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use grdr_wire::frame::{WireFrame, WirePayload, fits_after_send_stamp};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{
    BundleLoadFrame, EngineForwardFrame, EngineResultFrame, HeartbeatFrame, LocalCommandKind,
    LocalRequestFrame, UpdaterCommandFrame, UplinkCommandFrame,
};
use grdr_wire::peer_auth::{AuthenticatedChannel, FrameStream};

use super::bundle_delivery::BundleDelivery;
use super::link_fault::LinkFault;
#[cfg(test)]
use super::link_io::check_reply;
use super::link_io::{ReplyExpectation, run_io_loop};
use crate::supervisor::{ChildRole, SupervisorError};

/// What supervision sees when it checks a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LinkHealth {
    Live { acked: Option<HeartbeatFrame> },
    Faulted(LinkFault),
}

/// Whether a queued request may be dropped after waiting `queue_wait`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delivery {
    /// A decision, refused as busy once it has waited too long, since its caller falls back.
    Shed,
    /// Engine state (a bundle or a control command) the daemon has already committed: it is sent
    /// however long it waited, so the engine never misses a change.
    Required,
}

/// Bounds from the `[endpoint.ipc]` section of `contracts/limits.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinkBudget {
    /// The deadline for one frame write or one reply read on the pipe.
    pub(crate) frame_io: Duration,
    /// The deadline for the initial peer handshake after spawning a child process.
    pub(crate) startup_handshake: Duration,
    /// How long a sheddable request may wait in the queue before it is refused unsent.
    pub(crate) queue_wait: Duration,
    /// How long one request may stay in flight before the child counts as unresponsive.
    pub(crate) hang_after: Duration,
    /// Sheddable requests that may be queued or in flight at once; more are refused as busy.
    pub(crate) pending_max: u32,
    /// Required requests that may be queued on top of `pending_max`, so queued decisions never
    /// crowd out a bundle.
    pub(crate) required_max: u32,
    /// Flow-control frames skipped while waiting for one reply.
    pub(crate) credit_skip_max: u32,
    /// The largest frame the channel sends; a larger request is refused before it is queued.
    pub(crate) frame_max: usize,
    /// Initial delay after a failed background bundle resend before retrying.
    pub(crate) bundle_resend_initial_backoff: Duration,
    /// Ceiling on exponential backoff between failed background bundle resends.
    pub(crate) bundle_resend_max_backoff: Duration,
    /// Consecutive failed background resends before supervision restarts the engine.
    pub(crate) bundle_resend_max_attempts: u32,
}

/// What a queued request gets back: its reply frame, `None` for a frame that expects none.
pub(super) type OpResult = Result<Option<WireFrame>, SupervisorError>;

/// A cloneable handle to a child's I/O thread.
#[derive(Clone)]
pub(crate) struct ChildLink {
    role: ChildRole,
    budget: LinkBudget,
    ops: SyncSender<Queued>,
    shared: Arc<LinkShared>,
}

pub(super) enum Queued {
    Op(Box<LinkOp>),
    /// Wakes the I/O thread so it serves a heartbeat placed in the slot.
    Wake,
}

pub(super) struct LinkOp {
    pub(super) frame: WireFrame,
    pub(super) expect: ReplyExpectation,
    pub(super) shed_after: Option<Instant>,
    /// The number [`BundleDelivery::next_bundle`] gave a bundle frame.
    pub(super) bundle: Option<u64>,
    pub(super) reply: Option<SyncSender<OpResult>>,
}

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

pub(super) struct LinkShared {
    status: Mutex<LinkStatus>,
    heartbeat: Mutex<HeartbeatSlot>,
    pending: AtomicU32,
    pub(super) wake_queued: AtomicBool,
    bundle: BundleDelivery,
}

impl LinkBudget {
    /// Reads the bounds from `contracts/limits.toml`; a child is never started without them.
    pub(crate) fn from_limits() -> Result<Self, SupervisorError> {
        let limits =
            embedded_limits().map_err(|e| SupervisorError::LimitsUnavailable(e.to_string()))?;
        let frame_io = Duration::from_millis(limits.read_timeout_ms);
        Ok(Self {
            frame_io,
            startup_handshake: Duration::from_millis(limits.child_startup_timeout_ms),
            queue_wait: frame_io,
            hang_after: frame_io.saturating_mul(limits.child_hang_factor),
            pending_max: limits.child_queue_max,
            required_max: limits.child_required_queue_max,
            credit_skip_max: limits.child_credit_skip_max,
            frame_max: limits.max_frame_bytes,
            bundle_resend_initial_backoff: Duration::from_millis(
                limits.bundle_resend_initial_backoff_ms,
            ),
            bundle_resend_max_backoff: Duration::from_millis(limits.bundle_resend_max_backoff_ms),
            bundle_resend_max_attempts: limits.bundle_resend_max_attempts,
        })
    }

    /// How many requests of `delivery` may be queued or in flight before one more is refused.
    const fn admits(self, delivery: Delivery) -> u32 {
        match delivery {
            Delivery::Shed => self.pending_max,
            Delivery::Required => self.pending_max.saturating_add(self.required_max),
        }
    }

    pub(crate) fn caller_wait(self) -> Duration {
        self.queue_wait
            .saturating_add(self.hang_after)
            .saturating_add(self.frame_io)
    }
}

impl LinkShared {
    pub(super) fn status(&self) -> MutexGuard<'_, LinkStatus> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn heartbeat(&self) -> MutexGuard<'_, HeartbeatSlot> {
        self.heartbeat
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn fault(&self) -> Option<LinkFault> {
        match self.status().phase {
            LinkPhase::Faulted(fault) => Some(fault),
            LinkPhase::Idle | LinkPhase::InFlight { .. } => None,
        }
    }

    /// The fault that ended the link, reported to every request it refuses.
    pub(super) fn final_fault(&self) -> LinkFault {
        self.fault().unwrap_or(LinkFault::Closed)
    }

    pub(super) fn set_fault(&self, fault: LinkFault) {
        let mut status = self.status();
        match status.phase {
            LinkPhase::Faulted(first) if !fault.explains(first) => {}
            _ => status.phase = LinkPhase::Faulted(fault),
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

    pub(super) fn finish_heartbeat(&self, result: &OpResult) {
        *self.heartbeat() = HeartbeatSlot::Empty;
        if let Ok(Some(WireFrame {
            payload: Some(WirePayload::Heartbeat(hb)),
            ..
        })) = result
        {
            self.status().acked = Some(hb.clone());
        }
    }

    fn release_pending(&self) {
        self.pending.fetch_sub(1, Ordering::AcqRel);
    }

    /// Settles a queued request: records a bundle's delivery, frees its queue place, and answers
    /// its caller if it still waits.
    pub(super) fn finish_op(&self, op: LinkOp, result: OpResult) {
        if let Some(number) = op.bundle {
            match &result {
                Ok(_) => self.bundle.record_written(number),
                Err(_) => self.bundle.record_missed_bundle(number),
            }
        }
        self.release_pending();
        if let Some(reply) = op.reply {
            let _ = reply.try_send(result);
        }
    }
}

impl ChildLink {
    /// Moves `channel` onto a new I/O thread and returns the handle that queues requests on it.
    pub(crate) fn start<S>(
        role: ChildRole,
        channel: AuthenticatedChannel<S>,
        budget: LinkBudget,
    ) -> Result<Self, SupervisorError>
    where
        S: FrameStream + Send + 'static,
    {
        let capacity = usize::try_from(budget.admits(Delivery::Required))
            .unwrap_or(usize::MAX)
            .saturating_add(1);
        let (ops, rx) = sync_channel(capacity);
        let shared = Arc::new(LinkShared {
            status: Mutex::new(LinkStatus {
                phase: LinkPhase::Idle,
                acked: None,
            }),
            heartbeat: Mutex::new(HeartbeatSlot::Empty),
            pending: AtomicU32::new(0),
            wake_queued: AtomicBool::new(false),
            bundle: BundleDelivery::default(),
        });
        let worker_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name(format!("{}-link", role.label()))
            .spawn(move || run_io_loop(role, budget, channel, &rx, &worker_shared))
            .map_err(|e| SupervisorError::ChildError(format!("start {} link: {e}", role.name())))?;
        Ok(Self {
            role,
            budget,
            ops,
            shared,
        })
    }

    #[must_use]
    pub(crate) const fn budget(&self) -> LinkBudget {
        self.budget
    }

    /// Requests queued or in flight, counted until the I/O thread finishes each one.
    #[must_use]
    pub(crate) fn pending(&self) -> u32 {
        self.shared.pending.load(Ordering::Acquire)
    }

    /// Sends `frame`, waits for the reply named by `expect` and returns it.
    fn request(
        &self,
        frame: WireFrame,
        expect: ReplyExpectation,
        delivery: Delivery,
    ) -> Result<WireFrame, SupervisorError> {
        self.submit(frame, expect, delivery)?
            .ok_or_else(|| LinkFault::UnexpectedFrame.error(self.role))
    }

    fn wake_io(&self) {
        if !self.shared.wake_queued.swap(true, Ordering::AcqRel)
            && self.ops.try_send(Queued::Wake).is_err()
        {
            self.shared.wake_queued.store(false, Ordering::Release);
        }
    }

    /// Places a heartbeat in the priority slot unless one is still waiting or in flight. Never
    /// blocks, and a queued heartbeat never expires.
    pub(crate) fn queue_heartbeat(&self, heartbeat: HeartbeatFrame) -> bool {
        if self.shared.fault().is_some() {
            return false;
        }
        {
            let mut slot = self.shared.heartbeat();
            if !matches!(*slot, HeartbeatSlot::Empty) {
                return false;
            }
            *slot = HeartbeatSlot::Waiting(Box::new(LinkOp {
                expect: ReplyExpectation::Heartbeat { seq: heartbeat.seq },
                frame: WireFrame::with_payload(1, 0, WirePayload::Heartbeat(heartbeat)),
                shed_after: None,
                bundle: None,
                reply: None,
            }));
        }
        self.wake_io();
        true
    }

    /// Reports a fault, a request in flight past its budget, or the newest heartbeat reply.
    pub(crate) fn health(&self, now: Instant) -> LinkHealth {
        let mut status = self.shared.status();
        match status.phase {
            LinkPhase::Faulted(fault) => LinkHealth::Faulted(fault),
            LinkPhase::InFlight { since }
                if now.saturating_duration_since(since) > self.budget.hang_after =>
            {
                status.phase = LinkPhase::Faulted(LinkFault::Unresponsive);
                LinkHealth::Faulted(LinkFault::Unresponsive)
            }
            LinkPhase::Idle | LinkPhase::InFlight { .. } => LinkHealth::Live {
                acked: status.acked.take(),
            },
        }
    }

    /// Refuses every later request with `cause`, unless the link already faulted for another
    /// reason; the I/O thread wakes to drain queued requests and ends once the channel closes.
    pub(crate) fn close(&self, cause: LinkFault) {
        self.shared.set_fault(cause);
        self.wake_io();
    }

    pub(crate) fn forward_to_engine(
        &self,
        fwd: EngineForwardFrame,
    ) -> Result<EngineResultFrame, SupervisorError> {
        let expect = ReplyExpectation::EngineResult {
            request_id: fwd.request_id.clone(),
            attempt_id: fwd.attempt_id.clone(),
        };
        let frame = WireFrame::with_payload(1, 0, WirePayload::EngineForward(fwd));
        match self.request(frame, expect, Delivery::Shed)?.payload {
            Some(WirePayload::EngineResult(res)) => Ok(res),
            _ => Err(LinkFault::UnexpectedFrame.error(self.role)),
        }
    }

    /// Runs an engine control command and returns its message and payload.
    pub(crate) fn send_control_request(
        &self,
        argument: &str,
        payload: Vec<u8>,
    ) -> Result<(String, Vec<u8>), SupervisorError> {
        let request_id = format!("ctl-{}", uuid::Uuid::now_v7().simple());
        let frame = WireFrame::with_payload(
            1,
            0,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: request_id.clone(),
                kind: LocalCommandKind::Unspecified as i32,
                argument: argument.to_owned(),
                payload,
                limit: 0,
            }),
        );
        let expect = ReplyExpectation::LocalResponse { request_id };
        match self.request(frame, expect, Delivery::Required)?.payload {
            Some(WirePayload::LocalResponse(resp)) if resp.ok => Ok((resp.message, resp.payload)),
            Some(WirePayload::LocalResponse(resp)) => Err(SupervisorError::ChildError(format!(
                "engine control `{argument}` failed: {}",
                resp.message
            ))),
            _ => Err(LinkFault::UnexpectedFrame.error(self.role)),
        }
    }

    /// Queues `bundle` and waits for it to be written. The I/O thread records whether a queued
    /// bundle was written, so one still queued when the caller stops waiting is not counted as
    /// missed and sent twice.
    pub(crate) fn send_bundle(&self, bundle: BundleLoadFrame) -> Result<(), SupervisorError> {
        let epoch = bundle.epoch;
        let number = self.shared.bundle.next_bundle();
        let frame = WireFrame::with_payload(1, 0, WirePayload::BundleLoad(bundle));
        let reply = self
            .enqueue(
                frame,
                ReplyExpectation::NoReply,
                Delivery::Required,
                Some(number),
            )
            .inspect_err(|_| self.shared.bundle.record_missed())?;
        self.shared.bundle.record_queued(epoch, number);
        self.await_reply(&reply).map(|_| ())
    }

    #[must_use]
    pub(crate) fn bundle(&self) -> &BundleDelivery {
        &self.shared.bundle
    }

    /// Sends an uplink command; an empty command id is replaced so the reply can be matched.
    pub(crate) fn send_uplink_command(
        &self,
        mut cmd: UplinkCommandFrame,
    ) -> Result<WireFrame, SupervisorError> {
        ensure_command_id(&mut cmd.command_id);
        let expect = ReplyExpectation::UplinkEvent {
            command_id: cmd.command_id.clone(),
        };
        let frame = WireFrame::with_payload(1, 0, WirePayload::UplinkCommand(cmd));
        self.request(frame, expect, Delivery::Shed)
    }

    /// Sends an updater command; an empty command id is replaced so the reply can be matched.
    pub(crate) fn send_updater_command(
        &self,
        mut cmd: UpdaterCommandFrame,
    ) -> Result<WireFrame, SupervisorError> {
        ensure_command_id(&mut cmd.command_id);
        let expect = ReplyExpectation::UpdaterEvent {
            command_id: cmd.command_id.clone(),
        };
        let frame = WireFrame::with_payload(1, 0, WirePayload::UpdaterCommand(cmd));
        self.request(frame, expect, Delivery::Shed)
    }

    fn submit(&self, frame: WireFrame, expect: ReplyExpectation, delivery: Delivery) -> OpResult {
        let reply = self.enqueue(frame, expect, delivery, None)?;
        self.await_reply(&reply)
    }

    fn enqueue(
        &self,
        frame: WireFrame,
        expect: ReplyExpectation,
        delivery: Delivery,
        bundle: Option<u64>,
    ) -> Result<Receiver<OpResult>, SupervisorError> {
        if let Some(fault) = self.shared.fault() {
            return Err(fault.error(self.role));
        }
        // An oversized request is one caller's problem: refused here it never reaches the
        // channel, where a failed send would fault the link and restart the child.
        if !fits_after_send_stamp(&frame, self.budget.frame_max) {
            return Err(SupervisorError::TooLarge {
                role: self.role.name(),
                detail: format!("over the {}-byte frame limit", self.budget.frame_max),
            });
        }
        let busy = SupervisorError::Overloaded {
            role: self.role.name(),
        };
        if self.shared.pending.fetch_add(1, Ordering::AcqRel) >= self.budget.admits(delivery) {
            self.shared.release_pending();
            return Err(busy);
        }
        let (reply_tx, reply_rx) = sync_channel(1);
        let op = LinkOp {
            frame,
            expect,
            shed_after: match delivery {
                Delivery::Shed => Some(deadline_after(self.budget.queue_wait)),
                Delivery::Required => None,
            },
            bundle,
            reply: Some(reply_tx),
        };
        if let Err(err) = self.ops.try_send(Queued::Op(Box::new(op))) {
            self.shared.release_pending();
            return Err(match err {
                TrySendError::Full(_) => busy,
                TrySendError::Disconnected(_) => self.shared.final_fault().error(self.role),
            });
        }
        Ok(reply_rx)
    }

    fn await_reply(&self, reply: &Receiver<OpResult>) -> OpResult {
        match reply.recv_timeout(self.budget.caller_wait()) {
            Ok(result) => result,
            Err(RecvTimeoutError::Timeout) => Err(SupervisorError::LinkFailed {
                role: self.role.name(),
                reason: format!("{}-reply-wait-timeout", self.role.label()),
            }),
            Err(RecvTimeoutError::Disconnected) => Err(self.shared.final_fault().error(self.role)),
        }
    }
}

fn ensure_command_id(command_id: &mut String) {
    if command_id.is_empty() {
        *command_id = uuid::Uuid::now_v7().to_string();
    }
}

fn deadline_after(wait: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(wait).unwrap_or(now)
}

#[cfg(test)]
#[path = "child_link_tests.rs"]
mod tests;
