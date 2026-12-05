// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The request channel to a supervised child. One I/O thread owns the child's pipe channel and
//! answers queued requests in order, checking that each reply belongs to its request. A heartbeat
//! waits in its own slot, served before the next queued request, so a long queue never delays
//! supervision (design 11 section 1: heartbeats bypass credit). Callers wait only on their own
//! reply. Engine policy, trust keys and bundles, waits in its own queue ahead of queued requests
//! and is never refused, and the I/O thread sends a decision only under the epoch of the last
//! bundle the engine received, since the engine exits on a decision for any other epoch.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::time::{Duration, Instant};

use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{
    BundleLoadFrame, EngineForwardFrame, EngineResultFrame, HeartbeatFrame, LocalCommandKind,
    LocalRequestFrame, UpdaterCommandFrame, UplinkCommandFrame,
};
use grdr_wire::peer_auth::{AuthenticatedChannel, FrameStream};

use self::io_thread::run_io_loop;
use self::slots::{HeartbeatSlot, LinkPhase, LinkShared};
use crate::supervisor::{ChildRole, SupervisorError};

mod io_thread;
mod slots;

/// The health condition for a child that stopped answering, shared with the tamper table.
pub(crate) const CHILD_UNRESPONSIVE: &str = "child-unresponsive";

/// The reply a queued frame must receive before the next request may use the channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReplyExpectation {
    NoReply,
    Heartbeat {
        seq: u64,
    },
    EngineResult {
        request_id: String,
        attempt_id: String,
    },
    LocalResponse {
        request_id: String,
    },
    UplinkEvent {
        command_id: String,
    },
    UpdaterEvent {
        command_id: String,
    },
}

/// Why a link stopped answering. Every fault is final: the child is restarted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkFault {
    SendFailed,
    ReplyFailed,
    StreamDesync,
    UnexpectedFrame,
    /// A heartbeat went unanswered or a request stayed in flight past its budget.
    Unresponsive,
    Closed,
}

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
    /// An engine control command the daemon has already committed: it is sent however long it
    /// waited.
    Required,
}

/// Bounds from the `[endpoint.ipc]` section of `contracts/limits.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinkBudget {
    /// The deadline for one frame write or one reply read on the pipe.
    pub(crate) frame_io: Duration,
    /// How long a sheddable request may wait in the queue before it is refused unsent.
    pub(crate) queue_wait: Duration,
    /// How long one request may stay in flight before the child counts as unresponsive.
    pub(crate) hang_after: Duration,
    /// Requests that may be queued or in flight at once; more are refused as busy.
    pub(crate) pending_max: u32,
    /// Flow-control frames skipped while waiting for one reply.
    pub(crate) credit_skip_max: u32,
}

/// A cloneable handle to a child's I/O thread.
#[derive(Clone)]
pub(crate) struct ChildLink {
    role: ChildRole,
    budget: LinkBudget,
    ops: SyncSender<Queued>,
    shared: Arc<LinkShared>,
}

enum Queued {
    Op(Box<LinkOp>),
    /// Wakes the I/O thread so it serves a heartbeat or policy placed ahead of the queue.
    Wake,
}

type LinkReply = Result<Option<WireFrame>, SupervisorError>;

struct LinkOp {
    frame: WireFrame,
    expect: ReplyExpectation,
    shed_after: Option<Instant>,
    reply: Option<SyncSender<LinkReply>>,
}

impl LinkFault {
    #[must_use]
    pub(crate) fn reason(self, role: ChildRole) -> String {
        let what = match self {
            Self::Unresponsive => return CHILD_UNRESPONSIVE.to_string(),
            Self::SendFailed => "pipe-send-failed",
            Self::ReplyFailed => "reply-timeout-or-eof",
            Self::StreamDesync => "stream-desync",
            Self::UnexpectedFrame => "unexpected-frame",
            Self::Closed => "link-closed",
        };
        format!("{}-{what}", role.label())
    }

    fn error(self, role: ChildRole) -> SupervisorError {
        SupervisorError::LinkFailed {
            role: role.name(),
            reason: self.reason(role),
        }
    }
}

impl LinkBudget {
    /// Reads the bounds from `contracts/limits.toml`; a child is never started without them.
    pub(crate) fn from_limits() -> Result<Self, SupervisorError> {
        let limits =
            embedded_limits().map_err(|e| SupervisorError::LimitsUnavailable(e.to_string()))?;
        let frame_io = Duration::from_millis(limits.read_timeout_ms);
        Ok(Self {
            frame_io,
            queue_wait: frame_io,
            hang_after: frame_io.saturating_mul(limits.child_hang_factor),
            pending_max: limits.child_queue_max,
            credit_skip_max: limits.child_credit_skip_max,
        })
    }

    pub(crate) fn caller_wait(self) -> Duration {
        self.queue_wait
            .saturating_add(self.hang_after)
            .saturating_add(self.frame_io)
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
        let capacity = usize::try_from(budget.pending_max)
            .unwrap_or(usize::MAX)
            .saturating_add(1);
        let (ops, rx) = sync_channel(capacity);
        let shared = Arc::new(LinkShared::new());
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
                reply: None,
            }));
        }
        self.wake();
        true
    }

    /// Wakes the I/O thread to serve a slot. When the queue is full the thread is busy and checks
    /// the slots before its next request anyway.
    fn wake(&self) {
        if !self.shared.wake_queued.swap(true, Ordering::AcqRel)
            && self.ops.try_send(Queued::Wake).is_err()
        {
            self.shared.wake_queued.store(false, Ordering::Release);
        }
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

    /// Refuses every later request; the I/O thread ends once the child's pipe closes.
    pub(crate) fn close(&self) {
        self.shared.set_fault(LinkFault::Closed);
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
        let (frame, expect) = control_frame(argument, payload);
        let reply = self.submit(frame, expect, Delivery::Required);
        self.control_result(argument, reply)
    }

    /// Runs an engine control command that changes policy, such as a trust key sync, in order
    /// with bundles and ahead of queued requests. A full queue never refuses it.
    pub(crate) fn send_policy_control(
        &self,
        argument: &str,
        payload: Vec<u8>,
    ) -> Result<(String, Vec<u8>), SupervisorError> {
        let (frame, expect) = control_frame(argument, payload);
        let reply = self.send_policy(frame, expect);
        self.control_result(argument, reply)
    }

    /// Sends a policy bundle ahead of queued requests. A full queue never refuses it: a bundle the
    /// engine missed would leave every later decision on the floor.
    pub(crate) fn send_bundle(&self, bundle: BundleLoadFrame) -> Result<(), SupervisorError> {
        let frame = WireFrame::with_payload(1, 0, WirePayload::BundleLoad(bundle));
        self.send_policy(frame, ReplyExpectation::NoReply)
            .map(|_| ())
    }

    /// Queues a bundle without waiting for it, unless a bundle is already waiting to be sent.
    /// Returns whether it was queued.
    pub(crate) fn resend_bundle(&self, bundle: BundleLoadFrame) -> Result<bool, SupervisorError> {
        if let Some(fault) = self.shared.fault() {
            return Err(fault.error(self.role));
        }
        let queued = self
            .shared
            .place_bundle_if_none_waiting(Box::new(LinkOp {
                frame: WireFrame::with_payload(1, 0, WirePayload::BundleLoad(bundle)),
                expect: ReplyExpectation::NoReply,
                shed_after: None,
                reply: None,
            }))
            .map_err(|fault| fault.error(self.role))?;
        if queued {
            self.wake();
        }
        Ok(queued)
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

    fn send_policy(&self, frame: WireFrame, expect: ReplyExpectation) -> LinkReply {
        if let Some(fault) = self.shared.fault() {
            return Err(fault.error(self.role));
        }
        let (reply_tx, reply_rx) = sync_channel(1);
        self.shared
            .place_policy(Box::new(LinkOp {
                frame,
                expect,
                shed_after: None,
                reply: Some(reply_tx),
            }))
            .map_err(|fault| fault.error(self.role))?;
        self.wake();
        self.await_reply(&reply_rx)
    }

    fn control_result(
        &self,
        argument: &str,
        reply: LinkReply,
    ) -> Result<(String, Vec<u8>), SupervisorError> {
        match reply?.map(|frame| frame.payload) {
            Some(Some(WirePayload::LocalResponse(resp))) if resp.ok => {
                Ok((resp.message, resp.payload))
            }
            Some(Some(WirePayload::LocalResponse(resp))) => Err(SupervisorError::ChildError(
                format!("engine control `{argument}` failed: {}", resp.message),
            )),
            _ => Err(LinkFault::UnexpectedFrame.error(self.role)),
        }
    }

    fn submit(&self, frame: WireFrame, expect: ReplyExpectation, delivery: Delivery) -> LinkReply {
        if let Some(fault) = self.shared.fault() {
            return Err(fault.error(self.role));
        }
        let busy = SupervisorError::Overloaded {
            role: self.role.name(),
        };
        if self.shared.pending.fetch_add(1, Ordering::AcqRel) >= self.budget.pending_max {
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
            reply: Some(reply_tx),
        };
        if let Err(err) = self.ops.try_send(Queued::Op(Box::new(op))) {
            self.shared.release_pending();
            return Err(match err {
                TrySendError::Full(_) => busy,
                TrySendError::Disconnected(_) => LinkFault::Closed.error(self.role),
            });
        }
        self.await_reply(&reply_rx)
    }

    fn await_reply(&self, reply_rx: &Receiver<LinkReply>) -> LinkReply {
        match reply_rx.recv_timeout(self.budget.caller_wait()) {
            Ok(result) => result,
            Err(RecvTimeoutError::Timeout) => Err(SupervisorError::LinkFailed {
                role: self.role.name(),
                reason: format!("{}-reply-wait-timeout", self.role.label()),
            }),
            Err(RecvTimeoutError::Disconnected) => Err(LinkFault::Closed.error(self.role)),
        }
    }
}

fn control_frame(argument: &str, payload: Vec<u8>) -> (WireFrame, ReplyExpectation) {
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
    (frame, ReplyExpectation::LocalResponse { request_id })
}

fn ensure_command_id(command_id: &mut String) {
    if command_id.is_empty() {
        *command_id = uuid::Uuid::now_v7().to_string();
    }
}

/// The policy epoch a bundle or a decision frame belongs to.
fn frame_epoch(frame: &WireFrame) -> Option<u64> {
    match &frame.payload {
        Some(WirePayload::BundleLoad(bundle)) => Some(bundle.epoch),
        Some(WirePayload::EngineForward(fwd)) => Some(fwd.epoch),
        _ => None,
    }
}

fn deadline_after(wait: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(wait).unwrap_or(now)
}

#[cfg(test)]
#[path = "child_link_tests.rs"]
mod tests;
