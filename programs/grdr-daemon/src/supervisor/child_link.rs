// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The request channel to a supervised child. One I/O thread owns the child's pipe channel and
//! answers queued requests in order, checking that each reply belongs to its request. Callers wait
//! only on their own reply, and supervision reads the link's status without waiting on any
//! request, so a slow or stalled child never holds up heartbeats or other callers.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{
    BundleLoadFrame, EngineForwardFrame, EngineResultFrame, HeartbeatFrame, LocalCommandKind,
    LocalRequestFrame, UpdaterCommandFrame, UplinkCommandFrame,
};
use grdr_wire::peer_auth::{AuthenticatedChannel, FrameStream};

use crate::supervisor::{ChildRole, SupervisorError};

/// Requests a child may have queued or in flight at once; more are refused as overload.
pub const MAX_LINK_PENDING: u32 = 64;
const MAX_CREDIT_SKIP_FRAMES: usize = 16;
const DEFAULT_READ_TIMEOUT_MS: u64 = 1_500;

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
    Hung,
    Closed,
}

/// What supervision sees when it checks a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LinkHealth {
    Live { acked: Option<HeartbeatFrame> },
    Faulted(LinkFault),
}

/// Deadlines derived from the IPC read timeout in `contracts/limits.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinkBudget {
    /// The deadline for one frame write or one reply read on the pipe.
    pub(crate) frame_io: Duration,
    /// How long a request may wait in the queue before it is refused unsent.
    pub(crate) queue_wait: Duration,
    /// How long one request may stay in flight before supervision calls the child hung.
    pub(crate) hang_after: Duration,
}

/// A cloneable handle to a child's I/O thread.
#[derive(Clone)]
pub(crate) struct ChildLink {
    role: ChildRole,
    budget: LinkBudget,
    ops: SyncSender<LinkOp>,
    shared: Arc<LinkShared>,
}

struct LinkOp {
    frame: WireFrame,
    expect: ReplyExpectation,
    not_after: Instant,
    reply: Option<SyncSender<Result<Option<WireFrame>, SupervisorError>>>,
}

struct LinkShared {
    status: Mutex<LinkStatus>,
    pending: AtomicU32,
    heartbeat_queued: AtomicBool,
}

#[derive(Default)]
struct LinkStatus {
    fault: Option<LinkFault>,
    in_flight_since: Option<Instant>,
    acked: Option<HeartbeatFrame>,
}

impl LinkFault {
    #[must_use]
    pub(crate) fn reason(self, role: ChildRole) -> String {
        let what = match self {
            Self::SendFailed => "pipe-send-failed",
            Self::ReplyFailed => "reply-timeout-or-eof",
            Self::StreamDesync => "stream-desync",
            Self::UnexpectedFrame => "unexpected-frame",
            Self::Hung => "request-hung",
            Self::Closed => "link-closed",
        };
        format!("{}-{what}", role.label())
    }
}

impl LinkBudget {
    #[must_use]
    pub(crate) fn from_limits() -> Self {
        Self::from_frame_io(Duration::from_millis(
            embedded_limits().map_or(DEFAULT_READ_TIMEOUT_MS, |l| l.read_timeout_ms),
        ))
    }

    /// A request is one write and one read, so it is hung once both deadlines and one more have
    /// passed; a request waits in the queue for at most one deadline.
    #[must_use]
    pub(crate) fn from_frame_io(frame_io: Duration) -> Self {
        Self {
            frame_io,
            queue_wait: frame_io,
            hang_after: frame_io.saturating_mul(3),
        }
    }

    fn caller_wait(self) -> Duration {
        self.queue_wait
            .saturating_add(self.hang_after)
            .saturating_add(self.frame_io)
    }
}

impl LinkShared {
    fn status(&self) -> std::sync::MutexGuard<'_, LinkStatus> {
        self.status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn fault(&self) -> Option<LinkFault> {
        self.status().fault
    }

    fn set_fault(&self, fault: LinkFault) {
        let mut status = self.status();
        status.fault.get_or_insert(fault);
        status.in_flight_since = None;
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
        let capacity = usize::try_from(MAX_LINK_PENDING.saturating_add(1)).unwrap_or(usize::MAX);
        let (ops, rx) = sync_channel(capacity);
        let shared = Arc::new(LinkShared {
            status: Mutex::new(LinkStatus::default()),
            pending: AtomicU32::new(0),
            heartbeat_queued: AtomicBool::new(false),
        });
        let worker_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name(format!("{}-link", role.label()))
            .spawn(move || run_io_loop(role, channel, &rx, &worker_shared))
            .map_err(|e| SupervisorError::ChildError(format!("start {} link: {e}", role.name())))?;
        Ok(Self {
            role,
            budget,
            ops,
            shared,
        })
    }

    #[must_use]
    pub(crate) fn pending(&self) -> u32 {
        self.shared.pending.load(Ordering::Acquire)
    }

    /// Sends `frame`, waits for the reply named by `expect` and returns it.
    pub(crate) fn request(
        &self,
        frame: WireFrame,
        expect: ReplyExpectation,
    ) -> Result<WireFrame, SupervisorError> {
        self.submit(frame, expect)?.ok_or_else(|| {
            SupervisorError::ChildError(format!("{} sent no reply", self.role.name()))
        })
    }

    /// Sends `frame` without waiting for a reply, returning once it is written.
    pub(crate) fn send(&self, frame: WireFrame) -> Result<(), SupervisorError> {
        self.submit(frame, ReplyExpectation::NoReply).map(|_| ())
    }

    /// Queues a heartbeat unless one is still waiting. Never blocks.
    pub(crate) fn queue_heartbeat(&self, heartbeat: HeartbeatFrame) -> bool {
        if self.shared.fault().is_some()
            || self.shared.heartbeat_queued.swap(true, Ordering::AcqRel)
        {
            return false;
        }
        let op = LinkOp {
            expect: ReplyExpectation::Heartbeat { seq: heartbeat.seq },
            frame: WireFrame::with_payload(1, 0, WirePayload::Heartbeat(heartbeat)),
            not_after: deadline_after(self.budget.queue_wait),
            reply: None,
        };
        if self.ops.try_send(op).is_err() {
            self.shared.heartbeat_queued.store(false, Ordering::Release);
            return false;
        }
        true
    }

    /// Reports a fault, a request in flight past its budget, or the newest heartbeat reply.
    pub(crate) fn health(&self, now: Instant) -> LinkHealth {
        let mut status = self.shared.status();
        if let Some(fault) = status.fault {
            return LinkHealth::Faulted(fault);
        }
        let hung = status
            .in_flight_since
            .is_some_and(|since| now.saturating_duration_since(since) > self.budget.hang_after);
        if hung {
            status.fault = Some(LinkFault::Hung);
            return LinkHealth::Faulted(LinkFault::Hung);
        }
        LinkHealth::Live {
            acked: status.acked.take(),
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
        match self.request(frame, expect)?.payload {
            Some(WirePayload::EngineResult(res)) => Ok(res),
            _ => Err(SupervisorError::ChildError(
                LinkFault::UnexpectedFrame.reason(self.role),
            )),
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
        match self
            .request(frame, ReplyExpectation::LocalResponse { request_id })?
            .payload
        {
            Some(WirePayload::LocalResponse(resp)) if resp.ok => Ok((resp.message, resp.payload)),
            Some(WirePayload::LocalResponse(resp)) => Err(SupervisorError::ChildError(format!(
                "engine control `{argument}` failed: {}",
                resp.message
            ))),
            _ => Err(SupervisorError::ChildError(format!(
                "unexpected reply frame for engine control `{argument}`"
            ))),
        }
    }

    pub(crate) fn send_bundle(&self, bundle: BundleLoadFrame) -> Result<(), SupervisorError> {
        self.send(WireFrame::with_payload(
            1,
            0,
            WirePayload::BundleLoad(bundle),
        ))
    }

    pub(crate) fn send_uplink_command(
        &self,
        cmd: UplinkCommandFrame,
    ) -> Result<WireFrame, SupervisorError> {
        let expect = ReplyExpectation::UplinkEvent {
            command_id: cmd.command_id.clone(),
        };
        self.request(
            WireFrame::with_payload(1, 0, WirePayload::UplinkCommand(cmd)),
            expect,
        )
    }

    pub(crate) fn send_updater_command(
        &self,
        cmd: UpdaterCommandFrame,
    ) -> Result<WireFrame, SupervisorError> {
        let expect = ReplyExpectation::UpdaterEvent {
            command_id: cmd.command_id.clone(),
        };
        self.request(
            WireFrame::with_payload(1, 0, WirePayload::UpdaterCommand(cmd)),
            expect,
        )
    }

    fn submit(
        &self,
        frame: WireFrame,
        expect: ReplyExpectation,
    ) -> Result<Option<WireFrame>, SupervisorError> {
        if let Some(fault) = self.shared.fault() {
            return Err(SupervisorError::ChildError(fault.reason(self.role)));
        }
        let pending = &self.shared.pending;
        if pending.fetch_add(1, Ordering::AcqRel) >= MAX_LINK_PENDING {
            pending.fetch_sub(1, Ordering::AcqRel);
            return Err(SupervisorError::ChildError("overload".to_string()));
        }
        let (reply_tx, reply_rx) = sync_channel(1);
        let op = LinkOp {
            frame,
            expect,
            not_after: deadline_after(self.budget.queue_wait),
            reply: Some(reply_tx),
        };
        let outcome = match self.ops.try_send(op) {
            Ok(()) => match reply_rx.recv_timeout(self.budget.caller_wait()) {
                Ok(result) => result,
                Err(RecvTimeoutError::Timeout) => Err(SupervisorError::ChildError(format!(
                    "{} reply wait timed out",
                    self.role.name()
                ))),
                Err(RecvTimeoutError::Disconnected) => Err(SupervisorError::ChildError(
                    LinkFault::Closed.reason(self.role),
                )),
            },
            Err(TrySendError::Full(_)) => Err(SupervisorError::ChildError("overload".to_string())),
            Err(TrySendError::Disconnected(_)) => Err(SupervisorError::ChildError(
                LinkFault::Closed.reason(self.role),
            )),
        };
        pending.fetch_sub(1, Ordering::AcqRel);
        outcome
    }
}

fn deadline_after(wait: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(wait).unwrap_or(now)
}

fn run_io_loop<S: FrameStream>(
    role: ChildRole,
    mut channel: AuthenticatedChannel<S>,
    rx: &Receiver<LinkOp>,
    shared: &LinkShared,
) {
    while let Ok(op) = rx.recv() {
        let is_heartbeat = matches!(op.expect, ReplyExpectation::Heartbeat { .. });
        let result = run_op(role, &mut channel, &op, shared);
        if is_heartbeat {
            shared.heartbeat_queued.store(false, Ordering::Release);
            if let Ok(Some(WireFrame {
                payload: Some(WirePayload::Heartbeat(hb)),
                ..
            })) = &result
            {
                shared.status().acked = Some(hb.clone());
            }
        }
        if let Some(reply) = op.reply {
            let _ = reply.try_send(result);
        }
        if shared.fault().is_some() {
            break;
        }
    }
    while let Ok(op) = rx.try_recv() {
        if let Some(reply) = op.reply {
            let _ = reply.try_send(Err(SupervisorError::ChildError(
                LinkFault::Closed.reason(role),
            )));
        }
    }
}

fn run_op<S: FrameStream>(
    role: ChildRole,
    channel: &mut AuthenticatedChannel<S>,
    op: &LinkOp,
    shared: &LinkShared,
) -> Result<Option<WireFrame>, SupervisorError> {
    if let Some(fault) = shared.fault() {
        return Err(SupervisorError::ChildError(fault.reason(role)));
    }
    if Instant::now() > op.not_after {
        return Err(SupervisorError::ChildError("overload".to_string()));
    }
    shared.status().in_flight_since = Some(Instant::now());
    let outcome = exchange(channel, op);
    match &outcome {
        Ok(_) => shared.status().in_flight_since = None,
        Err(fault) => shared.set_fault(*fault),
    }
    outcome.map_err(|fault| SupervisorError::ChildError(fault.reason(role)))
}

fn exchange<S: FrameStream>(
    channel: &mut AuthenticatedChannel<S>,
    op: &LinkOp,
) -> Result<Option<WireFrame>, LinkFault> {
    channel
        .send_frame(op.frame.clone())
        .map_err(|_| LinkFault::SendFailed)?;
    if op.expect == ReplyExpectation::NoReply {
        return Ok(None);
    }
    let reply = recv_non_credit(channel).ok_or(LinkFault::ReplyFailed)?;
    check_reply(&op.expect, &reply)?;
    Ok(Some(reply))
}

fn recv_non_credit<S: FrameStream>(channel: &mut AuthenticatedChannel<S>) -> Option<WireFrame> {
    for _ in 0..MAX_CREDIT_SKIP_FRAMES {
        let frame = channel.recv_frame().ok()?;
        if !matches!(frame.payload, Some(WirePayload::CreditGrant(_))) {
            return Some(frame);
        }
    }
    None
}

/// Checks that `reply` answers the request described by `expect`.
pub(crate) fn check_reply(expect: &ReplyExpectation, reply: &WireFrame) -> Result<(), LinkFault> {
    match (expect, &reply.payload) {
        (ReplyExpectation::NoReply, _) => Ok(()),
        (ReplyExpectation::Heartbeat { seq }, Some(WirePayload::Heartbeat(hb))) => {
            correlated(hb.seq == *seq)
        }
        (
            ReplyExpectation::EngineResult {
                request_id,
                attempt_id,
            },
            Some(WirePayload::EngineResult(res)),
        ) => correlated(res.request_id == *request_id && res.attempt_id == *attempt_id),
        (ReplyExpectation::LocalResponse { request_id }, Some(WirePayload::LocalResponse(r))) => {
            correlated(r.request_id == *request_id)
        }
        (ReplyExpectation::UplinkEvent { command_id }, Some(WirePayload::UplinkEvent(ev))) => {
            correlated(ev.command_id.is_empty() || ev.command_id == *command_id)
        }
        (ReplyExpectation::UpdaterEvent { command_id }, Some(WirePayload::UpdaterEvent(ev))) => {
            correlated(ev.command_id.is_empty() || ev.command_id == *command_id)
        }
        (ReplyExpectation::UplinkEvent { .. } | ReplyExpectation::UpdaterEvent { .. }, _) => Ok(()),
        _ => Err(LinkFault::UnexpectedFrame),
    }
}

const fn correlated(matches: bool) -> Result<(), LinkFault> {
    if matches {
        Ok(())
    } else {
        Err(LinkFault::StreamDesync)
    }
}

#[cfg(test)]
#[path = "child_link_tests.rs"]
mod tests;
