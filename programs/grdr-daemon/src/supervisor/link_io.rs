// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The child link's I/O worker loop and wire frame reply correlation.

use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::time::Instant;

use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::peer_auth::{AuthenticatedChannel, FrameStream};

use super::child_link::{
    HeartbeatSlot, LinkBudget, LinkOp, LinkPhase, LinkShared, OpResult, Queued,
};
use super::link_fault::LinkFault;
use crate::supervisor::{ChildRole, SupervisorError};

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

pub(super) fn run_io_loop<S: FrameStream>(
    role: ChildRole,
    budget: LinkBudget,
    mut channel: AuthenticatedChannel<S>,
    rx: &Receiver<Queued>,
    shared: &LinkShared,
) {
    while shared.fault().is_none() {
        if let Some(heartbeat) = shared.take_waiting_heartbeat() {
            let result = run_op(role, budget, &mut channel, &heartbeat, shared);
            shared.finish_heartbeat(&result);
            continue;
        }
        match rx.recv() {
            Ok(Queued::Wake) => shared.wake_queued.store(false, Ordering::Release),
            Ok(Queued::Op(op)) => {
                let result = run_op(role, budget, &mut channel, &op, shared);
                shared.finish_op(*op, result);
            }
            Err(_) => break,
        }
    }
    *shared.heartbeat() = HeartbeatSlot::Empty;
    let fault = shared.final_fault();
    while let Ok(queued) = rx.try_recv() {
        if let Queued::Op(op) = queued {
            shared.finish_op(*op, Err(fault.error(role)));
        }
    }
}

/// Checks that `reply` answers the request described by `expect`. Any other frame, an error
/// frame included, means the stream no longer pairs replies with requests.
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
            correlated(same_command(command_id, &ev.command_id))
        }
        (ReplyExpectation::UpdaterEvent { command_id }, Some(WirePayload::UpdaterEvent(ev))) => {
            correlated(same_command(command_id, &ev.command_id))
        }
        _ => Err(LinkFault::UnexpectedFrame),
    }
}

fn run_op<S: FrameStream>(
    role: ChildRole,
    budget: LinkBudget,
    channel: &mut AuthenticatedChannel<S>,
    op: &LinkOp,
    shared: &LinkShared,
) -> OpResult {
    if let Some(fault) = shared.fault() {
        return Err(fault.error(role));
    }
    if op.shed_after.is_some_and(|limit| Instant::now() > limit) {
        return Err(SupervisorError::Overloaded { role: role.name() });
    }
    shared.set_phase_unless_faulted(LinkPhase::InFlight {
        since: Instant::now(),
    });
    match exchange(budget, channel, op) {
        Ok(reply) => {
            shared.set_phase_unless_faulted(LinkPhase::Idle);
            Ok(reply)
        }
        Err(fault) => {
            let fault = match (&op.expect, fault) {
                (ReplyExpectation::Heartbeat { .. }, LinkFault::ReplyFailed) => {
                    LinkFault::Unresponsive
                }
                (_, other) => other,
            };
            shared.set_fault(fault);
            Err(fault.error(role))
        }
    }
}

fn exchange<S: FrameStream>(
    budget: LinkBudget,
    channel: &mut AuthenticatedChannel<S>,
    op: &LinkOp,
) -> Result<Option<WireFrame>, LinkFault> {
    channel
        .send_frame(op.frame.clone())
        .map_err(|_| LinkFault::SendFailed)?;
    if op.expect == ReplyExpectation::NoReply {
        return Ok(None);
    }
    let reply = recv_non_credit(budget, channel).ok_or(LinkFault::ReplyFailed)?;
    check_reply(&op.expect, &reply)?;
    Ok(Some(reply))
}

fn recv_non_credit<S: FrameStream>(
    budget: LinkBudget,
    channel: &mut AuthenticatedChannel<S>,
) -> Option<WireFrame> {
    let started = Instant::now();
    let mut skipped: u32 = 0;
    while skipped < budget.credit_skip_max {
        match channel.recv_frame() {
            Ok(frame) => {
                if !matches!(frame.payload, Some(WirePayload::CreditGrant(_))) {
                    return Some(frame);
                }
                skipped = skipped.saturating_add(1);
            }
            // Retry read timeouts up to `hang_after` (`child_hang_factor` * `frame_io`),
            // while failing immediately on EOF or framing errors.
            Err(err) if err.is_frame_timeout() && started.elapsed() < budget.hang_after => {}
            Err(_) => return None,
        }
    }
    None
}

fn same_command(expected: &str, replied: &str) -> bool {
    !expected.is_empty() && expected == replied
}

const fn correlated(matches: bool) -> Result<(), LinkFault> {
    if matches {
        Ok(())
    } else {
        Err(LinkFault::StreamDesync)
    }
}
