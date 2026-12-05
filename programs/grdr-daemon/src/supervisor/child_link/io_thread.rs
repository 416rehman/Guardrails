// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The I/O thread that owns a child's channel: it serves the heartbeat slot, then the policy
//! queue, then queued requests, and checks every reply against its request.

use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::time::Instant;

use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::peer_auth::{AuthenticatedChannel, FrameStream};

use super::slots::{HeartbeatSlot, LinkPhase, LinkShared};
use super::{LinkBudget, LinkFault, LinkOp, LinkReply, Queued, ReplyExpectation};
use crate::supervisor::{ChildRole, SupervisorError};

pub(super) fn run_io_loop<S: FrameStream>(
    role: ChildRole,
    budget: LinkBudget,
    mut channel: AuthenticatedChannel<S>,
    rx: &Receiver<Queued>,
    shared: &LinkShared,
) {
    let mut held_epoch = None;
    while shared.fault().is_none() {
        if let Some(heartbeat) = shared.take_waiting_heartbeat() {
            let result = run_op(role, budget, &mut channel, &heartbeat, shared, None);
            shared.finish_heartbeat(&result);
            continue;
        }
        if let Some(policy) = shared.take_policy() {
            let result = run_op(role, budget, &mut channel, &policy, shared, None);
            if result.is_ok()
                && let Some(WirePayload::BundleLoad(bundle)) = &policy.frame.payload
            {
                held_epoch = Some(bundle.epoch);
            }
            if let Some(reply) = policy.reply {
                let _ = reply.try_send(result);
            }
            continue;
        }
        match rx.recv() {
            Ok(Queued::Wake) => shared.wake_queued.store(false, Ordering::Release),
            Ok(Queued::Op(op)) => {
                let result = run_op(role, budget, &mut channel, &op, shared, held_epoch);
                shared.release_pending();
                if let Some(reply) = op.reply {
                    let _ = reply.try_send(result);
                }
            }
            Err(_) => break,
        }
    }
    *shared.heartbeat() = HeartbeatSlot::Empty;
    for policy in shared.close_policy() {
        if let Some(reply) = policy.reply {
            let _ = reply.try_send(Err(LinkFault::Closed.error(role)));
        }
    }
    while let Ok(queued) = rx.try_recv() {
        if let Queued::Op(op) = queued {
            shared.release_pending();
            if let Some(reply) = op.reply {
                let _ = reply.try_send(Err(LinkFault::Closed.error(role)));
            }
        }
    }
}

/// Sends `op` unless the link failed, it waited past its shed deadline, or it is a decision made
/// under another epoch than `held_epoch`, the one of the last bundle the child received.
fn run_op<S: FrameStream>(
    role: ChildRole,
    budget: LinkBudget,
    channel: &mut AuthenticatedChannel<S>,
    op: &LinkOp,
    shared: &LinkShared,
    held_epoch: Option<u64>,
) -> LinkReply {
    if let Some(fault) = shared.fault() {
        return Err(fault.error(role));
    }
    if op.shed_after.is_some_and(|limit| Instant::now() > limit) {
        return Err(SupervisorError::Overloaded { role: role.name() });
    }
    if let (Some(held), Some(requested)) = (held_epoch, frame_epoch(&op.frame))
        && held != requested
    {
        return Err(SupervisorError::EpochMismatch {
            role: role.name(),
            requested,
            held,
        });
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
    for _ in 0..budget.credit_skip_max {
        let frame = channel.recv_frame().ok()?;
        if !matches!(frame.payload, Some(WirePayload::CreditGrant(_))) {
            return Some(frame);
        }
    }
    None
}

/// Checks that `reply` answers the request described by `expect`. Any other frame, an error
/// frame included, means the stream no longer pairs replies with requests.
pub(super) fn check_reply(expect: &ReplyExpectation, reply: &WireFrame) -> Result<(), LinkFault> {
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

/// The policy epoch a bundle or a decision frame belongs to.
fn frame_epoch(frame: &WireFrame) -> Option<u64> {
    match &frame.payload {
        Some(WirePayload::BundleLoad(bundle)) => Some(bundle.epoch),
        Some(WirePayload::EngineForward(fwd)) => Some(fwd.epoch),
        _ => None,
    }
}
