// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The typed requests each child answers: engine decisions, control commands and policy, and
//! uplink and updater commands, each with the reply that must match it.

use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::messages::{
    BundleLoadFrame, EngineForwardFrame, EngineResultFrame, LocalCommandKind, LocalRequestFrame,
    UpdaterCommandFrame, UplinkCommandFrame,
};

use super::{ChildLink, Delivery, LinkFault, LinkOp, LinkReply, ReplyExpectation};
use crate::supervisor::SupervisorError;

impl ChildLink {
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
