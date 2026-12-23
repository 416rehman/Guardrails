// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `Mediate` open decider bridging [`grdr_sensor_host::OpenDecider`] to
//! [`DaemonState::decide_fanotify_open_pid`].

use grdr_sensor_host::{OpenDecider, OpenDecisionRequest};
use grdr_wire::messages::{DecideRequestFrame, WireActionClass, WireControlPoint, WireVerdict};

use crate::state::DaemonState;

pub(crate) struct DaemonOpenDecider {
    state: DaemonState,
}

impl DaemonOpenDecider {
    pub(crate) fn new(state: DaemonState) -> Self {
        Self { state }
    }
}

impl OpenDecider for DaemonOpenDecider {
    fn decide_open(&self, request: OpenDecisionRequest<'_>) -> Result<bool, String> {
        let mut frame = decide_open_frame(request);
        let verdict = self.state.decide_fanotify_open_pid(
            request.pid,
            request.session_id,
            &mut frame,
            None,
        )?;
        Ok(verdict.verdict == WireVerdict::Allow as i32)
    }
}

fn decide_open_frame(request: OpenDecisionRequest<'_>) -> DecideRequestFrame {
    DecideRequestFrame {
        request_id: request.request_id.to_owned(),
        control_point: WireControlPoint::Sensor as i32,
        action_class: WireActionClass::FileRead as i32,
        session_id: request.session_id.to_owned(),
        target: request.target.to_owned(),
        summary: request.summary.to_owned(),
        ..DecideRequestFrame::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_request_maps_to_sensor_file_read_decide_frame() {
        let frame = decide_open_frame(OpenDecisionRequest {
            request_id: "req-1",
            session_id: "sess-cg-77",
            target: "/home/dev/.claude.json",
            summary: "fanotify open permission",
        });
        assert_eq!(frame.request_id, "req-1");
        assert_eq!(frame.control_point, WireControlPoint::Sensor as i32);
        assert_eq!(frame.action_class, WireActionClass::FileRead as i32);
        assert_eq!(frame.session_id, "sess-cg-77");
        assert_eq!(frame.target, "/home/dev/.claude.json");
        assert_eq!(frame.summary, "fanotify open permission");
    }
}
