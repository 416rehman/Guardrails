// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Keeps a decision reply within one frame. A reply whose records would not fit is replaced by
//! a coded Block without records: an oversized action costs one refusal, never the channel, and
//! never a restart that would leave every queued decision without the engine.

use grdr_wire::frame::{WireFrame, WirePayload, fits_after_send_stamp};
use grdr_wire::messages::{EngineResultFrame, WireVerdict};

pub(crate) const RULE_REQUEST_TOO_LARGE: &str = "system.request-too-large";
const REASON_REPLY_TOO_LARGE: &str = "GRDR-ENGINE-0007: the decision record for this action is \
larger than one message to the daemon, so the action is blocked whole";

pub(crate) fn fit_engine_result(
    stream_id: u64,
    res: EngineResultFrame,
    max_frame_bytes: usize,
) -> WireFrame {
    let refusal = EngineResultFrame {
        request_id: res.request_id.clone(),
        attempt_id: res.attempt_id.clone(),
        verdict: WireVerdict::Block as i32,
        rule_id: RULE_REQUEST_TOO_LARGE.to_owned(),
        reason: REASON_REPLY_TOO_LARGE.to_owned(),
        epoch: res.epoch,
        session_step: res.session_step,
        ..EngineResultFrame::default()
    };
    let reply = WireFrame::with_payload(stream_id, 0, WirePayload::EngineResult(res));
    if fits_after_send_stamp(&reply, max_frame_bytes) {
        reply
    } else {
        WireFrame::with_payload(stream_id, 0, WirePayload::EngineResult(refusal))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_wire::messages::EngineAuthoredRecord;

    fn result(payload_len: usize) -> EngineResultFrame {
        EngineResultFrame {
            request_id: "fwd-1".to_owned(),
            attempt_id: "att-1".to_owned(),
            verdict: WireVerdict::Allow as i32,
            rule_id: "rule.a".to_owned(),
            epoch: 7,
            authored_records: vec![EngineAuthoredRecord {
                payload: vec![b'x'; payload_len],
                ..EngineAuthoredRecord::default()
            }],
            ..EngineResultFrame::default()
        }
    }

    fn engine_result(frame: WireFrame) -> EngineResultFrame {
        match frame.payload {
            Some(WirePayload::EngineResult(res)) => res,
            other => panic!("expected an engine result, got {other:?}"),
        }
    }

    #[test]
    fn a_reply_that_fits_is_sent_unchanged() {
        let res = result(64);
        assert_eq!(engine_result(fit_engine_result(1, res.clone(), 4096)), res);
    }

    #[test]
    fn a_reply_too_large_for_a_frame_becomes_a_coded_block_for_the_same_request() {
        let fitted = engine_result(fit_engine_result(1, result(8192), 4096));
        assert_eq!(fitted.verdict, WireVerdict::Block as i32);
        assert_eq!(fitted.rule_id, RULE_REQUEST_TOO_LARGE);
        assert!(fitted.reason.starts_with("GRDR-ENGINE-0007"));
        assert_eq!(
            (
                fitted.request_id.as_str(),
                fitted.attempt_id.as_str(),
                fitted.epoch
            ),
            ("fwd-1", "att-1", 7)
        );
        assert!(fitted.authored_records.is_empty() && fitted.consumed_grant_ids.is_empty());
    }
}
