// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{BatchEventsInput, CodedError, TelemetryLane, error::CODE_INVALID_INPUT};

use super::AppState;
use super::lane_stream::SeqRange;
use super::push_batch::{PushContent, PushOutcome, SequencedBatch, WindowRecords};
use crate::device_auth::EndpointRequest;

pub(crate) const TEST_EPOCH: u64 = 1;
pub(crate) const TEST_LANE: TelemetryLane = TelemetryLane::Spine;

/// Pushes `records` as the next unused window of the test lane, so tests that care about the
/// records rather than the numbering never repeat a window by accident.
/// The sequence number the test lane expects next from the device.
pub(crate) fn next_seq(state: &AppState, device_id: &str) -> u64 {
    state.load_lane_streams(device_id).map_or(1, |streams| {
        streams.peek(TEST_EPOCH, TEST_LANE).expected_seq
    })
}

pub(crate) async fn push_next(
    state: &AppState,
    endpoint: &EndpointRequest,
    records: BatchEventsInput,
) -> Result<PushOutcome, CodedError> {
    let count = records
        .attempts
        .len()
        .saturating_add(records.receipts.len());
    let device_id = records.device_id.clone();
    let content = match u64::try_from(count).ok().filter(|n| *n > 0) {
        None => PushContent::Nothing,
        Some(span) => {
            let first = next_seq(state, &endpoint.proof.device_id);
            let range = SeqRange::new(first, first.saturating_add(span).saturating_sub(1))
                .ok_or_else(|| CodedError::new(CODE_INVALID_INPUT, "bad test window", ""))?;
            PushContent::Window(WindowRecords {
                range,
                gaps: Vec::new(),
                attempts: records.attempts,
                receipts: records.receipts,
            })
        }
    };
    state
        .push_batch(
            endpoint,
            SequencedBatch {
                device_id,
                epoch: TEST_EPOCH,
                lane: TEST_LANE,
                content,
            },
        )
        .await
}
