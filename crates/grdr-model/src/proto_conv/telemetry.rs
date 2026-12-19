// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_proto::canonical::common_types::{GapReason as ProtoGapReason, Lane as ProtoLane};
use grdr_proto::common as pb;

use super::enums_ops::validate_other_label;
use super::resources::parse_ts;
use crate::{GapReason, TelemetryGapState, TelemetryGapSummary, TelemetryLane};

#[must_use]
pub fn telemetry_lane_to_proto(lane: TelemetryLane) -> i32 {
    match lane {
        TelemetryLane::Decision => ProtoLane::Decision as i32,
        TelemetryLane::Spine => ProtoLane::Spine as i32,
        TelemetryLane::Bulk => ProtoLane::Bulk as i32,
        TelemetryLane::Evidence => ProtoLane::Evidence as i32,
    }
}

/// `None` for lanes that never upload (`Local`) and for an unset or unknown lane.
#[must_use]
pub fn proto_to_telemetry_lane(raw: i32) -> Option<TelemetryLane> {
    match ProtoLane::try_from(raw).ok()? {
        ProtoLane::Decision => Some(TelemetryLane::Decision),
        ProtoLane::Spine => Some(TelemetryLane::Spine),
        ProtoLane::Bulk => Some(TelemetryLane::Bulk),
        ProtoLane::Evidence => Some(TelemetryLane::Evidence),
        ProtoLane::Unspecified | ProtoLane::Local => None,
    }
}

/// The proto reason and, for `Other`, the device's own text.
#[must_use]
pub fn gap_reason_to_proto(reason: &GapReason) -> (i32, Option<String>) {
    match reason {
        GapReason::SpoolShedding => (ProtoGapReason::SpoolShedding as i32, None),
        GapReason::RecorderExpired => (ProtoGapReason::RecorderExpired as i32, None),
        GapReason::CollectorLoss => (ProtoGapReason::CollectorLoss as i32, None),
        GapReason::ClockJump => (ProtoGapReason::ClockJump as i32, None),
        GapReason::SpoolFull => (ProtoGapReason::SpoolFull as i32, None),
        GapReason::Reinstall => (ProtoGapReason::Reinstall as i32, None),
        GapReason::Other(text) => (ProtoGapReason::Other as i32, Some(text.clone())),
    }
}

/// `None` when the device gave no reason (unset) or one this server does not know.
pub fn proto_to_gap_reason(
    raw: i32,
    other_text: Option<String>,
) -> Result<Option<GapReason>, String> {
    let Ok(reason) = ProtoGapReason::try_from(raw) else {
        return Ok(None);
    };
    Ok(Some(match reason {
        ProtoGapReason::Unspecified => return Ok(None),
        ProtoGapReason::SpoolShedding => GapReason::SpoolShedding,
        ProtoGapReason::RecorderExpired => GapReason::RecorderExpired,
        ProtoGapReason::CollectorLoss => GapReason::CollectorLoss,
        ProtoGapReason::ClockJump => GapReason::ClockJump,
        ProtoGapReason::SpoolFull => GapReason::SpoolFull,
        ProtoGapReason::Reinstall => GapReason::Reinstall,
        ProtoGapReason::Other => {
            let text = validate_other_label(other_text, true, "gap.reason_other")?
                .ok_or_else(|| "gap.reason_other is required for reason other".to_owned())?;
            GapReason::Other(text)
        }
    }))
}

#[must_use]
pub fn telemetry_gap_to_proto(gap: &TelemetryGapSummary) -> pb::TelemetryGapSummary {
    let (status, reason, reason_other) = match &gap.state {
        TelemetryGapState::Open => (pb::TelemetryGapStatus::Open, None, None),
        TelemetryGapState::Explained(reason) => {
            let (code, text) = gap_reason_to_proto(reason);
            (pb::TelemetryGapStatus::Explained, Some(code), text)
        }
    };
    pb::TelemetryGapSummary {
        epoch: gap.epoch,
        lane: telemetry_lane_to_proto(gap.lane),
        start_seq: gap.start_seq,
        end_seq: gap.end_seq,
        status: status as i32,
        reason,
        detected_at: gap.detected_at.to_string(),
        reason_other,
    }
}

pub fn proto_to_telemetry_gap(gap: pb::TelemetryGapSummary) -> Result<TelemetryGapSummary, String> {
    let lane = proto_to_telemetry_lane(gap.lane)
        .ok_or_else(|| "telemetry gap lane must be decision, spine, bulk or evidence".to_owned())?;
    let state = match pb::TelemetryGapStatus::try_from(gap.status) {
        Ok(pb::TelemetryGapStatus::Open) => TelemetryGapState::Open,
        Ok(pb::TelemetryGapStatus::Explained) => {
            let reason = proto_to_gap_reason(gap.reason.unwrap_or_default(), gap.reason_other)?
                .ok_or_else(|| "explained telemetry gap needs a reason".to_owned())?;
            TelemetryGapState::Explained(reason)
        }
        Ok(pb::TelemetryGapStatus::Unspecified) | Err(_) => {
            return Err("telemetry gap status is required".to_owned());
        }
    };
    Ok(TelemetryGapSummary {
        epoch: gap.epoch,
        lane,
        start_seq: gap.start_seq,
        end_seq: gap.end_seq,
        state,
        detected_at: parse_ts(&gap.detected_at)?,
    })
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::*;

    fn gap(state: TelemetryGapState) -> TelemetryGapSummary {
        TelemetryGapSummary {
            epoch: 2,
            lane: TelemetryLane::Evidence,
            start_seq: 4,
            end_seq: 9,
            state,
            detected_at: Timestamp::from_second(1_700_000_000).unwrap(),
        }
    }

    #[test]
    fn open_and_explained_gaps_survive_the_wire() {
        for state in [
            TelemetryGapState::Open,
            TelemetryGapState::Explained(GapReason::SpoolFull),
            TelemetryGapState::Explained(GapReason::Other("disk swapped".into())),
        ] {
            let original = gap(state);
            let back = proto_to_telemetry_gap(telemetry_gap_to_proto(&original)).unwrap();
            assert_eq!(back, original);
        }
    }

    #[test]
    fn spool_full_travels_under_its_wire_name() {
        let wire = serde_json::to_value(telemetry_gap_to_proto(&gap(
            TelemetryGapState::Explained(GapReason::SpoolFull),
        )))
        .unwrap();
        assert_eq!(wire["reason"], "GAP_REASON_SPOOL_FULL");
        assert_eq!(wire["status"], "TELEMETRY_GAP_STATUS_EXPLAINED");
    }

    #[test]
    fn a_gap_without_a_lane_that_uploads_is_refused() {
        let mut wire = telemetry_gap_to_proto(&gap(TelemetryGapState::Open));
        wire.lane = ProtoLane::Local as i32;
        assert!(proto_to_telemetry_gap(wire).is_err());
    }

    #[test]
    fn an_explained_gap_needs_a_reason_and_other_needs_its_text() {
        let mut wire =
            telemetry_gap_to_proto(&gap(TelemetryGapState::Explained(GapReason::SpoolFull)));
        wire.reason = None;
        assert!(proto_to_telemetry_gap(wire).is_err());
        assert!(proto_to_gap_reason(ProtoGapReason::Other as i32, None).is_err());
        assert!(
            proto_to_gap_reason(ProtoGapReason::Unspecified as i32, None)
                .unwrap()
                .is_none()
        );
    }
}
