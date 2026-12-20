// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `IngestService/PushBatch`: sequenced telemetry from a device, acknowledged per lane.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::Request;
use axum::response::Response;
use grdr_model::proto_conv::{
    proto_to_attempt, proto_to_gap_reason, proto_to_receipt, proto_to_telemetry_lane,
};
use grdr_proto::canonical::common_types::ProtoTimestamp;
use grdr_proto::canonical::feed::GapRecord;
use grdr_proto::canonical::ingest::{LaneAck, LaneAckStatus, PushBatchRequest, PushBatchResponse};
use grdr_proto::common::{
    AuditClass, CollectionKind, ConfirmClass, IdempotencyLevel, MethodDescriptor, RateClass,
};
use grdr_wire::device_request::PUSH_BATCH_PATH;
use jiff::Timestamp;

use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};
use crate::device_auth::{EndpointRequest, audit_denial};
use crate::fleet_reply::{RequestBinding, sign_checkin_response};
use crate::rpc::run_rpc_descriptor;
use crate::store::AppState;
use crate::store::lane_stream::{ExplicitGap, SeqRange};
use crate::store::push_batch::{PushContent, SequencedBatch, WindowRecords};

static PUSH_BATCH_DESC: MethodDescriptor = MethodDescriptor {
    service: "grdr.ingest.v1alpha1.IngestService",
    method: "PushBatch",
    path: PUSH_BATCH_PATH,
    idempotency: IdempotencyLevel::Unknown,
    permission: crate::access::perm::DEVICE_SELF_INGEST,
    audit: AuditClass::None,
    rate_class: RateClass::Ingest,
    confirm: ConfirmClass::None,
    mcp_exposed: false,
    collection: None,
};

pub async fn push_batch(
    State(state): State<AppState>,
    Extension(endpoint): Extension<Arc<EndpointRequest>>,
    request: Request<Body>,
) -> Response {
    let now = Timestamp::now();
    let binding = RequestBinding::Bound(endpoint.proof.binding.clone());
    let signing_state = state.clone();
    let reply = run_rpc_descriptor(
        &PUSH_BATCH_DESC,
        state,
        request,
        move |state, _auth, req: PushBatchRequest| async move {
            let lane = req.lane;
            // Outer RFC 9421 request signature authenticates the batch; head_signature and
            // signer_key_id are reserved for spool chain verification in follow-up work (#410).
            let batch = to_sequenced_batch(
                req,
                state.limits.server.rest.max_batch_events,
                state.limits.server.ingest.max_gaps_per_stream,
                now,
            )?;
            let device_id = batch.device_id.clone();
            let outcome = audit_denial(
                &state,
                "device.ingest_denied",
                &endpoint,
                state.push_batch(&endpoint, batch).await,
            )
            .await?;
            if outcome.status != LaneAckStatus::Duplicate {
                for collection in [
                    CollectionKind::Devices,
                    CollectionKind::Sessions,
                    CollectionKind::Approvals,
                    CollectionKind::Findings,
                    CollectionKind::Incidents,
                    CollectionKind::Users,
                ] {
                    state.bump_revision(collection);
                }
            }
            Ok((
                PushBatchResponse {
                    acks: vec![LaneAck {
                        lane,
                        acked_through: outcome.acked_through,
                        durable_through: outcome.acked_through,
                        status: outcome.status as i32,
                        expected_seq: outcome.expected_seq,
                    }],
                    server_time: Some(ProtoTimestamp {
                        seconds: now.as_second(),
                        nanos: now.subsec_nanosecond(),
                    }),
                    device_id,
                    // server_epoch remains 0 until snapshot-restore tracking lands.
                    ..PushBatchResponse::default()
                },
                None,
            ))
        },
    )
    .await;
    sign_checkin_response(&signing_state, &binding, reply, now).await
}

fn bad_request(reason: &str, detail: String, next_step: &str) -> ApiError {
    ApiError::invalid_argument(CODE_API_BAD_REQUEST, reason, detail, next_step)
}

/// Checks the batch is well formed on its own terms and turns it into store types.
fn to_sequenced_batch(
    req: PushBatchRequest,
    max_records: usize,
    max_gaps: usize,
    now: Timestamp,
) -> Result<SequencedBatch, ApiError> {
    if req.epoch == 0 || req.epoch == u64::MAX {
        return Err(bad_request(
            "INVALID_EPOCH",
            "Telemetry batch epoch must be between 1 and u64::MAX - 1.".into(),
            "Send the device's current telemetry epoch.",
        ));
    }
    let lane = proto_to_telemetry_lane(req.lane).ok_or_else(|| {
        bad_request(
            "INVALID_LANE",
            "Telemetry batch lane must be decision, spine, bulk or evidence.".into(),
            "Send the lane the records were spooled on.",
        )
    })?;
    if !req.events.is_empty() {
        return Err(bad_request(
            "EVENTS_NOT_SUPPORTED",
            "Canonical events are not accepted yet.".into(),
            "Send action attempts and decision receipts.",
        ));
    }
    if req.gaps.len() > max_gaps {
        return Err(bad_request(
            "TOO_MANY_GAPS",
            format!("Ingest batch exceeds max_gaps_per_stream ({max_gaps})."),
            "Merge or limit gap records per batch to max_gaps_per_stream.",
        ));
    }
    let records = req
        .attempts
        .len()
        .saturating_add(req.receipts.len())
        .saturating_add(req.gaps.len());
    if records > max_records {
        return Err(bad_request(
            "BATCH_TOO_LARGE",
            format!("Ingest batch exceeds max_batch_events ({max_records})."),
            "Split the telemetry batch to fit within max_batch_events.",
        ));
    }
    let content = if records == 0 && req.first_seq == 0 && req.last_seq == 0 {
        PushContent::Nothing
    } else {
        PushContent::Window(window_records(&req, lane, records, now)?)
    };
    Ok(SequencedBatch {
        device_id: req.device_id,
        epoch: req.epoch,
        lane,
        content,
    })
}

fn window_records(
    req: &PushBatchRequest,
    lane: grdr_model::TelemetryLane,
    records: usize,
    now: Timestamp,
) -> Result<WindowRecords, ApiError> {
    let range = SeqRange::new(req.first_seq, req.last_seq).ok_or_else(|| {
        bad_request(
            "INVALID_WINDOW",
            "first_seq must be 1 or more and no greater than last_seq (< u64::MAX).".into(),
            "Send the first and last sequence number of the records in the batch.",
        )
    })?;
    let span = range.len().ok_or_else(|| {
        bad_request(
            "INVALID_WINDOW",
            "Sequence window length overflows u64.".into(),
            "Send a valid bounded sequence window.",
        )
    })?;
    if u64::try_from(records).ok() != Some(span) {
        return Err(bad_request(
            "WINDOW_MISMATCH",
            format!(
                "Sequence window {} to {} holds {span} numbers but the batch carries {records} records.",
                range.start, range.end
            ),
            "Send exactly one record, or one gap record, for every sequence number in the window.",
        ));
    }
    let gaps = req
        .gaps
        .iter()
        .map(|gap| explicit_gap(gap, req, lane, range, now))
        .collect::<Result<Vec<_>, _>>()?;
    let attempts = req
        .attempts
        .iter()
        .cloned()
        .map(proto_to_attempt)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|msg| {
            bad_request(
                "INVALID_ATTEMPT",
                msg,
                "Ensure attempt timestamps are valid RFC 3339.",
            )
        })?;
    let receipts = req
        .receipts
        .iter()
        .cloned()
        .map(proto_to_receipt)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|msg| {
            bad_request(
                "INVALID_RECEIPT",
                msg,
                "Ensure receipt timestamps are valid RFC 3339.",
            )
        })?;
    Ok(WindowRecords {
        range,
        gaps,
        attempts,
        receipts,
    })
}

fn explicit_gap(
    gap: &GapRecord,
    req: &PushBatchRequest,
    lane: grdr_model::TelemetryLane,
    window: SeqRange,
    now: Timestamp,
) -> Result<ExplicitGap, ApiError> {
    let invalid = |detail: &str| {
        bad_request(
            "INVALID_GAP",
            detail.to_owned(),
            "Send a gap record for this device, epoch and lane, with a reason and a valid range.",
        )
    };
    let same_stream = (gap.device_id.is_empty() || gap.device_id == req.device_id)
        && (gap.epoch == 0 || gap.epoch == req.epoch)
        && (gap.lane == 0 || proto_to_telemetry_lane(gap.lane) == Some(lane));
    if !same_stream {
        return Err(invalid(
            "Gap record belongs to another device, epoch or lane.",
        ));
    }
    let range = SeqRange::new(gap.start_seq, gap.end_seq)
        .ok_or_else(|| invalid("Gap record range is empty, starts at 0, or reaches u64::MAX."))?;
    let expected_dropped = range
        .len()
        .ok_or_else(|| invalid("Gap record range overflows u64."))?;
    if gap.dropped_count != expected_dropped {
        return Err(invalid(
            "Gap record dropped_count does not match end_seq - start_seq + 1.",
        ));
    }
    if range.end > window.end {
        return Err(invalid(
            "Gap record extends past the end of the batch sequence window.",
        ));
    }
    let reason = proto_to_gap_reason(gap.reason, gap.reason_other.clone())
        .map_err(|msg| invalid(&msg))?
        .ok_or_else(|| invalid("Gap record needs a reason."))?;
    let detected_at = gap
        .detected_at
        .and_then(|ts| Timestamp::new(ts.seconds, ts.nanos).ok())
        .unwrap_or(now);
    Ok(ExplicitGap {
        org_id: gap.org_id.clone(),
        range,
        reason,
        detected_at,
    })
}
