// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! One sequenced telemetry batch from a device: sequence bookkeeping and the records in one commit.

use std::collections::HashMap;

use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{
    ActionAttempt, BatchEventsInput, CodedError, DecisionReceipt, Grant, TelemetryLane,
};
use grdr_proto::canonical::ingest::LaneAckStatus;
use jiff::Timestamp;

use super::decision_state::{record_receipt_side_effects, trim_retained};
use super::device_credentials::{ensure_tenant_realm, forbidden, not_enrolled};
use super::gap_findings::reconcile_device_gap_findings;
use super::lane_stream::{Disposition, ExplicitGap, SeqRange, StreamOutcome};
use super::push_receipts::StagedReceipts;
use super::receipt_dedup::StagedReceiptDedup;
use super::{AppState, StoreData};
use crate::device_auth::EndpointRequest;

/// A device batch: whose lane it belongs to and what it carries.
pub(crate) struct SequencedBatch {
    pub(crate) device_id: String,
    pub(crate) epoch: u64,
    pub(crate) lane: TelemetryLane,
    pub(crate) content: PushContent,
}

pub(crate) enum PushContent {
    /// Nothing to record: the answer is the lane's current watermark.
    Nothing,
    Window(WindowRecords),
}

/// The records of one sequence window, and the gap records that explain lost ranges before it.
pub(crate) struct WindowRecords {
    pub(crate) range: SeqRange,
    pub(crate) gaps: Vec<ExplicitGap>,
    pub(crate) attempts: Vec<ActionAttempt>,
    pub(crate) receipts: Vec<DecisionReceipt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PushOutcome {
    pub(crate) status: LaneAckStatus,
    pub(crate) acked_through: u64,
    pub(crate) expected_seq: u64,
    /// Records the batch carried, new or repeated.
    pub(crate) accepted: usize,
}

fn ack_status(disposition: Disposition) -> LaneAckStatus {
    match disposition {
        Disposition::Accepted => LaneAckStatus::Durable,
        Disposition::Duplicate => LaneAckStatus::Duplicate,
        Disposition::GapDetected => LaneAckStatus::GapDetected,
    }
}

fn outcome(stream: StreamOutcome, accepted: usize) -> PushOutcome {
    PushOutcome {
        status: ack_status(stream.disposition),
        acked_through: stream.acked_through,
        expected_seq: stream.expected_seq,
        accepted,
    }
}

fn empty_batch(device_id: &str) -> BatchEventsInput {
    BatchEventsInput {
        device_id: device_id.to_owned(),
        attempts: Vec::new(),
        receipts: Vec::new(),
    }
}

fn check_ownership(
    guard: &StoreData,
    batch: &BatchEventsInput,
    gaps: &[ExplicitGap],
    device_id: &str,
    org_id: &str,
) -> Result<(), CodedError> {
    if batch.device_id != device_id
        || batch.attempts.iter().any(|a| a.device_id != device_id)
        || batch.receipts.iter().any(|r| r.device_id != device_id)
    {
        return Err(forbidden("Ingest device ID does not match the credential."));
    }
    if gaps
        .iter()
        .any(|g| !g.org_id.is_empty() && g.org_id != org_id)
    {
        return Err(forbidden("Gap record belongs to a different organisation."));
    }
    let session_ids = batch
        .attempts
        .iter()
        .map(|a| a.session_id.as_str())
        .chain(batch.receipts.iter().map(|r| r.session_id.as_str()));
    let foreign_session = session_ids.into_iter().any(|sid| {
        guard
            .respond
            .session_orgs
            .get(sid)
            .is_some_and(|owner| owner != org_id)
    });
    if foreign_session {
        return Err(forbidden(
            "Ingest session ID belongs to a different organisation.",
        ));
    }
    Ok(())
}

impl AppState {
    /// Records one batch exactly once. A repeat of a window already received changes nothing and
    /// answers `Duplicate`; a batch past the expected number is stored and opens a gap.
    pub(crate) async fn push_batch(
        &self,
        endpoint: &EndpointRequest,
        push: SequencedBatch,
    ) -> Result<PushOutcome, CodedError> {
        self.fleet_signer()?;
        let SequencedBatch {
            device_id,
            epoch,
            lane,
            content,
        } = push;
        match content {
            PushContent::Nothing => self.lane_watermark(endpoint, &device_id, epoch, lane).await,
            PushContent::Window(window) => {
                self.push_window(endpoint, device_id, epoch, lane, window)
                    .await
            }
        }
    }

    async fn lane_watermark(
        &self,
        endpoint: &EndpointRequest,
        batch_device_id: &str,
        epoch: u64,
        lane: TelemetryLane,
    ) -> Result<PushOutcome, CodedError> {
        let guard = self.inner.read().await;
        self.verify_enrolled_endpoint_no_nonce(&endpoint.proof)?;
        let device_id = endpoint.proof.device_id.as_str();
        let org_id = self.bound_device_org(&guard, device_id)?;
        check_ownership(
            &guard,
            &empty_batch(batch_device_id),
            &[],
            device_id,
            &org_id,
        )?;
        let streams = self.load_lane_streams(device_id)?;
        Ok(outcome(streams.peek(epoch, lane), 0))
    }

    fn bound_device_org(&self, guard: &StoreData, device_id: &str) -> Result<String, CodedError> {
        let cred_org = self
            .credentials()?
            .devices
            .get(device_id)
            .ok_or_else(not_enrolled)?
            .org_id
            .clone();
        ensure_tenant_realm(&cred_org)?;
        if let Some(bound_org) = guard.respond.device_orgs.get(device_id)
            && bound_org != &cred_org
        {
            return Err(forbidden(
                "Device organisation binding does not match enrollment.",
            ));
        }
        Ok(cred_org)
    }

    async fn push_window(
        &self,
        endpoint: &EndpointRequest,
        batch_device_id: String,
        epoch: u64,
        lane: TelemetryLane,
        window: WindowRecords,
    ) -> Result<PushOutcome, CodedError> {
        let now = Timestamp::now();
        let accepted = window.attempts.len().saturating_add(window.receipts.len());
        let mut batch = BatchEventsInput {
            device_id: batch_device_id,
            attempts: window.attempts,
            receipts: window.receipts,
        };
        let org_id: String;
        let committed: usize;
        let stream_outcome: StreamOutcome;
        let applied_gaps: Vec<ExplicitGap>;
        {
            let mut guard = self.inner.write().await;
            let (_, device_keys) = self.verify_enrolled_endpoint_no_nonce(&endpoint.proof)?;
            let device_id = endpoint.proof.device_id.as_str();
            org_id = self.bound_device_org(&guard, device_id)?;
            check_ownership(&guard, &batch, &window.gaps, device_id, &org_id)?;
            let max_id_bytes = self.limits.server.detect.max_id_bytes;
            if batch.attempts.iter().any(|attempt| {
                !grdr_model::proto_conv::is_valid_event_id(&attempt.id, max_id_bytes)
            }) || batch.receipts.iter().any(|receipt| {
                !grdr_model::proto_conv::is_valid_event_id(&receipt.attempt_id, max_id_bytes)
            }) {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    "Attempt ID is empty, too long, or contains disallowed characters.",
                    "Provide a valid attempt ID within server.detect.max_id_bytes.",
                ));
            }
            let mut streams = self.load_lane_streams(device_id)?;
            let applied = streams.apply(
                epoch,
                lane,
                window.range,
                &window.gaps,
                now,
                &self.limits.server.ingest,
            )?;
            stream_outcome = applied.outcome;
            applied_gaps = applied.applied_gaps;
            if stream_outcome.disposition == Disposition::Duplicate {
                return Ok(outcome(stream_outcome, accepted));
            }

            let mut staged = guard.clone();
            let mut staged_dedup = self.load_receipt_dedup(device_id)?;
            let validated_attempts = self.stage_attempts(&mut batch, &mut staged_dedup, now)?;
            let StagedReceipts {
                receipts,
                grants,
                keys_to_pin,
            } = self.stage_receipts(
                &staged,
                &batch,
                &validated_attempts,
                &device_keys,
                &mut staged_dedup,
                now,
            )?;
            batch.receipts = receipts;
            if let Some(storage) = &self.storage {
                // Claim the writer lease before pinning keys or writing any durable record.
                storage.claim_store_writer()?;
            }
            if !batch.receipts.is_empty()
                && let Some(storage) = &self.storage
            {
                for signing_key in keys_to_pin.into_values() {
                    storage.pin_receipt_key(&self.signing_key, device_id, &signing_key)?;
                }
            }
            super::session_evidence::resolve_batch_provenance(
                &mut staged,
                &mut batch,
                &device_keys,
            );
            let device_name = self.apply_batch_records(&mut staged, &batch, grants, device_id, now);
            let local = self.outbox_mode() != super::surfaces_exports::OutboxMode::Shared;
            let observed = crate::detect::observe_batch(&batch, &staged.attempts, &device_name)?;
            let detect_report = self.detect.evaluate(
                &mut staged,
                &org_id,
                local,
                observed,
                self.detect_clock(now),
            )?;

            if let Some(device) = staged.devices.iter_mut().find(|d| d.id == device_id) {
                device.telemetry = streams.telemetry();
            }
            reconcile_device_gap_findings(&mut staged, device_id, now, self.gap_finding_after_s());

            committed = batch.attempts.len().saturating_add(batch.receipts.len());
            trim_retained(&mut staged);
            // Persist evidence and archive gaps before advancing lane_streams so a failure or
            // crash can never make a retry appear as a Duplicate and drop records.
            if let Some(storage) = &self.storage {
                storage.quarantine_detect_states(&detect_report.quarantined)?;
                if committed > 0 {
                    storage.append_and_commit_batch(&batch)?;
                }
                if !applied_gaps.is_empty() {
                    storage.append_and_commit_gap_records(
                        device_id,
                        &org_id,
                        epoch,
                        lane,
                        &applied_gaps,
                    )?;
                }
            }
            self.persist_store_snapshot(&staged)?;
            if let Some(storage) = &self.storage
                && let Some(next_state) = staged.detections.detect.get(&org_id)
                && guard.detections.detect.get(&org_id) != Some(next_state)
                && let Err(err) = storage.persist_detect_state(&org_id, next_state)
            {
                self.rollback_ingest_store(&guard, &staged, &staged_dedup, &streams);
                return Err(err);
            }
            if let Err(err) = staged_dedup.commit(self) {
                self.rollback_ingest_store(&guard, &staged, &staged_dedup, &streams);
                return Err(err);
            }
            if let Err(err) = streams.commit(self) {
                self.rollback_ingest_store(&guard, &staged, &staged_dedup, &streams);
                return Err(err);
            }
            *guard = staged;
            self.observe_live_feed(&guard);
        }

        if committed > 0 {
            self.emit_live(
                &org_id,
                crate::access::perm::SESSION_METADATA_READ,
                "uplink.batch",
                format!("Ingested {committed} endpoint trace record(s)"),
                None,
            );
        }
        Ok(outcome(stream_outcome, accepted))
    }

    /// Keeps the attempts the server has not seen, and returns all of them for receipt matching.
    fn stage_attempts(
        &self,
        batch: &mut BatchEventsInput,
        dedup: &mut StagedReceiptDedup,
        now: Timestamp,
    ) -> Result<Vec<ActionAttempt>, CodedError> {
        let raw = std::mem::take(&mut batch.attempts);
        let mut validated = Vec::with_capacity(raw.len());
        for attempt in raw {
            if !dedup.check_and_stage_attempt(&attempt, &self.limits, now)? {
                batch.attempts.push(attempt.clone());
            }
            validated.push(attempt);
        }
        Ok(validated)
    }

    fn apply_batch_records(
        &self,
        staged: &mut StoreData,
        batch: &BatchEventsInput,
        mut updated_grants: HashMap<usize, Grant>,
        device_id: &str,
        now: Timestamp,
    ) -> String {
        let device_name = staged
            .devices
            .iter()
            .find(|d| d.id == batch.device_id)
            .map_or_else(|| batch.device_id.clone(), |d| d.hostname.clone());
        for (position, grant) in staged.grants.iter_mut().enumerate() {
            if let Some(updated) = updated_grants.remove(&position) {
                *grant = updated;
            }
        }
        for receipt in &batch.receipts {
            let org = staged
                .org_for_record(&receipt.session_id, device_id)
                .to_owned();
            record_receipt_side_effects(staged, &org, &device_name, receipt, now);
            staged.receipts.push(receipt.clone());
        }
        device_name
    }
}
