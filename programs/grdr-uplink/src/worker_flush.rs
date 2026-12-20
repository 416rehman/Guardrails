// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! `flush_spool` worker handler: queues WAL records, executes live or verified flushes, and prunes
//! durable hashes.

use grdr_os_clock::Clock;
use grdr_wire::messages::{UplinkCommandFrame, UplinkEventFrame};

use crate::error::UplinkError;
use crate::lanes::{ConnectionMetered, Lane, PowerSource, QueuedRecord, WatermarkAdvance};
use crate::worker::{UplinkWorkerState, read_clocks};
use crate::worker_http::{FlushRequest, execute_live_flush_batch};
use crate::worker_stage::parse_lane;
use crate::worker_verify::{
    degraded_event, parse_and_validate_flush_directive, verify_flush_ack_and_advance,
};
use crate::worker_wire::lane_run;

const MAX_TRACKED_WAL_HASHES: usize = 32_768;

impl UplinkWorkerState {
    pub(crate) fn handle_flush_spool(
        &mut self,
        cmd: &UplinkCommandFrame,
        clock: &dyn Clock,
    ) -> UplinkEventFrame {
        let lane = match parse_lane(&cmd.lane) {
            Ok(l) => l,
            Err(err) => return degraded_event(&cmd.command_id, &cmd.lane, 0, &err),
        };
        let (now_mono, now_wall_s) = match read_clocks(clock) {
            Ok(pair) => pair,
            Err(err) => {
                return degraded_event(
                    &cmd.command_id,
                    &cmd.lane,
                    self.watermarks.durable_through_for(lane),
                    &err,
                );
            }
        };

        let directive = match parse_and_validate_flush_directive(&cmd.payload) {
            Ok(dir) => dir,
            Err(err) => {
                return degraded_event(
                    &cmd.command_id,
                    &cmd.lane,
                    self.watermarks.durable_through_for(lane),
                    &err,
                );
            }
        };
        let current_durable = self.watermarks.durable_through_for(lane);
        for rec in directive.records {
            if rec.seq <= current_durable || self.record_hashes.contains_key(&(lane, rec.seq)) {
                continue;
            }
            if self.record_hashes.len() >= MAX_TRACKED_WAL_HASHES {
                let err = UplinkError::BatchOverflow {
                    lane: cmd.lane.clone(),
                    size: self.record_hashes.len().saturating_add(1),
                    max: MAX_TRACKED_WAL_HASHES,
                };
                return degraded_event(&cmd.command_id, &cmd.lane, current_durable, &err);
            }
            if let Err(err) = self.batcher.enqueue(QueuedRecord {
                seq: rec.seq,
                lane,
                enqueued_mono_ms: now_mono,
                payload: rec.payload,
            }) {
                return degraded_event(&cmd.command_id, &cmd.lane, current_durable, &err);
            }
            let _ = self
                .record_hashes
                .insert((lane, rec.seq), rec.entry_hash_hex);
        }

        let packed = self.batcher.pack_next_batch(
            format!("batch-{}", cmd.command_id),
            PowerSource::Ac,
            ConnectionMetered::Unmetered,
            now_mono,
        );

        let effective_server = directive
            .server_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| self.server_url.clone());

        let ack_outcome = match directive.verified_ack {
            Some(ack) => verify_flush_ack_and_advance(
                self.verifier.as_mut(),
                &mut self.watermarks,
                &mut self.seen_request_digests,
                &self.policy.device_id,
                lane,
                &ack,
                now_wall_s,
                now_mono,
            ),
            None => match (effective_server, packed.as_ref()) {
                (Some(srv), Some(batch)) => execute_live_flush_batch(
                    &mut self.http_pool,
                    self.policy.live_env(now_wall_s, now_mono),
                    self.verifier.as_mut(),
                    &mut self.watermarks,
                    &mut self.seen_request_digests,
                    &FlushRequest {
                        lane,
                        epoch: directive.epoch,
                        server_url: &srv,
                        resolved_ips: &directive.resolved_ips,
                        batch,
                    },
                ),
                _ => {
                    let err = UplinkError::AckUnverified {
                        reason: "offline-queued: awaiting signed fleet PushAck".to_string(),
                    };
                    return degraded_event(
                        &cmd.command_id,
                        &cmd.lane,
                        self.watermarks.durable_through_for(lane),
                        &err,
                    );
                }
            },
        };
        match ack_outcome {
            Ok((advance, _resp_hash)) => {
                let durable = self.watermarks.durable_through_for(lane);
                let _pruned = self.batcher.prune_durable_for_lane(lane, durable);
                if let Some(batch) = &packed {
                    let sent_through = lane_run(&batch.records, lane).last().map_or(0, |r| r.seq);
                    if batch
                        .records
                        .iter()
                        .any(|r| r.lane == lane && r.seq > sent_through)
                    {
                        let _requeued = self.batcher.requeue_backfill_for_lane(lane, sent_through);
                    }
                }
                if let WatermarkAdvance::ServerEpochChanged { backfill_from_seq } = advance {
                    // requeue_backfill_for_lane is strictly greater than its argument.
                    let _requeued = self
                        .batcher
                        .requeue_backfill_for_lane(lane, backfill_from_seq.saturating_sub(1));
                }
                let wal_hash = if durable == 0 {
                    String::new()
                } else {
                    self.record_hashes
                        .get(&(lane, durable))
                        .cloned()
                        .or_else(|| self.last_acked_hashes.get(&lane).cloned())
                        .unwrap_or_default()
                };
                self.prune_record_hashes_through(lane, durable);
                if !wal_hash.is_empty() {
                    let _ = self.last_acked_hashes.insert(lane, wal_hash.clone());
                }
                self.last_hash_hex = wal_hash.clone();
                UplinkEventFrame {
                    command_id: cmd.command_id.clone(),
                    ack_lane: cmd.lane.clone(),
                    durable_through_seq: durable,
                    durable_through_hash: wal_hash,
                    checkin_blob: Vec::new(),
                    staged_manifest_path: String::new(),
                    degraded_reason: String::new(),
                    ..UplinkEventFrame::default()
                }
            }
            Err(err) => {
                let durable = self.watermarks.durable_through_for(lane);
                if matches!(
                    err,
                    UplinkError::Transport { .. }
                        | UplinkError::Refused { .. }
                        | UplinkError::Unauthenticated
                ) {
                    let _ = self.batcher.requeue_backfill_for_lane(lane, durable);
                }
                degraded_event(&cmd.command_id, &cmd.lane, durable, &err)
            }
        }
    }

    fn prune_record_hashes_through(&mut self, lane: Lane, durable: u64) {
        let keys: Vec<(Lane, u64)> = self
            .record_hashes
            .range((lane, 0)..=(lane, durable))
            .map(|(k, _)| *k)
            .collect();
        for key in keys {
            let _ = self.record_hashes.remove(&key);
        }
    }
}
