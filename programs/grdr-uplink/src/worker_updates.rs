// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Check-in, update-lane polling, and update report worker command handlers.

use grdr_os_clock::Clock;
use grdr_wire::messages::{UplinkCommandFrame, UplinkEventFrame};

use crate::error::UplinkError;
use crate::lanes::Lane;
use crate::update_lane::{PollUpdateDirective, poll_and_stage_update};
use crate::worker::UplinkWorkerState;
use crate::worker_checkin::process_checkin_command;
use crate::worker_http::{execute_live_fetch_commands, execute_live_report_update};
use crate::worker_stage::{boot_mono_ms, parse_lane, wall_unix_s};
use crate::worker_verify::degraded_event;

impl UplinkWorkerState {
    pub(crate) fn handle_check_in(
        &mut self,
        cmd: &UplinkCommandFrame,
        clock: &dyn Clock,
    ) -> UplinkEventFrame {
        let (now_mono, now_wall_s) = match read_clocks(clock) {
            Ok(pair) => pair,
            Err(err) => {
                return degraded_event(
                    &cmd.command_id,
                    "checkin",
                    self.watermarks.durable_through(),
                    &err,
                );
            }
        };

        let step = process_checkin_command(
            &mut self.http_pool,
            cmd,
            self.server_url.as_deref(),
            self.policy.live_env(now_wall_s, now_mono),
            self.verifier.as_mut(),
            &mut self.seen_request_digests,
        );
        if step.clear_enroll_token {
            self.policy.outbound_auth.clear_enroll_token();
        }
        let outcome = match step.result {
            Ok(out) => out,
            Err(err) => {
                return degraded_event(
                    &cmd.command_id,
                    "checkin",
                    self.watermarks.durable_through(),
                    &err,
                );
            }
        };

        self.channel.enter_subscribe("cell-0", now_mono);
        UplinkEventFrame {
            command_id: cmd.command_id.clone(),
            ack_lane: outcome.server_url,
            durable_through_seq: self.watermarks.durable_through(),
            checkin_blob: outcome.response_body,
            checkin_signature_b64: outcome.proof.signature_b64,
            checkin_response_cert_b64: outcome.proof.response_cert_b64,
            staged_manifest_path: String::new(),
            degraded_reason: String::new(),
            ..UplinkEventFrame::default()
        }
    }

    pub(crate) fn handle_poll_updates(
        &mut self,
        cmd: &UplinkCommandFrame,
        clock: &dyn Clock,
    ) -> UplinkEventFrame {
        let (now_mono, now_wall_s) = match read_clocks(clock) {
            Ok(pair) => pair,
            Err(err) => {
                return degraded_event(
                    &cmd.command_id,
                    "update",
                    self.watermarks.durable_through(),
                    &err,
                );
            }
        };
        let mut dir: PollUpdateDirective = match serde_json::from_slice(&cmd.payload) {
            Ok(d) => d,
            Err(e) => {
                let err = UplinkError::InvalidEndpoint {
                    detail: format!("invalid poll_updates JSON: {e}"),
                };
                return degraded_event(
                    &cmd.command_id,
                    "update",
                    self.watermarks.durable_through(),
                    &err,
                );
            }
        };
        if dir.server_url.is_none() {
            dir.server_url = self.server_url.clone();
        }
        let outcome = match poll_and_stage_update(
            &mut self.http_pool,
            self.policy.live_env(now_wall_s, now_mono),
            &dir,
        ) {
            Ok(out) => out,
            Err(err) => {
                return degraded_event(
                    &cmd.command_id,
                    "update",
                    self.watermarks.durable_through(),
                    &err,
                );
            }
        };
        let staged_manifest_path = outcome.staging_dir.to_string_lossy().into_owned();
        let blob = serde_json::to_vec(&outcome).unwrap_or_default();
        UplinkEventFrame {
            command_id: cmd.command_id.clone(),
            ack_lane: "update".to_owned(),
            durable_through_seq: self.watermarks.durable_through(),
            checkin_blob: blob,
            staged_manifest_path,
            degraded_reason: outcome.skipped_reason.unwrap_or_default(),
            ..UplinkEventFrame::default()
        }
    }

    pub(crate) fn handle_report_update(
        &mut self,
        cmd: &UplinkCommandFrame,
        clock: &dyn Clock,
    ) -> UplinkEventFrame {
        let (now_mono, now_wall_s) = match read_clocks(clock) {
            Ok(pair) => pair,
            Err(err) => {
                return degraded_event(
                    &cmd.command_id,
                    "update",
                    self.watermarks.durable_through(),
                    &err,
                );
            }
        };
        match execute_live_report_update(
            &mut self.http_pool,
            self.policy.live_env(now_wall_s, now_mono),
            self.verifier.as_mut(),
            &mut self.seen_request_digests,
            self.server_url.as_deref(),
            cmd,
        ) {
            Ok(body) => UplinkEventFrame {
                command_id: cmd.command_id.clone(),
                ack_lane: "update".to_owned(),
                durable_through_seq: self.watermarks.durable_through(),
                checkin_blob: body,
                degraded_reason: String::new(),
                ..UplinkEventFrame::default()
            },
            Err(err) => degraded_event(
                &cmd.command_id,
                "update",
                self.watermarks.durable_through(),
                &err,
            ),
        }
    }

    pub(crate) fn handle_fetch_commands(
        &mut self,
        cmd: &UplinkCommandFrame,
        clock: &dyn Clock,
    ) -> UplinkEventFrame {
        let (now_mono, now_wall_s) = match read_clocks(clock) {
            Ok(pair) => pair,
            Err(err) => {
                return degraded_event(
                    &cmd.command_id,
                    "control",
                    self.watermarks.durable_through(),
                    &err,
                );
            }
        };
        match execute_live_fetch_commands(
            &mut self.http_pool,
            self.policy.live_env(now_wall_s, now_mono),
            self.verifier.as_mut(),
            &mut self.seen_request_digests,
            self.server_url.as_deref(),
            cmd,
        ) {
            Ok(body) => UplinkEventFrame {
                command_id: cmd.command_id.clone(),
                ack_lane: "control".to_owned(),
                durable_through_seq: self.watermarks.durable_through(),
                checkin_blob: body,
                degraded_reason: String::new(),
                ..UplinkEventFrame::default()
            },
            Err(err) => degraded_event(
                &cmd.command_id,
                "control",
                self.watermarks.durable_through(),
                &err,
            ),
        }
    }

    pub(crate) fn query_event(&self, command_id: &str, lane_raw: &str) -> UplinkEventFrame {
        let lane = parse_lane(lane_raw).unwrap_or(Lane::Decision);
        let state_label = format!(
            "{:?};phase_ms={}",
            self.channel.state(),
            self.schedule.phase_heartbeat_ms()
        );
        let hash = self
            .last_acked_hashes
            .get(&lane)
            .cloned()
            .unwrap_or_else(|| self.last_hash_hex.clone());
        UplinkEventFrame {
            command_id: command_id.to_string(),
            ack_lane: state_label,
            durable_through_seq: self.watermarks.durable_through_for(lane),
            durable_through_hash: hash,
            checkin_blob: Vec::new(),
            staged_manifest_path: String::new(),
            degraded_reason: String::new(),
            ..UplinkEventFrame::default()
        }
    }

    pub(crate) fn prune_record_hashes_through(&mut self, lane: Lane, durable: u64) {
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

pub(crate) fn read_clocks(clock: &dyn Clock) -> Result<(u64, i64), UplinkError> {
    Ok((boot_mono_ms(clock)?, wall_unix_s(clock)?))
}
