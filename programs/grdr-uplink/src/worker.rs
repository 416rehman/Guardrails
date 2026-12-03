// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Inherited-channel daemon worker state machine for `grdr-uplink` (`docs/design/11`, `docs/design/22`).
//! Drives `ScheduleManager`, priority `LaneBatcher`, `ControlChannel`, `Dialer` egress gating,
//! non-empty pinned `ResponseVerifier`, pooled HTTP transport, and P8 metadata sanitization.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;

use grdr_os_clock::Clock;
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{UplinkCommandFrame, UplinkEventFrame};

use crate::auth::{EphemeralTransportSigner, FleetTrustAnchor, OutboundAuth, ResponseVerifier};
use crate::control::{ControlChannel, OpaqueArtifactStager};
use crate::dialer::NetworkMode;
use crate::error::UplinkError;
use crate::lanes::{
    ConnectionMetered, Lane, LaneBatcher, PowerSource, QueuedRecord, WatermarkAdvance,
};
use crate::schedule::ScheduleManager;
use crate::staging_fs::ensure_private_staging_dir;
use crate::tls_pin::TlsPinPolicy;
use crate::watermark::WatermarkTracker;
use crate::worker_connect::decode_configure_auth_payload;
use crate::worker_http::{
    FlushRequest, LiveEnv, execute_live_flush_batch, process_checkin_command,
};
use crate::worker_pool::WorkerHttpPool;
use crate::worker_stage::{boot_mono_ms, handle_stage_artifact_command, parse_lane, wall_unix_s};
use crate::worker_verify::{
    degraded_event, parse_and_validate_flush_directive, verify_flush_ack_and_advance,
};

pub use crate::worker_ipc::{run_stdio_daemon_worker, run_stdio_daemon_worker_with_config};

const MAX_TRACKED_WAL_HASHES: usize = 32_768;

/// Startup configuration provisioned by `grdr-daemon` or CLI for an `UplinkWorkerState`.
#[derive(Clone, Debug)]
pub struct UplinkWorkerConfig {
    pub device_id: String,
    pub server_url: Option<String>,
    pub network_mode: NetworkMode,
    pub pinned_anchor: Option<FleetTrustAnchor>,
    pub tls_pins: TlsPinPolicy,
    pub transport_signer: Option<EphemeralTransportSigner>,
    pub outbound_auth: OutboundAuth,
}

/// Stateful worker coordinating fleet schedules, priority lane packing, staging, and verification.
#[derive(Debug)]
pub struct UplinkWorkerState {
    device_id: String,
    server_url: Option<String>,
    schedule: ScheduleManager,
    batcher: LaneBatcher,
    channel: ControlChannel,
    stager: OpaqueArtifactStager,
    network_mode: NetworkMode,
    tls_pins: TlsPinPolicy,
    pinned_anchor: Option<FleetTrustAnchor>,
    verifier: Option<ResponseVerifier>,
    transport_signer: Option<EphemeralTransportSigner>,
    outbound_auth: OutboundAuth,
    http_pool: WorkerHttpPool,
    watermarks: WatermarkTracker,
    seen_request_digests: VecDeque<String>,
    record_hashes: BTreeMap<(Lane, u64), String>,
    last_acked_hashes: BTreeMap<Lane, String>,
    last_hash_hex: String,
}

impl Default for UplinkWorkerConfig {
    fn default() -> Self {
        Self {
            device_id: "dev-unassigned".to_string(),
            server_url: None,
            network_mode: NetworkMode::Standard,
            pinned_anchor: None,
            tls_pins: TlsPinPolicy::default(),
            transport_signer: None,
            outbound_auth: OutboundAuth::default(),
        }
    }
}

impl UplinkWorkerConfig {
    /// Configure explicit X.509/SPKI pinning policy on outbound HTTPS dials.
    #[must_use]
    pub fn with_tls_pins(mut self, tls_pins: TlsPinPolicy) -> Self {
        self.tls_pins = tls_pins;
        self
    }

    /// Configure ephemeral RFC 9421 outbound request signing keypair and transport certificate.
    #[must_use]
    pub fn with_transport_signer(mut self, signer: EphemeralTransportSigner) -> Self {
        self.transport_signer = Some(signer);
        self
    }

    /// Configure outbound bearer/enroll authentication credentials.
    #[must_use]
    pub fn with_outbound_auth(mut self, auth: OutboundAuth) -> Self {
        self.outbound_auth = auth;
        self
    }
}

impl UplinkWorkerState {
    /// Open worker with default `Standard` network mode and unpinned anchor (fail-closed check-in).
    pub fn new(staging_root: PathBuf, clock: &dyn Clock) -> Result<Self, UplinkError> {
        Self::with_config(staging_root, UplinkWorkerConfig::default(), clock)
    }

    /// Open worker validating private `staging_root`, device id, egress mode, and pinned anchor.
    pub fn with_config(
        staging_root: PathBuf,
        config: UplinkWorkerConfig,
        clock: &dyn Clock,
    ) -> Result<Self, UplinkError> {
        ensure_private_staging_dir(&staging_root)?;
        if config.device_id.trim().is_empty() {
            return Err(UplinkError::InvalidEndpoint {
                detail: "device_id must not be empty".to_string(),
            });
        }
        config.tls_pins.validate()?;
        let now_mono_ms = boot_mono_ms(clock)?;
        let now_wall_s = wall_unix_s(clock)?;
        let verifier = if let Some(ref anchor) = config.pinned_anchor {
            anchor.validate()?;
            Some(ResponseVerifier::new(
                anchor.clone(),
                now_wall_s,
                now_mono_ms,
            ))
        } else {
            None
        };
        let http_pool = WorkerHttpPool::new()?;
        let schedule = ScheduleManager::new(config.device_id.as_bytes(), clock)?;
        let eff = schedule.current_schedule().clone();
        let (max_req_bytes, max_events) = match embedded_limits() {
            Ok(l) => (
                eff.max_request_bytes
                    .min(u32::try_from(l.max_batch_bytes).unwrap_or(u32::MAX)),
                eff.max_events_per_batch
                    .min(u32::try_from(l.max_batch_events).unwrap_or(u32::MAX)),
            ),
            Err(_) => (eff.max_request_bytes, eff.max_events_per_batch),
        };
        let batcher = LaneBatcher::new(
            max_req_bytes,
            max_events,
            eff.evidence_credit_bytes,
            eff.backfill_credit_bytes,
            now_mono_ms,
        );
        Ok(Self {
            device_id: config.device_id,
            server_url: config.server_url,
            schedule,
            batcher,
            channel: ControlChannel::new(),
            stager: OpaqueArtifactStager::new(staging_root),
            network_mode: config.network_mode,
            tls_pins: config.tls_pins,
            pinned_anchor: config.pinned_anchor,
            verifier,
            transport_signer: config.transport_signer,
            outbound_auth: config.outbound_auth,
            http_pool,
            watermarks: WatermarkTracker::new(),
            seen_request_digests: VecDeque::new(),
            record_hashes: BTreeMap::new(),
            last_acked_hashes: BTreeMap::new(),
            last_hash_hex: String::new(),
        })
    }

    #[cfg(test)]
    pub(crate) fn enable_test_http_loopback(&mut self) {
        self.http_pool.enable_test_http_loopback();
    }

    /// Handle one IPC `UplinkCommandFrame` without failing open.
    pub fn handle_command(
        &mut self,
        cmd: &UplinkCommandFrame,
        clock: &dyn Clock,
    ) -> UplinkEventFrame {
        match cmd.action.as_str() {
            "configure_auth" => match decode_configure_auth_payload(&cmd.payload) {
                Ok(auth) => {
                    self.outbound_auth = auth;
                    UplinkEventFrame {
                        command_id: cmd.command_id.clone(),
                        ack_lane: "auth-configured".to_string(),
                        durable_through_seq: self.watermarks.durable_through(),
                        durable_through_hash: self.last_hash_hex.clone(),
                        checkin_blob: Vec::new(),
                        staged_manifest_path: String::new(),
                        degraded_reason: String::new(),
                        ..UplinkEventFrame::default()
                    }
                }
                Err(err) => degraded_event(
                    &cmd.command_id,
                    &cmd.lane,
                    self.watermarks.durable_through(),
                    &err,
                ),
            },
            "configure_transport" => {
                let result = self
                    .pinned_anchor
                    .as_ref()
                    .ok_or_else(|| UplinkError::CertificateInvalid {
                        reason: "transport provisioning requires a pinned fleet anchor".into(),
                    })
                    .and_then(|anchor| {
                        EphemeralTransportSigner::from_ipc(
                            &cmd.payload,
                            &self.device_id,
                            &anchor.deployment_id,
                        )
                    });
                match result {
                    Ok(signer) => {
                        self.transport_signer = Some(signer);
                        UplinkEventFrame {
                            command_id: cmd.command_id.clone(),
                            ack_lane: "transport-configured".into(),
                            ..UplinkEventFrame::default()
                        }
                    }
                    Err(err) => degraded_event(
                        &cmd.command_id,
                        &cmd.lane,
                        self.watermarks.durable_through(),
                        &err,
                    ),
                }
            }
            "flush_spool" => self.handle_flush_spool(cmd, clock),
            "check_in" => self.handle_check_in(cmd, clock),
            "stage_artifact" | "stage_artifact_chunk" => handle_stage_artifact_command(
                &mut self.stager,
                self.watermarks.durable_through(),
                cmd,
            ),
            "query_watermarks" => self.query_event(&cmd.command_id, &cmd.lane),
            other => UplinkEventFrame {
                command_id: cmd.command_id.clone(),
                ack_lane: cmd.lane.clone(),
                durable_through_seq: self.watermarks.durable_through(),
                durable_through_hash: self.last_hash_hex.clone(),
                checkin_blob: Vec::new(),
                staged_manifest_path: String::new(),
                degraded_reason: format!("GRDR-UPLINK-0001: unsupported command `{other}`"),
                ..UplinkEventFrame::default()
            },
        }
    }

    #[must_use]
    pub fn queued_total(&self) -> usize {
        self.batcher
            .queued_len(Lane::Decision)
            .saturating_add(self.batcher.queued_len(Lane::Spine))
            .saturating_add(self.batcher.queued_len(Lane::Evidence))
            .saturating_add(self.batcher.queued_len(Lane::Bulk))
    }

    #[must_use]
    pub fn retained_unacked_count(&self) -> usize {
        self.batcher.retained_unacked_count()
    }

    #[must_use]
    pub fn durable_through_for(&self, lane: Lane) -> u64 {
        self.watermarks.durable_through_for(lane)
    }

    fn query_event(&self, command_id: &str, lane_raw: &str) -> UplinkEventFrame {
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

    fn handle_flush_spool(
        &mut self,
        cmd: &UplinkCommandFrame,
        clock: &dyn Clock,
    ) -> UplinkEventFrame {
        let lane = match parse_lane(&cmd.lane) {
            Ok(l) => l,
            Err(err) => return degraded_event(&cmd.command_id, &cmd.lane, 0, &err),
        };
        let now_mono = match boot_mono_ms(clock) {
            Ok(t) => t,
            Err(err) => {
                return degraded_event(
                    &cmd.command_id,
                    &cmd.lane,
                    self.watermarks.durable_through_for(lane),
                    &err,
                );
            }
        };
        let now_wall_s = match wall_unix_s(clock) {
            Ok(t) => t,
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
                &self.device_id,
                lane,
                &ack,
                now_wall_s,
                now_mono,
            ),
            None => match (effective_server, packed.as_ref()) {
                (Some(srv), Some(batch)) => execute_live_flush_batch(
                    &mut self.http_pool,
                    LiveEnv {
                        network_mode: &self.network_mode,
                        tls_pins: &self.tls_pins,
                        pinned_anchor: self.pinned_anchor.as_ref(),
                        signer: self.transport_signer.as_ref(),
                        outbound_auth: &self.outbound_auth,
                        device_id: &self.device_id,
                        now_wall_s,
                        now_mono_ms: now_mono,
                    },
                    self.verifier.as_mut(),
                    &mut self.watermarks,
                    &mut self.seen_request_digests,
                    &FlushRequest {
                        lane,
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
                if let WatermarkAdvance::ServerEpochChanged { backfill_from_seq } = advance {
                    let _requeued = self
                        .batcher
                        .requeue_backfill_for_lane(lane, backfill_from_seq);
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
                if matches!(err, UplinkError::Transport { .. }) {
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

    fn handle_check_in(&mut self, cmd: &UplinkCommandFrame, clock: &dyn Clock) -> UplinkEventFrame {
        let now_mono = match boot_mono_ms(clock) {
            Ok(t) => t,
            Err(err) => {
                return degraded_event(
                    &cmd.command_id,
                    "checkin",
                    self.watermarks.durable_through(),
                    &err,
                );
            }
        };
        let now_wall_s = match wall_unix_s(clock) {
            Ok(t) => t,
            Err(err) => {
                return degraded_event(
                    &cmd.command_id,
                    "checkin",
                    self.watermarks.durable_through(),
                    &err,
                );
            }
        };

        let outcome = match process_checkin_command(
            &mut self.http_pool,
            cmd,
            self.server_url.as_deref(),
            LiveEnv {
                network_mode: &self.network_mode,
                tls_pins: &self.tls_pins,
                pinned_anchor: self.pinned_anchor.as_ref(),
                signer: self.transport_signer.as_ref(),
                outbound_auth: &self.outbound_auth,
                device_id: &self.device_id,
                now_wall_s,
                now_mono_ms: now_mono,
            },
            self.verifier.as_mut(),
            &mut self.seen_request_digests,
        ) {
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
}
