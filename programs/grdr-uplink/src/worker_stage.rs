// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Artifact chunk staging and clock/lane helpers for `UplinkWorkerState`.

use grdr_os_clock::Clock;
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{UplinkCommandFrame, UplinkEventFrame};

use crate::control::OpaqueArtifactStager;
use crate::error::UplinkError;
use crate::lanes::Lane;
use crate::worker_verify::degraded_event;

const FALLBACK_MAX_PACK_BUNDLE_BYTES: u64 = 32 * 1024 * 1024;

pub(crate) fn handle_stage_artifact_command(
    stager: &mut OpaqueArtifactStager,
    durable_watermark: u64,
    cmd: &UplinkCommandFrame,
) -> UplinkEventFrame {
    let sha = cmd.lane.trim();
    let max_bundle = embedded_limits()
        .ok()
        .and_then(|l| u64::try_from(l.max_pack_bundle_bytes).ok())
        .filter(|&v| v > 0)
        .unwrap_or(FALLBACK_MAX_PACK_BUNDLE_BYTES);
    if cmd.seq_hint == 0 || cmd.seq_hint > max_bundle {
        return degraded_event(
            &cmd.command_id,
            sha,
            durable_watermark,
            &UplinkError::StagingError {
                detail: format!(
                    "declared artifact size {} out of bounds (1..={max_bundle})",
                    cmd.seq_hint
                ),
            },
        );
    }
    let offset = match stager.resume_offset(sha) {
        Ok(off) => off,
        Err(err) => return degraded_event(&cmd.command_id, sha, durable_watermark, &err),
    };
    let written_len = if !cmd.payload.is_empty() {
        match stager.write_chunk(sha, offset, &cmd.payload, cmd.seq_hint) {
            Ok(n) => n,
            Err(err) => return degraded_event(&cmd.command_id, sha, durable_watermark, &err),
        }
    } else {
        offset
    };

    if written_len < cmd.seq_hint {
        return UplinkEventFrame {
            command_id: cmd.command_id.clone(),
            ack_lane: "staging-partial".to_string(),
            durable_through_seq: written_len,
            durable_through_hash: sha.to_string(),
            checkin_blob: Vec::new(),
            staged_manifest_path: String::new(),
            degraded_reason: String::new(),
            ..UplinkEventFrame::default()
        };
    }

    match stager.finalize(sha, cmd.seq_hint) {
        Ok(staged) if staged.byte_len == cmd.seq_hint => UplinkEventFrame {
            command_id: cmd.command_id.clone(),
            ack_lane: "staged".to_string(),
            durable_through_seq: staged.byte_len,
            durable_through_hash: staged.expected_sha256,
            checkin_blob: Vec::new(),
            staged_manifest_path: staged.path.display().to_string(),
            degraded_reason: String::new(),
            ..UplinkEventFrame::default()
        },
        Ok(staged) => degraded_event(
            &cmd.command_id,
            sha,
            durable_watermark,
            &UplinkError::StagingError {
                detail: format!(
                    "final staged size {} != declared {}",
                    staged.byte_len, cmd.seq_hint
                ),
            },
        ),
        Err(err) => degraded_event(&cmd.command_id, sha, durable_watermark, &err),
    }
}

pub(crate) fn parse_lane(raw: &str) -> Result<Lane, UplinkError> {
    match raw {
        "decision" => Ok(Lane::Decision),
        "spine" => Ok(Lane::Spine),
        "evidence" => Ok(Lane::Evidence),
        "bulk" => Ok(Lane::Bulk),
        other => Err(UplinkError::InvalidEndpoint {
            detail: format!("unknown uplink spool lane '{other}'"),
        }),
    }
}

pub(crate) fn boot_mono_ms(clock: &dyn Clock) -> Result<u64, UplinkError> {
    clock
        .boot_uptime()
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .map_err(|e| UplinkError::ClockFailed {
            detail: e.to_string(),
        })
}

pub(crate) fn wall_unix_s(clock: &dyn Clock) -> Result<i64, UplinkError> {
    clock
        .now_wall()
        .map(|t| t.as_second())
        .map_err(|e| UplinkError::ClockFailed {
            detail: e.to_string(),
        })
}
