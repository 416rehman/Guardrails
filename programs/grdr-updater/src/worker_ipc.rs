// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Inherited-channel IPC loop for `grdr-updater` over `ProtoIpcStream`.

use std::path::Path;
use std::time::Duration;

use grdr_ipc_os::inherited_stdio_pipe;
use grdr_ipc_os::proto_io::ProtoIpcStream;
use grdr_model::sanitize_log_fragment;
use grdr_os_clock::{Clock, SystemClock};
use grdr_os_keystore::device_keystore::redact_local_text;
use grdr_os_service::current_process_rss_bytes;
use grdr_wire::frame::{WireFrame, WirePayload, decode_proto_payload, encode_proto_payload};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{EndpointServiceKind, ErrorFrame, HandoverStage, HeartbeatFrame};
use grdr_wire::peer_auth::{
    Evidence, FrameStream as _, OsPeerClaims, Profile, Refusal, ServerIdentityPolicy, accept,
};

use crate::error::UpdaterError;
use crate::worker::{UpdaterWorkerConfig, UpdaterWorkerRuntimeOptions, UpdaterWorkerState};

/// Matches the daemon's cap on a child handshake error, so the reply arrives whole.
const STARTUP_ERROR_MESSAGE_MAX_BYTES: usize = 512;

fn inherited_server_policy() -> ServerIdentityPolicy {
    ServerIdentityPolicy {
        profile: Profile::Inherited,
        allowed_client_uids: Vec::new(),
        allowed_windows_sids: Vec::new(),
        minimum_integrity_rid: 0,
        reject_app_container: false,
        require_start_time_before_connect: false,
        require_open_as_self_pipe_check: false,
        require_kernel_peer_token: false,
    }
}

fn startup_error_message(err: &UpdaterError) -> String {
    sanitize_log_fragment(
        &redact_local_text(&err.to_string()),
        STARTUP_ERROR_MESSAGE_MAX_BYTES,
    )
}

fn reply_startup_error_on_pipe(max_frame_bytes: usize, read_timeout: Duration, err: &UpdaterError) {
    let Ok(pipe) = inherited_stdio_pipe() else {
        return;
    };
    let mut stream = ProtoIpcStream::with_timeouts(pipe, read_timeout, read_timeout);
    let Ok(bytes) = stream.recv_frame_bytes(max_frame_bytes) else {
        return;
    };
    let Ok(frame) = decode_proto_payload(&bytes, max_frame_bytes) else {
        return;
    };
    let reply = WireFrame::with_payload(
        frame.stream_id,
        1,
        WirePayload::Error(ErrorFrame {
            code: err.code().to_owned(),
            message: startup_error_message(err),
            retryable: matches!(err, UpdaterError::JournalKeyStoreUnavailable { .. }),
        }),
    );
    if let Ok(encoded) = encode_proto_payload(&reply, max_frame_bytes) {
        let _ = stream.send_frame_bytes(&encoded);
    }
}

/// Run the inherited-channel updater worker loop with default config.
pub fn run_stdio_daemon_worker(state_root: &Path) -> Result<(), String> {
    run_stdio_daemon_worker_with_config(state_root, UpdaterWorkerConfig::default())
}

/// Run the inherited-channel updater worker loop with explicit authority and pinned TUF roots.
pub fn run_stdio_daemon_worker_with_config(
    state_root: &Path,
    config: UpdaterWorkerConfig,
) -> Result<(), String> {
    run_stdio_daemon_worker_with_runtime(state_root, config, UpdaterWorkerRuntimeOptions::default())
}

/// Run the inherited-channel updater worker loop with explicit authority, TUF roots, and runtime options.
pub fn run_stdio_daemon_worker_with_runtime(
    state_root: &Path,
    config: UpdaterWorkerConfig,
    runtime: UpdaterWorkerRuntimeOptions,
) -> Result<(), String> {
    let clock = SystemClock::new();
    let limits = embedded_limits().map_err(|e| e.to_string())?;
    let read_timeout = Duration::from_millis(limits.read_timeout_ms.max(1));
    let mut state = match UpdaterWorkerState::open_with_runtime_options(
        state_root.to_path_buf(),
        config,
        runtime,
        &clock,
    ) {
        Ok(state) => state,
        Err(err) => {
            reply_startup_error_on_pipe(limits.max_frame_bytes, read_timeout, &err);
            return Err(err.to_string());
        }
    };
    let pipe = inherited_stdio_pipe().map_err(|e| format!("GRDR-UPDATER-0005: {e}"))?;
    let stream = ProtoIpcStream::with_timeouts(pipe, read_timeout, read_timeout);
    let policy = inherited_server_policy();
    let pending =
        accept(stream, &OsPeerClaims::Inherited, 0, &policy).map_err(|e| e.to_string())?;
    let (mut chan, _hello) = pending
        .first_frame(
            EndpointServiceKind::ProviderUpdater,
            "updater-worker",
            state.security_floor(),
            HandoverStage::Normal,
            limits.max_frame_bytes,
        )
        .map_err(|e| e.to_string())?;

    let mut seq: u64 = 1;
    let mut timeout_elapsed_ms: u64 = 0;
    loop {
        let frame = match chan.recv_frame() {
            Ok(f) => {
                timeout_elapsed_ms = 0;
                f
            }
            Err(Refusal::ProtocolRejected(Evidence::FrameError { ref detail }))
                if detail.contains("GRDR-WIRE-0036") =>
            {
                break;
            }
            Err(Refusal::ProtocolRejected(Evidence::FrameError { ref detail }))
                if detail.contains("GRDR-WIRE-0037") =>
            {
                timeout_elapsed_ms = timeout_elapsed_ms.saturating_add(limits.read_timeout_ms);
                if timeout_elapsed_ms >= 5_000 {
                    return Err(
                        "GRDR-UPDATER-0007: daemon heartbeat watchdog timeout exceeded 5s"
                            .to_string(),
                    );
                }
                continue;
            }
            Err(err) => return Err(format!("GRDR-UPDATER-0007: IPC receive failed: {err}")),
        };
        let stream_id = frame.stream_id;
        match frame.payload {
            Some(WirePayload::Heartbeat(hb)) => {
                let mono = clock
                    .boot_uptime()
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                    .map_err(|e| format!("GRDR-UPDATER-0006: {e}"))?;
                chan.send_frame(WireFrame::with_payload(
                    stream_id,
                    seq,
                    WirePayload::Heartbeat(HeartbeatFrame {
                        seq: hb.seq,
                        monotonic_ms: mono,
                        rss_bytes: current_process_rss_bytes(),
                        queue_depth: 0,
                        epoch: state.security_floor(),
                    }),
                ))
                .map_err(|e| format!("GRDR-UPDATER-0007: failed to send heartbeat: {e}"))?;
            }
            Some(WirePayload::UpdaterCommand(cmd)) => {
                let ev = state.handle_command(&cmd, &clock);
                chan.send_frame(WireFrame::with_payload(
                    stream_id,
                    seq,
                    WirePayload::UpdaterEvent(ev),
                ))
                .map_err(|e| format!("GRDR-UPDATER-0007: failed to send updater event: {e}"))?;
            }
            Some(WirePayload::CreditGrant(_)) | None => continue,
            Some(_) => {
                chan.send_frame(WireFrame::with_payload(
                    stream_id,
                    seq,
                    WirePayload::Error(ErrorFrame {
                        code: "GRDR-UPDATER-0007".to_string(),
                        message: "unsupported frame for updater worker".to_string(),
                        retryable: false,
                    }),
                ))
                .map_err(|e| format!("GRDR-UPDATER-0007: failed to send error frame: {e}"))?;
            }
        }
        seq = seq.saturating_add(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_silent_key_store_reply_keeps_the_hresult_that_names_why() {
        let err = UpdaterError::JournalKeyStoreUnavailable {
            detail: "open the journal key store: GRDR-ID-0021: backend WindowsCngTpm unavailable: NCryptOpenStorageProvider unavailable (HRESULT 0x80090030)".to_owned(),
        };
        assert!(startup_error_message(&err).ends_with("(HRESULT 0x80090030)"));
    }
}
