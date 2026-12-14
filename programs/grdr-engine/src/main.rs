// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Stateless, key-free policy & detection evaluation child (`grdr-engine`).
//! Receives `WireFrame` protobuf messages from `grdr-daemon` over inherited stdin/stdout pipes,
//! runs `grdr_core::policy::Engine`, `SigmaDetectionEngine`, `IntelIndex`, and `compile_down_*`,
//! and returns unsigned `EngineResultFrame` verdicts and authored records.

mod codec;
mod detections;
mod engine_logging;
mod infer_client;
mod intel_match;
mod pipe_client;
mod pipeline;
mod reply_fit;
mod types;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use grdr_ipc_os::inherited_stdio_pipe;
use grdr_ipc_os::proto_io::ProtoIpcStream;
use grdr_model::{InstallProfile, Mode};
use grdr_os_clock::{Clock, SystemClock};
use grdr_os_service::current_process_rss_bytes;
use grdr_wire::frame::{
    IPC_FRAME_HEADER_LEN, IpcFrameError, WireFrame, WirePayload, embedded_max_frame_bytes,
};
use grdr_wire::messages::{
    EndpointServiceKind, EngineForwardFrame, HandoverStage, HeartbeatFrame, LocalRequestFrame,
    LocalResponseFrame, WireActionClass, WireControlPoint,
};
use grdr_wire::peer_auth::{
    Evidence, OsPeerClaims, Profile, Refusal, ServerIdentityPolicy, accept,
};

use crate::pipeline::StatelessEngine;
use crate::reply_fit::fit_engine_result;
use crate::types::{
    Args, BindWorkspaceBaselineEnvelope, CREDIT_REPLENISH_BATCH, ERROR_CODE_INVALID_BUNDLE,
    EngineError, IntelPacksSyncEnvelope, LOCAL_CMD_BIND_BASELINE, LOCAL_CMD_INTEL_PACKS_SYNC,
    LOCAL_CMD_ISSUE_DECLASSIFICATION_GRANT, LOCAL_CMD_SNAPSHOT_EXPORT, LOCAL_CMD_SNAPSHOT_SYNC,
    LOCAL_CMD_SPAWN_QUARANTINED_CHILD, LOCAL_CMD_TRUST_KEYS_SYNC, RECORD_TYPE_COMPILED_DOWN,
    SnapshotRestoreEnvelope, SpawnQuarantinedChildEnvelope, TrustKeysSyncEnvelope,
    parse_install_profile, resolve_default_detect_mode,
};

fn main() -> ExitCode {
    let args = Args::parse();
    #[cfg(windows)]
    let scm_mode = grdr_peer_os::win_worker_containment::should_dispatch_as_scm_worker(
        grdr_wire::windows_identity::WindowsServiceRole::Engine,
        args.service,
        args.ipc_pipe.as_deref(),
    );
    #[cfg(not(windows))]
    let scm_mode = args.service;
    engine_logging::init_engine_logging(scm_mode);

    if let Err(err) = grdr_peer_os::process_name::adopt_launch_name() {
        tracing::warn!(%err, "grdr-engine: cannot set the process name");
    }
    let defaults = match grdr_wire::defaults::load_effective_defaults() {
        Ok(d) => d,
        Err(err) => {
            tracing::error!("{err}");
            return ExitCode::FAILURE;
        }
    };
    let profile = match parse_install_profile(args.profile.as_deref(), &defaults) {
        Ok(p) => p,
        Err(err) => {
            tracing::error!("{err}");
            return ExitCode::FAILURE;
        }
    };
    let detect_mode =
        match resolve_default_detect_mode(profile, args.detect_mode.as_deref(), &defaults) {
            Ok(m) => m,
            Err(err) => {
                tracing::error!("{err}");
                return ExitCode::FAILURE;
            }
        };

    if args.self_test {
        return match run_self_test(
            &args.device_id,
            args.max_sessions,
            profile,
            detect_mode,
            args.infer_bin,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                tracing::error!("{err}");
                ExitCode::FAILURE
            }
        };
    }

    if let Some(scm_outcome) =
        match pipe_client::try_run_as_scm_service(&args, profile, detect_mode) {
            Ok(outcome) => outcome,
            Err(err) => {
                tracing::error!("{err}");
                return ExitCode::FAILURE;
            }
        }
    {
        return match scm_outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                tracing::error!("{err}");
                ExitCode::FAILURE
            }
        };
    }

    if let Some(pipe_name) = args.ipc_pipe {
        return match pipe_client::run_resolved_pipe_loop(pipe_client::ResolvedEngineConfig {
            device_id: args.device_id,
            max_sessions: args.max_sessions,
            profile,
            detect_mode,
            infer_bin: args.infer_bin,
            ipc_pipe: Some(pipe_name),
            notify_scm_running: false,
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                tracing::error!("{err}");
                ExitCode::FAILURE
            }
        };
    }

    match run_inherited_loop(
        &args.device_id,
        args.max_sessions,
        profile,
        detect_mode,
        args.infer_bin,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!("{err}");
            ExitCode::FAILURE
        }
    }
}

fn run_self_test(
    device_id: &str,
    max_sessions: usize,
    profile: InstallProfile,
    detect_mode: Mode,
    infer_bin: Option<PathBuf>,
) -> Result<(), EngineError> {
    let clock = SystemClock::new();
    let now_wall = clock
        .now_wall()
        .map_err(|e| EngineError::SelfTestFailed(format!("wall clock failed: {e}")))?;
    let now_mono =
        mono_ms_checked(&clock).map_err(|e| EngineError::SelfTestFailed(e.to_string()))?;
    let mut engine = StatelessEngine::new(
        device_id.to_owned(),
        max_sessions,
        now_mono,
        now_wall,
        profile,
        detect_mode,
        infer_bin,
    )?;
    let res = engine
        .evaluate_forward(
            &EngineForwardFrame {
                request_id: "self-1".to_owned(),
                attempt_id: "att-1".to_owned(),
                agent: "claude-code".to_owned(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::Exec as i32,
                session_id: "self-session".to_owned(),
                target: "git status".to_owned(),
                summary: "Bash".to_owned(),
                command_line: "git status".to_owned(),
                received_mono_ms: 1,
                epoch: 1,
                tool_name: "Bash".to_owned(),
                device_id: device_id.to_owned(),
                eligible_grant_ids: Vec::new(),
                ..EngineForwardFrame::default()
            },
            now_wall,
        )
        .map_err(|e| EngineError::SelfTestFailed(e.to_string()))?;
    if res.authored_records.is_empty()
        || !res
            .authored_records
            .iter()
            .any(|r| r.record_type == RECORD_TYPE_COMPILED_DOWN)
    {
        return Err(EngineError::SelfTestFailed(
            "expected unsigned authored & compiled_down records from StatelessEngine".to_owned(),
        ));
    }
    Ok(())
}

fn run_inherited_loop(
    device_id: &str,
    max_sessions: usize,
    profile: InstallProfile,
    detect_mode: Mode,
    infer_bin: Option<PathBuf>,
) -> Result<(), EngineError> {
    let max_frame_bytes =
        embedded_max_frame_bytes().map_err(|err| EngineError::IpcFrame(err.to_string()))?;
    let pipe = inherited_stdio_pipe().map_err(|err| EngineError::IpcFrame(err.to_string()))?;
    let limits = grdr_wire::limits::embedded_limits()
        .map_err(|err| EngineError::IpcFrame(err.to_string()))?;
    let read_timeout = Duration::from_millis(limits.read_timeout_ms.clamp(
        limits.scm_min_wait_ms,
        limits.daemon_heartbeat_watchdog_ms(),
    ));
    let stream = ProtoIpcStream::with_timeouts(pipe, read_timeout, read_timeout);

    let policy = ServerIdentityPolicy {
        profile: Profile::Inherited,
        allowed_client_uids: vec![],
        allowed_windows_sids: vec![],
        minimum_integrity_rid: 0,
        reject_app_container: false,
        require_start_time_before_connect: false,
        require_open_as_self_pipe_check: false,
        require_kernel_peer_token: false,
    };
    let pending = accept(stream, &OsPeerClaims::Inherited, 0, &policy)
        .map_err(|err| EngineError::PeerRejected(err.to_string()))?;

    run_authenticated_engine_loop(
        device_id,
        max_sessions,
        profile,
        detect_mode,
        infer_bin,
        max_frame_bytes,
        || {
            // Send ReadyFrame only after engine initialization completes so the daemon's
            // post-handshake request budget never expires while rules compile on loaded hosts.
            let (chan, _hello) = pending
                .first_frame(
                    EndpointServiceKind::ProviderEngine,
                    "",
                    1,
                    HandoverStage::Normal,
                    max_frame_bytes,
                )
                .map_err(|err| EngineError::PeerRejected(err.to_string()))?;
            Ok(chan)
        },
    )
}

pub(crate) fn run_authenticated_engine_loop<S: grdr_wire::peer_auth::FrameStream>(
    device_id: &str,
    max_sessions: usize,
    profile: InstallProfile,
    detect_mode: Mode,
    infer_bin: Option<PathBuf>,
    max_frame_bytes: usize,
    finish_handshake: impl FnOnce()
        -> Result<grdr_wire::peer_auth::AuthenticatedChannel<S>, EngineError>,
) -> Result<(), EngineError> {
    let limits = grdr_wire::limits::embedded_limits()
        .map_err(|err| EngineError::IpcFrame(err.to_string()))?;
    let watchdog_ms = limits.daemon_heartbeat_watchdog_ms();
    let clock = SystemClock::new();
    let initial_mono = mono_ms_checked(&clock)?;
    let initial_wall = clock
        .now_wall()
        .map_err(|e| EngineError::ProtocolError(format!("wall clock failed: {e}")))?;
    let mut engine = StatelessEngine::new(
        device_id.to_owned(),
        max_sessions,
        initial_mono,
        initial_wall,
        profile,
        detect_mode,
        infer_bin,
    )?;

    let mut chan = finish_handshake()?;
    engine.last_daemon_hb_mono_ms = mono_ms_checked(&clock)?;

    loop {
        if grdr_os_service::unix_control::shutdown_requested() {
            return Ok(());
        }
        let now_mono = mono_ms_checked(&clock)?;
        let since_hb = now_mono.saturating_sub(engine.last_daemon_hb_mono_ms);
        if since_hb > watchdog_ms {
            return Err(EngineError::DaemonHeartbeatLost {
                elapsed_ms: since_hb,
            });
        }

        let frame = match chan.recv_frame() {
            Ok(f) => f,
            Err(Refusal::ProtocolRejected(Evidence::FrameError { detail })) => {
                if detail.contains("GRDR-WIRE-0036") {
                    return Ok(());
                }
                if detail.contains("GRDR-WIRE-0037") {
                    if grdr_os_service::unix_control::shutdown_requested() {
                        return Ok(());
                    }
                    let elapsed_ms =
                        mono_ms_checked(&clock)?.saturating_sub(engine.last_daemon_hb_mono_ms);
                    if elapsed_ms >= watchdog_ms {
                        return Err(EngineError::DaemonHeartbeatLost { elapsed_ms });
                    }
                    continue;
                }
                return Err(EngineError::IpcFrame(detail));
            }
            Err(err) => {
                return Err(EngineError::IpcFrame(err.to_string()));
            }
        };

        let now_wall = clock
            .now_wall()
            .map_err(|e| EngineError::ProtocolError(format!("wall clock failed: {e}")))?;
        match frame.payload {
            Some(WirePayload::Heartbeat(hb)) => {
                engine.last_daemon_hb_mono_ms = mono_ms_checked(&clock)?;
                let reply = WireFrame::with_payload(
                    frame.stream_id,
                    0,
                    WirePayload::Heartbeat(HeartbeatFrame {
                        seq: hb.seq,
                        monotonic_ms: engine.last_daemon_hb_mono_ms,
                        rss_bytes: current_process_rss_bytes(),
                        queue_depth: 0,
                        epoch: engine.epoch,
                    }),
                );
                send_with_credit_grant(&mut chan, reply)?;
            }
            Some(WirePayload::CreditGrant(_)) => {
                engine.last_daemon_hb_mono_ms = mono_ms_checked(&clock)?;
            }
            Some(WirePayload::BundleLoad(bundle)) => {
                engine.last_daemon_hb_mono_ms = mono_ms_checked(&clock)?;
                engine.apply_bundle(&bundle, now_wall)?;
                if let Some(delta) = chan.credit().recommended_inbound_grant() {
                    chan.send_credit_grant(delta.max(CREDIT_REPLENISH_BATCH))
                        .map_err(|err| EngineError::IpcFrame(err.to_string()))?;
                }
            }
            Some(WirePayload::LocalRequest(req)) => {
                engine.last_daemon_hb_mono_ms = mono_ms_checked(&clock)?;
                let (ok, error_code, message, payload) =
                    match handle_control_request(&mut engine, &req, now_wall) {
                        Ok((message, payload)) => (true, String::new(), message, payload),
                        Err(err) if req.argument == LOCAL_CMD_INTEL_PACKS_SYNC => (
                            false,
                            ERROR_CODE_INVALID_BUNDLE.to_owned(),
                            err.to_string(),
                            Vec::new(),
                        ),
                        Err(err) => return Err(err),
                    };
                let reply = WireFrame::with_payload(
                    frame.stream_id,
                    0,
                    WirePayload::LocalResponse(LocalResponseFrame {
                        request_id: req.request_id,
                        ok,
                        error_code,
                        message,
                        payload,
                        health: None,
                    }),
                );
                send_with_credit_grant(&mut chan, reply)?;
            }
            Some(WirePayload::EngineForward(fwd)) => {
                engine.last_daemon_hb_mono_ms = mono_ms_checked(&clock)?;
                let res = engine.evaluate_forward(&fwd, now_wall)?;
                let reply = fit_engine_result(frame.stream_id, res, max_frame_bytes);
                send_with_credit_grant(&mut chan, reply)?;
            }
            Some(_) => {
                return Err(EngineError::ProtocolError(
                    "unsupported payload on engine provider channel".to_owned(),
                ));
            }
            None => {
                let _ = (IPC_FRAME_HEADER_LEN, IpcFrameError::EmptyPayload);
                return Err(EngineError::ProtocolError("empty wire payload".to_owned()));
            }
        }
    }
}

fn handle_control_request(
    engine: &mut StatelessEngine,
    req: &LocalRequestFrame,
    now_wall: jiff::Timestamp,
) -> Result<(String, Vec<u8>), EngineError> {
    match req.argument.as_str() {
        LOCAL_CMD_SNAPSHOT_SYNC => {
            let env: SnapshotRestoreEnvelope =
                serde_json::from_slice(&req.payload).map_err(|e| {
                    EngineError::InvalidBundle(format!("decode control snapshot_sync: {e}"))
                })?;
            Ok((engine.sync_snapshot(env, now_wall)?.to_owned(), Vec::new()))
        }
        LOCAL_CMD_SNAPSHOT_EXPORT => {
            let bytes = engine.export_persisted_snapshot_json()?;
            Ok(("exported".to_owned(), bytes))
        }
        LOCAL_CMD_TRUST_KEYS_SYNC => {
            let env: TrustKeysSyncEnvelope = serde_json::from_slice(&req.payload).map_err(|e| {
                EngineError::InvalidBundle(format!("decode control trust_keys_sync: {e}"))
            })?;
            Ok((engine.sync_trust_keys(env), Vec::new()))
        }
        LOCAL_CMD_INTEL_PACKS_SYNC => sync_intel_packs(engine, &req.payload),
        LOCAL_CMD_SPAWN_QUARANTINED_CHILD => {
            let env: SpawnQuarantinedChildEnvelope =
                serde_json::from_slice(&req.payload).map_err(|e| {
                    EngineError::InvalidBundle(format!(
                        "decode control spawn_quarantined_child: {e}"
                    ))
                })?;
            let child = engine.spawn_quarantined_child(env, now_wall)?;
            let encoded = serde_json::to_vec(&child).map_err(|e| {
                EngineError::ProtocolError(format!("encode quarantined child: {e}"))
            })?;
            Ok((
                format!(
                    "Spawned quarantined child session `{}`.",
                    child.child_session_id
                ),
                encoded,
            ))
        }
        LOCAL_CMD_BIND_BASELINE => {
            let env: BindWorkspaceBaselineEnvelope =
                serde_json::from_slice(&req.payload).map_err(|e| {
                    EngineError::InvalidBundle(format!(
                        "decode control bind_workspace_baseline: {e}"
                    ))
                })?;
            Ok((engine.bind_workspace_baseline(env, now_wall)?, Vec::new()))
        }
        LOCAL_CMD_ISSUE_DECLASSIFICATION_GRANT => {
            let grant: grdr_core::session::taint::DigestDeclassificationGrant =
                serde_json::from_slice(&req.payload).map_err(|e| {
                    EngineError::InvalidBundle(format!(
                        "decode control issue_declassification_grant: {e}"
                    ))
                })?;
            Ok((
                engine.issue_declassification_grant(grant, now_wall)?,
                Vec::new(),
            ))
        }
        other => Err(EngineError::ProtocolError(format!(
            "unsupported engine control request `{other}`"
        ))),
    }
}

fn sync_intel_packs(
    engine: &mut StatelessEngine,
    payload: &[u8],
) -> Result<(String, Vec<u8>), EngineError> {
    let env: IntelPacksSyncEnvelope = serde_json::from_slice(payload).map_err(|_| {
        EngineError::InvalidBundle("intel_packs_sync payload is malformed".to_owned())
    })?;
    let report = engine.sync_org_intel(&env.packs);
    let encoded = serde_json::to_vec(&report).map_err(|_| {
        EngineError::InvalidBundle("intel_packs_sync report could not be encoded".to_owned())
    })?;
    let message = format!(
        "Loaded {} organisation intel pack(s), refused {}.",
        report.loaded,
        report.refused.len()
    );
    Ok((message, encoded))
}

fn send_with_credit_grant<S: grdr_wire::peer_auth::FrameStream>(
    chan: &mut grdr_wire::peer_auth::AuthenticatedChannel<S>,
    frame: WireFrame,
) -> Result<(), EngineError> {
    if let Some(delta) = chan.credit().recommended_inbound_grant() {
        chan.send_credit_grant(delta.max(CREDIT_REPLENISH_BATCH))
            .map_err(|err| EngineError::IpcFrame(err.to_string()))?;
    }
    chan.send_frame(frame)
        .map_err(|err| EngineError::IpcFrame(err.to_string()))
}

fn mono_ms_checked(clock: &SystemClock) -> Result<u64, EngineError> {
    let dur = clock
        .boot_uptime()
        .map_err(|e| EngineError::ProtocolError(format!("monotonic clock failed: {e}")))?;
    Ok(u64::try_from(dur.as_millis()).unwrap_or(u64::MAX))
}
