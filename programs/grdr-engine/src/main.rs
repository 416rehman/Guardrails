// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Stateless, key-free policy & detection evaluation child (`grdr-engine`).
//! Receives `WireFrame` protobuf messages from `grdr-daemon` over inherited stdin/stdout pipes,
//! runs `grdr_core::policy::Engine`, `SigmaDetectionEngine`, `IntelIndex`, and `compile_down_*`,
//! and returns unsigned `EngineResultFrame` verdicts and authored records.

mod codec;
mod detections;
mod discovery;
mod infer_client;
mod intel_match;
mod pipeline;
#[cfg(test)]
mod pipeline_mcp_tests;
mod reply_fit;
mod step_counters;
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

use crate::discovery::DiscoveryState;
use crate::pipeline::StatelessEngine;
use crate::reply_fit::fit_engine_result;
use crate::types::{
    Args, BindWorkspaceBaselineEnvelope, CREDIT_REPLENISH_BATCH, DAEMON_HEARTBEAT_TIMEOUT_MS,
    ERROR_CODE_INVALID_BUNDLE, ERROR_CODE_INVALID_DISCOVERY, EngineError, IntelPacksSyncEnvelope,
    LOCAL_CMD_BIND_BASELINE, LOCAL_CMD_CATALOGUE_PACKS_SYNC, LOCAL_CMD_DISCOVER,
    LOCAL_CMD_INTEL_PACKS_SYNC, LOCAL_CMD_ISSUE_DECLASSIFICATION_GRANT,
    LOCAL_CMD_POLICY_PACKS_VALIDATE, LOCAL_CMD_RECORD_MCP_OBSERVATION, LOCAL_CMD_SNAPSHOT_EXPORT,
    LOCAL_CMD_SNAPSHOT_SYNC, LOCAL_CMD_SPAWN_QUARANTINED_CHILD, LOCAL_CMD_TRUST_KEYS_SYNC,
    RECORD_TYPE_COMPILED_DOWN, RecordMcpObservationEnvelope, SnapshotRestoreEnvelope,
    SpawnQuarantinedChildEnvelope, TrustKeysSyncEnvelope, parse_install_profile,
    resolve_default_detect_mode, resolve_max_sessions,
};

fn main() -> ExitCode {
    if let Err(err) = grdr_peer_os::process_name::adopt_launch_name() {
        eprintln!("grdr-engine: cannot set the process name: {err}");
    }
    let args = Args::parse();
    let max_sessions = match resolve_max_sessions(args.max_sessions) {
        Ok(cap) => cap,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };
    let defaults = match grdr_wire::defaults::load_effective_defaults() {
        Ok(d) => d,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };
    let profile = match parse_install_profile(args.profile.as_deref(), &defaults) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };
    let detect_mode =
        match resolve_default_detect_mode(profile, args.detect_mode.as_deref(), &defaults) {
            Ok(m) => m,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::FAILURE;
            }
        };

    if args.self_test {
        return match run_self_test(
            &args.device_id,
            max_sessions,
            profile,
            detect_mode,
            args.infer_bin,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        };
    }

    match run_inherited_loop(
        &args.device_id,
        max_sessions,
        profile,
        detect_mode,
        args.infer_bin,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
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
    let hb_dur = Duration::from_millis(DAEMON_HEARTBEAT_TIMEOUT_MS);
    let stream = ProtoIpcStream::with_timeouts(pipe, hb_dur, hb_dur);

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
    let mut discovery = DiscoveryState::new()?;

    // Send ReadyFrame only after engine initialization completes so the daemon's
    // post-handshake request budget never expires while rules compile on loaded hosts.
    let (mut chan, _hello) = pending
        .first_frame(
            EndpointServiceKind::ProviderEngine,
            "",
            1,
            HandoverStage::Normal,
            max_frame_bytes,
        )
        .map_err(|err| EngineError::PeerRejected(err.to_string()))?;
    engine.last_daemon_hb_mono_ms = mono_ms_checked(&clock)?;

    loop {
        let now_mono = mono_ms_checked(&clock)?;
        let since_hb = now_mono.saturating_sub(engine.last_daemon_hb_mono_ms);
        if since_hb > DAEMON_HEARTBEAT_TIMEOUT_MS {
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
                    let elapsed_ms =
                        mono_ms_checked(&clock)?.saturating_sub(engine.last_daemon_hb_mono_ms);
                    return Err(EngineError::DaemonHeartbeatLost { elapsed_ms });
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
                    match handle_control_request(&mut engine, &mut discovery, &req, now_wall) {
                        Ok((message, payload)) => (true, String::new(), message, payload),
                        Err(err)
                            if req.argument == LOCAL_CMD_INTEL_PACKS_SYNC
                                || req.argument == LOCAL_CMD_POLICY_PACKS_VALIDATE =>
                        {
                            (
                                false,
                                ERROR_CODE_INVALID_BUNDLE.to_owned(),
                                err.to_string(),
                                Vec::new(),
                            )
                        }
                        Err(err)
                            if matches!(
                                req.argument.as_str(),
                                LOCAL_CMD_CATALOGUE_PACKS_SYNC | LOCAL_CMD_DISCOVER
                            ) =>
                        {
                            (
                                false,
                                ERROR_CODE_INVALID_DISCOVERY.to_owned(),
                                err.to_string(),
                                Vec::new(),
                            )
                        }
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
    discovery: &mut DiscoveryState,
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
        LOCAL_CMD_POLICY_PACKS_VALIDATE => validate_policy_packs(&req.payload, now_wall),
        LOCAL_CMD_CATALOGUE_PACKS_SYNC => discovery::sync_catalogue_packs(discovery, &req.payload),
        LOCAL_CMD_DISCOVER => discovery::discover(discovery, &req.payload),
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
        LOCAL_CMD_RECORD_MCP_OBSERVATION => {
            let env: RecordMcpObservationEnvelope =
                serde_json::from_slice(&req.payload).map_err(|e| {
                    EngineError::InvalidBundle(format!(
                        "decode control record_mcp_observation: {e}"
                    ))
                })?;
            Ok((
                engine.record_mcp_observation(
                    env.session_id,
                    env.caller_principal,
                    env.os_logon_session_id,
                    env.labels,
                    now_wall,
                )?,
                Vec::new(),
            ))
        }
        other => Err(EngineError::ProtocolError(format!(
            "unsupported engine control request `{other}`"
        ))),
    }
}

fn validate_policy_packs(
    payload: &[u8],
    now_wall: jiff::Timestamp,
) -> Result<(String, Vec<u8>), EngineError> {
    let packs: Vec<grdr_model::PolicyPack> = serde_json::from_slice(payload)
        .map_err(|e| EngineError::InvalidBundle(format!("decode policy_packs_validate: {e}")))?;
    grdr_core::policy::compile_packs_with_options(
        &packs,
        &grdr_model::KillSwitchState::Inactive,
        "draft-validate",
        "local",
        &grdr_core::policy::CompileOptions::default(),
        now_wall,
    )
    .map_err(|e| EngineError::InvalidBundle(format!("policy pack validation failed: {e}")))?;
    Ok(("valid".to_owned(), Vec::new()))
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
