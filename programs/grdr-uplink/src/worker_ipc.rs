// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Inherited-channel IPC loop for `grdr-uplink` over `ProtoIpcStream`.

use std::path::PathBuf;
use std::time::Duration;

use grdr_ipc_os::inherited_stdio_pipe;
use grdr_ipc_os::proto_io::ProtoIpcStream;
use grdr_os_clock::{Clock, SystemClock};
use grdr_os_service::current_process_rss_bytes;
#[cfg(windows)]
use grdr_os_service::win_scm::{ScmState, report_scm_state};
use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::limits::{EmbeddedLimits, embedded_limits};
use grdr_wire::messages::{EndpointServiceKind, ErrorFrame, HandoverStage, HeartbeatFrame};
use grdr_wire::peer_auth::{
    AuthenticatedChannel, Evidence, FrameStream, OsPeerClaims, Profile, Refusal,
    ServerIdentityPolicy, accept,
};

use crate::worker::{UplinkWorkerConfig, UplinkWorkerState};

#[cfg(windows)]
struct SystemTimestampSource;

#[cfg(windows)]
impl grdr_ipc_os::transport::TimestampSource for SystemTimestampSource {
    fn now_utc(&self) -> jiff::Timestamp {
        jiff::Timestamp::now()
    }
}

/// Run the inherited-channel worker loop with default unpinned `Standard` config.
pub fn run_stdio_daemon_worker(staging_root: PathBuf) -> Result<(), String> {
    run_stdio_daemon_worker_with_config(staging_root, UplinkWorkerConfig::default())
}

/// Run the inherited-channel worker loop configured with explicit device id, network mode, and pinned anchor.
pub fn run_stdio_daemon_worker_with_config(
    staging_root: PathBuf,
    config: UplinkWorkerConfig,
) -> Result<(), String> {
    let clock = SystemClock::new();
    let limits = embedded_limits().map_err(|e| e.to_string())?;
    let state =
        UplinkWorkerState::with_config(staging_root, config, &clock).map_err(|e| e.to_string())?;
    let read_timeout = Duration::from_millis(limits.read_timeout_ms.max(1));
    let pipe = inherited_stdio_pipe().map_err(|e| format!("GRDR-UPLINK-0012: {e}"))?;
    let stream = ProtoIpcStream::with_timeouts(pipe, read_timeout, read_timeout);
    let policy = ServerIdentityPolicy {
        profile: Profile::Inherited,
        allowed_client_uids: Vec::new(),
        allowed_windows_sids: Vec::new(),
        minimum_integrity_rid: 0,
        reject_app_container: false,
        require_start_time_before_connect: false,
        require_open_as_self_pipe_check: false,
        require_kernel_peer_token: false,
    };
    let (chan, _hello) = accept(stream, &OsPeerClaims::Inherited, 0, &policy)
        .and_then(|pending| {
            pending.first_frame(
                EndpointServiceKind::ProviderUplink,
                "",
                0,
                HandoverStage::Normal,
                limits.max_frame_bytes,
            )
        })
        .map_err(|e| format!("GRDR-UPLINK-0013: IPC accept failed: {e}"))?;

    run_uplink_worker_channel(chan, state, &limits, &clock)
}

/// Run the daemon worker loop over a peer-verified single-instance Windows named pipe.
#[cfg(windows)]
pub fn run_named_pipe_daemon_worker(
    pipe_name: &str,
    staging_root: PathBuf,
    config: UplinkWorkerConfig,
    notify_scm_running: bool,
) -> Result<(), String> {
    use grdr_ipc_os::LocalEndpointAddress;
    use grdr_ipc_os::endpoint::WindowsPipeOpenPolicy;
    use grdr_ipc_os::transport::{Connector, IpcDeadline};
    use grdr_ipc_os::windows_pipe::WindowsNamedPipeConnector;
    use grdr_peer_os::win_peer::{
        current_filetime_100ns, probe_scm_services, read_windows_pipe_server,
    };
    use grdr_peer_os::win_worker_containment::daemon_client_identity_policy;
    use grdr_wire::frame::IPC_WIRE_VERSION;
    use grdr_wire::messages::{ChannelProfileKind, HelloFrame};
    use grdr_wire::peer_auth::open;

    let clock = SystemClock::new();
    let limits = embedded_limits().map_err(|e| e.to_string())?;
    let auth_profile = if config.protected {
        Profile::Protected
    } else {
        Profile::User
    };
    let state =
        UplinkWorkerState::with_config(staging_root, config, &clock).map_err(|e| e.to_string())?;
    let (daemon_names, client_policy) = daemon_client_identity_policy(auth_profile)
        .map_err(|e| format!("GRDR-UPLINK-0013: daemon identity policy failed: {e}"))?;
    let daemon_name_refs: Vec<&str> = daemon_names.iter().map(String::as_str).collect();
    let addr = LocalEndpointAddress::WindowsPipe {
        pipe_name: pipe_name.to_string(),
    };
    let pre_scm = probe_scm_services(&daemon_name_refs);
    let connect_deadline =
        IpcDeadline::from_millis_capped(limits.child_startup_timeout_ms, limits.scm_max_wait_ms);
    let link = WindowsNamedPipeConnector::with_policy(WindowsPipeOpenPolicy::default())
        .connect(&addr, connect_deadline, &SystemTimestampSource)
        .map_err(|e| format!("GRDR-UPLINK-0012: connect daemon pipe failed: {e}"))?;
    let claims = read_windows_pipe_server(
        link.borrowed_handle(),
        auth_profile,
        &daemon_name_refs,
        &pre_scm,
    )
    .map_err(|e| format!("GRDR-UPLINK-0013: pipe server verification failed: {e}"))?;
    let connected_ticks = current_filetime_100ns();
    if notify_scm_running {
        report_scm_state(ScmState::Running, 0)
            .map_err(|e| format!("GRDR-UPLINK-0013: report SCM running failed: {e}"))?;
    }
    let read_timeout = Duration::from_millis(limits.read_timeout_ms.max(1));
    let stream = ProtoIpcStream::with_timeouts(link, read_timeout, read_timeout);
    let mut nonce = [0u8; 32];
    grdr_wire::fill_random_bytes(&mut nonce)
        .map_err(|e| format!("GRDR-UPLINK-0013: nonce RNG failed: {e}"))?;
    let (chan, _ready) = open(
        stream,
        &OsPeerClaims::Windows(claims),
        connected_ticks,
        &client_policy,
        HelloFrame {
            protocol_version: IPC_WIRE_VERSION,
            service: EndpointServiceKind::ProviderUplink as i32,
            profile: if auth_profile == Profile::Protected {
                ChannelProfileKind::Protected as i32
            } else {
                ChannelProfileKind::User as i32
            },
            client_nonce: nonce.to_vec(),
            pid: std::process::id(),
            capabilities: vec!["grdr-uplink".to_string()],
        },
        limits.max_frame_bytes,
    )
    .map_err(|e| format!("GRDR-UPLINK-0013: IPC open failed: {e}"))?;

    run_uplink_worker_channel(chan, state, &limits, &clock)
}

#[cfg(not(windows))]
pub fn run_named_pipe_daemon_worker(
    _pipe_name: &str,
    _staging_root: PathBuf,
    _config: UplinkWorkerConfig,
    _notify_scm_running: bool,
) -> Result<(), String> {
    Err("GRDR-UPLINK-0012: Windows named pipe mode unavailable on non-Windows host".to_string())
}

fn run_uplink_worker_channel<S: FrameStream>(
    mut chan: AuthenticatedChannel<S>,
    mut state: UplinkWorkerState,
    limits: &EmbeddedLimits,
    clock: &SystemClock,
) -> Result<(), String> {
    let mut seq: u64 = 1;
    let mut timeout_elapsed_ms: u64 = 0;
    loop {
        if grdr_os_service::unix_control::shutdown_requested() {
            break;
        }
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
                if grdr_os_service::unix_control::shutdown_requested() {
                    break;
                }
                let watchdog_ms = limits.daemon_heartbeat_watchdog_ms();
                timeout_elapsed_ms = timeout_elapsed_ms.saturating_add(limits.read_timeout_ms);
                if timeout_elapsed_ms >= watchdog_ms {
                    return Err(format!(
                        "GRDR-UPLINK-0013: daemon heartbeat watchdog timeout exceeded {watchdog_ms} ms"
                    ));
                }
                continue;
            }
            Err(err) => return Err(format!("GRDR-UPLINK-0013: IPC receive failed: {err}")),
        };

        match frame.payload {
            Some(WirePayload::Heartbeat(hb)) => {
                let mono_ms = clock
                    .boot_uptime()
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                    .map_err(|e| format!("GRDR-UPLINK-0008: {e}"))?;
                chan.send_frame(WireFrame::with_payload(
                    0,
                    seq,
                    WirePayload::Heartbeat(HeartbeatFrame {
                        seq: hb.seq,
                        monotonic_ms: mono_ms,
                        rss_bytes: current_process_rss_bytes(),
                        queue_depth: u32::try_from(state.queued_total()).unwrap_or(u32::MAX),
                        epoch: hb.epoch,
                    }),
                ))
                .map_err(|e| format!("GRDR-UPLINK-0013: failed to send heartbeat: {e}"))?;
            }
            Some(WirePayload::UplinkCommand(cmd)) => {
                let ev = state.handle_command(&cmd, clock);
                chan.send_frame(WireFrame::with_payload(
                    frame.stream_id,
                    seq,
                    WirePayload::UplinkEvent(ev),
                ))
                .map_err(|e| format!("GRDR-UPLINK-0013: failed to send uplink event: {e}"))?;
            }
            Some(WirePayload::CreditGrant(_)) | None => continue,
            Some(_) => {
                chan.send_frame(WireFrame::with_payload(
                    frame.stream_id,
                    seq,
                    WirePayload::Error(ErrorFrame {
                        code: "GRDR-UPLINK-0001".to_string(),
                        message: "unexpected frame payload on uplink channel".to_string(),
                        retryable: false,
                    }),
                ))
                .map_err(|e| format!("GRDR-UPLINK-0013: failed to send error frame: {e}"))?;
            }
        }
        seq = seq.saturating_add(1);
    }
    Ok(())
}
