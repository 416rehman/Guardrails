// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Private named-pipe supervision link and Windows SCM lifecycle watch for `grdr-proxy`.

use std::io;

use grdr_wire::peer_auth::Profile;

#[cfg(windows)]
struct SystemTimestampSource;

#[cfg(windows)]
impl grdr_ipc_os::transport::TimestampSource for SystemTimestampSource {
    fn now_utc(&self) -> jiff::Timestamp {
        jiff::Timestamp::now()
    }
}

/// Connects to the daemon's single-instance private supervision pipe, reports SCM `Running`
/// once the listener sockets and verified pipe handle are ready, and watches daemon heartbeats
/// and SCM stop signals until exit.
#[cfg(windows)]
pub fn start_pipe_supervision(
    pipe_name: String,
    profile: Profile,
    notify_scm_running: bool,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
) -> io::Result<()> {
    use std::time::Duration;

    use grdr_ipc_os::LocalEndpointAddress;
    use grdr_ipc_os::endpoint::WindowsPipeOpenPolicy;
    use grdr_ipc_os::proto_io::ProtoIpcStream;
    use grdr_ipc_os::transport::{Connector, IpcDeadline};
    use grdr_ipc_os::windows_pipe::WindowsNamedPipeConnector;
    use grdr_os_clock::{Clock, SystemClock};
    use grdr_os_service::current_process_rss_bytes;
    use grdr_os_service::unix_control::shutdown_requested;
    use grdr_os_service::win_scm::{ScmState, report_scm_state};
    use grdr_peer_os::win_peer::{
        current_filetime_100ns, probe_scm_services, read_windows_pipe_server,
    };
    use grdr_peer_os::win_worker_containment::daemon_client_identity_policy;
    use grdr_wire::frame::{IPC_WIRE_VERSION, WireFrame, WirePayload};
    use grdr_wire::limits::embedded_limits;
    use grdr_wire::messages::{
        ChannelProfileKind, EndpointServiceKind, HeartbeatFrame, HelloFrame,
    };
    use grdr_wire::peer_auth::{Evidence, OsPeerClaims, Refusal, open};

    use crate::CODE_PROXY_SCM_SUPERVISION;
    use grdr_wire::{CODE_WIRE_IPC_END_OF_STREAM, CODE_WIRE_IPC_TIMED_OUT};

    let map_scm = |context: &str, err: &dyn std::fmt::Display| {
        io::Error::other(format!("{CODE_PROXY_SCM_SUPERVISION}: {context}: {err}"))
    };
    let map_denied = |context: &str, err: &dyn std::fmt::Display| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{CODE_PROXY_SCM_SUPERVISION}: {context}: {err}"),
        )
    };

    let limits = embedded_limits().map_err(|e| map_scm("embedded limits", &e))?;
    let (daemon_names, client_policy) = daemon_client_identity_policy(profile)
        .map_err(|e| map_denied("daemon identity policy", &e))?;
    let daemon_name_refs: Vec<&str> = daemon_names.iter().map(String::as_str).collect();
    let addr = LocalEndpointAddress::WindowsPipe { pipe_name };
    let pre_scm = probe_scm_services(&daemon_name_refs);
    let connect_deadline =
        IpcDeadline::from_millis_capped(limits.child_startup_timeout_ms, limits.scm_max_wait_ms);
    let link = WindowsNamedPipeConnector::with_policy(WindowsPipeOpenPolicy::default())
        .connect(&addr, connect_deadline, &SystemTimestampSource)
        .map_err(|e| map_scm("connect daemon pipe", &e))?;
    let claims =
        read_windows_pipe_server(link.borrowed_handle(), profile, &daemon_name_refs, &pre_scm)
            .map_err(|e| map_denied("verify daemon pipe server", &e))?;
    let connected_ticks = current_filetime_100ns();
    if notify_scm_running {
        report_scm_state(ScmState::Running, 0).map_err(|e| map_scm("report SCM running", &e))?;
    }
    let read_timeout = Duration::from_millis(limits.read_timeout_ms.max(1));
    let stream = ProtoIpcStream::with_timeouts(link, read_timeout, read_timeout);
    let mut nonce = [0u8; 32];
    grdr_wire::fill_random_bytes(&mut nonce).map_err(|e| map_scm("nonce RNG", &e))?;
    let (mut chan, _ready) = open(
        stream,
        &OsPeerClaims::Windows(claims),
        connected_ticks,
        &client_policy,
        HelloFrame {
            protocol_version: IPC_WIRE_VERSION,
            service: EndpointServiceKind::ProviderProxy as i32,
            profile: if profile == Profile::Protected {
                ChannelProfileKind::Protected as i32
            } else {
                ChannelProfileKind::User as i32
            },
            client_nonce: nonce.to_vec(),
            pid: std::process::id(),
            capabilities: vec!["grdr-proxy".to_owned()],
        },
        limits.max_frame_bytes,
    )
    .map_err(|e| map_denied("open daemon pipe", &e))?;
    let watchdog_ms = limits.daemon_heartbeat_watchdog_ms();

    std::thread::Builder::new()
        .name("grdr-proxy-scm-pipe".to_owned())
        .spawn(move || {
            let clock = SystemClock::new();
            let mut timeout_elapsed_ms: u64 = 0;
            loop {
                if shutdown_requested() {
                    break;
                }
                match chan.recv_frame() {
                    Ok(frame) => {
                        timeout_elapsed_ms = 0;
                        match frame.payload {
                            Some(WirePayload::Heartbeat(hb)) => {
                                let mono_ms = clock
                                    .boot_uptime()
                                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                                    .unwrap_or(0);
                                let reply = WireFrame::with_payload(
                                    frame.stream_id,
                                    0,
                                    WirePayload::Heartbeat(HeartbeatFrame {
                                        seq: hb.seq,
                                        monotonic_ms: mono_ms,
                                        rss_bytes: current_process_rss_bytes(),
                                        queue_depth: 0,
                                        epoch: hb.epoch,
                                    }),
                                );
                                if chan.send_frame(reply).is_err() {
                                    break;
                                }
                            }
                            Some(WirePayload::CreditGrant(_)) => {}
                            _ => break,
                        }
                    }
                    Err(Refusal::ProtocolRejected(Evidence::FrameError { ref detail }))
                        if detail.contains(CODE_WIRE_IPC_END_OF_STREAM) =>
                    {
                        break;
                    }
                    Err(Refusal::ProtocolRejected(Evidence::FrameError { ref detail }))
                        if detail.contains(CODE_WIRE_IPC_TIMED_OUT) =>
                    {
                        if shutdown_requested() {
                            break;
                        }
                        timeout_elapsed_ms =
                            timeout_elapsed_ms.saturating_add(limits.read_timeout_ms);
                        if timeout_elapsed_ms >= watchdog_ms {
                            tracing::warn!(
                                code = CODE_PROXY_SCM_SUPERVISION,
                                watchdog_ms,
                                "grdr-proxy daemon heartbeat watchdog timed out"
                            );
                            break;
                        }
                    }
                    Err(ref err) => {
                        tracing::warn!(
                            code = CODE_PROXY_SCM_SUPERVISION,
                            %err,
                            "grdr-proxy daemon supervision channel closed"
                        );
                        break;
                    }
                }
            }
            let _ = shutdown_tx.send(true);
        })
        .map(|_| ())
        .map_err(|e| map_scm("spawn proxy pipe thread", &e))
}

#[cfg(not(windows))]
pub fn start_pipe_supervision(
    _pipe_name: String,
    _profile: Profile,
    _notify_scm_running: bool,
    _shutdown_tx: tokio::sync::watch::Sender<bool>,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows named pipe supervision unavailable on non-Windows host",
    ))
}
