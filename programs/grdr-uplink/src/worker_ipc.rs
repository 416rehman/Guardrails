// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Inherited-channel and verified Windows named-pipe IPC loops for `grdr-uplink` over `ProtoIpcStream`.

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
pub(crate) struct ConnectedNamedPipe {
    link: grdr_ipc_os::windows_pipe::WindowsNamedPipeLink,
    claims: grdr_wire::peer_auth::WindowsPeerClaims,
    connected_ticks: u64,
    client_policy: grdr_wire::peer_auth::ClientIdentityPolicy,
    auth_profile: Profile,
    handshake_timeout: Duration,
    read_timeout: Duration,
    max_frame_bytes: usize,
}

#[cfg(windows)]
struct SystemTimestampSource;

#[cfg(windows)]
impl grdr_ipc_os::transport::TimestampSource for SystemTimestampSource {
    fn now_utc(&self) -> jiff::Timestamp {
        jiff::Timestamp::now()
    }
}

#[cfg(windows)]
impl ConnectedNamedPipe {
    /// Completes `peer_auth::open` under the startup handshake timeout and restores steady-state
    /// frame timeouts after worker initialization completes.
    pub(crate) fn finish_handshake(
        self,
    ) -> Result<
        AuthenticatedChannel<ProtoIpcStream<grdr_ipc_os::windows_pipe::WindowsNamedPipeLink>>,
        String,
    > {
        use grdr_wire::frame::IPC_WIRE_VERSION;
        use grdr_wire::messages::{ChannelProfileKind, HelloFrame};
        use grdr_wire::peer_auth::open;

        let mut nonce = [0u8; 32];
        grdr_wire::fill_random_bytes(&mut nonce)
            .map_err(|e| format!("GRDR-UPLINK-0013: nonce RNG failed: {e}"))?;
        let stream = ProtoIpcStream::with_timeouts(
            self.link,
            self.handshake_timeout,
            self.handshake_timeout,
        );
        let (mut chan, _ready) = open(
            stream,
            &OsPeerClaims::Windows(self.claims),
            self.connected_ticks,
            &self.client_policy,
            HelloFrame {
                protocol_version: IPC_WIRE_VERSION,
                service: EndpointServiceKind::ProviderUplink as i32,
                profile: if self.auth_profile == Profile::Protected {
                    ChannelProfileKind::Protected as i32
                } else {
                    ChannelProfileKind::User as i32
                },
                client_nonce: nonce.to_vec(),
                pid: std::process::id(),
                capabilities: vec!["grdr-uplink".to_string()],
            },
            self.max_frame_bytes,
        )
        .map_err(|e| format!("GRDR-UPLINK-0013: IPC open failed: {e}"))?;
        chan.stream_mut()
            .set_timeouts(self.read_timeout, self.read_timeout)
            .map_err(|e| format!("GRDR-UPLINK-0013: set IPC timeouts failed: {e}"))?;
        Ok(chan)
    }
}

fn pipe_timeouts(limits: &EmbeddedLimits) -> (Duration, Duration) {
    let min_ms = limits.scm_min_wait_ms;
    let handshake_ms = limits
        .child_startup_timeout_ms
        .clamp(min_ms, limits.scm_max_wait_ms.max(min_ms));
    let watchdog_ms = limits.daemon_heartbeat_watchdog_ms();
    let read_ms = limits
        .read_timeout_ms
        .clamp(min_ms, watchdog_ms.max(min_ms));
    (
        Duration::from_millis(handshake_ms),
        Duration::from_millis(read_ms),
    )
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
    let (handshake_timeout, read_timeout) = pipe_timeouts(&limits);
    let pipe = inherited_stdio_pipe().map_err(|e| format!("GRDR-UPLINK-0012: {e}"))?;
    let stream = ProtoIpcStream::with_timeouts(pipe, handshake_timeout, handshake_timeout);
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
    let (mut chan, _hello) = accept(stream, &OsPeerClaims::Inherited, 0, &policy)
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
    chan.stream_mut()
        .set_timeouts(read_timeout, read_timeout)
        .map_err(|e| format!("GRDR-UPLINK-0013: set IPC timeouts failed: {e}"))?;

    run_uplink_worker_channel(chan, state, read_timeout, &limits, &clock)
}

/// Run the daemon worker loop over a peer-verified single-instance Windows named pipe.
#[cfg(windows)]
pub fn run_named_pipe_daemon_worker(
    pipe_name: &str,
    staging_root: PathBuf,
    config: UplinkWorkerConfig,
    notify_scm_running: bool,
) -> Result<(), String> {
    let clock = SystemClock::new();
    let limits = embedded_limits().map_err(|e| e.to_string())?;
    let auth_profile = if config.protected {
        Profile::Protected
    } else {
        Profile::User
    };
    let connected = connect_verified_named_pipe_with(
        pipe_name,
        auth_profile,
        notify_scm_running,
        &limits,
        report_scm_state,
    )?;
    run_named_pipe_worker_session(
        connected,
        || UplinkWorkerState::with_config(staging_root, config, &clock).map_err(|e| e.to_string()),
        &limits,
        &clock,
    )
}

#[cfg(windows)]
fn connect_verified_named_pipe_with(
    pipe_name: &str,
    auth_profile: Profile,
    notify_scm_running: bool,
    limits: &EmbeddedLimits,
    scm_notify: impl FnOnce(ScmState, u32) -> Result<(), grdr_os_service::ServiceError>,
) -> Result<ConnectedNamedPipe, String> {
    use grdr_ipc_os::LocalEndpointAddress;
    use grdr_ipc_os::endpoint::WindowsPipeOpenPolicy;
    use grdr_ipc_os::transport::{Connector, IpcDeadline};
    use grdr_ipc_os::windows_pipe::WindowsNamedPipeConnector;
    use grdr_peer_os::win_peer::{
        current_filetime_100ns, probe_scm_services, read_windows_pipe_server,
    };
    use grdr_peer_os::win_worker_containment::daemon_client_identity_policy;

    let (daemon_names, client_policy) = daemon_client_identity_policy(auth_profile)
        .map_err(|e| format!("GRDR-UPLINK-0013: daemon identity policy failed: {e}"))?;
    let daemon_name_refs: Vec<&str> = daemon_names.iter().map(String::as_str).collect();
    let addr = LocalEndpointAddress::WindowsPipe {
        pipe_name: pipe_name.to_string(),
    };
    let pre_scm = probe_scm_services(&daemon_name_refs);
    let (handshake_timeout, read_timeout) = pipe_timeouts(limits);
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
        scm_notify(ScmState::Running, 0)
            .map_err(|e| format!("GRDR-UPLINK-0013: report SCM running failed: {e}"))?;
    }
    Ok(ConnectedNamedPipe {
        link,
        claims,
        connected_ticks,
        client_policy,
        auth_profile,
        handshake_timeout,
        read_timeout,
        max_frame_bytes: limits.max_frame_bytes,
    })
}

#[cfg(windows)]
fn run_named_pipe_worker_session(
    connected: ConnectedNamedPipe,
    init_state: impl FnOnce() -> Result<UplinkWorkerState, String>,
    limits: &EmbeddedLimits,
    clock: &SystemClock,
) -> Result<(), String> {
    let read_timeout = connected.read_timeout;
    let state = init_state()?;
    let chan = connected.finish_handshake()?;
    run_uplink_worker_channel(chan, state, read_timeout, limits, clock)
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
    read_timeout: Duration,
    limits: &EmbeddedLimits,
    clock: &SystemClock,
) -> Result<(), String> {
    let mut seq: u64 = 1;
    let mut timeout_elapsed_ms: u64 = 0;
    let read_step_ms = u64::try_from(read_timeout.as_millis())
        .unwrap_or(limits.read_timeout_ms)
        .max(1);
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
                timeout_elapsed_ms = timeout_elapsed_ms.saturating_add(read_step_ms);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    fn bind_test_uplink_pipe(
        tag: &str,
    ) -> (
        String,
        grdr_ipc_os::windows_pipe_server::WindowsNamedPipeAcceptor,
        ServerIdentityPolicy,
    ) {
        use grdr_ipc_os::windows_pipe_server::WindowsNamedPipeAcceptor;
        use grdr_os_service::pipe_dacl::{
            NamedPipeAccessRight, PipeSecurityProfile, build_named_pipe_dacl,
        };
        use grdr_peer_os::win_peer::current_process_sid;
        use grdr_peer_os::win_worker_containment::worker_server_identity_policy;
        use grdr_wire::windows_identity::WindowsServiceRole;

        let sid = current_process_sid().expect("current sid");
        let pipe_name = format!(
            r"\\.\pipe\grdr-uplink-test-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7().simple()
        );
        let dacl = build_named_pipe_dacl(
            &pipe_name,
            &PipeSecurityProfile::UserSession { user_sid: sid },
            &[
                NamedPipeAccessRight::FileReadData,
                NamedPipeAccessRight::FileWriteData,
                NamedPipeAccessRight::FileReadAttributes,
                NamedPipeAccessRight::ReadControl,
                NamedPipeAccessRight::Synchronize,
            ],
        )
        .expect("dacl");
        let acceptor =
            WindowsNamedPipeAcceptor::bind_single_instance(&pipe_name, &dacl.sddl).expect("bind");
        let policy = worker_server_identity_policy(Profile::User, WindowsServiceRole::Uplink)
            .expect("policy");
        (pipe_name, acceptor, policy)
    }

    #[cfg(windows)]
    #[test]
    fn two_phase_uplink_pipe_uses_handshake_timeout_then_restores_read_timeout() {
        use std::sync::{Arc, Mutex};

        use grdr_ipc_os::windows_pipe_server::WindowsServerPipeStream;
        use grdr_peer_os::win_peer::{
            current_filetime_100ns, current_process_sid, read_windows_pipe_client_pre,
            verify_windows_pipe_client_post_read,
        };
        use grdr_wire::messages::HelloFrame;
        use grdr_wire::peer_auth::{VerifiedPeer, accept_deferred_windows};

        let mut limits = embedded_limits().expect("limits");
        limits.scm_min_wait_ms = 50;
        limits.read_timeout_ms = 80;
        limits.child_startup_timeout_ms = 2_000;
        limits.child_hang_factor = 4;

        let (pipe_name, mut acceptor, server_policy) = bind_test_uplink_pipe("hs-timeout");
        let expected_pid = std::process::id();
        let expected_sid = current_process_sid().expect("sid");
        let phases = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let srv_phases = Arc::clone(&phases);
        let server_thread = std::thread::spawn(move || {
            let stream = acceptor.accept(Duration::from_secs(3)).expect("accept");
            let ipc = ProtoIpcStream::with_timeouts(
                stream,
                Duration::from_secs(3),
                Duration::from_secs(3),
            );
            let pending = accept_deferred_windows(ipc, current_filetime_100ns(), &server_policy)
                .expect("pending");
            let hook_phases = Arc::clone(&srv_phases);
            let (mut chan, _hello) = pending
                .first_frame_with_hooks(
                    EndpointServiceKind::ProviderUplink,
                    "",
                    0,
                    HandoverStage::Normal,
                    limits.max_frame_bytes,
                    Some(move |s: &mut ProtoIpcStream<WindowsServerPipeStream>| {
                        let (pre, proc_h) = read_windows_pipe_client_pre(
                            s.get_ref().borrowed_handle(),
                        )
                        .map_err(|e| {
                            Refusal::UnauthenticatedPeer(Evidence::MissingPeerToken {
                                detail: e.to_string(),
                            })
                        })?;
                        assert_eq!(pre.pid, expected_pid);
                        let post = verify_windows_pipe_client_post_read(
                            s.get_ref().borrowed_handle(),
                            &proc_h,
                            expected_pid,
                            &expected_sid,
                        )
                        .expect("verify client");
                        Ok(OsPeerClaims::Windows(post))
                    }),
                    Some(move |_peer: &VerifiedPeer, _hello: &HelloFrame| {
                        assert!(
                            hook_phases.lock().expect("lock").contains(&"worker_init"),
                            "HelloFrame arrived before worker_init completed"
                        );
                        std::thread::sleep(Duration::from_millis(180));
                        Ok(())
                    }),
                )
                .expect("first_frame");
            chan.stream_mut()
                .set_timeouts(Duration::from_secs(2), Duration::from_secs(2))
                .expect("server timeouts");
            chan.send_frame(WireFrame::with_payload(
                1,
                0,
                WirePayload::Heartbeat(HeartbeatFrame {
                    seq: 31,
                    monotonic_ms: 1,
                    rss_bytes: 0,
                    queue_depth: 0,
                    epoch: 1,
                }),
            ))
            .expect("send hb");
            let reply = chan.recv_frame().expect("recv hb");
            assert!(matches!(
                reply.payload,
                Some(WirePayload::Heartbeat(HeartbeatFrame { seq: 31, .. }))
            ));
            drop(chan);
        });

        let c_phases = Arc::clone(&phases);
        let connected = connect_verified_named_pipe_with(
            &pipe_name,
            Profile::User,
            true,
            &limits,
            move |state, code| {
                assert_eq!(state, ScmState::Running);
                assert_eq!(code, 0);
                c_phases.lock().expect("lock").push("scm_running");
                Ok(())
            },
        )
        .expect("phase 1 connect");
        assert_eq!(*phases.lock().expect("lock"), vec!["scm_running"]);

        let stage_base = ["LOCALAPPDATA", "USERPROFILE"]
            .into_iter()
            .find_map(|key| std::env::var_os(key).map(std::path::PathBuf::from))
            .filter(|p| p.is_absolute() && p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let stage = stage_base.join(format!(
            "grdr-uplink-ipc-test-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7().simple()
        ));
        let stage_cleanup = stage.clone();
        let clock = SystemClock::new();
        let init_clock = SystemClock::new();
        let init_phases = Arc::clone(&phases);
        let res = run_named_pipe_worker_session(
            connected,
            move || {
                std::thread::sleep(Duration::from_millis(160));
                init_phases.lock().expect("lock").push("worker_init");
                UplinkWorkerState::with_config(
                    stage.clone(),
                    UplinkWorkerConfig::default(),
                    &init_clock,
                )
                .map_err(|e| e.to_string())
            },
            &limits,
            &clock,
        );
        assert!(res.is_ok(), "uplink session failed: {res:?}");
        server_thread.join().expect("server thread");
        let _ = std::fs::remove_dir_all(&stage_cleanup);
    }

    #[cfg(windows)]
    #[test]
    fn uplink_init_failure_before_open_emits_no_hello_and_does_not_hang() {
        use std::time::Instant;

        use grdr_peer_os::win_peer::current_filetime_100ns;
        use grdr_wire::peer_auth::accept_deferred_windows;

        let mut limits = embedded_limits().expect("limits");
        limits.child_startup_timeout_ms = 2_000;
        let (pipe_name, mut acceptor, server_policy) = bind_test_uplink_pipe("init-fail");
        let (accepted_tx, accepted_rx) = std::sync::mpsc::sync_channel::<()>(1);

        let server_thread = std::thread::spawn(move || {
            let stream = acceptor.accept(Duration::from_secs(2)).expect("accept");
            let ipc = ProtoIpcStream::with_timeouts(
                stream,
                Duration::from_secs(2),
                Duration::from_secs(2),
            );
            let pending = accept_deferred_windows(ipc, current_filetime_100ns(), &server_policy)
                .expect("pending");
            let _ = accepted_tx.send(());
            let started = Instant::now();
            let err = pending
                .first_frame(
                    EndpointServiceKind::ProviderUplink,
                    "",
                    0,
                    HandoverStage::Normal,
                    limits.max_frame_bytes,
                )
                .expect_err("init failure before open must fail without HelloFrame");
            (err, started.elapsed())
        });

        let connected =
            connect_verified_named_pipe_with(&pipe_name, Profile::User, true, &limits, |_, _| {
                Ok(())
            })
            .expect("phase 1 connect");
        accepted_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("server accept");
        let clock = SystemClock::new();
        let res = run_named_pipe_worker_session(
            connected,
            || Err("simulated uplink init failure".to_owned()),
            &limits,
            &clock,
        );
        assert_eq!(res.err().as_deref(), Some("simulated uplink init failure"));
        let (err, elapsed) = server_thread.join().expect("server thread");
        assert!(elapsed < Duration::from_millis(800), "{elapsed:?}");
        assert!(
            !err.is_frame_timeout()
                && matches!(
                    err.evidence(),
                    grdr_wire::peer_auth::Evidence::FrameError { detail }
                        if detail.contains(grdr_wire::CODE_WIRE_IPC_END_OF_STREAM)
                            || detail.contains("end of stream")
                            || detail.contains("broken pipe")
                ),
            "expected EOF without HelloFrame, got: {:?} ({err})",
            err.evidence()
        );
    }
}
