// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Private named-pipe supervision link and Windows SCM lifecycle watch for `grdr-proxy`.

use std::io;
#[cfg(any(windows, test))]
use std::time::Duration;

#[cfg(any(windows, test))]
use grdr_wire::limits::EmbeddedLimits;
use grdr_wire::peer_auth::Profile;

#[cfg(windows)]
pub struct ConnectedSupervisionPipe {
    link: grdr_ipc_os::windows_pipe::WindowsNamedPipeLink,
    claims: grdr_wire::peer_auth::WindowsPeerClaims,
    connected_ticks: u64,
    client_policy: grdr_wire::peer_auth::ClientIdentityPolicy,
    profile: Profile,
    handshake_timeout: Duration,
    read_timeout: Duration,
    watchdog_ms: u64,
    max_frame_bytes: usize,
}

#[cfg(not(windows))]
pub struct ConnectedSupervisionPipe {
    _priv: (),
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
impl ConnectedSupervisionPipe {
    /// Completes `peer_auth::open` under the startup handshake timeout, restores steady-state
    /// frame timeouts, and spawns the daemon heartbeat watch thread.
    pub fn finish_handshake(self, shutdown_tx: tokio::sync::watch::Sender<bool>) -> io::Result<()> {
        let read_timeout = self.read_timeout;
        let watchdog_ms = self.watchdog_ms;
        let chan = self.finish_handshake_channel()?;
        spawn_supervision_loop(chan, read_timeout, watchdog_ms, shutdown_tx)
    }

    fn finish_handshake_channel(
        self,
    ) -> io::Result<
        grdr_wire::peer_auth::AuthenticatedChannel<
            grdr_ipc_os::proto_io::ProtoIpcStream<grdr_ipc_os::windows_pipe::WindowsNamedPipeLink>,
        >,
    > {
        use grdr_ipc_os::proto_io::ProtoIpcStream;
        use grdr_wire::frame::IPC_WIRE_VERSION;
        use grdr_wire::messages::{ChannelProfileKind, EndpointServiceKind, HelloFrame};
        use grdr_wire::peer_auth::{OsPeerClaims, open};

        use crate::CODE_PROXY_SCM_SUPERVISION;

        let map_scm = |context: &str, err: &dyn std::fmt::Display| {
            io::Error::other(format!("{CODE_PROXY_SCM_SUPERVISION}: {context}: {err}"))
        };
        let map_denied = |context: &str, err: &dyn std::fmt::Display| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{CODE_PROXY_SCM_SUPERVISION}: {context}: {err}"),
            )
        };

        let mut nonce = [0u8; 32];
        grdr_wire::fill_random_bytes(&mut nonce).map_err(|e| map_scm("nonce RNG", &e))?;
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
                service: EndpointServiceKind::ProviderProxy as i32,
                profile: if self.profile == Profile::Protected {
                    ChannelProfileKind::Protected as i32
                } else {
                    ChannelProfileKind::User as i32
                },
                client_nonce: nonce.to_vec(),
                pid: std::process::id(),
                capabilities: vec!["grdr-proxy".to_owned()],
            },
            self.max_frame_bytes,
        )
        .map_err(|e| map_denied("open daemon pipe", &e))?;
        chan.stream_mut()
            .set_timeouts(self.read_timeout, self.read_timeout)
            .map_err(|e| map_scm("set pipe read timeout", &e))?;
        Ok(chan)
    }
}

#[cfg(not(windows))]
impl ConnectedSupervisionPipe {
    pub fn finish_handshake(
        self,
        _shutdown_tx: tokio::sync::watch::Sender<bool>,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows named pipe supervision unavailable on non-Windows host",
        ))
    }
}

#[cfg(any(windows, test))]
fn pipe_timeouts(limits: &EmbeddedLimits) -> (Duration, Duration, u64) {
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
        watchdog_ms,
    )
}

/// Connects to the daemon's single-instance private supervision pipe, verifies the server pipe
/// identity, and reports SCM `Running` before local listener initialization completes.
#[cfg(windows)]
pub fn connect_pipe_supervision(
    pipe_name: String,
    profile: Profile,
    notify_scm_running: bool,
) -> io::Result<ConnectedSupervisionPipe> {
    let limits = grdr_wire::limits::embedded_limits().map_err(|e| {
        io::Error::other(format!(
            "{}: embedded limits: {e}",
            crate::CODE_PROXY_SCM_SUPERVISION
        ))
    })?;
    connect_pipe_supervision_with(
        pipe_name,
        profile,
        notify_scm_running,
        &limits,
        grdr_os_service::win_scm::report_scm_state,
    )
}

#[cfg(windows)]
fn connect_pipe_supervision_with(
    pipe_name: String,
    profile: Profile,
    notify_scm_running: bool,
    limits: &EmbeddedLimits,
    scm_notify: impl FnOnce(
        grdr_os_service::win_scm::ScmState,
        u32,
    ) -> Result<(), grdr_os_service::ServiceError>,
) -> io::Result<ConnectedSupervisionPipe> {
    use grdr_ipc_os::LocalEndpointAddress;
    use grdr_ipc_os::endpoint::WindowsPipeOpenPolicy;
    use grdr_ipc_os::transport::{Connector, IpcDeadline};
    use grdr_ipc_os::windows_pipe::WindowsNamedPipeConnector;
    use grdr_os_service::win_scm::ScmState;
    use grdr_peer_os::win_peer::{
        current_filetime_100ns, probe_scm_services, read_windows_pipe_server,
    };
    use grdr_peer_os::win_worker_containment::daemon_client_identity_policy;

    use crate::CODE_PROXY_SCM_SUPERVISION;

    let map_scm = |context: &str, err: &dyn std::fmt::Display| {
        io::Error::other(format!("{CODE_PROXY_SCM_SUPERVISION}: {context}: {err}"))
    };
    let map_denied = |context: &str, err: &dyn std::fmt::Display| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{CODE_PROXY_SCM_SUPERVISION}: {context}: {err}"),
        )
    };

    let (handshake_timeout, read_timeout, watchdog_ms) = pipe_timeouts(limits);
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
        scm_notify(ScmState::Running, 0).map_err(|e| map_scm("report SCM running", &e))?;
    }
    Ok(ConnectedSupervisionPipe {
        link,
        claims,
        connected_ticks,
        client_policy,
        profile,
        handshake_timeout,
        read_timeout,
        watchdog_ms,
        max_frame_bytes: limits.max_frame_bytes,
    })
}

#[cfg(windows)]
fn spawn_supervision_loop(
    mut chan: grdr_wire::peer_auth::AuthenticatedChannel<
        grdr_ipc_os::proto_io::ProtoIpcStream<grdr_ipc_os::windows_pipe::WindowsNamedPipeLink>,
    >,
    read_timeout: Duration,
    watchdog_ms: u64,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
) -> io::Result<()> {
    use grdr_os_clock::{Clock, SystemClock};
    use grdr_os_service::current_process_rss_bytes;
    use grdr_os_service::unix_control::shutdown_requested;
    use grdr_wire::frame::{WireFrame, WirePayload};
    use grdr_wire::messages::HeartbeatFrame;
    use grdr_wire::peer_auth::{Evidence, Refusal};
    use grdr_wire::{CODE_WIRE_IPC_END_OF_STREAM, CODE_WIRE_IPC_TIMED_OUT};

    use crate::CODE_PROXY_SCM_SUPERVISION;

    let read_step_ms = u64::try_from(read_timeout.as_millis()).unwrap_or(1).max(1);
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
                        timeout_elapsed_ms = timeout_elapsed_ms.saturating_add(read_step_ms);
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
        .map_err(|e| {
            io::Error::other(format!(
                "{CODE_PROXY_SCM_SUPERVISION}: spawn proxy pipe thread: {e}"
            ))
        })
}

#[cfg(not(windows))]
pub fn connect_pipe_supervision(
    _pipe_name: String,
    _profile: Profile,
    _notify_scm_running: bool,
) -> io::Result<ConnectedSupervisionPipe> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows named pipe supervision unavailable on non-Windows host",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    fn bind_test_proxy_pipe(
        tag: &str,
    ) -> (
        String,
        grdr_ipc_os::windows_pipe_server::WindowsNamedPipeAcceptor,
        grdr_wire::peer_auth::ServerIdentityPolicy,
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
            r"\\.\pipe\grdr-proxy-test-{tag}-{}-{}",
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
        let policy = worker_server_identity_policy(Profile::User, WindowsServiceRole::Proxy)
            .expect("policy");
        (pipe_name, acceptor, policy)
    }

    #[cfg(windows)]
    #[test]
    fn two_phase_proxy_supervision_uses_handshake_timeout_then_restores_read_timeout() {
        use std::sync::{Arc, Mutex};

        use grdr_ipc_os::proto_io::{ProtoIpcStream, ProtoTransportIo};
        use grdr_ipc_os::windows_pipe_server::WindowsServerPipeStream;
        use grdr_os_service::win_scm::ScmState;
        use grdr_peer_os::win_peer::{
            current_filetime_100ns, current_process_sid, read_windows_pipe_client_pre,
            verify_windows_pipe_client_post_read,
        };
        use grdr_wire::frame::{WireFrame, WirePayload};
        use grdr_wire::messages::{EndpointServiceKind, HandoverStage, HeartbeatFrame, HelloFrame};
        use grdr_wire::peer_auth::{OsPeerClaims, Refusal, VerifiedPeer, accept_deferred_windows};

        let mut limits = grdr_wire::limits::embedded_limits().expect("limits");
        limits.scm_min_wait_ms = 50;
        limits.read_timeout_ms = 80;
        limits.child_startup_timeout_ms = 2_000;
        limits.child_hang_factor = 4;

        let (pipe_name, mut acceptor, server_policy) = bind_test_proxy_pipe("hs-timeout");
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
                    EndpointServiceKind::ProviderProxy,
                    "",
                    0,
                    HandoverStage::Normal,
                    limits.max_frame_bytes,
                    Some(move |s: &mut ProtoIpcStream<WindowsServerPipeStream>| {
                        let (pre, proc_h) = read_windows_pipe_client_pre(
                            s.get_ref().borrowed_handle(),
                        )
                        .map_err(|e| {
                            Refusal::UnauthenticatedPeer(
                                grdr_wire::peer_auth::Evidence::MissingPeerToken {
                                    detail: e.to_string(),
                                },
                            )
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
                            hook_phases
                                .lock()
                                .expect("lock")
                                .contains(&"listeners_bound"),
                            "HelloFrame arrived before listener bind completed"
                        );
                        // Delay ReadyFrame past read_timeout (80ms) to verify handshake_timeout (2s) is active.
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
                    seq: 21,
                    monotonic_ms: 1,
                    rss_bytes: 0,
                    queue_depth: 0,
                    epoch: 3,
                }),
            ))
            .expect("send hb");
            let reply = chan.recv_frame().expect("recv hb");
            assert!(matches!(
                reply.payload,
                Some(WirePayload::Heartbeat(HeartbeatFrame {
                    seq: 21,
                    epoch: 3,
                    ..
                }))
            ));
            drop(chan);
        });

        let c_phases = Arc::clone(&phases);
        let connected = connect_pipe_supervision_with(
            pipe_name,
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
        std::thread::sleep(Duration::from_millis(120));
        phases.lock().expect("lock").push("listeners_bound");

        let mut chan = connected.finish_handshake_channel().expect("open");
        assert_eq!(
            chan.stream_mut().get_ref().read_timeout(),
            Duration::from_millis(80)
        );
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        spawn_supervision_loop(
            chan,
            Duration::from_millis(80),
            limits.daemon_heartbeat_watchdog_ms(),
            shutdown_tx,
        )
        .expect("spawn loop");

        server_thread.join().expect("server thread");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !*shutdown_rx.borrow() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
            let _ = shutdown_rx.has_changed();
        }
        assert!(*shutdown_rx.borrow(), "EOF must signal proxy shutdown");
    }

    #[cfg(windows)]
    #[test]
    fn proxy_init_failure_before_handshake_emits_no_hello_and_does_not_hang() {
        use std::time::Instant;

        use grdr_ipc_os::proto_io::ProtoIpcStream;
        use grdr_peer_os::win_peer::current_filetime_100ns;
        use grdr_wire::messages::{EndpointServiceKind, HandoverStage};
        use grdr_wire::peer_auth::accept_deferred_windows;

        let mut limits = grdr_wire::limits::embedded_limits().expect("limits");
        limits.child_startup_timeout_ms = 2_000;
        let (pipe_name, mut acceptor, server_policy) = bind_test_proxy_pipe("init-fail");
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
                    EndpointServiceKind::ProviderProxy,
                    "",
                    0,
                    HandoverStage::Normal,
                    limits.max_frame_bytes,
                )
                .expect_err("drop before handshake must fail without HelloFrame");
            (err, started.elapsed())
        });

        let connected =
            connect_pipe_supervision_with(pipe_name, Profile::User, true, &limits, |_, _| Ok(()))
                .expect("phase 1 connect");
        accepted_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("server accept");
        drop(connected);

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
