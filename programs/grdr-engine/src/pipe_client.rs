// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Verified named-pipe connection and SCM service dispatch helpers for `grdr-engine`.

use std::path::PathBuf;
use std::time::Duration;

#[cfg(windows)]
use clap::Parser;
use grdr_model::{InstallProfile, Mode};
#[cfg(windows)]
use grdr_os_service::win_scm::{ScmState, report_scm_state, try_dispatch_service_with_args};
#[cfg(windows)]
use grdr_wire::windows_identity::{DeclaredWindowsIdentities, WindowsServiceRole};

use crate::types::{Args, EngineError};
#[cfg(windows)]
use crate::types::{parse_install_profile, resolve_default_detect_mode};

pub(crate) struct ResolvedEngineConfig {
    pub(crate) device_id: String,
    pub(crate) max_sessions: usize,
    pub(crate) profile: InstallProfile,
    pub(crate) detect_mode: Mode,
    pub(crate) infer_bin: Option<PathBuf>,
    pub(crate) ipc_pipe: Option<String>,
    pub(crate) notify_scm_running: bool,
}

#[cfg(windows)]
pub(crate) struct ConnectedNamedPipe {
    link: grdr_ipc_os::windows_pipe::WindowsNamedPipeLink,
    claims: grdr_wire::peer_auth::WindowsPeerClaims,
    connected_ticks: u64,
    client_policy: grdr_wire::peer_auth::ClientIdentityPolicy,
    auth_profile: grdr_wire::peer_auth::Profile,
    capabilities: Vec<String>,
    handshake_timeout: Duration,
    read_timeout: Duration,
    max_frame_bytes: usize,
}

#[cfg(not(windows))]
pub(crate) struct ConnectedNamedPipe {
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
impl ConnectedNamedPipe {
    /// Completes `peer_auth::open`, restores steady-state frame timeouts, and lowers process
    /// integrity to Low IL after engine initialization finishes.
    pub(crate) fn finish_handshake(
        self,
    ) -> Result<
        grdr_wire::peer_auth::AuthenticatedChannel<
            grdr_ipc_os::proto_io::ProtoIpcStream<grdr_ipc_os::WindowsNamedPipeLink>,
        >,
        EngineError,
    > {
        self.finish_handshake_with(
            grdr_peer_os::win_worker_containment::lower_engine_to_low_integrity,
        )
    }

    fn finish_handshake_with(
        self,
        lower_integrity: impl FnOnce() -> Result<(), grdr_peer_os::PeerError>,
    ) -> Result<
        grdr_wire::peer_auth::AuthenticatedChannel<
            grdr_ipc_os::proto_io::ProtoIpcStream<grdr_ipc_os::WindowsNamedPipeLink>,
        >,
        EngineError,
    > {
        use grdr_ipc_os::proto_io::ProtoIpcStream;
        use grdr_wire::frame::IPC_WIRE_VERSION;
        use grdr_wire::messages::{ChannelProfileKind, EndpointServiceKind, HelloFrame};
        use grdr_wire::peer_auth::{OsPeerClaims, Profile, open};

        let mut nonce = [0u8; 32];
        grdr_wire::fill_random_bytes(&mut nonce)
            .map_err(|err| EngineError::IpcFrame(err.to_string()))?;
        let stream = ProtoIpcStream::with_timeouts(
            self.link,
            self.handshake_timeout,
            self.handshake_timeout,
        );
        let (mut channel, _ready) = open(
            stream,
            &OsPeerClaims::Windows(self.claims),
            self.connected_ticks,
            &self.client_policy,
            HelloFrame {
                protocol_version: IPC_WIRE_VERSION,
                service: EndpointServiceKind::ProviderEngine as i32,
                profile: if self.auth_profile == Profile::Protected {
                    ChannelProfileKind::Protected as i32
                } else {
                    ChannelProfileKind::User as i32
                },
                client_nonce: nonce.to_vec(),
                pid: std::process::id(),
                capabilities: self.capabilities,
            },
            self.max_frame_bytes,
        )
        .map_err(|err| EngineError::PeerRejected(err.to_string()))?;
        channel
            .stream_mut()
            .set_timeouts(self.read_timeout, self.read_timeout)
            .map_err(|err| EngineError::IpcFrame(err.to_string()))?;
        lower_integrity()
            .map_err(|err| EngineError::PeerRejected(format!("engine low integrity: {err}")))?;
        Ok(channel)
    }
}

#[cfg(not(windows))]
impl ConnectedNamedPipe {
    pub(crate) fn finish_handshake(
        self,
    ) -> Result<
        grdr_wire::peer_auth::AuthenticatedChannel<
            grdr_ipc_os::proto_io::ProtoIpcStream<
                grdr_ipc_os::proto_io::DuplexPipe<std::fs::File, std::fs::File>,
            >,
        >,
        EngineError,
    > {
        Err(EngineError::PeerRejected(
            "Windows named pipe mode unavailable on non-Windows host".to_owned(),
        ))
    }
}

/// Returns `(handshake_timeout, read_timeout)` derived from embedded `[endpoint.ipc]` bounds.
#[must_use]
pub(crate) fn pipe_timeouts(limits: &grdr_wire::limits::EmbeddedLimits) -> (Duration, Duration) {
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

#[cfg(windows)]
pub(crate) fn try_run_as_scm_service(
    base_args: &Args,
    base_profile: InstallProfile,
    base_detect: Mode,
) -> Result<Option<Result<(), EngineError>>, EngineError> {
    use grdr_peer_os::win_worker_containment::should_dispatch_as_scm_worker;

    if !should_dispatch_as_scm_worker(
        WindowsServiceRole::Engine,
        base_args.service,
        base_args.ipc_pipe.as_deref(),
    ) {
        return Ok(None);
    }
    let service_name = DeclaredWindowsIdentities::embedded()
        .map_err(EngineError::PeerRejected)?
        .service(WindowsServiceRole::Engine)
        .map(|svc| svc.service_name.clone())
        .ok_or_else(|| EngineError::PeerRejected("missing declared engine SCM name".to_owned()))?;
    let fallback_device_id = base_args.device_id.clone();
    let fallback_infer = base_args.infer_bin.clone();
    let fallback_max_sessions = base_args.max_sessions;
    let defaults = grdr_wire::defaults::load_effective_defaults()
        .map_err(|err| EngineError::PeerRejected(err.to_string()))?;
    let fallback_detect_arg = base_args.detect_mode.clone();
    let service_label = service_name.clone();

    let outcome = try_dispatch_service_with_args(&service_name, move |scm_args| {
        let argv = std::iter::once("grdr-engine".to_owned()).chain(scm_args);
        let parsed = Args::try_parse_from(argv).map_err(|err| {
            grdr_os_service::ServiceError::NotifyFailed(format!(
                "invalid SCM start arguments for {service_label}: {err}"
            ))
        })?;
        let Some(pipe_name) = parsed.ipc_pipe.clone() else {
            return Err(grdr_os_service::ServiceError::NotifyFailed(format!(
                "{service_label} started by SCM without --ipc-pipe"
            )));
        };
        let eff_profile = match parsed.profile.as_deref() {
            Some(raw) => parse_install_profile(Some(raw), &defaults)
                .map_err(|e| grdr_os_service::ServiceError::NotifyFailed(e.to_string()))?,
            None => base_profile,
        };
        let eff_detect = if parsed.detect_mode.is_some() {
            resolve_default_detect_mode(eff_profile, parsed.detect_mode.as_deref(), &defaults)
                .map_err(|e| grdr_os_service::ServiceError::NotifyFailed(e.to_string()))?
        } else if fallback_detect_arg.is_some() || parsed.profile.is_some() {
            resolve_default_detect_mode(eff_profile, fallback_detect_arg.as_deref(), &defaults)
                .map_err(|e| grdr_os_service::ServiceError::NotifyFailed(e.to_string()))?
        } else {
            base_detect
        };
        let device_id =
            if parsed.device_id == "local-endpoint" && fallback_device_id != "local-endpoint" {
                fallback_device_id
            } else {
                parsed.device_id
            };
        let cfg = ResolvedEngineConfig {
            device_id,
            max_sessions: if parsed.max_sessions == crate::types::DEFAULT_MAX_ENGINE_SESSIONS {
                fallback_max_sessions
            } else {
                parsed.max_sessions
            },
            profile: eff_profile,
            detect_mode: eff_detect,
            infer_bin: parsed.infer_bin.or(fallback_infer),
            ipc_pipe: Some(pipe_name),
            notify_scm_running: true,
        };
        run_resolved_pipe_loop(cfg)
            .map_err(|err| grdr_os_service::ServiceError::NotifyFailed(err.to_string()))
    });
    match outcome {
        Ok(grdr_os_service::win_scm::ScmDispatchOutcome::NotStartedByScm) => Ok(None),
        Ok(grdr_os_service::win_scm::ScmDispatchOutcome::Dispatched) => Ok(Some(Ok(()))),
        Err(err) => Ok(Some(Err(EngineError::PeerRejected(err.to_string())))),
    }
}

#[cfg(not(windows))]
pub(crate) fn try_run_as_scm_service(
    _base_args: &Args,
    _base_profile: InstallProfile,
    _base_detect: Mode,
) -> Result<Option<Result<(), EngineError>>, EngineError> {
    Ok(None)
}

pub(crate) fn run_resolved_pipe_loop(cfg: ResolvedEngineConfig) -> Result<(), EngineError> {
    let pipe_name = cfg
        .ipc_pipe
        .as_deref()
        .ok_or_else(|| EngineError::PeerRejected("missing --ipc-pipe".to_owned()))?;
    let limits = grdr_wire::limits::embedded_limits()
        .map_err(|err| EngineError::IpcFrame(err.to_string()))?;
    let connected = connect_verified_named_pipe(
        pipe_name,
        cfg.profile,
        cfg.notify_scm_running,
        cfg.infer_bin.is_some(),
        &limits,
    )?;
    crate::run_authenticated_engine_loop(
        &cfg.device_id,
        cfg.max_sessions,
        cfg.profile,
        cfg.detect_mode,
        cfg.infer_bin,
        limits.max_frame_bytes,
        move || connected.finish_handshake(),
    )
}

#[cfg(windows)]
pub(crate) fn connect_verified_named_pipe(
    pipe_name: &str,
    profile: InstallProfile,
    notify_scm_running: bool,
    allow_child_processes: bool,
    limits: &grdr_wire::limits::EmbeddedLimits,
) -> Result<ConnectedNamedPipe, EngineError> {
    connect_verified_named_pipe_with(
        pipe_name,
        profile,
        notify_scm_running,
        allow_child_processes,
        limits,
        grdr_peer_os::win_worker_containment::apply_engine_mitigations,
        report_scm_state,
    )
}

#[cfg(windows)]
fn connect_verified_named_pipe_with(
    pipe_name: &str,
    profile: InstallProfile,
    notify_scm_running: bool,
    allow_child_processes: bool,
    limits: &grdr_wire::limits::EmbeddedLimits,
    mitigate: impl FnOnce(
        bool,
    ) -> Result<
        grdr_peer_os::win_worker_containment::EngineContainmentReport,
        grdr_peer_os::PeerError,
    >,
    scm_notify: impl FnOnce(ScmState, u32) -> Result<(), grdr_os_service::ServiceError>,
) -> Result<ConnectedNamedPipe, EngineError> {
    use grdr_ipc_os::LocalEndpointAddress;
    use grdr_ipc_os::endpoint::WindowsPipeOpenPolicy;
    use grdr_ipc_os::transport::{Connector, IpcDeadline};
    use grdr_ipc_os::windows_pipe::WindowsNamedPipeConnector;
    use grdr_peer_os::win_peer::{
        current_filetime_100ns, probe_scm_services, read_windows_pipe_server,
    };
    use grdr_peer_os::win_worker_containment::daemon_client_identity_policy;
    use grdr_wire::peer_auth::Profile;

    let containment = mitigate(allow_child_processes)
        .map_err(|err| EngineError::PeerRejected(format!("engine mitigations: {err}")))?;

    let auth_profile = if profile == InstallProfile::Protected {
        Profile::Protected
    } else {
        Profile::User
    };
    let (daemon_names, client_policy) = daemon_client_identity_policy(auth_profile)
        .map_err(|err| EngineError::PeerRejected(err.to_string()))?;
    let daemon_name_refs: Vec<&str> = daemon_names.iter().map(String::as_str).collect();
    let addr = LocalEndpointAddress::WindowsPipe {
        pipe_name: pipe_name.to_owned(),
    };
    let pre_scm = probe_scm_services(&daemon_name_refs);
    let (handshake_timeout, read_timeout) = pipe_timeouts(limits);
    let connect_deadline =
        IpcDeadline::from_millis_capped(limits.child_startup_timeout_ms, limits.scm_max_wait_ms);
    let link = WindowsNamedPipeConnector::with_policy(WindowsPipeOpenPolicy::default())
        .connect(&addr, connect_deadline, &SystemTimestampSource)
        .map_err(|err| EngineError::IpcFrame(err.to_string()))?;
    let claims = read_windows_pipe_server(
        link.borrowed_handle(),
        auth_profile,
        &daemon_name_refs,
        &pre_scm,
    )
    .map_err(|err| EngineError::PeerRejected(err.to_string()))?;
    let connected_ticks = current_filetime_100ns();
    let mut capabilities = vec!["grdr-engine".to_owned()];
    if let Some(partial) = containment.joined_reason() {
        capabilities.push(format!("sandbox-partial:{partial}"));
    }
    if notify_scm_running {
        scm_notify(ScmState::Running, 0)
            .map_err(|err| EngineError::PeerRejected(err.to_string()))?;
    }
    Ok(ConnectedNamedPipe {
        link,
        claims,
        connected_ticks,
        client_policy,
        auth_profile,
        capabilities,
        handshake_timeout,
        read_timeout,
        max_frame_bytes: limits.max_frame_bytes,
    })
}

#[cfg(not(windows))]
pub(crate) fn connect_verified_named_pipe(
    _pipe_name: &str,
    _profile: InstallProfile,
    _notify_scm_running: bool,
    _allow_child_processes: bool,
    _limits: &grdr_wire::limits::EmbeddedLimits,
) -> Result<ConnectedNamedPipe, EngineError> {
    Err(EngineError::PeerRejected(
        "Windows named pipe mode unavailable on non-Windows host".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use super::*;

    #[cfg(windows)]
    const SUBPROC_ENV: &str = "GRDR_TEST_ENGINE_TWO_PHASE_PIPE";
    #[cfg(windows)]
    const SUBPROC_PIPE_ENV: &str = "GRDR_TEST_ENGINE_TWO_PHASE_PIPE_NAME";

    #[cfg(windows)]
    fn bind_test_pipe(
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
        use grdr_wire::peer_auth::Profile;

        static PIPE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let my_sid = current_process_sid().expect("current sid");
        let seq = PIPE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pipe_name = format!(
            r"\\.\pipe\grdr-engine-test-{tag}-{}-{seq}",
            std::process::id(),
        );
        let dacl = build_named_pipe_dacl(
            &pipe_name,
            &PipeSecurityProfile::UserSession { user_sid: my_sid },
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
        let server_policy =
            worker_server_identity_policy(Profile::User, WindowsServiceRole::Engine)
                .expect("server policy");
        (pipe_name, acceptor, server_policy)
    }

    #[cfg(windows)]
    #[test]
    fn two_phase_pipe_orders_connect_scm_init_open_timeouts_integrity_and_loop() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        use grdr_ipc_os::proto_io::{ProtoIpcStream, ProtoTransportIo};
        use grdr_ipc_os::windows_pipe_server::WindowsServerPipeStream;
        use grdr_peer_os::win_peer::{
            current_filetime_100ns, current_process_sid, read_windows_pipe_client_pre,
            verify_windows_pipe_client_post_read,
        };
        use grdr_peer_os::win_worker_containment::EngineContainmentReport;
        use grdr_wire::frame::{WireFrame, WirePayload};
        use grdr_wire::messages::{EndpointServiceKind, HandoverStage, HeartbeatFrame, HelloFrame};
        use grdr_wire::peer_auth::{OsPeerClaims, Refusal, VerifiedPeer, accept_deferred_windows};

        let mut limits = grdr_wire::limits::embedded_limits().expect("embedded limits");
        limits.scm_min_wait_ms = 50;
        limits.read_timeout_ms = 80;
        limits.child_startup_timeout_ms = 2_000;
        limits.child_hang_factor = 4;

        let (pipe_name, mut acceptor, server_policy) = bind_test_pipe("phase-order");
        let expected_pid = std::process::id();
        let expected_sid = current_process_sid().expect("sid");
        let phases = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let recv_timed_out = Arc::new(AtomicBool::new(false));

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
            let (mut chan, hello) = pending
                .first_frame_with_hooks(
                    EndpointServiceKind::ProviderEngine,
                    "",
                    1,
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
                        let recorded = hook_phases.lock().expect("lock").clone();
                        assert!(
                            recorded.contains(&"engine_init"),
                            "HelloFrame arrived before engine_init completed: {recorded:?}"
                        );
                        // Delay ReadyFrame longer than read_timeout (80ms) to prove open() uses handshake_timeout.
                        std::thread::sleep(Duration::from_millis(180));
                        Ok(())
                    }),
                )
                .expect("first_frame");
            assert!(
                hello.capabilities.iter().any(|c| c == "grdr-engine"),
                "{:?}",
                hello.capabilities
            );
            chan.stream_mut()
                .set_timeouts(Duration::from_secs(2), Duration::from_secs(2))
                .expect("server io timeout");
            chan.send_frame(WireFrame::with_payload(
                1,
                0,
                WirePayload::Heartbeat(HeartbeatFrame {
                    seq: 11,
                    monotonic_ms: 1,
                    rss_bytes: 0,
                    queue_depth: 0,
                    epoch: 1,
                }),
            ))
            .expect("send heartbeat");
            let reply = chan.recv_frame().expect("recv heartbeat reply");
            assert!(matches!(
                reply.payload,
                Some(WirePayload::Heartbeat(HeartbeatFrame { seq: 11, .. }))
            ));
            // Pause longer than client read_timeout (80ms) so client observes GRDR-WIRE-0037 before EOF.
            std::thread::sleep(Duration::from_millis(200));
            drop(chan);
        });

        let c_phases = Arc::clone(&phases);
        let c_phases_scm = Arc::clone(&phases);
        let connected = connect_verified_named_pipe_with(
            &pipe_name,
            InstallProfile::User,
            true,
            false,
            &limits,
            move |_allow_child| {
                c_phases.lock().expect("lock").push("apply_mitigations");
                Ok(EngineContainmentReport::default())
            },
            move |state, code| {
                assert_eq!(state, ScmState::Running);
                assert_eq!(code, 0);
                c_phases_scm
                    .lock()
                    .expect("lock")
                    .push("report_scm_running");
                Ok(())
            },
        )
        .expect("phase 1 connect");
        assert_eq!(
            *phases.lock().expect("lock"),
            vec!["apply_mitigations", "report_scm_running"]
        );

        let init_phases = Arc::clone(&phases);
        let hs_phases = Arc::clone(&phases);
        let il_phases = Arc::clone(&phases);
        let probe_timeout = Arc::clone(&recv_timed_out);
        let res = crate::run_authenticated_engine_loop_with_init(
            move |mono, wall| {
                assert_eq!(
                    *init_phases.lock().expect("lock"),
                    vec!["apply_mitigations", "report_scm_running"]
                );
                // Delay longer than read_timeout (80ms) before handshake runs.
                std::thread::sleep(Duration::from_millis(160));
                init_phases.lock().expect("lock").push("engine_init");
                crate::pipeline::StatelessEngine::new(
                    "test-device".to_owned(),
                    4,
                    mono,
                    wall,
                    InstallProfile::User,
                    Mode::Watch,
                    None,
                )
            },
            move || {
                hs_phases.lock().expect("lock").push("open_start");
                let mut chan = connected.finish_handshake_with(move || {
                    il_phases.lock().expect("lock").push("lower_low_integrity");
                    Ok(())
                })?;
                assert_eq!(
                    chan.stream_mut().get_ref().read_timeout(),
                    Duration::from_millis(80)
                );
                hs_phases.lock().expect("lock").push("set_read_timeout");
                // Verify recv_frame hits the lowered 80ms read_timeout before returning to the frame loop.
                let hb = chan.recv_frame().expect("initial heartbeat");
                let Some(WirePayload::Heartbeat(hb)) = hb.payload else {
                    panic!("expected heartbeat frame, got {hb:?}");
                };
                chan.send_frame(WireFrame::with_payload(
                    1,
                    0,
                    WirePayload::Heartbeat(HeartbeatFrame {
                        seq: hb.seq,
                        monotonic_ms: 1,
                        rss_bytes: 1,
                        queue_depth: 0,
                        epoch: 1,
                    }),
                ))
                .expect("send hb reply");
                hs_phases.lock().expect("lock").push("heartbeat_replied");
                let timeout_err = chan
                    .recv_frame()
                    .expect_err("silent server must trigger lowered read_timeout");
                assert!(timeout_err.is_frame_timeout(), "{timeout_err:?}");
                probe_timeout.store(true, Ordering::SeqCst);
                Ok(chan)
            },
            limits.max_frame_bytes,
        );
        assert!(res.is_ok(), "engine loop failed: {res:?}");
        server_thread.join().expect("server thread");
        assert!(recv_timed_out.load(Ordering::SeqCst));
        assert_eq!(
            *phases.lock().expect("lock"),
            vec![
                "apply_mitigations",
                "report_scm_running",
                "engine_init",
                "open_start",
                "lower_low_integrity",
                "set_read_timeout",
                "heartbeat_replied",
            ]
        );
    }

    #[cfg(windows)]
    #[test]
    fn engine_init_failure_before_open_emits_no_hello_and_does_not_hang() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Instant;

        use grdr_ipc_os::proto_io::ProtoIpcStream;
        use grdr_peer_os::win_peer::current_filetime_100ns;
        use grdr_peer_os::win_worker_containment::EngineContainmentReport;
        use grdr_wire::messages::{EndpointServiceKind, HandoverStage};
        use grdr_wire::peer_auth::accept_deferred_windows;

        let mut limits = grdr_wire::limits::embedded_limits().expect("embedded limits");
        limits.child_startup_timeout_ms = 2_000;
        let (pipe_name, mut acceptor, server_policy) = bind_test_pipe("init-fail");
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
                    EndpointServiceKind::ProviderEngine,
                    "",
                    1,
                    HandoverStage::Normal,
                    limits.max_frame_bytes,
                )
                .expect_err("init failure before open must fail handshake without HelloFrame");
            (err, started.elapsed())
        });

        let connected = connect_verified_named_pipe_with(
            &pipe_name,
            InstallProfile::User,
            true,
            false,
            &limits,
            |_| Ok(EngineContainmentReport::default()),
            |_, _| Ok(()),
        )
        .expect("phase 1 connect");
        accepted_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("server accept");

        let handshake_called = Arc::new(AtomicBool::new(false));
        let hs_flag = Arc::clone(&handshake_called);
        let loop_res = crate::run_authenticated_engine_loop_with_init(
            |_mono, _wall| {
                Err(EngineError::SelfTestFailed(
                    "simulated init failure".to_owned(),
                ))
            },
            move || {
                hs_flag.store(true, Ordering::SeqCst);
                connected.finish_handshake_with(|| Ok(()))
            },
            limits.max_frame_bytes,
        );
        assert!(matches!(loop_res, Err(EngineError::SelfTestFailed(_))));
        assert!(
            !handshake_called.load(Ordering::SeqCst),
            "finish_handshake must not execute when engine init fails"
        );
        let (srv_err, elapsed) = server_thread.join().expect("server thread");
        assert!(
            elapsed < Duration::from_millis(800),
            "server must observe EOF promptly without hanging for startup timeout: {elapsed:?}"
        );
        assert!(
            !srv_err.is_frame_timeout()
                && matches!(
                    srv_err.evidence(),
                    grdr_wire::peer_auth::Evidence::FrameError { detail }
                        if detail.contains(grdr_wire::CODE_WIRE_IPC_END_OF_STREAM)
                            || detail.contains("end of stream")
                            || detail.contains("broken pipe")
                ),
            "expected EOF without HelloFrame, got: {:?} ({srv_err})",
            srv_err.evidence()
        );
    }

    #[cfg(windows)]
    #[test]
    fn subprocess_real_two_phase_pipe_connect_init_handshake_and_low_il() {
        use grdr_ipc_os::proto_io::ProtoIpcStream;
        use grdr_ipc_os::windows_pipe_server::WindowsServerPipeStream;
        use grdr_peer_os::win_peer::{
            current_filetime_100ns, current_process_sid, read_windows_pipe_client_pre,
            verify_windows_pipe_client_post_read,
        };
        use grdr_wire::frame::{WireFrame, WirePayload};
        use grdr_wire::messages::{EndpointServiceKind, HandoverStage, HeartbeatFrame};
        use grdr_wire::peer_auth::{OsPeerClaims, Refusal, accept_deferred_windows};

        if std::env::var_os(SUBPROC_ENV).is_some() {
            let pipe_name = std::env::var(SUBPROC_PIPE_ENV).expect("subproc pipe env");
            let limits = grdr_wire::limits::embedded_limits().expect("limits");
            let connected = connect_verified_named_pipe(
                &pipe_name,
                InstallProfile::User,
                false,
                false,
                &limits,
            )
            .expect("child connect_verified_named_pipe");
            crate::run_authenticated_engine_loop(
                "subproc-dev",
                4,
                InstallProfile::User,
                Mode::Watch,
                None,
                limits.max_frame_bytes,
                move || connected.finish_handshake(),
            )
            .expect("child run_authenticated_engine_loop");
            return;
        }

        let (pipe_name, mut acceptor, server_policy) = bind_test_pipe("subproc");
        let expected_sid = current_process_sid().expect("sid");
        let exe = std::env::current_exe().expect("current exe");
        let mut child = std::process::Command::new(exe)
            .args([
                "--exact",
                "pipe_client::tests::subprocess_real_two_phase_pipe_connect_init_handshake_and_low_il",
                "--nocapture",
            ])
            .env(SUBPROC_ENV, "1")
            .env(SUBPROC_PIPE_ENV, &pipe_name)
            .spawn()
            .expect("spawn child");
        let child_pid = child.id();

        let stream = acceptor.accept(Duration::from_secs(10)).expect("accept");
        let ipc =
            ProtoIpcStream::with_timeouts(stream, Duration::from_secs(10), Duration::from_secs(10));
        let pending = accept_deferred_windows(ipc, current_filetime_100ns(), &server_policy)
            .expect("pending");
        let (mut chan, _hello) = pending
            .first_frame_with_claims(
                EndpointServiceKind::ProviderEngine,
                "",
                1,
                HandoverStage::Normal,
                1_048_576,
                Some(move |s: &mut ProtoIpcStream<WindowsServerPipeStream>| {
                    let (pre, proc_h) = read_windows_pipe_client_pre(s.get_ref().borrowed_handle())
                        .map_err(|e| {
                            Refusal::UnauthenticatedPeer(
                                grdr_wire::peer_auth::Evidence::MissingPeerToken {
                                    detail: e.to_string(),
                                },
                            )
                        })?;
                    assert_eq!(pre.pid, child_pid);
                    let post = verify_windows_pipe_client_post_read(
                        s.get_ref().borrowed_handle(),
                        &proc_h,
                        child_pid,
                        &expected_sid,
                    )
                    .expect("verify child");
                    Ok(OsPeerClaims::Windows(post))
                }),
            )
            .expect("handshake with real child");
        chan.stream_mut()
            .set_timeouts(Duration::from_secs(2), Duration::from_secs(2))
            .expect("set timeouts");
        chan.send_frame(WireFrame::with_payload(
            1,
            0,
            WirePayload::Heartbeat(HeartbeatFrame {
                seq: 99,
                monotonic_ms: 1,
                rss_bytes: 0,
                queue_depth: 0,
                epoch: 1,
            }),
        ))
        .expect("send hb");
        let reply = chan.recv_frame().expect("recv hb reply");
        assert!(matches!(
            reply.payload,
            Some(WirePayload::Heartbeat(HeartbeatFrame { seq: 99, .. }))
        ));
        drop(chan);
        let status = child.wait().expect("wait child");
        assert!(status.success(), "child exited {status}");
    }
}
