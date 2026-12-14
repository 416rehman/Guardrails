// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::time::Duration;

use super::*;
use crate::supervisor::scm_proxy::use_windows_protected_proxy_scm;

#[test]
fn use_windows_protected_scm_preserves_user_and_updater_inherited_paths() {
    assert!(!use_windows_protected_scm(ChildRole::Updater, true));
    assert!(!use_windows_protected_scm(ChildRole::Updater, false));
    assert!(!use_windows_protected_scm(ChildRole::Engine, false));
    assert!(!use_windows_protected_scm(ChildRole::Uplink, false));
    assert_eq!(
        use_windows_protected_scm(ChildRole::Engine, true),
        cfg!(windows)
    );
    assert_eq!(
        use_windows_protected_scm(ChildRole::Uplink, true),
        cfg!(windows)
    );
    assert!(!use_windows_protected_proxy_scm(false));
    assert_eq!(use_windows_protected_proxy_scm(true), cfg!(windows));
}

#[test]
fn scm_arg_preparation_builds_pipe_flag_and_strips_uplink_subcommand() {
    let uplink_args = prepare_scm_start_args(
        WindowsServiceRole::Uplink,
        &[
            "daemon-worker".to_owned(),
            "--staging-root".to_owned(),
            r"C:\ProgramData\grdr\state\uplink-staging".to_owned(),
            "--protected".to_owned(),
        ],
    );
    assert_eq!(
        uplink_args,
        vec![
            "--staging-root",
            r"C:\ProgramData\grdr\state\uplink-staging",
            "--protected",
        ]
    );
    let engine_args = prepare_scm_start_args(
        WindowsServiceRole::Engine,
        &["--device-id".to_owned(), "dev-1".to_owned()],
    );
    assert_eq!(engine_args, vec!["--device-id", "dev-1"]);
}

#[cfg(windows)]
#[test]
fn private_pipe_handshake_accepts_expected_pid_and_rejects_mismatched_pid() {
    use grdr_ipc_os::LocalEndpointAddress;
    use grdr_ipc_os::endpoint::WindowsPipeOpenPolicy;
    use grdr_ipc_os::proto_io::ProtoIpcStream;
    use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline};
    use grdr_ipc_os::windows_pipe::WindowsNamedPipeConnector;
    use grdr_os_service::pipe_dacl::{
        NamedPipeAccessRight, PipeSecurityProfile, build_named_pipe_dacl,
    };
    use grdr_peer_os::win_peer::{
        current_filetime_100ns, current_process_sid, read_windows_pipe_server,
    };
    use grdr_peer_os::win_worker_containment::daemon_client_identity_policy;
    use grdr_wire::frame::IPC_WIRE_VERSION;
    use grdr_wire::messages::{ChannelProfileKind, HelloFrame};
    use grdr_wire::peer_auth::open;

    let my_sid = current_process_sid().expect("current sid");
    let my_pid = std::process::id();
    let budget = LinkBudget::from_limits().expect("budget");
    let server_policy = worker_server_identity_policy(Profile::User, WindowsServiceRole::Engine)
        .expect("server policy");

    for (tag, expected_pid, expected_sid, should_accept) in [
        ("match", my_pid, my_sid.as_str(), true),
        (
            "mismatch-pid",
            my_pid.saturating_add(1),
            my_sid.as_str(),
            false,
        ),
        (
            "mismatch-sid",
            my_pid,
            "S-1-5-80-1111111111-2222222222-3333333333-4444444444-5555555555",
            false,
        ),
    ] {
        let pipe_name = format!(r"\\.\pipe\grdr-scm-pid-{tag}-{my_pid}");
        let dacl = build_named_pipe_dacl(
            &pipe_name,
            &PipeSecurityProfile::UserSession {
                user_sid: my_sid.clone(),
            },
            &[
                NamedPipeAccessRight::FileReadData,
                NamedPipeAccessRight::FileWriteData,
                NamedPipeAccessRight::FileReadAttributes,
                NamedPipeAccessRight::ReadControl,
                NamedPipeAccessRight::Synchronize,
            ],
        )
        .expect("dacl");
        let mut acceptor = WindowsNamedPipeAcceptor::bind_single_instance(&pipe_name, &dacl.sddl)
            .expect("bind single instance");

        let client_pipe = pipe_name.clone();
        let client_thread = std::thread::spawn(move || {
            let (names, client_policy) =
                daemon_client_identity_policy(Profile::User).expect("client policy");
            let link = WindowsNamedPipeConnector::with_policy(WindowsPipeOpenPolicy::default())
                .connect(
                    &LocalEndpointAddress::WindowsPipe {
                        pipe_name: client_pipe,
                    },
                    IpcDeadline::call_default(),
                    &FixedTimestampSource::new(Timestamp::UNIX_EPOCH),
                )
                .expect("client connect");
            let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
            let claims =
                read_windows_pipe_server(link.borrowed_handle(), Profile::User, &name_refs, &[])
                    .expect("server claims");
            let stream =
                ProtoIpcStream::with_timeouts(link, Duration::from_secs(2), Duration::from_secs(2));
            open(
                stream,
                &OsPeerClaims::Windows(claims),
                current_filetime_100ns(),
                &client_policy,
                HelloFrame {
                    protocol_version: IPC_WIRE_VERSION,
                    service: EndpointServiceKind::ProviderEngine as i32,
                    profile: ChannelProfileKind::User as i32,
                    client_nonce: vec![0xAA; 32],
                    pid: my_pid,
                    capabilities: vec!["grdr-engine".to_owned()],
                },
                65_536,
            )
        });

        let result = accept_verified_private_pipe_worker(
            &mut acceptor,
            EndpointServiceKind::ProviderEngine,
            expected_pid,
            &server_policy,
            expected_sid,
            &budget,
        );
        let client_res = client_thread.join().expect("client thread");
        if should_accept {
            assert!(
                result.is_ok(),
                "matching PID + SID must accept: {:?}",
                result.err()
            );
            assert!(
                client_res.is_ok(),
                "matching client must succeed: {:?}",
                client_res.err()
            );
        } else {
            let err = result.expect_err("mismatched GetNamedPipeClientProcessId or SID must fail");
            assert!(
                err.to_string()
                    .contains(grdr_wire::CODE_WIRE_PEER_PID_REUSE)
                    || err.to_string().contains("pid")
                    || err.to_string().contains("PidReuse")
                    || err.to_string().contains("disagrees")
                    || err.to_string().contains("handshake"),
                "unexpected error for mismatched peer ({tag}): {err}"
            );
            assert!(
                client_res.is_err(),
                "rejected handshake must fail client open()"
            );
        }
    }
}

#[cfg(windows)]
#[test]
fn scm_proxy_worker_heartbeat_exit_and_clean_stop_transitions() {
    use grdr_ipc_os::LocalEndpointAddress;
    use grdr_ipc_os::endpoint::WindowsPipeOpenPolicy;
    use grdr_ipc_os::proto_io::ProtoIpcStream;
    use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline};
    use grdr_ipc_os::windows_pipe::WindowsNamedPipeConnector;
    use grdr_os_service::pipe_dacl::{
        NamedPipeAccessRight, PipeSecurityProfile, build_named_pipe_dacl,
    };
    use grdr_os_service::supervision::ChildHeartbeatMonitor;
    use grdr_peer_os::win_peer::{
        current_filetime_100ns, current_process_sid, read_windows_pipe_server,
    };
    use grdr_peer_os::win_worker_containment::daemon_client_identity_policy;
    use grdr_wire::frame::{IPC_WIRE_VERSION, WireFrame, WirePayload};
    use grdr_wire::messages::{ChannelProfileKind, HeartbeatFrame, HelloFrame};
    use grdr_wire::peer_auth::open;

    use crate::state::{DaemonState, now_wall};
    use crate::supervisor::child_link::ChildLink;
    use crate::supervisor::scm_proxy::ScmProxyWorker;

    let my_sid = current_process_sid().expect("current sid");
    let my_pid = std::process::id();
    let budget = LinkBudget::from_limits().expect("budget");
    let server_policy =
        worker_server_identity_policy(Profile::User, WindowsServiceRole::Proxy).expect("policy");
    let pipe_name = format!(r"\\.\pipe\grdr-scm-proxy-state-{my_pid}");
    let dacl = build_named_pipe_dacl(
        &pipe_name,
        &PipeSecurityProfile::UserSession {
            user_sid: my_sid.clone(),
        },
        &[
            NamedPipeAccessRight::FileReadData,
            NamedPipeAccessRight::FileWriteData,
            NamedPipeAccessRight::FileReadAttributes,
            NamedPipeAccessRight::ReadControl,
            NamedPipeAccessRight::Synchronize,
        ],
    )
    .expect("dacl");
    let mut acceptor = WindowsNamedPipeAcceptor::bind_single_instance(&pipe_name, &dacl.sddl)
        .expect("bind single instance");

    let temp_root = crate::dir_guard::private_ephemeral_base_dir()
        .join(format!("grdr-scm-proxy-test-{my_pid}"));
    let _ = std::fs::remove_dir_all(&temp_root);
    let state_dir = temp_root.join("state");
    let data_dir = temp_root.join("data");
    std::fs::create_dir_all(&state_dir).expect("state dir");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    let daemon_state = DaemonState::initialize_with_keystore(
        data_dir,
        state_dir,
        grdr_model::InstallProfile::User,
        grdr_crypto::KeyFileScope::User,
        crate::dir_guard::DirTrust::UserOwned,
        None,
    )
    .expect("daemon state");

    let client_pipe = pipe_name.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (names, client_policy) =
            daemon_client_identity_policy(Profile::User).expect("client policy");
        let link = WindowsNamedPipeConnector::with_policy(WindowsPipeOpenPolicy::default())
            .connect(
                &LocalEndpointAddress::WindowsPipe {
                    pipe_name: client_pipe,
                },
                IpcDeadline::call_default(),
                &FixedTimestampSource::new(Timestamp::UNIX_EPOCH),
            )
            .expect("client connect");
        let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let claims =
            read_windows_pipe_server(link.borrowed_handle(), Profile::User, &name_refs, &[])
                .expect("server claims");
        let stream =
            ProtoIpcStream::with_timeouts(link, Duration::from_secs(5), Duration::from_secs(5));
        let (mut chan, _ready) = open(
            stream,
            &OsPeerClaims::Windows(claims),
            current_filetime_100ns(),
            &client_policy,
            HelloFrame {
                protocol_version: IPC_WIRE_VERSION,
                service: EndpointServiceKind::ProviderProxy as i32,
                profile: ChannelProfileKind::User as i32,
                client_nonce: vec![0xBB; 32],
                pid: my_pid,
                capabilities: vec!["grdr-proxy".to_owned()],
            },
            65_536,
        )
        .expect("open");
        let frame = chan.recv_frame().expect("recv heartbeat");
        if let Some(WirePayload::Heartbeat(hb)) = frame.payload {
            let reply = WireFrame::with_payload(
                frame.stream_id,
                0,
                WirePayload::Heartbeat(HeartbeatFrame {
                    seq: hb.seq,
                    monotonic_ms: 100,
                    rss_bytes: 1024,
                    queue_depth: 0,
                    epoch: hb.epoch,
                }),
            );
            chan.send_frame(reply).expect("send heartbeat reply");
        }
        drop(chan);
    });

    let channel = accept_verified_private_pipe_worker(
        &mut acceptor,
        EndpointServiceKind::ProviderProxy,
        my_pid,
        &server_policy,
        &my_sid,
        &budget,
    )
    .expect("accept proxy pipe");

    let link = ChildLink::start(ChildRole::Uplink, channel, budget).expect("start link");
    let now = now_wall();
    let mut monitor = ChildHeartbeatMonitor::new("grdr-proxy", now);
    monitor.mark_running(my_pid, now);

    let proc_handle =
        grdr_peer_os::win_worker_containment::open_worker_process_for_job(my_pid, None)
            .expect("open handle");
    let mut worker = ScmProxyWorker::new_for_test(
        ScmWorkerProcess::new_for_test(
            "GuardrailsNonExistentServiceForUnitTest",
            my_pid,
            50,
            Some(proc_handle),
        ),
        link,
        monitor,
        128 * 1024 * 1024,
        64 * 1024 * 1024,
    );
    assert!(worker.tick(&daemon_state, now).is_ok());
    proxy_thread.join().expect("proxy thread");
    let mut fault = Ok(());
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(25));
        fault = worker.tick(&daemon_state, now);
        if fault.is_err() {
            break;
        }
    }
    assert!(fault.is_err(), "closed proxy pipe must fault tick cleanly");
    worker.close_and_stop();
    let _ = std::fs::remove_dir_all(&temp_root);
}
