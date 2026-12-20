// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[cfg(windows)]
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
    use grdr_wire::messages::ChannelProfileKind;
    use grdr_wire::peer_auth::open;

    let my_sid = current_process_sid().expect("current sid");
    let my_pid = std::process::id();
    let budget = LinkBudget::from_limits().expect("budget");
    let server_policy = worker_server_identity_policy(Profile::User, WindowsServiceRole::Engine)
        .expect("server policy");

    for (tag, expected_pid, expected_sid, rejection_code) in [
        ("match", my_pid, my_sid.as_str(), None),
        (
            "mismatch-pid",
            my_pid.saturating_add(1),
            my_sid.as_str(),
            Some(grdr_wire::CODE_WIRE_PEER_PID_REUSE),
        ),
        (
            "mismatch-sid",
            my_pid,
            "S-1-5-80-1111111111-2222222222-3333333333-4444444444-5555555555",
            Some(grdr_wire::CODE_WIRE_PEER_UNAUTHENTICATED),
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

        use grdr_wire::messages::HelloFrame;
        use grdr_wire::peer_auth::{Refusal, VerifiedPeer};

        let result = accept_verified_private_pipe_worker(
            &mut acceptor,
            EndpointServiceKind::ProviderEngine,
            expected_pid,
            &server_policy,
            expected_sid,
            &budget,
            None::<fn(&VerifiedPeer, &HelloFrame) -> Result<(), Refusal>>,
        );
        let client_res = client_thread.join().expect("client thread");
        if let Some(code) = rejection_code {
            let err = match result {
                Ok(_) => panic!("mismatched GetNamedPipeClientProcessId or SID must fail"),
                Err(err) => err,
            };
            assert!(
                err.to_string().contains(code),
                "mismatched peer ({tag}) must be refused with {code}: {err}"
            );
            assert!(
                client_res.is_err(),
                "rejected handshake must fail client open()"
            );
        } else {
            let accepted = result.expect("matching PID + SID must accept");
            assert!(
                accepted.peer_started_at_100ns > 0,
                "accepted worker must report non-zero start time"
            );
            assert!(
                client_res.is_ok(),
                "matching client must succeed: {:?}",
                client_res.err()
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

    use super::worker_process::ScmWorkerProcess;
    use crate::state::{DaemonState, ProcessIdentity, SupervisedProxyIdentity, now_wall};
    use crate::supervisor::child_link::ChildLink;
    use crate::supervisor::scm_proxy::ScmProxyWorker;
    use grdr_wire::peer_auth::VerifiedPeer;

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
    let reg_slot = std::sync::Arc::clone(&daemon_state.supervised_proxy);
    let client_reg_slot = std::sync::Arc::clone(&reg_slot);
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
        {
            let guard = client_reg_slot.lock().expect("lock client proxy identity");
            assert!(
                matches!(
                    &*guard,
                    SupervisedProxyIdentity::Running(ProcessIdentity {
                        pid,
                        started_at_ticks,
                    }) if *pid == my_pid && *started_at_ticks != 0
                ),
                "proxy identity must already be Running when open() returns ReadyFrame"
            );
        }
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

    let reg_hook_slot = std::sync::Arc::clone(&reg_slot);
    let accepted = accept_verified_private_pipe_worker(
        &mut acceptor,
        EndpointServiceKind::ProviderProxy,
        my_pid,
        &server_policy,
        &my_sid,
        &budget,
        Some(|peer: &VerifiedPeer, _hello: &HelloFrame| {
            let started_at_ticks = peer.started_at_ticks().unwrap_or(0);
            assert_ne!(started_at_ticks, 0);
            let mut guard = reg_hook_slot.lock().expect("lock proxy identity");
            *guard = SupervisedProxyIdentity::Running(ProcessIdentity {
                pid: peer.pid().unwrap_or(0),
                started_at_ticks,
            });
            Ok(())
        }),
    )
    .expect("accept proxy pipe");
    assert!(
        daemon_state.is_supervised_proxy_peer(Some(my_pid), Some(accepted.peer_started_at_100ns)),
        "SupervisedProxyIdentity must be Running before ReadyFrame returns"
    );

    // Mismatched creation timestamp must fail closed with PidReuse instead of opening handle.
    assert!(matches!(
        open_worker_process_for_job(my_pid, Some(accepted.peer_started_at_100ns.wrapping_add(1))),
        Err(grdr_peer_os::PeerError::PidReuse)
    ));

    let link = ChildLink::start(ChildRole::Proxy, accepted.channel, budget).expect("start link");
    let now = now_wall();
    let mut monitor = ChildHeartbeatMonitor::new("grdr-proxy", now);
    monitor.mark_running(my_pid, now);

    let proc_handle = open_worker_process_for_job(my_pid, Some(accepted.peer_started_at_100ns))
        .expect("open handle with verified start time");
    let mut worker = ScmProxyWorker::new_for_test(
        ScmWorkerProcess::new_for_test(
            "GuardrailsNonExistentServiceForUnitTest",
            my_pid,
            accepted.peer_started_at_100ns,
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
    let err = fault.expect_err("closed proxy pipe must fault tick cleanly");
    assert!(
        matches!(
            err,
            SupervisorError::LinkFailed {
                role: "grdr-proxy",
                ..
            }
        ),
        "expected ChildRole::Proxy LinkFailed error, got {err:?}"
    );
    worker.close_and_stop();
    let _ = std::fs::remove_dir_all(&temp_root);
}

#[cfg(windows)]
#[test]
fn protected_client_policy_and_worker_stop_idempotency_hold() {
    use grdr_peer_os::win_worker_containment::daemon_client_identity_policy;
    use grdr_wire::peer_auth::{ClientIdentityPolicy, Profile};

    let (names, policy) =
        daemon_client_identity_policy(Profile::Protected).expect("protected client policy");
    assert!(!names.is_empty());
    assert_eq!(
        policy,
        ClientIdentityPolicy {
            profile: Profile::Protected,
            allowed_server_uids: vec![],
            expected_windows_sids: vec!["S-1-5-18".to_owned()],
            minimum_integrity_rid: 0x3000,
            require_start_time_before_connect: true,
            require_kernel_peer_token: false,
        }
    );

    let mut proc = super::worker_process::ScmWorkerProcess::new_for_test(
        "GuardrailsNonExistentServiceForUnitTest",
        std::process::id(),
        12345,
        50,
        None,
    );
    assert_eq!(proc.started_at_100ns(), 12345);
    let first = proc.stop_and_wait().expect("first stop");
    let second = proc
        .stop_and_wait()
        .expect("second stop must reuse cached exit");
    assert_eq!(first, second);
}

#[cfg(windows)]
#[test]
fn stop_service_on_err_runs_proxy_identity_rollback_when_post_hook_launch_fails() {
    use std::sync::{Arc, Mutex};

    use crate::state::{ProcessIdentity, SupervisedProxyIdentity};

    let slot = Arc::new(Mutex::new(SupervisedProxyIdentity::Inactive));
    let rollback_slot = Arc::clone(&slot);
    let post_hook_result: Result<(), SupervisorError> = {
        let _rollback = super::worker_process::StopServiceOnErr {
            service_name: "GuardrailsNonExistentServiceForUnitTest".to_owned(),
            timeout_ms: 50,
            armed: true,
            on_rollback: Some(Box::new(move || {
                if let Ok(mut guard) = rollback_slot.lock() {
                    *guard = SupervisedProxyIdentity::Inactive;
                }
            })),
        };
        *slot.lock().expect("lock") = SupervisedProxyIdentity::Running(ProcessIdentity {
            pid: std::process::id(),
            started_at_ticks: 99,
        });
        Err(SupervisorError::ChildError(
            "post-hook open_worker_process_for_job failed".to_owned(),
        ))
    };

    assert!(post_hook_result.is_err());
    assert_eq!(
        *slot.lock().expect("lock"),
        SupervisedProxyIdentity::Inactive
    );
}

#[cfg(windows)]
#[test]
fn failed_scm_stop_terminates_a_worker_that_has_no_job() {
    use std::os::windows::io::AsHandle as _;
    use std::process::{Command, Stdio};

    use grdr_peer_os::win_worker_containment::open_worker_process_for_job;

    use super::worker_process::{ScmWorkerProcess, WorkerLivenessProbe};

    let root = std::env::var_os("SystemRoot")
        .map_or_else(|| "C:\\Windows".into(), std::path::PathBuf::from);
    let mut child = Command::new(root.join(r"System32\ping.exe"))
        .args(["-n", "60", "127.0.0.1"])
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn ping");
    let handle = open_worker_process_for_job(child.id(), None).expect("open worker handle");
    let mut worker = ScmWorkerProcess::new_for_test(
        "GuardrailsNonExistentServiceForUnitTest",
        child.id(),
        0,
        2_000,
        Some(handle),
    );
    worker.liveness = WorkerLivenessProbe::ScmService;
    assert!(child.try_wait().expect("poll").is_none());
    worker.stop_and_wait().expect("forced stop must succeed");
    assert!(
        grdr_peer_os::win_worker_containment::process_handle_has_exited(
            worker.process_handle.as_ref().expect("handle").as_handle()
        )
        .is_some()
    );
    child.wait().expect("reap");
}

#[cfg(windows)]
#[test]
fn failed_scm_stop_waits_for_job_terminated_worker_exit() {
    use std::os::windows::io::AsHandle as _;
    use std::process::{Command, Stdio};

    use grdr_peer_os::win_job::KillOnCloseJob;
    use grdr_peer_os::win_worker_containment::open_worker_process_for_job;

    use super::worker_process::{ScmWorkerProcess, WorkerLivenessProbe};

    let root = std::env::var_os("SystemRoot")
        .map_or_else(|| "C:\\Windows".into(), std::path::PathBuf::from);
    let mut child = Command::new(root.join(r"System32\ping.exe"))
        .args(["-n", "60", "127.0.0.1"])
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn ping");
    let handle = open_worker_process_for_job(child.id(), None).expect("open worker handle");
    let job = KillOnCloseJob::create().expect("create job");
    job.assign(handle.as_handle()).expect("assign job");
    let mut worker = ScmWorkerProcess::new_for_test(
        "GuardrailsNonExistentServiceForUnitTest",
        child.id(),
        0,
        2_000,
        Some(handle),
    );
    worker.liveness = WorkerLivenessProbe::ScmService;
    worker.job = Some(job);
    worker
        .stop_and_wait()
        .expect("job forced stop must wait for exit");
    assert!(
        grdr_peer_os::win_worker_containment::process_handle_has_exited(
            worker.process_handle.as_ref().expect("handle").as_handle()
        )
        .is_some()
    );
    child.wait().expect("reap");
}
