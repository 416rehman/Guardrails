// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A contained Protected launch hands every `connect(2)` of its tree to the supervisor, which
//! decides it and makes the allowed ones itself. Needs seccomp user notification and Landlock;
//! `GRDR_REQUIRE_KERNEL_TESTS=1` turns a host without them into a failure instead of a skip.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::PathBuf;

use grdr_model::InstallProfile;
use grdr_run::executor::{ConnectOutcome, execute_prepared_launch_supervised};
use grdr_run::planner::{ContainmentStrategy, HostOsKind, LaunchRequestSpec, build_launch_plan};
use grdr_sandbox_engine::policy::{EnforcedMechanism, SandboxExecutionReport};

struct TestDir(PathBuf);

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

type Launched = Option<(SandboxExecutionReport, ConnectOutcome)>;

fn require_kernel_tests() -> bool {
    std::env::var_os("GRDR_REQUIRE_KERNEL_TESTS").is_some()
}

fn private_root() -> Result<TestDir, String> {
    let id = uuid::Uuid::now_v7().as_u128() & 0xFFFF_FFFF_FFFF;
    let mut last_error = "XDG_RUNTIME_DIR or HOME must name a private directory".to_string();
    for key in ["XDG_RUNTIME_DIR", "HOME"] {
        let Some(base) = std::env::var_os(key).map(PathBuf::from) else {
            continue;
        };
        let root = base.join(format!(".grdr-connect-{id:012x}"));
        let made = ["ws", "protected", "state"]
            .into_iter()
            .try_for_each(|name| std::fs::create_dir_all(root.join(name)));
        match made.and_then(|()| std::fs::canonicalize(&root)) {
            Ok(canonical) => return Ok(TestDir(canonical)),
            Err(err) => last_error = format!("{key}: {err}"),
        }
    }
    Err(last_error)
}

fn request(root: &TestDir, proxy_port: u16, program: &str, args: Vec<String>) -> LaunchRequestSpec {
    let path = |name: &str| root.0.join(name).to_string_lossy().into_owned();
    LaunchRequestSpec {
        session_id: "sess-connect-01".into(),
        tool_call_id: Some("tool-1".into()),
        agent_name: "agent-x".into(),
        program: program.into(),
        args,
        workspace_root: path("ws"),
        protected_paths: vec![path("protected")],
        state_dirs: vec![path("state")],
        strategy: ContainmentStrategy::WrapTools,
        agent_has_native_sandbox: false,
        host_os: HostOsKind::current(),
        profile: InstallProfile::Protected,
        proxy_port,
        decide_socket_path: "/var/run/grdr/decide.sock".into(),
        sandbox_sid: "S-1-15-2-1001".into(),
        extra_allow_env: Vec::new(),
        macos_supervise: None,
        trust_bundle: None,
    }
}

fn bash_open(root: &TestDir, proxy_port: u16, device: &str, port: u16) -> Result<Launched, String> {
    launch_command(
        root,
        proxy_port,
        "/bin/bash",
        vec![
            "-c".into(),
            format!("exec 3<>/dev/{device}/127.0.0.1/{port}"),
        ],
    )
}

fn launch(root: &TestDir, proxy_port: u16, target_port: u16) -> Result<Launched, String> {
    bash_open(root, proxy_port, "tcp", target_port)
}

fn launch_command(
    root: &TestDir,
    proxy_port: u16,
    program: &str,
    args: Vec<String>,
) -> Result<Launched, String> {
    let req = request(root, proxy_port, program, args);
    let env = BTreeMap::from([(
        "PATH".to_string(),
        std::env::var("PATH").unwrap_or_default(),
    )]);
    let (_command, plan) = build_launch_plan(&req, &env).map_err(|err| err.to_string())?;
    let env: Vec<(String, String)> = env.into_iter().collect();
    match execute_prepared_launch_supervised(&req, &plan, &env) {
        Ok((report, Some(outcome))) => Ok(Some((report, outcome))),
        Ok((_, None)) => {
            Err("a Protected launch with a proxy must run under the supervisor".into())
        }
        Err(err) if !require_kernel_tests() => {
            eprintln!("skipped: this host cannot run the launcher: {err}");
            Ok(None)
        }
        Err(err) => Err(format!("the launcher failed: {err}")),
    }
}

fn pending_connection(listener: &TcpListener) -> Result<bool, String> {
    listener
        .set_nonblocking(true)
        .map_err(|err| err.to_string())?;
    match listener.accept() {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(false),
        Err(err) => Err(format!("accept failed: {err}")),
    }
}

#[test]
fn a_notified_connect_to_the_proxy_is_made_by_the_broker() {
    let root = private_root().expect("private test root");
    let proxy = TcpListener::bind("127.0.0.1:0").expect("proxy listener");
    let port = proxy.local_addr().expect("proxy address").port();
    let Some((report, outcome)) = launch(&root, port, port).expect("launch") else {
        return;
    };
    assert!(
        report
            .enforced_mechanisms
            .contains(&EnforcedMechanism::SeccompUnotifyBroker)
    );
    assert_eq!(report.exit_code, 0, "the connect to the proxy succeeds");
    assert!(
        pending_connection(&proxy).expect("accept"),
        "the broker connected the socket"
    );
    let stats = outcome
        .stats
        .expect("the supervisor finished with the tree");
    assert!(stats.handled >= 1, "the broker answered the connect");
}

#[test]
fn a_notified_connect_anywhere_else_is_denied_by_the_broker() {
    let root = private_root().expect("private test root");
    let proxy = TcpListener::bind("127.0.0.1:0").expect("proxy listener");
    let elsewhere = TcpListener::bind("127.0.0.1:0").expect("other listener");
    let proxy_port = proxy.local_addr().expect("proxy address").port();
    let other_port = elsewhere.local_addr().expect("other address").port();
    let Some((report, outcome)) = launch(&root, proxy_port, other_port).expect("launch") else {
        return;
    };
    assert_ne!(report.exit_code, 0, "the connect fails inside the tree");
    assert!(
        !pending_connection(&elsewhere).expect("accept"),
        "nothing reached the socket"
    );
    let stats = outcome
        .stats
        .expect("the supervisor finished with the tree");
    assert!(stats.denied >= 1, "the broker refused the connect");
}

#[test]
fn a_connect_from_a_worker_thread_is_made_by_the_broker() {
    const PYTHON: &str = "/usr/bin/python3";
    if !std::path::Path::new(PYTHON).exists() {
        assert!(!require_kernel_tests(), "{PYTHON} is needed for this test");
        eprintln!("skipped: {PYTHON} is not installed");
        return;
    }
    let root = private_root().expect("private test root");
    let proxy = TcpListener::bind("127.0.0.1:0").expect("proxy listener");
    let port = proxy.local_addr().expect("proxy address").port();
    let script = format!(
        "import socket, sys, threading\n\
         done = []\n\
         def work():\n\
        \x20   try:\n\
        \x20       socket.create_connection(('127.0.0.1', {port}), timeout=5).close()\n\
        \x20       done.append(True)\n\
        \x20   except OSError:\n\
        \x20       done.append(False)\n\
         worker = threading.Thread(target=work)\n\
         worker.start()\n\
         worker.join()\n\
         sys.exit(0 if done == [True] else 1)\n"
    );
    let Some((report, _)) =
        launch_command(&root, port, PYTHON, vec!["-c".into(), script]).expect("launch")
    else {
        return;
    };
    assert_eq!(report.exit_code, 0, "the worker thread's connect succeeds");
    assert!(
        pending_connection(&proxy).expect("accept"),
        "the broker connected the worker thread's socket"
    );
}

#[test]
fn a_datagram_socket_cannot_be_made_in_the_tree() {
    let root = private_root().expect("private test root");
    let proxy = TcpListener::bind("127.0.0.1:0").expect("proxy listener");
    let proxy_port = proxy.local_addr().expect("proxy address").port();
    let sink = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp sink");
    sink.set_nonblocking(true).expect("nonblocking sink");
    let sink_port = sink.local_addr().expect("sink address").port();
    let Some((report, _)) = bash_open(&root, proxy_port, "udp", sink_port).expect("launch") else {
        return;
    };
    assert_ne!(
        report.exit_code, 0,
        "the udp socket is refused inside the tree"
    );
    let mut buffer = [0u8; 16];
    assert!(
        sink.recv_from(&mut buffer).is_err(),
        "no datagram left the tree"
    );
}

#[test]
fn a_sendto_naming_an_address_is_sent_by_the_broker_only_to_an_allowed_one_and_no_datagram_socket_exists()
 {
    const PYTHON: &str = "/usr/bin/python3";
    if !std::path::Path::new(PYTHON).exists() {
        assert!(!require_kernel_tests(), "{PYTHON} is needed for this test");
        eprintln!("skipped: {PYTHON} is not installed");
        return;
    }
    let root = private_root().expect("private test root");
    let proxy = TcpListener::bind("127.0.0.1:0").expect("proxy listener");
    let elsewhere = TcpListener::bind("127.0.0.1:0").expect("other listener");
    let port = proxy.local_addr().expect("proxy address").port();
    let other = elsewhere.local_addr().expect("other address").port();
    let script = format!(
        "import socket, sys\n\
         for family in (socket.AF_UNIX, socket.AF_INET):\n\
        \x20   try:\n\
        \x20       socket.socket(family, socket.SOCK_DGRAM)\n\
        \x20       sys.exit(2)\n\
        \x20   except PermissionError:\n\
        \x20       pass\n\
         c = socket.create_connection(('127.0.0.1', {port}))\n\
         c.sendto(b'ping', ('127.0.0.1', {port}))\n\
         try:\n\
        \x20   c.sendto(b'leak', ('127.0.0.1', {other}))\n\
        \x20   sys.exit(1)\n\
         except PermissionError:\n\
        \x20   sys.exit(0)\n"
    );
    let launched = launch_command(&root, port, PYTHON, vec!["-c".into(), script]);
    proxy.set_nonblocking(false).expect("blocking listener");
    let received = proxy.accept().and_then(|(mut stream, _)| {
        use std::io::Read;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
        let mut buffer = [0u8; 16];
        let len = stream.read(&mut buffer)?;
        Ok(buffer[..len].to_vec())
    });
    let Some((report, outcome)) = launched.expect("launch") else {
        return;
    };
    assert_eq!(
        report.exit_code, 0,
        "no datagram socket, the allowed send worked and the other was refused"
    );
    assert_eq!(received.expect("the broker sent the payload"), b"ping");
    assert!(
        !pending_connection(&elsewhere).expect("accept"),
        "nothing reached the receiver outside the allowed set"
    );
    let stats = outcome
        .stats
        .expect("the supervisor finished with the tree");
    assert!(stats.denied >= 1, "the broker refused the second send");
}

#[test]
fn wrap_agent_protected_launch_never_silently_drops_connect_supervisor() {
    let root = private_root().expect("private test root");
    let proxy = TcpListener::bind("127.0.0.1:0").expect("proxy listener");
    let port = proxy.local_addr().expect("proxy address").port();
    let mut req = request(&root, port, "/bin/true", Vec::new());
    req.strategy = ContainmentStrategy::WrapAgent;
    req.tool_call_id = None;
    let env_map = BTreeMap::from([(
        "PATH".to_string(),
        std::env::var("PATH").unwrap_or_default(),
    )]);
    let (_cmd, plan) = build_launch_plan(&req, &env_map).expect("wrap agent plan");
    let env: Vec<(String, String)> = env_map.into_iter().collect();
    match execute_prepared_launch_supervised(&req, &plan, &env) {
        Ok((report, Some(outcome))) => {
            assert!(
                report
                    .enforced_mechanisms
                    .contains(&EnforcedMechanism::SeccompUnotifyBroker),
                "WrapAgent Protected launch must enforce SeccompUnotifyBroker"
            );
            assert!(
                outcome.failure.is_none(),
                "connect supervisor failure: {:?}",
                outcome.failure
            );
        }
        Ok((_, None)) => panic!("Protected WrapAgent launch with proxy must have a supervisor"),
        Err(err) if !require_kernel_tests() => {
            eprintln!("skipped: WrapAgent supervisor unavailable on this host: {err}");
        }
        Err(err) => panic!("WrapAgent supervised launch failed: {err}"),
    }
}
