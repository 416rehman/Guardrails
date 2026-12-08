// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Re-hosted `command-hook` providers must finish inside the shim's time budget and never let the
//! watchdog turn a deny into an allow (`docs/design/07` E4.3).

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use grdr_crypto::SigningKeypair;
    use grdr_hook::floor_fallback::HookVerdictOutcome;
    use grdr_hook::provider_exec::{
        ProviderFailureMode, ProviderIndexEntry, evaluate_command_hook_outcome,
        execute_command_hook,
    };
    use grdr_hook::rehost::{apply_rehosted_providers, provider_deadline};
    use grdr_hook::watchdog::{WatchdogWait, WorkerMessage, wait_for_worker};
    use grdr_peer_os::fs_open::{
        check_no_ancestor_symlinks, create_private_dir_all, open_nofollow_dir,
        verify_open_dir_trust,
    };
    use grdr_wire::limits::embedded_limits;
    use grdr_wire::messages::WireVerdict;

    /// These tests assert wall-clock bounds of tens of milliseconds, so they must not share the
    /// machine with each other.
    fn timing_gate() -> std::sync::MutexGuard<'static, ()> {
        static GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        GATE.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(unix)]
    fn shell() -> PathBuf {
        fs::canonicalize("/bin/sh").unwrap()
    }

    #[cfg(windows)]
    fn shell() -> PathBuf {
        let root = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        root.join(r"System32\cmd.exe")
    }

    #[cfg(windows)]
    fn ping_exe() -> String {
        let root = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        root.join(r"System32\ping.exe")
            .to_string_lossy()
            .into_owned()
    }

    #[cfg(unix)]
    fn sleep_args() -> String {
        "-c,sleep 5".to_owned()
    }

    #[cfg(windows)]
    fn sleep_args() -> String {
        format!("/Q,/S,/C,{} -n 6 127.0.0.1", ping_exe())
    }

    #[cfg(unix)]
    fn allow_args(verdict_file: &Path) -> String {
        format!("-c,cat {}", verdict_file.display())
    }

    #[cfg(windows)]
    fn allow_args(verdict_file: &Path) -> String {
        format!("/Q,/S,/C,type {}", verdict_file.display())
    }

    fn private_test_base_dir() -> PathBuf {
        #[cfg(unix)]
        let keys = ["XDG_RUNTIME_DIR", "HOME"];
        #[cfg(windows)]
        let keys = ["LOCALAPPDATA", "USERPROFILE"];
        #[cfg(any(unix, windows))]
        for key in keys {
            if let Some(val) = std::env::var_os(key) {
                let candidate = PathBuf::from(val);
                if candidate.is_absolute()
                    && check_no_ancestor_symlinks(&candidate).is_ok()
                    && open_nofollow_dir(&candidate)
                        .and_then(|dir| verify_open_dir_trust(&dir, &candidate, false))
                        .is_ok()
                {
                    return candidate;
                }
            }
        }
        std::env::temp_dir()
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = private_test_base_dir().join(format!(
            ".grdr-hook-budget-{tag}-{}-{n}",
            std::process::id()
        ));
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap();
        }
        create_private_dir_all(&dir).unwrap();
        dir
    }

    fn write_signed_index(dir: &Path, lines: &[(&str, &str)]) {
        let kp = SigningKeypair::generate().unwrap();
        fs::write(
            dir.join("floor.pub"),
            format!("{}:{}", kp.key_id(), kp.public_key_b64()),
        )
        .unwrap();
        let mut body = String::from("# provider_id\tcommand\targs\ttimeout_ms\ton_failure\n");
        let verdict_file = dir.join("allow.json");
        fs::write(&verdict_file, br#"{"decision":"allow"}"#).unwrap();
        for (id, on_failure) in lines {
            let args = if id.starts_with("p.allow") {
                allow_args(&verdict_file)
            } else {
                sleep_args()
            };
            writeln!(
                body,
                "{id}\t{}\t{args}\t1000\t{on_failure}",
                shell().display()
            )
            .unwrap();
        }
        let sig = kp.sign_bytes("grdr.provider-index.v1", body.as_bytes());
        fs::write(
            dir.join("provider-index.tsv"),
            format!("{body}# sig_v1:{}:{sig}\n", kp.key_id()),
        )
        .unwrap();
    }

    fn outcome_running(ids: &[&str], verdict: WireVerdict) -> HookVerdictOutcome {
        HookVerdictOutcome {
            verdict,
            rule_id: "daemon.rule".into(),
            reason: "daemon decision".into(),
            receipt_id: String::new(),
            floor_fallback: false,
            degraded_reason: String::new(),
            retry_token: None,
            approval_request_id: None,
            required_grade: None,
            binding_code: None,
            modified_target: None,
            run_provider_ids: ids.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn descendant_holding_stdout_cannot_stall_provider_or_flip_deny_to_allow() {
        let _gate = timing_gate();
        #[cfg(unix)]
        let args: Vec<String> = vec![
            "-c".into(),
            "sleep 30 & echo '{\"decision\":\"deny\"}'".into(),
        ];
        #[cfg(windows)]
        let args: Vec<String> = vec![
            "/Q".into(),
            "/S".into(),
            "/C".into(),
            format!("start /B {} -n 6 127.0.0.1 & echo x", ping_exe()),
        ];
        let entry = ProviderIndexEntry {
            provider_id: "p.descendant".into(),
            command: shell().to_string_lossy().into_owned(),
            args,
            timeout_ms: 400,
            on_failure: ProviderFailureMode::FailClosed,
        };
        let started = Instant::now();
        let out = execute_command_hook(&entry, b"{}", false).unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "provider stalled for {:?}",
            started.elapsed()
        );
        assert!(
            !out.timed_out,
            "descendants should be killed with the provider: {out:?}"
        );
        #[cfg(unix)]
        assert!(
            out.stdout_bounded.starts_with(b"{\"decision\""),
            "provider output should survive the descendant kill: {out:?}"
        );
        assert_eq!(
            evaluate_command_hook_outcome(&entry, &out).verdict,
            WireVerdict::Block
        );
    }

    #[test]
    fn serial_providers_share_the_deadline_and_fail_closed_when_it_is_spent() {
        let _gate = timing_gate();
        let dir = scratch_dir("serial");
        write_signed_index(&dir, &[("p.first", "ignore"), ("p.second", "fail_closed")]);
        let mut outcome = outcome_running(&["p.first", "p.second"], WireVerdict::Allow);
        let budget = Duration::from_millis(1500);
        let mut held = Vec::new();
        let limits = embedded_limits().unwrap();
        let started = Instant::now();
        let watchdog = started + budget + Duration::from_millis(limits.watchdog_margin_ms);
        apply_rehosted_providers(
            &dir,
            false,
            b"{}",
            provider_deadline(started, watchdog, limits.watchdog_margin_ms),
            &mut outcome,
            &mut |o| {
                held.push(o.map(|v| (v.verdict, v.rule_id.clone(), v.degraded_reason.clone())))
            },
        );
        assert!(
            Instant::now() < watchdog,
            "providers ran for {:?}",
            started.elapsed()
        );
        assert_eq!(outcome.verdict, WireVerdict::Block);
        assert_eq!(outcome.rule_id, "provider/p.second", "{}", outcome.reason);
        assert_eq!(outcome.degraded_reason, "provider-timeout");
        assert_eq!(
            held.first(),
            Some(&None),
            "an ignore provider with nothing restrictive pending holds nothing"
        );
        assert_eq!(
            held.get(2),
            Some(&Some((
                WireVerdict::Block,
                "provider/p.second".to_owned(),
                "provider-unfinished".to_owned()
            ))),
            "the fail_closed provider must be held as Block, with a degraded reason, before it runs"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn provider_that_finished_cleanly_stops_being_blamed_for_a_later_hang() {
        let _gate = timing_gate();
        let dir = scratch_dir("cleared");
        write_signed_index(&dir, &[("p.allow", "fail_closed"), ("p.hang", "ignore")]);
        let mut outcome = outcome_running(&["p.allow", "p.hang"], WireVerdict::Allow);
        let mut held = Vec::new();
        apply_rehosted_providers(
            &dir,
            false,
            b"{}",
            Instant::now() + Duration::from_millis(1500),
            &mut outcome,
            &mut |o| held.push(o.map(|v| (v.verdict, v.rule_id.clone()))),
        );
        assert_eq!(outcome.verdict, WireVerdict::Allow, "{}", outcome.reason);
        assert_eq!(
            held.first(),
            Some(&Some((WireVerdict::Block, "provider/p.allow".to_owned()))),
            "a fail_closed provider is held as Block while it runs"
        );
        assert_eq!(
            held.get(1),
            Some(&None),
            "its clean Allow must clear the held Block before the next provider starts"
        );
        assert_eq!(held.last(), Some(&None));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn held_verdict_never_drops_below_what_the_daemon_or_a_provider_produced() {
        let _gate = timing_gate();
        let dir = scratch_dir("floor");
        write_signed_index(&dir, &[("p.allow", "fail_closed")]);
        let mut outcome = outcome_running(&["p.allow"], WireVerdict::Ask);
        let mut held = Vec::new();
        apply_rehosted_providers(
            &dir,
            false,
            b"{}",
            Instant::now() + Duration::from_millis(1500),
            &mut outcome,
            &mut |o| held.push(o.map(|v| v.verdict)),
        );
        assert_eq!(outcome.verdict, WireVerdict::Ask);
        assert_eq!(
            held,
            vec![Some(WireVerdict::Block), Some(WireVerdict::Ask)],
            "after a clean provider the held verdict falls back to the daemon's Ask, not to Allow"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn exhausted_budget_applies_on_failure_without_starting_the_provider() {
        let _gate = timing_gate();
        let dir = scratch_dir("spent");
        write_signed_index(&dir, &[("p.closed", "fail_closed"), ("p.open", "ignore")]);
        let spent = Instant::now();

        let mut closed = outcome_running(&["p.closed"], WireVerdict::Allow);
        let started = Instant::now();
        apply_rehosted_providers(&dir, false, b"{}", spent, &mut closed, &mut |_| {});
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(closed.verdict, WireVerdict::Block);
        assert_eq!(closed.degraded_reason, "provider-budget-exhausted");

        let mut open = outcome_running(&["p.open"], WireVerdict::Allow);
        apply_rehosted_providers(&dir, false, b"{}", spent, &mut open, &mut |_| {});
        assert_eq!(open.verdict, WireVerdict::Allow);
        assert_eq!(open.degraded_reason, "provider-budget-exhausted");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn daemon_block_skips_every_re_hosted_provider() {
        let _gate = timing_gate();
        let dir = scratch_dir("blocked");
        write_signed_index(&dir, &[("p.first", "fail_closed")]);
        let mut outcome = outcome_running(&["p.first"], WireVerdict::Block);
        let started = Instant::now();
        apply_rehosted_providers(
            &dir,
            false,
            b"{}",
            started + Duration::from_secs(5),
            &mut outcome,
            &mut |_| {},
        );
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(outcome.verdict, WireVerdict::Block);
        assert_eq!(outcome.rule_id, "daemon.rule");
        assert!(outcome.run_provider_ids.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn watchdog_keeps_the_block_the_worker_already_reported() {
        let _gate = timing_gate();
        let (tx, rx) = std::sync::mpsc::channel::<WorkerMessage<WireVerdict, ()>>();
        tx.send(WorkerMessage::Interim(WireVerdict::Allow)).unwrap();
        tx.send(WorkerMessage::Interim(WireVerdict::Block)).unwrap();
        let deadline = Instant::now() + Duration::from_millis(50);
        match wait_for_worker(&rx, deadline) {
            WatchdogWait::TimedOutHolding(held) => assert_eq!(held, WireVerdict::Block),
            WatchdogWait::Done(()) | WatchdogWait::TimedOutEmpty => {
                panic!("a reported Block must survive the watchdog")
            }
        }

        tx.send(WorkerMessage::Cleared).unwrap();
        assert!(
            matches!(
                wait_for_worker(&rx, Instant::now() + Duration::from_millis(20)),
                WatchdogWait::TimedOutEmpty
            ),
            "a cleared hold must not be emitted at the deadline"
        );
        tx.send(WorkerMessage::Interim(WireVerdict::Ask)).unwrap();
        assert!(matches!(
            wait_for_worker(&rx, Instant::now() + Duration::from_millis(20)),
            WatchdogWait::TimedOutHolding(WireVerdict::Ask)
        ));

        let (_idle_tx, idle_rx) = std::sync::mpsc::channel::<WorkerMessage<WireVerdict, ()>>();
        let deadline = Instant::now() + Duration::from_millis(20);
        assert!(matches!(
            wait_for_worker(&idle_rx, deadline),
            WatchdogWait::TimedOutEmpty
        ));
    }

    struct FakeDaemon {
        endpoint: String,
        handle: std::thread::JoinHandle<Result<(), String>>,
    }

    fn decide_reply(
        request_id: String,
        verdict: WireVerdict,
        labels: Vec<String>,
    ) -> grdr_wire::frame::WireFrame {
        use grdr_wire::frame::{WireFrame, WirePayload};
        use grdr_wire::messages::DecideVerdictFrame;
        WireFrame::with_payload(
            1,
            2,
            WirePayload::DecideVerdict(DecideVerdictFrame {
                request_id,
                verdict: verdict as i32,
                rule_id: "R-DAEMON".to_string(),
                reason: "daemon decision".to_string(),
                receipt_id: "rec-1".to_string(),
                labels,
                floor_fallback: false,
                audit_fsynced: true,
                degraded_reason: String::new(),
                ..DecideVerdictFrame::default()
            }),
        )
    }

    fn decide_ack(request_id: String) -> grdr_wire::frame::WireFrame {
        use grdr_wire::frame::{WireFrame, WirePayload};
        use grdr_wire::messages::{DecideAckFrame, HandoverStage};
        WireFrame::with_payload(
            1,
            1,
            WirePayload::DecideAck(DecideAckFrame {
                request_id,
                epoch: 1,
                accepted_at_mono_ms: 10,
                handover_stage: HandoverStage::Normal as i32,
            }),
        )
    }

    #[cfg(windows)]
    fn spawn_fake_daemon(verdict: WireVerdict, labels: Vec<String>) -> FakeDaemon {
        use grdr_ipc_os::proto_io::ProtoIpcStream;
        use grdr_ipc_os::windows_pipe_server::{WindowsNamedPipeAcceptor, WindowsServerPipeStream};
        use grdr_wire::frame::WirePayload;
        use grdr_wire::messages::{EndpointServiceKind, HandoverStage};
        use grdr_wire::peer_auth::{
            Evidence, OsPeerClaims, Profile, Refusal, ServerIdentityPolicy, accept_deferred_windows,
        };

        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let endpoint = format!(
            r"\\.\pipe\grdr-user-hkwd-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let owner_sid = grdr_peer_os::win_peer::current_process_sid().unwrap();
        let sddl = format!("O:{owner_sid}D:(A;;GA;;;OW)(A;;0x00120083;;;AU)S:(ML;;NW;;;ME)");
        let mut acceptor = WindowsNamedPipeAcceptor::bind(&endpoint, &sddl).unwrap();
        let handle = std::thread::spawn(move || -> Result<(), String> {
            let link = acceptor
                .accept(Duration::from_secs(30))
                .map_err(|e| e.to_string())?;
            let connected_at = link.connected_at_100ns();
            let (pre_claims, proc_hold) =
                grdr_peer_os::win_peer::read_windows_pipe_client_pre(link.borrowed_handle())
                    .map_err(|e| e.to_string())?;
            let expected_pid = pre_claims.pid;
            let expected_sid = pre_claims.peer_sid;
            let policy = ServerIdentityPolicy {
                profile: Profile::User,
                allowed_client_uids: vec![],
                allowed_windows_sids: vec![expected_sid.clone()],
                minimum_integrity_rid: 0x2000,
                reject_app_container: true,
                require_start_time_before_connect: true,
                require_open_as_self_pipe_check: true,
                require_kernel_peer_token: false,
            };
            let pending = accept_deferred_windows(ProtoIpcStream::new(link), connected_at, &policy)
                .map_err(|e| e.to_string())?;
            let (mut chan, _) = pending
                .first_frame_with_claims(
                    EndpointServiceKind::Decide,
                    "sha256:test",
                    1,
                    HandoverStage::Normal,
                    1_048_576,
                    Some(move |s: &mut ProtoIpcStream<WindowsServerPipeStream>| {
                        let verified =
                            grdr_peer_os::win_peer::verify_windows_pipe_client_post_read(
                                s.get_ref().borrowed_handle(),
                                &proc_hold,
                                expected_pid,
                                &expected_sid,
                            )
                            .map_err(|err| {
                                Refusal::UnauthenticatedPeer(Evidence::MissingPeerToken {
                                    detail: err.to_string(),
                                })
                            })?;
                        Ok(OsPeerClaims::Windows(verified))
                    }),
                )
                .map_err(|e| e.to_string())?;
            let req = chan.recv_frame().map_err(|e| e.to_string())?;
            let Some(WirePayload::DecideRequest(request)) = req.payload else {
                return Err("expected DecideRequest".to_string());
            };
            chan.send_credit_grant(8).map_err(|e| e.to_string())?;
            chan.send_frame(decide_ack(request.request_id.clone()))
                .map_err(|e| e.to_string())?;
            chan.send_frame(decide_reply(request.request_id, verdict, labels))
                .map_err(|e| e.to_string())
        });
        FakeDaemon { endpoint, handle }
    }

    #[cfg(unix)]
    fn spawn_fake_daemon(verdict: WireVerdict, labels: Vec<String>) -> FakeDaemon {
        use grdr_ipc_os::LocalEndpointAddress;
        use grdr_ipc_os::proto_io::ProtoIpcStream;
        use grdr_ipc_os::transport::{Acceptor, FixedTimestampSource, IpcDeadline};
        use grdr_ipc_os::unix_domain::UnixDomainAcceptor;
        use grdr_os_clock::{Clock, SystemClock};
        use grdr_wire::frame::WirePayload;
        use grdr_wire::messages::{EndpointServiceKind, HandoverStage};
        use grdr_wire::peer_auth::{OsPeerClaims, Profile, ServerIdentityPolicy, accept};

        let dir = scratch_dir("fake-daemon");
        let sock_path = dir.join("decide.sock");
        let endpoint = sock_path.to_string_lossy().into_owned();
        let mut acceptor = UnixDomainAcceptor::bind_with_mode(
            LocalEndpointAddress::UnixSocket {
                path: sock_path.clone(),
            },
            0o600,
        )
        .unwrap();
        let handle = std::thread::spawn(move || -> Result<(), String> {
            let clock = SystemClock::new();
            let now = clock.now_wall().map_err(|e| e.to_string())?;
            let link = acceptor
                .accept(
                    IpcDeadline::from_millis_capped(30_000, 30_000),
                    &FixedTimestampSource::new(now),
                )
                .map_err(|e| e.to_string())?;
            let (uid, _gid) = grdr_peer_os::unix_peer::current_effective_ids()
                .ok_or_else(|| "uid unavailable".to_string())?;
            let stamp = grdr_peer_os::unix_peer::UnixConnectStamp {
                boot_uptime_ms: clock
                    .boot_uptime()
                    .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                wall_unix_us: clock
                    .now_wall()
                    .ok()
                    .and_then(|t| u64::try_from(t.as_microsecond()).ok())
                    .unwrap_or(0),
            };
            let hold = grdr_peer_os::unix_peer::read_unix_socket_peer(link.borrowed_fd(), stamp)
                .map_err(|e| e.to_string())?;
            let policy = ServerIdentityPolicy {
                profile: Profile::User,
                allowed_client_uids: vec![uid, 0],
                allowed_windows_sids: vec![],
                minimum_integrity_rid: 0,
                reject_app_container: false,
                require_start_time_before_connect: true,
                require_open_as_self_pipe_check: false,
                require_kernel_peer_token: true,
            };
            let pending = accept(
                ProtoIpcStream::new(link),
                &OsPeerClaims::Unix(hold.claims.clone()),
                stamp.for_platform(),
                &policy,
            )
            .map_err(|e| e.to_string())?;
            let (mut chan, _) = pending
                .first_frame(
                    EndpointServiceKind::Decide,
                    "sha256:test",
                    1,
                    HandoverStage::Normal,
                    1_048_576,
                )
                .map_err(|e| e.to_string())?;
            let req = chan.recv_frame().map_err(|e| e.to_string())?;
            let Some(WirePayload::DecideRequest(request)) = req.payload else {
                return Err("expected DecideRequest".to_string());
            };
            chan.send_credit_grant(8).map_err(|e| e.to_string())?;
            chan.send_frame(decide_ack(request.request_id.clone()))
                .map_err(|e| e.to_string())?;
            chan.send_frame(decide_reply(request.request_id, verdict, labels))
                .map_err(|e| e.to_string())
        });
        FakeDaemon { endpoint, handle }
    }

    fn run_hook_binary(
        daemon_verdict: WireVerdict,
        providers: &[(&str, &str)],
    ) -> (std::process::Output, Duration) {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let dir = scratch_dir("binary");
        write_signed_index(&dir, providers);
        let labels = providers
            .iter()
            .map(|(id, _)| format!("run_provider:{id}"))
            .collect();
        let daemon = spawn_fake_daemon(daemon_verdict, labels);
        let started = Instant::now();
        let mut child = Command::new(env!("CARGO_BIN_EXE_grdr-hook"))
            .args([
                "--agent",
                "claude",
                "--socket",
                &daemon.endpoint,
                "--state-dir",
            ])
            .arg(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(
                br#"{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}"#,
            )
            .unwrap();
        let output = child.wait_with_output().unwrap();
        let elapsed = started.elapsed();
        daemon.handle.join().unwrap().unwrap();
        fs::remove_dir_all(&dir).unwrap();
        (output, elapsed)
    }

    #[test]
    fn hanging_fail_closed_provider_after_daemon_allow_never_yields_allow() {
        let _gate = timing_gate();
        let (output, elapsed) = run_hook_binary(
            WireVerdict::Allow,
            &[("p.slow", "ignore"), ("p.hang", "fail_closed")],
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(2), "{stdout}");
        assert!(
            stdout.contains("\"permissionDecision\":\"deny\""),
            "{stdout}"
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "hook ran for {elapsed:?}"
        );
    }

    #[test]
    fn late_provider_block_over_daemon_ask_yields_block_not_ask() {
        let _gate = timing_gate();
        let (output, _) = run_hook_binary(
            WireVerdict::Ask,
            &[("p.slow", "ignore"), ("p.hang", "fail_closed")],
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(2), "{stdout}");
        assert!(
            stdout.contains("\"permissionDecision\":\"deny\""),
            "{stdout}"
        );
        assert!(
            !stdout.contains("Approval required"),
            "a Block must not be reported as a step-up Ask: {stdout}"
        );
    }
}
