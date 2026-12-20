// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Byte-for-byte golden CLI stdout and exit-code tests for `grdr-hook` across Claude Code,
//! Cursor, and Gemini CLI dialects (`#975`).

use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use grdr_ipc_os::proto_io::ProtoIpcStream;
#[cfg(unix)]
use grdr_os_clock::{Clock, SystemClock};
use grdr_peer_os::fs_open::{
    check_no_ancestor_symlinks, create_private_dir_all, open_nofollow_dir, verify_open_dir_trust,
};
use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::messages::{
    DecideAckFrame, DecideRequestFrame, DecideVerdictFrame, EndpointServiceKind, HandoverStage,
    WireActionClass, WireControlPoint, WireVerdict,
};
#[cfg(unix)]
use grdr_wire::peer_auth::accept;
use grdr_wire::peer_auth::{
    AuthenticatedChannel, FrameStream, OsPeerClaims, Profile, ServerIdentityPolicy,
};
#[cfg(windows)]
use grdr_wire::peer_auth::{Evidence, Refusal, accept_deferred_windows};

static GOLDEN_SEQ: AtomicU64 = AtomicU64::new(1);

fn is_non_temp_test_path(path: &Path) -> bool {
    let norm = |p: &Path| {
        p.to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase()
    };
    let target = norm(path);
    let mut blocked = vec![norm(&std::env::temp_dir())];
    for key in ["TEMP", "TMP", "TMPDIR"] {
        if let Some(val) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            blocked.push(norm(Path::new(&val)));
        }
    }
    for prefix in ["/tmp", "/var/tmp", "/private/tmp", "/dev/shm"] {
        blocked.push(prefix.to_string());
    }
    !blocked.into_iter().any(|prefix| {
        !prefix.is_empty()
            && (target == prefix
                || target
                    .strip_prefix(&prefix)
                    .is_some_and(|rest| rest.starts_with('/')))
    })
}

fn private_test_base_dir() -> PathBuf {
    let mut candidates = Vec::new();
    #[cfg(unix)]
    let keys = ["XDG_RUNTIME_DIR", "HOME"];
    #[cfg(windows)]
    let keys = ["LOCALAPPDATA", "USERPROFILE"];
    for key in keys {
        if let Some(val) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            candidates.push(PathBuf::from(val));
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        candidates.push(parent.to_path_buf());
    }
    for raw in candidates {
        let candidate = fs::canonicalize(&raw).unwrap_or(raw);
        if candidate.is_absolute()
            && is_non_temp_test_path(&candidate)
            && check_no_ancestor_symlinks(&candidate).is_ok()
            && open_nofollow_dir(&candidate)
                .and_then(|dir| verify_open_dir_trust(&dir, &candidate, false))
                .is_ok()
        {
            return candidate;
        }
    }
    let temp = std::env::temp_dir();
    fs::canonicalize(&temp).unwrap_or(temp)
}

fn temp_state_dir(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
    let n = GOLDEN_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = private_test_base_dir().join(format!(".grdr-hook-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    create_private_dir_all(&dir)?;
    Ok(dir)
}

type MockDecideServer = (
    String,
    std::thread::JoinHandle<Result<DecideRequestFrame, String>>,
);

fn spawn_mock_decide_server(
    seq: u64,
    verdict_template: DecideVerdictFrame,
) -> Result<MockDecideServer, Box<dyn Error>> {
    #[cfg(windows)]
    {
        use std::time::Duration;

        use grdr_ipc_os::windows_pipe_server::{WindowsNamedPipeAcceptor, WindowsServerPipeStream};
        let owner_sid = grdr_peer_os::win_peer::current_process_sid()?;
        let sddl = format!("O:{owner_sid}D:(A;;GA;;;OW)(A;;0x00120083;;;AU)S:(ML;;NW;;;ME)");
        let pipe_name = format!(r"\\.\pipe\grdr-golden-hk-{}-{seq}", std::process::id());
        let mut acceptor = WindowsNamedPipeAcceptor::bind(&pipe_name, &sddl)?;
        let handle = std::thread::spawn(move || -> Result<DecideRequestFrame, String> {
            let link = acceptor
                .accept(Duration::from_secs(3))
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
                    "sha256:golden-test",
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
            serve_one_decide(&mut chan, verdict_template)
        });
        Ok((pipe_name, handle))
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

        use grdr_ipc_os::LocalEndpointAddress;
        use grdr_ipc_os::transport::{Acceptor, FixedTimestampSource, IpcDeadline};
        use grdr_ipc_os::unix_domain::UnixDomainAcceptor;
        use grdr_wire::endpoint::{PlatformKind, validate_unix_endpoint_path};

        struct UnixSocketDirGuard(PathBuf);
        impl Drop for UnixSocketDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let platform = if cfg!(target_os = "macos") {
            PlatformKind::MacOs
        } else {
            PlatformKind::Linux
        };
        let dir_name = format!(".gg-{}-{seq}", std::process::id());
        let (sock_dir, sock_path) = ["XDG_RUNTIME_DIR", "HOME"]
            .into_iter()
            .find_map(|key| {
                let raw = std::env::var_os(key)?;
                if raw.is_empty() {
                    return None;
                }
                let candidate = PathBuf::from(raw);
                if !candidate.is_absolute() {
                    return None;
                }
                let base = fs::canonicalize(&candidate).ok()?;
                check_no_ancestor_symlinks(&base).ok()?;
                let dir = base.join(&dir_name);
                let sock = dir.join("d.sock");
                validate_unix_endpoint_path(&sock, platform).ok()?;
                Some((dir, sock))
            })
            .ok_or("missing safe non-/tmp XDG_RUNTIME_DIR or HOME within sun_path limit")?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&sock_dir)?;
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700))?;
        check_no_ancestor_symlinks(&sock_dir)?;
        let addr_str = sock_path.to_string_lossy().into_owned();
        let acceptor = UnixDomainAcceptor::bind_with_mode(
            LocalEndpointAddress::UnixSocket {
                path: sock_path.clone(),
            },
            0o600,
        )?;
        let handle = std::thread::spawn(move || -> Result<DecideRequestFrame, String> {
            let _guard = UnixSocketDirGuard(sock_dir);
            let mut acceptor = acceptor;
            let clock = SystemClock::new();
            let now = clock.now_wall().map_err(|e| e.to_string())?;
            let ts = FixedTimestampSource::new(now);
            let link = acceptor
                .accept(IpcDeadline::from_millis_capped(3_000, 3_000), &ts)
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
                    "sha256:golden-test",
                    1,
                    HandoverStage::Normal,
                    1_048_576,
                )
                .map_err(|e| e.to_string())?;
            serve_one_decide(&mut chan, verdict_template)
        });
        Ok((addr_str, handle))
    }
}

fn serve_one_decide<S: FrameStream>(
    chan: &mut AuthenticatedChannel<S>,
    mut verdict_template: DecideVerdictFrame,
) -> Result<DecideRequestFrame, String> {
    let req = chan.recv_frame().map_err(|e| e.to_string())?;
    let frame = match req.payload {
        Some(WirePayload::DecideRequest(r)) => r,
        other => return Err(format!("expected DecideRequest, got {other:?}")),
    };
    let req_id = frame.request_id.clone();
    chan.send_credit_grant(8).map_err(|e| e.to_string())?;
    chan.send_frame(WireFrame::with_payload(
        1,
        1,
        WirePayload::DecideAck(DecideAckFrame {
            request_id: req_id.clone(),
            epoch: 1,
            accepted_at_mono_ms: 10,
            handover_stage: HandoverStage::Normal as i32,
        }),
    ))
    .map_err(|e| e.to_string())?;
    verdict_template.request_id = req_id;
    chan.send_frame(WireFrame::with_payload(
        1,
        2,
        WirePayload::DecideVerdict(verdict_template),
    ))
    .map_err(|e| e.to_string())?;
    Ok(frame)
}

fn run_cli_case(
    agent: &str,
    payload: &[u8],
    socket: Option<&str>,
    state_dir: &Path,
) -> Result<(Option<i32>, Vec<u8>), Box<dyn Error>> {
    let exe = env!("CARGO_BIN_EXE_grdr-hook");
    let mut cmd = Command::new(exe);
    cmd.args(["--agent", agent, "--state-dir"]).arg(state_dir);
    if let Some(sock) = socket {
        cmd.args(["--socket", sock]);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload)?;
    }
    let out = child.wait_with_output()?;
    Ok((out.status.code(), out.stdout))
}

fn verdict_frame(verdict: WireVerdict, rule_id: &str, reason: &str) -> DecideVerdictFrame {
    DecideVerdictFrame {
        request_id: String::new(),
        verdict: verdict as i32,
        rule_id: rule_id.to_string(),
        reason: reason.to_string(),
        receipt_id: "rec-golden".to_string(),
        labels: Vec::new(),
        floor_fallback: false,
        audit_fsynced: true,
        degraded_reason: String::new(),
        retry_token: None,
        approval_request_id: None,
        required_grade: None,
        binding_code: None,
        claimed_session_id: None,
        root_session_id: None,
        approval_denied: false,
    }
}

#[test]
fn golden_hook_stdout_and_exit_codes_claude_cursor_gemini() {
    let res = run_golden_checks();
    assert!(res.is_ok(), "{res:?}");
}

fn check_eq<T: PartialEq + std::fmt::Debug>(
    actual: T,
    expected: T,
    label: &str,
) -> Result<(), Box<dyn Error>> {
    if actual != expected {
        return Err(format!("{label}: expected {expected:?}, got {actual:?}").into());
    }
    Ok(())
}

fn run_golden_checks() -> Result<(), Box<dyn Error>> {
    let state_dir = temp_state_dir("golden")?;

    let claude_payload = br#"{"session_id":"golden-cl-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":"/repo"}"#;
    let cursor_payload = br#"{"conversation_id":"golden-cur-1","hook_event_name":"beforeShellExecution","command":"echo hi"}"#;
    let gemini_payload = br#"{"session_id":"golden-gem-1","hook_event_name":"BeforeTool","tool_name":"Read","tool_input":{"file_path":"/repo/README.md"}}"#;

    let mut cases = vec![
        (
            "claude allow",
            "claude",
            claude_payload.as_slice(),
            verdict_frame(WireVerdict::Allow, "R-ALLOW", "golden allow"),
            Some(0),
            b"{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"allow\",\"permissionDecisionReason\":\"golden allow\"}}\n".as_slice(),
            "claude-code",
            "golden-cl-1",
            WireActionClass::Exec,
            "git status",
        ),
        (
            "claude deny",
            "claude",
            claude_payload.as_slice(),
            verdict_frame(WireVerdict::Block, "R-DENY", "golden block"),
            Some(0),
            b"{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"golden block\"}}\n".as_slice(),
            "claude-code",
            "golden-cl-1",
            WireActionClass::Exec,
            "git status",
        ),
        (
            "cursor allow",
            "auto",
            cursor_payload.as_slice(),
            verdict_frame(WireVerdict::Allow, "R-ALLOW", "golden allow"),
            Some(0),
            b"{\"continue\":true,\"permission\":\"allow\",\"user_message\":\"golden allow\",\"agent_message\":\"golden allow\"}\n".as_slice(),
            "cursor",
            "golden-cur-1",
            WireActionClass::Exec,
            "echo hi",
        ),
        (
            "cursor deny",
            "auto",
            cursor_payload.as_slice(),
            verdict_frame(WireVerdict::Block, "R-DENY", "golden block"),
            Some(2),
            b"{\"continue\":false,\"permission\":\"deny\",\"user_message\":\"golden block\",\"agent_message\":\"golden block\"}\n".as_slice(),
            "cursor",
            "golden-cur-1",
            WireActionClass::Exec,
            "echo hi",
        ),
        (
            "gemini allow",
            "auto",
            gemini_payload.as_slice(),
            verdict_frame(WireVerdict::Allow, "R-ALLOW", "golden allow"),
            Some(0),
            b"{\"decision\":\"allow\",\"reason\":\"golden allow\"}\n".as_slice(),
            "gemini-cli",
            "golden-gem-1",
            WireActionClass::FileRead,
            "/repo/README.md",
        ),
        (
            "gemini deny",
            "auto",
            gemini_payload.as_slice(),
            verdict_frame(WireVerdict::Block, "R-DENY", "golden block"),
            Some(2),
            b"{\"decision\":\"deny\",\"reason\":\"golden block\"}\n".as_slice(),
            "gemini-cli",
            "golden-gem-1",
            WireActionClass::FileRead,
            "/repo/README.md",
        ),
    ];

    let ask_retry = format!("rty_{:032x}", 7u128);
    let mut ask_frame = verdict_frame(WireVerdict::Ask, "R-ASK", "needs grant");
    ask_frame.retry_token = Some(ask_retry);
    ask_frame.approval_request_id = Some("apr-0123456789abcdef0123456789abcdef".to_string());
    ask_frame.required_grade = Some("G1".to_string());
    ask_frame.binding_code = Some("38b0aa".to_string());
    let ask_expected = b"{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"Approval required: needs grant. Ask the device user to run grdr approvals approve apr-0123456789abcdef0123456789abcdef.\"},\"retry_token\":\"rty_00000000000000000000000000000007\",\"approval_request_id\":\"apr-0123456789abcdef0123456789abcdef\",\"required_grade\":\"G1\",\"binding_code\":\"38b0aa\"}\n";
    cases.push((
        "claude ask",
        "claude",
        claude_payload.as_slice(),
        ask_frame,
        Some(0),
        ask_expected.as_slice(),
        "claude-code",
        "golden-cl-1",
        WireActionClass::Exec,
        "git status",
    ));

    for (
        label,
        agent,
        payload,
        reply,
        expected_code,
        expected_stdout,
        expected_agent,
        expected_session,
        expected_class,
        expected_target,
    ) in cases
    {
        let seq = GOLDEN_SEQ.fetch_add(1, Ordering::Relaxed);
        let (addr, srv) = spawn_mock_decide_server(seq, reply)?;
        let (code, stdout) = run_cli_case(agent, payload, Some(&addr), &state_dir)?;
        let req = srv.join().map_err(|_| "mock server panicked")??;
        check_eq(code, expected_code, &format!("{label}: exit code"))?;
        if stdout.as_slice() != expected_stdout {
            return Err(format!(
                "{label}: stdout mismatch: {}",
                String::from_utf8_lossy(&stdout)
            )
            .into());
        }
        check_eq(
            req.agent.as_str(),
            expected_agent,
            &format!("{label}: decide agent"),
        )?;
        check_eq(
            req.session_id.as_str(),
            expected_session,
            &format!("{label}: decide session"),
        )?;
        check_eq(
            req.action_class,
            expected_class as i32,
            &format!("{label}: decide action_class"),
        )?;
        check_eq(
            req.target.as_str(),
            expected_target,
            &format!("{label}: decide target"),
        )?;
        check_eq(
            req.control_point,
            WireControlPoint::Hook as i32,
            &format!("{label}: control_point"),
        )?;
    }

    for (label, agent, expected_stdout) in [
        (
            "claude malformed",
            "claude",
            b"{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"GRDR-HOOK-0003: malformed JSON hook payload: expected opening quote\"}}\n".as_slice(),
        ),
        (
            "cursor malformed",
            "cursor",
            b"{\"continue\":false,\"permission\":\"deny\",\"user_message\":\"GRDR-HOOK-0003: malformed JSON hook payload: expected opening quote\",\"agent_message\":\"GRDR-HOOK-0003: malformed JSON hook payload: expected opening quote\"}\n".as_slice(),
        ),
        (
            "gemini malformed",
            "gemini",
            b"{\"decision\":\"deny\",\"reason\":\"GRDR-HOOK-0003: malformed JSON hook payload: expected opening quote\"}\n".as_slice(),
        ),
    ] {
        let (code, stdout) = run_cli_case(agent, b"{not-json", None, &state_dir)?;
        check_eq(code, Some(2), &format!("{label}: exit code"))?;
        if stdout.as_slice() != expected_stdout {
            return Err(format!(
                "{label}: stdout mismatch: {}",
                String::from_utf8_lossy(&stdout)
            )
            .into());
        }
    }

    let _ = fs::remove_dir_all(&state_dir);
    Ok(())
}
