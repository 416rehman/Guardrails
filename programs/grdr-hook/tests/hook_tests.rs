// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use grdr_crypto::SigningKeypair;
use grdr_fastpath::{FastActionClass, FastVerdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_peer_os::fs_open::{
    check_no_ancestor_symlinks, create_private_dir_all, open_nofollow_dir, verify_open_dir_trust,
};
use grdr_wire::floor_bin::{
    FloorMatchKind, FloorRuleRecord, FloorTableDocument, encode_signed_floor_table,
};
use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::messages::{
    DecideAckFrame, DecideVerdictFrame, EndpointServiceKind, ErrorFrame, HandoverStage, WireVerdict,
};
#[cfg(unix)]
use grdr_wire::peer_auth::accept;
#[cfg(windows)]
use grdr_wire::peer_auth::{Evidence, Refusal, accept_deferred_windows};
use grdr_wire::peer_auth::{OsPeerClaims, Profile, ServerIdentityPolicy};

use grdr_hook::dialect::{HookDialect, format_dialect_decision, scan_hook_json};
use grdr_hook::floor_fallback::evaluate_signed_floor_fallback;
use grdr_hook::ipc_client::evaluate_against_daemon_or_floor;
use grdr_hook::offline_spool::{
    active_handover_remaining_ms_for_profile, enqueue_offline_metadata,
    hook_offline_spool_cap_bytes,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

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
    #[cfg(any(unix, windows))]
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
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = private_test_base_dir().join(format!(".grdr-hook-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    create_private_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn hook_fails_closed_on_empty_or_malformed_stdin_and_missing_floor() {
    let res = run_fail_closed_check();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn hook_uses_signed_binary_floor_fallback_when_daemon_unreachable_and_spools_offline() {
    let res = run_signed_floor_fallback();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn hook_enforces_floor_match_kind_agent_filter_severity_rank_and_key_id() {
    let res = run_floor_adversarial_checks();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn hook_formats_all_five_dialects_copilot_toolargs_and_action_classification() {
    let res = run_dialect_and_codec_checks();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn hook_offline_spool_rotates_at_4mib_and_rejects_invalid_handover_markers() {
    let res = run_spool_rotation_and_handover_checks();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn hook_ipc_handles_credit_grant_mismatched_request_id_error_and_deadline() {
    let res = run_ipc_client_adversarial_checks();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn hook_protected_profile_rejects_custom_state_dir_without_floor_fallback() {
    let dir = temp_state_dir("prot-tamper").expect("temp dir");
    let scanned = scan_hook_json(
        br#"{"session_id":"s-prot","tool_name":"Bash","tool_input":{"command":"echo ok"}}"#,
        "claude",
    )
    .expect("scan ok");
    let outcome = evaluate_signed_floor_fallback(&scanned, &dir, true, "daemon-down");
    assert_eq!(outcome.verdict, WireVerdict::Block);
    assert_eq!(outcome.rule_id, "HOOK-FAIL-CLOSED");
    assert!(!outcome.floor_fallback);
    let _ = fs::remove_dir_all(&dir);
}

fn run_fail_closed_check() -> Result<(), Box<dyn Error>> {
    let exe = env!("CARGO_BIN_EXE_grdr-hook");
    let state_dir = temp_state_dir("fail-closed")?;

    for bad_input in [
        &b""[..],
        &b"{not-json"[..],
        format!(r#"{{"tool_name":"Bash","command":"id","x":{}1{}}}"#, "[".repeat(17), "]".repeat(17)).as_bytes(),
        br#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"\uD83D"}}"#,
    ] {
        let mut child = Command::new(exe)
            .args(["--agent", "claude", "--state-dir"])
            .arg(&state_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(bad_input);
        }
        let out = child.wait_with_output()?;
        if out.status.code() != Some(2) {
            return Err(
                format!("expected exit 2 on bad stdin, got {:?}", out.status.code()).into(),
            );
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !stdout.contains("deny") {
            return Err(format!("dialect output must deny: {stdout}").into());
        }
    }

    let undecided = run_hook_with_stdin(exe, &["--state-dir"], &state_dir, b"{not-json")?;
    if undecided.status.code() != Some(2) || !undecided.stdout.is_empty() {
        return Err(format!(
            "auto-detection without a format must fail closed with no stdout: {:?} {}",
            undecided.status.code(),
            String::from_utf8_lossy(&undecided.stdout)
        )
        .into());
    }

    let mut missing_floor = Command::new(exe)
        .args(["--agent", "cursor", "--state-dir"])
        .arg(&state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = missing_floor.stdin.take() {
        let _ = stdin.write_all(
            br#"{"hook_event_name":"beforeShellExecution","tool_name":"Bash","tool_input":{"command":"ls"}}"#,
        );
    }
    let cursor_out = missing_floor.wait_with_output()?;
    if cursor_out.status.code() != Some(2) {
        return Err("missing floor must fail closed".into());
    }
    let cursor_json = String::from_utf8_lossy(&cursor_out.stdout);
    if !cursor_json.contains("\"continue\":false")
        || !cursor_json.contains("\"permission\":\"deny\"")
    {
        return Err(format!("unexpected cursor fail-closed JSON: {cursor_json}").into());
    }

    let _ = fs::remove_dir_all(&state_dir);
    Ok(())
}

fn run_hook_with_stdin(
    exe: &str,
    args: &[&str],
    state_dir: &std::path::Path,
    stdin_bytes: &[u8],
) -> Result<std::process::Output, Box<dyn Error>> {
    let mut child = Command::new(exe)
        .args(args)
        .arg(state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }
    Ok(child.wait_with_output()?)
}

#[test]
fn hook_with_unknown_agent_never_answers_in_another_format_and_records_health() {
    let exe = env!("CARGO_BIN_EXE_grdr-hook");
    let state_dir = temp_state_dir("no-format").expect("temp dir");
    let claude_payload =
        br#"{"hook_event_name":"PreToolUse","session_id":"s-1","tool_name":"Bash","tool_input":{"command":"id"}}"#;
    for agent in ["foo", "roo-code"] {
        let out = run_hook_with_stdin(
            exe,
            &["--agent", agent, "--state-dir"],
            &state_dir,
            claude_payload,
        )
        .expect("run grdr-hook");
        assert_eq!(out.status.code(), Some(2), "unknown agent must fail closed");
        assert!(
            out.stdout.is_empty(),
            "no format may be guessed: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("GRDR-HOOK-0005"), "{stderr}");
    }
    let spool =
        fs::read_to_string(state_dir.join("hook-offline-spool.jsonl")).expect("health record");
    let records: Vec<&str> = spool
        .lines()
        .filter(|l| l.contains("\"verdict\":\"hook-no-format\""))
        .collect();
    assert_eq!(records.len(), 2, "{spool}");
    assert!(
        records
            .iter()
            .any(|l| l.contains("\"agent\":\"unrecognised\"")),
        "{spool}"
    );
    assert!(
        records.iter().any(|l| l.contains("\"agent\":\"roo-code\"")),
        "{spool}"
    );
    let _ = fs::remove_dir_all(&state_dir);
}

fn write_test_floor(
    dir: &std::path::Path,
    rules: Vec<FloorRuleRecord>,
    pub_override: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    let key = SigningKeypair::generate()?;
    let pub_content = pub_override.map_or_else(
        || format!("{}:{}", key.key_id(), key.public_key_b64()),
        str::to_string,
    );
    fs::write(dir.join("floor.pub"), pub_content)?;
    let doc = FloorTableDocument {
        epoch: 1,
        expires_at_unix_s: i64::MAX / 2,
        signer_key_id: key.key_id().to_string(),
        rules,
    };
    let bin = encode_signed_floor_table(&doc, &key)?;
    fs::write(dir.join("floor.bin"), bin)?;
    Ok(())
}

fn run_signed_floor_fallback() -> Result<(), Box<dyn Error>> {
    let exe = env!("CARGO_BIN_EXE_grdr-hook");
    let state_dir = temp_state_dir("floor-fallback")?;

    write_test_floor(
        &state_dir,
        vec![
            FloorRuleRecord {
                action_class: FastActionClass::Exec,
                verdict: FastVerdict::Deny,
                match_kind: FloorMatchKind::Contains,
                rule_id: "FLOOR-RM-RF".into(),
                pattern: "rm -rf /".into(),
                agents: Vec::new(),
            },
            FloorRuleRecord {
                action_class: FastActionClass::FileRead,
                verdict: FastVerdict::StepUp,
                match_kind: FloorMatchKind::Contains,
                rule_id: "FLOOR-SSH-ASK".into(),
                pattern: ".ssh/id_rsa".into(),
                agents: Vec::new(),
            },
            FloorRuleRecord {
                action_class: FastActionClass::McpCall,
                verdict: FastVerdict::Deny,
                match_kind: FloorMatchKind::Contains,
                rule_id: "FLOOR-MCP-DENY".into(),
                pattern: "mcp__shell__exec".into(),
                agents: Vec::new(),
            },
            FloorRuleRecord {
                action_class: FastActionClass::FileWrite,
                verdict: FastVerdict::Deny,
                match_kind: FloorMatchKind::Contains,
                rule_id: "FLOOR-PATCH-DENY".into(),
                pattern: "/etc/passwd".into(),
                agents: Vec::new(),
            },
        ],
        None,
    )?;

    let missing_sock_buf;
    let missing_sock: &str = if cfg!(windows) {
        r"\\.\pipe\grdr-nonexistent-test-pipe-9999"
    } else {
        missing_sock_buf = state_dir.join("no.sock").to_string_lossy().into_owned();
        &missing_sock_buf
    };

    let mut deny_child = Command::new(exe)
        .args(["--agent", "claude", "--socket", missing_sock, "--state-dir"])
        .arg(&state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = deny_child.stdin.take() {
        let _ = stdin.write_all(
            br#"{"session_id":"secret-session-s1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /etc"}}"#,
        );
    }
    let deny_out = deny_child.wait_with_output()?;
    if deny_out.status.code() != Some(0) {
        return Err(format!(
            "expected exit 0 with a deny reply for claude, got {:?}",
            deny_out.status.code()
        )
        .into());
    }
    let deny_stdout = String::from_utf8_lossy(&deny_out.stdout);
    if !deny_stdout.contains("\"permissionDecision\":\"deny\"") {
        return Err(format!("expected claude deny JSON, got {deny_stdout}").into());
    }

    let mut stepup_child = Command::new(exe)
        .args(["--agent", "codex", "--socket", missing_sock, "--state-dir"])
        .arg(&state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = stepup_child.stdin.take() {
        let _ = stdin.write_all(
            br#"{"thread_id":"th-stepup","tool_name":"Read","tool_input":{"file_path":"/home/u/.ssh/id_rsa"}}"#,
        );
    }
    let stepup_out = stepup_child.wait_with_output()?;
    if stepup_out.status.code() != Some(2) {
        return Err(format!(
            "expected exit 2 on floor step-up, got {:?}",
            stepup_out.status.code()
        )
        .into());
    }
    let stepup_stdout = String::from_utf8_lossy(&stepup_out.stdout);
    if !stepup_stdout.contains("\"permissionDecision\":\"deny\"")
        || !stepup_stdout.contains("Approval required")
    {
        return Err(format!("expected step-up deny guidance, got {stepup_stdout}").into());
    }

    let cli_exec = Command::new(exe)
        .args([
            "--agent",
            "claude",
            "--action",
            "exec",
            "--target",
            "rm -rf /etc",
            "--socket",
            missing_sock,
            "--state-dir",
        ])
        .arg(&state_dir)
        .output()?;
    if cli_exec.status.code() != Some(0) {
        return Err("expected exit 0 with a deny reply on --action exec deny".into());
    }

    let mut mcp_child = Command::new(exe)
        .args(["--agent", "claude", "--socket", missing_sock, "--state-dir"])
        .arg(&state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = mcp_child.stdin.take() {
        let _ = stdin.write_all(
            br#"{"session_id":"s-mcp","tool_name":"mcp__shell__exec","tool_input":{"command":"echo hi"}}"#,
        );
    }
    let mcp_out = mcp_child.wait_with_output()?;
    if !String::from_utf8_lossy(&mcp_out.stdout).contains("\"permissionDecision\":\"deny\"") {
        return Err("expected mcp__ tool classification to deny".into());
    }

    let mut patch_child = Command::new(exe)
        .args([
            "--agent",
            "copilot",
            "--socket",
            missing_sock,
            "--state-dir",
        ])
        .arg(&state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = patch_child.stdin.take() {
        let _ = stdin.write_all(
            br#"{"session_id":"s-patch","tool_name":"apply_patch","tool_input":{"file_path":"/etc/passwd"}}"#,
        );
    }
    if patch_child.wait_with_output()?.status.code() != Some(2) {
        return Err("expected patch tool classification to deny".into());
    }

    let now_mono = SystemClock::new()
        .boot_uptime()
        .map_or(100, |d| u64::try_from(d.as_millis()).unwrap_or(100));
    let marker = serde_json_handover_literal(now_mono, now_mono.saturating_add(150));
    fs::write(state_dir.join("handover"), marker)?;

    let spool_path = state_dir.join("hook-offline-spool.jsonl");
    if !spool_path.is_file() {
        return Err("expected offline spool queue file".into());
    }
    let spool_body = fs::read_to_string(&spool_path)?;
    if spool_body.contains("secret-session-s1") || spool_body.contains("rm -rf /etc") {
        return Err(format!("P8 leak in offline spool: {spool_body}").into());
    }

    let mut allow_child = Command::new(exe)
        .args(["--agent", "gemini", "--socket", missing_sock, "--state-dir"])
        .arg(&state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = allow_child.stdin.take() {
        let _ = stdin.write_all(
            br#"{"session_id":"s2","hook_event_name":"BeforeTool","tool_name":"run_command","tool_input":{"command":"git status"}}"#,
        );
    }
    let allow_out = allow_child.wait_with_output()?;
    if allow_out.status.code() != Some(0) {
        return Err(format!(
            "expected exit 0 on floor allow, got {:?} (stdout={}, stderr={})",
            allow_out.status.code(),
            String::from_utf8_lossy(&allow_out.stdout),
            String::from_utf8_lossy(&allow_out.stderr),
        )
        .into());
    }
    let allow_stdout = String::from_utf8_lossy(&allow_out.stdout);
    if !allow_stdout.contains("\"decision\":\"allow\"") {
        return Err(format!("expected gemini allow JSON, got {allow_stdout}").into());
    }

    let _ = fs::remove_dir_all(&state_dir);
    Ok(())
}

fn check_eq<T: PartialEq + std::fmt::Debug>(lhs: &T, rhs: &T, label: &str) -> Result<(), String> {
    if lhs != rhs {
        Err(format!("{label}: left={lhs:?}, right={rhs:?}"))
    } else {
        Ok(())
    }
}

fn run_floor_adversarial_checks() -> Result<(), Box<dyn Error>> {
    let dir = temp_state_dir("floor-adv")?;

    // Earlier StepUp must NOT shadow later Deny; Prefix/agents filters must be honored.
    write_test_floor(
        &dir,
        vec![
            FloorRuleRecord {
                action_class: FastActionClass::Exec,
                verdict: FastVerdict::StepUp,
                match_kind: FloorMatchKind::Prefix,
                rule_id: "FLOOR-FIRST-ASK".into(),
                pattern: "sudo".into(),
                agents: vec!["claude-code".to_string()],
            },
            FloorRuleRecord {
                action_class: FastActionClass::Exec,
                verdict: FastVerdict::Deny,
                match_kind: FloorMatchKind::Prefix,
                rule_id: "FLOOR-HIGHEST-DENY".into(),
                pattern: "sudo".into(),
                agents: vec!["claude-code".to_string()],
            },
            FloorRuleRecord {
                action_class: FastActionClass::Exec,
                verdict: FastVerdict::Deny,
                match_kind: FloorMatchKind::Contains,
                rule_id: "FLOOR-CURSOR-ONLY".into(),
                pattern: "echo cursor-only".into(),
                agents: vec!["cursor".to_string()],
            },
        ],
        None,
    )?;

    let sudo_claude = scan_hook_json(
        br#"{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"sudo rm -rf /"}}"#,
        "claude",
    )?;
    let hit = evaluate_signed_floor_fallback(&sudo_claude, &dir, false, "down");
    check_eq(&hit.verdict, &WireVerdict::Block, "highest severity block")?;
    check_eq(
        &hit.rule_id.as_str(),
        &"FLOOR-HIGHEST-DENY",
        "highest severity rule_id",
    )?;

    let echo_claude = scan_hook_json(
        br#"{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"echo cursor-only"}}"#,
        "claude",
    )?;
    let non_cursor = evaluate_signed_floor_fallback(&echo_claude, &dir, false, "down");
    check_eq(
        &non_cursor.verdict,
        &WireVerdict::Allow,
        "agent filter skip",
    )?;

    let echo_cursor = scan_hook_json(
        br#"{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"echo cursor-only"}}"#,
        "cursor",
    )?;
    let hit_cursor = evaluate_signed_floor_fallback(&echo_cursor, &dir, false, "down");
    check_eq(
        &hit_cursor.verdict,
        &WireVerdict::Block,
        "cursor match block",
    )?;
    check_eq(
        &hit_cursor.rule_id.as_str(),
        &"FLOOR-CURSOR-ONLY",
        "cursor match rule_id",
    )?;

    // Bare pubkey missing `<key_id>:` must fail closed (never guess floor-active / floor-k1).
    let key = SigningKeypair::generate()?;
    write_test_floor(&dir, vec![], Some(key.public_key_b64().as_str()))?;
    let bare_res = evaluate_signed_floor_fallback(&echo_claude, &dir, false, "down");
    check_eq(
        &bare_res.verdict,
        &WireVerdict::Block,
        "bare key fail closed",
    )?;
    check_eq(
        &bare_res.rule_id.as_str(),
        &"HOOK-FAIL-CLOSED",
        "bare key rule_id",
    )?;

    // Tampered floor.bin signature must fail closed.
    write_test_floor(&dir, vec![], None)?;
    let mut raw_bin = fs::read(dir.join("floor.bin"))?;
    if let Some(last) = raw_bin.last_mut() {
        *last ^= 0xFF;
    }
    fs::write(dir.join("floor.bin"), raw_bin)?;
    let sig_fail = evaluate_signed_floor_fallback(&echo_claude, &dir, false, "down");
    check_eq(&sig_fail.verdict, &WireVerdict::Block, "bad sig block")?;
    check_eq(
        &sig_fail.rule_id.as_str(),
        &"HOOK-FAIL-CLOSED",
        "bad sig rule_id",
    )?;

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn run_dialect_and_codec_checks() -> Result<(), Box<dyn Error>> {
    for agent_name in ["claude", "cursor", "codex", "copilot", "gemini"] {
        let dialect = HookDialect::from_cli_name(agent_name)
            .ok_or_else(|| format!("unknown dialect alias {agent_name}"))?;
        let ask = format_dialect_decision(
            dialect,
            "PreToolUse",
            WireVerdict::Ask,
            "needs grant",
            "R-1",
        );
        if !ask.contains("Approval required") && !ask.contains("deny") {
            return Err(format!("unexpected Ask output for {agent_name}: {ask}").into());
        }
    }

    let exe = env!("CARGO_BIN_EXE_grdr-hook");
    let dir = temp_state_dir("action-confusion")?;
    write_test_floor(
        &dir,
        vec![FloorRuleRecord {
            action_class: FastActionClass::NetRequest,
            verdict: FastVerdict::Deny,
            match_kind: FloorMatchKind::Contains,
            rule_id: "FLOOR-NET-DENY".into(),
            pattern: "https://evil.test".into(),
            agents: Vec::new(),
        }],
        None,
    )?;
    let missing_sock_buf;
    let missing_sock: &str = if cfg!(windows) {
        r"\\.\pipe\grdr-nonexistent-test-pipe-9998"
    } else {
        missing_sock_buf = dir.join("no.sock").to_string_lossy().into_owned();
        &missing_sock_buf
    };
    let out = Command::new(exe)
        .args([
            "--agent",
            "claude",
            "--action",
            "Write",
            "--target",
            "https://evil.test",
            "--socket",
            missing_sock,
            "--state-dir",
        ])
        .arg(&dir)
        .output()?;
    if out.status.code() != Some(0) {
        return Err(format!(
            "Write action misclassified as NetRequest: {:?} stdout={}",
            out.status,
            String::from_utf8_lossy(&out.stdout)
        )
        .into());
    }
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn run_spool_rotation_and_handover_checks() -> Result<(), Box<dyn Error>> {
    use grdr_crypto::SigningKeypair;
    use grdr_os_clock::{Clock, SystemClock};

    let dir = temp_state_dir("spool-rot")?;
    let kp = SigningKeypair::generate()?;
    let boot_id = SystemClock::new().boot_id().unwrap_or_default();
    let sha = grdr_crypto::sha256_hex(b"daemon-v2");
    fs::write(
        dir.join("handover.pub"),
        format!("{}:{}\n", kp.key_id(), kp.public_key_b64()),
    )?;

    let sign_marker = |version: u32,
                       status: &str,
                       created: u64,
                       expires: u64,
                       b_id: &str,
                       signer: &SigningKeypair,
                       tamper_after: bool|
     -> String {
        let bin_path = if cfg!(windows) {
            r"C:\ProgramData\grdr\slots\b\v-0.2.0\grdr-daemon.exe"
        } else {
            "/var/lib/grdr/slots/b/v-0.2.0/grdr-daemon"
        };
        let esc_bin = bin_path.replace('\\', "\\\\");
        let canonical = format!(
            "{{\"version\":1,\"marker_status\":\"active\",\"target_slot\":\"slot_b\",\"target_binary_path\":\"{esc_bin}\",\"target_sha256\":\"{sha}\",\"boot_id\":\"{b_id}\",\"created_mono_ms\":{created},\"expires_mono_ms\":{expires},\"issued_wall_unix_ms\":1760000000000,\"expires_wall_unix_ms\":1760000001800}}"
        );
        let sig = signer.sign_bytes("grdr-handover-marker-v1", canonical.as_bytes());
        let final_sha = if tamper_after {
            grdr_crypto::sha256_hex(b"tampered")
        } else {
            sha.clone()
        };
        format!(
            "{{\"version\":{version},\"marker_status\":\"{status}\",\"target_slot\":\"slot_b\",\"target_binary_path\":\"{esc_bin}\",\"target_sha256\":\"{final_sha}\",\"boot_id\":\"{b_id}\",\"created_mono_ms\":{created},\"expires_mono_ms\":{expires},\"issued_wall_unix_ms\":1760000000000,\"expires_wall_unix_ms\":1760000001800,\"key_id\":\"{}\",\"signature_b64\":\"{sig}\"}}",
            signer.key_id()
        )
    };
    let foreign_kp = SigningKeypair::generate()?;

    for invalid in [
        "99999999".to_string(),
        sign_marker(2, "active", 100, 500, &boot_id, &kp, false),
        sign_marker(1, "inactive", 100, 500, &boot_id, &kp, false),
        sign_marker(1, "active", 1000, 1500, &boot_id, &kp, false),
        sign_marker(1, "active", 100, 2500, &boot_id, &kp, false),
        sign_marker(1, "active", 200, 1500, "wrong-boot-id", &kp, false),
        sign_marker(1, "active", 200, 1500, &boot_id, &foreign_kp, false),
        sign_marker(1, "active", 200, 1500, &boot_id, &kp, true),
        "{\"version\":1,\"marker_status\":\"active\",\"target_slot\":\"slot_b\",\"created_mono_ms\":200,\"expires_mono_ms\":1500}".to_string(),
    ] {
        fs::write(dir.join("handover"), &invalid)?;
        if active_handover_remaining_ms_for_profile(&dir, 300, false).is_some() {
            return Err(format!("invalid/forged handover marker accepted: {invalid}").into());
        }
    }
    let valid = sign_marker(1, "active", 200, 1500, &boot_id, &kp, false);
    fs::write(dir.join("handover"), valid)?;
    check_eq(
        &active_handover_remaining_ms_for_profile(&dir, 300, false),
        &Some(1200),
        "valid signed handover remaining ms",
    )?;

    let cap_bytes = hook_offline_spool_cap_bytes()?;
    let mut seed = Vec::with_capacity(
        usize::try_from(cap_bytes.saturating_sub(128)).unwrap_or(4 * 1024 * 1024),
    );
    let sample = b"{\"ts_ms\":1,\"agent\":\"claude\",\"session_sha\":\"00\",\"target_sha\":\"11\",\"verdict\":\"allow\",\"reason\":\"ok\"}\n";
    while u64::try_from(seed.len().saturating_add(sample.len())).unwrap_or(u64::MAX)
        < cap_bytes.saturating_sub(10)
    {
        seed.extend_from_slice(sample);
    }
    fs::write(dir.join("hook-offline-spool.jsonl"), &seed)?;

    let rot = enqueue_offline_metadata(
        &dir,
        "claude",
        "secret-session",
        "secret-target",
        "block",
        "connect failed https://secret.example/path \"rm -rf /\"",
        42,
    )?;
    if rot.total_bytes >= cap_bytes || rot.dropped_count == 0 {
        return Err(format!("rotation invariant failed: {rot:?}").into());
    }
    let body = fs::read_to_string(&rot.path)?;
    if body.contains("https://secret.example") || !body.contains("[redacted]") {
        return Err(format!("P8 reason redaction failed: {body}").into());
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn run_ipc_client_adversarial_checks() -> Result<(), Box<dyn Error>> {
    #[derive(Clone, Copy)]
    enum Mode {
        CreditThenValid,
        AskValidMetadata,
        AskMalformedMetadata,
        WrongAckId,
        DaemonError,
        AckStall,
    }

    let floor_dir = temp_state_dir("ipc-floor")?;
    write_test_floor(&floor_dir, vec![], None)?;
    let scanned = scan_hook_json(
        br#"{"session_id":"ipc-s1","tool_name":"Bash","tool_input":{"command":"echo ipc"}}"#,
        "claude",
    )?;

    let valid_retry_token = format!("rty_{:032x}", 3u128);
    for (idx, mode) in [
        Mode::CreditThenValid,
        Mode::AskValidMetadata,
        Mode::AskMalformedMetadata,
        Mode::WrongAckId,
        Mode::DaemonError,
        Mode::AckStall,
    ]
    .into_iter()
    .enumerate()
    {
        let srv_retry_token = valid_retry_token.clone();
        #[cfg(windows)]
        let (addr_str, srv_handle) = {
            use grdr_ipc_os::proto_io::ProtoIpcStream;
            use grdr_ipc_os::windows_pipe_server::{
                WindowsNamedPipeAcceptor, WindowsServerPipeStream,
            };
            let owner_sid = grdr_peer_os::win_peer::current_process_sid()?;
            let sddl = format!("O:{owner_sid}D:(A;;GA;;;OW)(A;;0x00120083;;;AU)S:(ML;;NW;;;ME)");
            let pipe_name = format!(r"\\.\pipe\grdr-user-hkipc-{}-{idx}", std::process::id());
            let mut acceptor = WindowsNamedPipeAcceptor::bind(&pipe_name, &sddl)?;
            let handle = std::thread::spawn(move || -> Result<(), String> {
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
                let pending =
                    accept_deferred_windows(ProtoIpcStream::new(link), connected_at, &policy)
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
                let req_id = match req.payload {
                    Some(WirePayload::DecideRequest(r)) => r.request_id,
                    other => return Err(format!("expected DecideRequest, got {other:?}")),
                };
                let send_verdict = |chan: &mut grdr_wire::peer_auth::AuthenticatedChannel<_>,
                                    mut frame: DecideVerdictFrame|
                 -> Result<(), String> {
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
                    frame.request_id = req_id.clone();
                    chan.send_frame(WireFrame::with_payload(
                        1,
                        2,
                        WirePayload::DecideVerdict(frame),
                    ))
                    .map_err(|e| e.to_string())
                };
                match mode {
                    Mode::CreditThenValid => send_verdict(
                        &mut chan,
                        DecideVerdictFrame {
                            retry_token: None,
                            approval_request_id: None,
                            required_grade: None,
                            binding_code: None,
                            request_id: String::new(),
                            verdict: WireVerdict::Allow as i32,
                            rule_id: "R-ALLOW".to_string(),
                            reason: "ok".to_string(),
                            receipt_id: "rec-1".to_string(),
                            labels: Vec::new(),
                            floor_fallback: false,
                            audit_fsynced: true,
                            degraded_reason: String::new(),
                            claimed_session_id: None,
                            root_session_id: None,
                            approval_denied: false,
                        },
                    )?,
                    Mode::AskValidMetadata => send_verdict(
                        &mut chan,
                        DecideVerdictFrame {
                            retry_token: Some(srv_retry_token),
                            approval_request_id: Some(
                                "apr-0123456789abcdef0123456789abcdef".to_string(),
                            ),
                            required_grade: Some("G1".to_string()),
                            binding_code: Some("38b0aa".to_string()),
                            request_id: String::new(),
                            verdict: WireVerdict::Ask as i32,
                            rule_id: "R-ASK".to_string(),
                            reason: "approval required".to_string(),
                            receipt_id: "rec-ask".to_string(),
                            labels: Vec::new(),
                            floor_fallback: false,
                            audit_fsynced: true,
                            degraded_reason: String::new(),
                            claimed_session_id: None,
                            root_session_id: None,
                            approval_denied: false,
                        },
                    )?,
                    Mode::AskMalformedMetadata => send_verdict(
                        &mut chan,
                        DecideVerdictFrame {
                            retry_token: Some("bad-retry".to_string()),
                            approval_request_id: Some("bad-approval".to_string()),
                            required_grade: Some("G9".to_string()),
                            binding_code: Some("zzzzzz".to_string()),
                            request_id: String::new(),
                            verdict: WireVerdict::Ask as i32,
                            rule_id: "R-ASK-BAD".to_string(),
                            reason: "approval required".to_string(),
                            receipt_id: "rec-ask-bad".to_string(),
                            labels: Vec::new(),
                            floor_fallback: false,
                            audit_fsynced: true,
                            degraded_reason: String::new(),
                            claimed_session_id: None,
                            root_session_id: None,
                            approval_denied: false,
                        },
                    )?,
                    Mode::WrongAckId => {
                        chan.send_frame(WireFrame::with_payload(
                            1,
                            1,
                            WirePayload::DecideAck(DecideAckFrame {
                                request_id: "wrong-id".to_string(),
                                epoch: 1,
                                accepted_at_mono_ms: 10,
                                handover_stage: HandoverStage::Normal as i32,
                            }),
                        ))
                        .map_err(|e| e.to_string())?;
                    }
                    Mode::DaemonError => {
                        chan.send_frame(WireFrame::with_payload(
                            1,
                            1,
                            WirePayload::Error(ErrorFrame {
                                code: "GRDR-DAEM-0003".to_string(),
                                message: "overloaded".to_string(),
                                retryable: false,
                            }),
                        ))
                        .map_err(|e| e.to_string())?;
                    }
                    Mode::AckStall => {
                        chan.send_credit_grant(4).map_err(|e| e.to_string())?;
                        std::thread::sleep(Duration::from_millis(350));
                    }
                }
                Ok(())
            });
            (pipe_name, handle)
        };

        #[cfg(unix)]
        let (addr_str, srv_handle) = {
            use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

            use grdr_ipc_os::LocalEndpointAddress;
            use grdr_ipc_os::proto_io::ProtoIpcStream;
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
            let dir_name = format!(".gh-{}-{idx}", std::process::id());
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
                    grdr_peer_os::fs_open::check_no_ancestor_symlinks(&base).ok()?;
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
            grdr_peer_os::fs_open::check_no_ancestor_symlinks(&sock_dir)?;
            let addr_str = sock_path.to_string_lossy().into_owned();
            let acceptor = UnixDomainAcceptor::bind_with_mode(
                LocalEndpointAddress::UnixSocket {
                    path: sock_path.clone(),
                },
                0o600,
            )?;
            let handle = std::thread::spawn(move || -> Result<(), String> {
                let _dir_guard = UnixSocketDirGuard(sock_dir);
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
                let hold =
                    grdr_peer_os::unix_peer::read_unix_socket_peer(link.borrowed_fd(), stamp)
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
                let req_id = match req.payload {
                    Some(WirePayload::DecideRequest(r)) => r.request_id,
                    other => return Err(format!("expected DecideRequest, got {other:?}")),
                };
                let send_verdict = |chan: &mut grdr_wire::peer_auth::AuthenticatedChannel<_>,
                                    mut frame: DecideVerdictFrame|
                 -> Result<(), String> {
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
                    frame.request_id = req_id.clone();
                    chan.send_frame(WireFrame::with_payload(
                        1,
                        2,
                        WirePayload::DecideVerdict(frame),
                    ))
                    .map_err(|e| e.to_string())
                };
                match mode {
                    Mode::CreditThenValid => send_verdict(
                        &mut chan,
                        DecideVerdictFrame {
                            retry_token: None,
                            approval_request_id: None,
                            required_grade: None,
                            binding_code: None,
                            request_id: String::new(),
                            verdict: WireVerdict::Allow as i32,
                            rule_id: "R-ALLOW".to_string(),
                            reason: "ok".to_string(),
                            receipt_id: "rec-1".to_string(),
                            labels: Vec::new(),
                            floor_fallback: false,
                            audit_fsynced: true,
                            degraded_reason: String::new(),
                            claimed_session_id: None,
                            root_session_id: None,
                            approval_denied: false,
                        },
                    )?,
                    Mode::AskValidMetadata => send_verdict(
                        &mut chan,
                        DecideVerdictFrame {
                            retry_token: Some(srv_retry_token),
                            approval_request_id: Some(
                                "apr-0123456789abcdef0123456789abcdef".to_string(),
                            ),
                            required_grade: Some("G1".to_string()),
                            binding_code: Some("38b0aa".to_string()),
                            request_id: String::new(),
                            verdict: WireVerdict::Ask as i32,
                            rule_id: "R-ASK".to_string(),
                            reason: "approval required".to_string(),
                            receipt_id: "rec-ask".to_string(),
                            labels: Vec::new(),
                            floor_fallback: false,
                            audit_fsynced: true,
                            degraded_reason: String::new(),
                            claimed_session_id: None,
                            root_session_id: None,
                            approval_denied: false,
                        },
                    )?,
                    Mode::AskMalformedMetadata => send_verdict(
                        &mut chan,
                        DecideVerdictFrame {
                            retry_token: Some("bad-retry".to_string()),
                            approval_request_id: Some("bad-approval".to_string()),
                            required_grade: Some("G9".to_string()),
                            binding_code: Some("zzzzzz".to_string()),
                            request_id: String::new(),
                            verdict: WireVerdict::Ask as i32,
                            rule_id: "R-ASK-BAD".to_string(),
                            reason: "approval required".to_string(),
                            receipt_id: "rec-ask-bad".to_string(),
                            labels: Vec::new(),
                            floor_fallback: false,
                            audit_fsynced: true,
                            degraded_reason: String::new(),
                            claimed_session_id: None,
                            root_session_id: None,
                            approval_denied: false,
                        },
                    )?,
                    Mode::WrongAckId => {
                        chan.send_frame(WireFrame::with_payload(
                            1,
                            1,
                            WirePayload::DecideAck(DecideAckFrame {
                                request_id: "wrong-id".to_string(),
                                epoch: 1,
                                accepted_at_mono_ms: 10,
                                handover_stage: HandoverStage::Normal as i32,
                            }),
                        ))
                        .map_err(|e| e.to_string())?;
                    }
                    Mode::DaemonError => {
                        chan.send_frame(WireFrame::with_payload(
                            1,
                            1,
                            WirePayload::Error(ErrorFrame {
                                code: "GRDR-DAEM-0003".to_string(),
                                message: "overloaded".to_string(),
                                retryable: false,
                            }),
                        ))
                        .map_err(|e| e.to_string())?;
                    }
                    Mode::AckStall => {
                        chan.send_credit_grant(4).map_err(|e| e.to_string())?;
                        std::thread::sleep(Duration::from_millis(350));
                    }
                }
                Ok(())
            });
            (addr_str, handle)
        };

        let outcome = evaluate_against_daemon_or_floor(
            &scanned,
            &floor_dir,
            Some(&addr_str),
            false,
            "req-ipc-test",
            1,
            Instant::now(),
        );
        let srv_res = srv_handle.join().map_err(|_| "server thread panicked")?;
        srv_res?;
        match mode {
            Mode::CreditThenValid => {
                check_eq(
                    &outcome.verdict,
                    &WireVerdict::Allow,
                    "credit then valid verdict",
                )?;
                check_eq(
                    &outcome.rule_id.as_str(),
                    &"R-ALLOW",
                    "credit then valid rule_id",
                )?;
            }
            Mode::AskValidMetadata => {
                check_eq(&outcome.verdict, &WireVerdict::Ask, "ask metadata verdict")?;
                check_eq(
                    &outcome.approval_request_id.as_deref(),
                    &Some("apr-0123456789abcdef0123456789abcdef"),
                    "ask approval_request_id",
                )?;
                check_eq(
                    &outcome.retry_token.as_deref(),
                    &Some(valid_retry_token.as_str()),
                    "ask retry_token",
                )?;
                check_eq(
                    &outcome.required_grade.as_deref(),
                    &Some("G1"),
                    "ask required_grade",
                )?;
                check_eq(
                    &outcome.binding_code.as_deref(),
                    &Some("38b0aa"),
                    "ask binding_code",
                )?;
                let claude =
                    HookDialect::from_cli_name("claude").ok_or("missing claude dialect")?;
                let rendered = grdr_hook::dialect::format_dialect_decision_ext(
                    claude,
                    "PreToolUse",
                    outcome.verdict,
                    &outcome.reason,
                    &outcome.rule_id,
                    grdr_hook::dialect::DecisionRenderExtras {
                        retry_token: outcome.retry_token.as_deref(),
                        approval_request_id: outcome.approval_request_id.as_deref(),
                        required_grade: outcome.required_grade.as_deref(),
                        binding_code: outcome.binding_code.as_deref(),
                        modified_target: outcome.modified_target.as_deref(),
                    },
                );
                if !rendered.contains("apr-0123456789abcdef0123456789abcdef")
                    || !rendered.contains(&valid_retry_token)
                    || !rendered.contains("\"required_grade\":\"G1\"")
                    || !rendered.contains("\"binding_code\":\"38b0aa\"")
                {
                    return Err(format!("ask dialect output missing metadata: {rendered}").into());
                }
            }
            Mode::AskMalformedMetadata => {
                check_eq(&outcome.verdict, &WireVerdict::Ask, "malformed ask verdict")?;
                check_eq(
                    &outcome.approval_request_id.as_deref(),
                    &None,
                    "malformed approval_request_id filtered",
                )?;
                check_eq(
                    &outcome.retry_token.as_deref(),
                    &None,
                    "malformed retry_token filtered",
                )?;
                check_eq(
                    &outcome.required_grade.as_deref(),
                    &None,
                    "malformed required_grade filtered",
                )?;
                check_eq(
                    &outcome.binding_code.as_deref(),
                    &None,
                    "malformed binding_code filtered",
                )?;
            }
            Mode::WrongAckId | Mode::DaemonError => {
                check_eq(&outcome.verdict, &WireVerdict::Block, "fail closed verdict")?;
                check_eq(
                    &outcome.rule_id.as_str(),
                    &"HOOK-FAIL-CLOSED",
                    "fail closed rule_id",
                )?;
                if outcome.floor_fallback {
                    return Err(
                        "must not fall back to floor on WirePayload::Error or ack mismatch".into(),
                    );
                }
            }
            Mode::AckStall => {
                if !outcome.floor_fallback || outcome.rule_id != "FLOOR-VERIFIED-ALLOW" {
                    return Err(format!(
                        "expected floor fallback after ack stall deadline, got {outcome:?}"
                    )
                    .into());
                }
            }
        }
    }

    let _ = fs::remove_dir_all(&floor_dir);
    Ok(())
}

fn serde_json_handover_literal(created_ms: u64, expires_ms: u64) -> String {
    format!(
        "{{\"version\":1,\"marker_status\":\"active\",\"target_slot\":\"slot_a\",\"target_binary_path\":\"a.bin\",\"target_sha256\":\"00\",\"created_mono_ms\":{created_ms},\"expires_mono_ms\":{expires_ms},\"issued_wall_unix_ms\":0,\"expires_wall_unix_ms\":0}}"
    )
}

#[test]
fn hook_brand_paths_dynamic_dialects_retry_token_modify_native_messaging_and_command_hook() {
    use grdr_hook::brand::HookBrandConfig;
    use grdr_hook::dialect::{DecisionRenderExtras, format_dialect_decision_ext};
    use grdr_hook::offline_spool::system_state_dir;
    use grdr_hook::provider_exec::{
        parse_provider_index_entry, read_native_messaging_frame, write_native_messaging_frame,
    };
    use grdr_hook_capture::dialect_pack::{DialectRegistry, ResponseEnvelope};
    use std::io::Read;

    let brand = HookBrandConfig::embedded().expect("embedded brand");
    assert_eq!(brand.namespace, "grdr");
    assert_eq!(brand.windows_data_dir, "grdr");
    let sys_dir = system_state_dir();
    let sys_str = sys_dir.to_string_lossy();
    assert!(
        !sys_str.contains("Guardrails"),
        "system state dir must come from brand.toml, got {sys_str}"
    );

    let reg = DialectRegistry::embedded();
    let gemini = reg.resolve("gemini").expect("alias resolves");
    assert_eq!(gemini.id, "gemini-cli");
    assert_eq!(gemini.response_format, ResponseEnvelope::DecisionReason);
    let agy = reg.resolve("agy").expect("alias resolves");
    assert_eq!(agy.id, "antigravity");
    let copilot = reg
        .resolve("copilot-cli")
        .expect("catalogue alias resolves");
    assert_eq!(copilot.id, "github-copilot");
    assert!(reg.resolve("roo-code").is_none(), "no format declared");
    assert!(reg.resolve("auto").is_none());
    assert!(reg.infer("NoSuchEvent", "no_such_tool", "").is_none());
    assert_eq!(
        reg.infer("BeforeTool", "", "").map(|d| d.id),
        Some("gemini-cli")
    );
    assert_eq!(
        reg.infer("TaskStart", "", "").map(|d| d.id),
        Some("cline"),
        "unique all_events fallback should attribute TaskStart without session key"
    );
    assert_eq!(
        reg.infer("afterShellExecution", "", "").map(|d| d.id),
        Some("cursor"),
        "unique all_events fallback should attribute afterShellExecution without session key"
    );
    assert!(
        reg.infer("PreToolUse", "", "").is_none(),
        "shared PreToolUse must stay unattributed without dialect session key"
    );
    assert!(
        reg.infer("PreToolUse", "", "sessionId").is_none(),
        "generic sessionId must not break tie on shared PreToolUse"
    );
    assert!(
        reg.unformatted_supported_events.is_empty(),
        "every hook-supported agent declares its hook format"
    );

    let dialect_retry_token = format!("rty_{:032x}", 5u128);
    for alias in [
        "claude", "cursor", "codex", "copilot", "gemini", "opencode", "windsurf",
    ] {
        let d = HookDialect::from_cli_name(alias).expect("dialect from yaml");
        let ask_out = format_dialect_decision_ext(
            d,
            "PreToolUse",
            WireVerdict::Ask,
            "approval required",
            "R-ASK",
            DecisionRenderExtras {
                retry_token: Some(&dialect_retry_token),
                approval_request_id: Some("apr-0123456789abcdef0123456789abcdef"),
                required_grade: Some("G0"),
                binding_code: Some("38b0aa"),
                modified_target: None,
            },
        );
        assert!(
            ask_out.contains(&dialect_retry_token),
            "missing retry_token for {alias}: {ask_out}"
        );
        assert!(ask_out.contains("grdr approvals approve apr-0123456789abcdef0123456789abcdef"));
        assert!(ask_out.contains("\"required_grade\":\"G0\""));
        assert!(ask_out.contains("\"binding_code\":\"38b0aa\""));
    }

    let claude = HookDialect::from_cli_name("claude").unwrap();
    let mod_out = format_dialect_decision_ext(
        claude,
        "PreToolUse",
        WireVerdict::Allow,
        "sanitized",
        "R-MOD",
        DecisionRenderExtras {
            retry_token: None,
            modified_target: Some("echo safe"),
            ..DecisionRenderExtras::default()
        },
    );
    assert!(
        mod_out.contains("\"updatedInput\":\"echo safe\""),
        "{mod_out}"
    );

    // Native messaging binary length-prefixed framing against compiled grdr-hook binary
    let dir = temp_state_dir("natmsg").expect("temp dir");
    write_test_floor(&dir, vec![], None).expect("floor");
    let exe = env!("CARGO_BIN_EXE_grdr-hook");
    let missing_sock = if cfg!(windows) {
        r"\\.\pipe\grdr-nonexistent-nm-9991".to_string()
    } else {
        dir.join("missing.sock").to_string_lossy().into_owned()
    };
    let payload =
        br#"{"session_id":"nm-1","tool_name":"Read","tool_input":{"file_path":"README.md"}}"#;
    let mut framed_in = Vec::new();
    write_native_messaging_frame(&mut framed_in, payload).expect("frame");
    let mut child = Command::new(exe)
        .args([
            "--agent",
            "claude",
            "--native-messaging",
            "--strict",
            "--socket",
            &missing_sock,
            "--state-dir",
        ])
        .arg(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn grdr-hook");
    child.stdin.take().unwrap().write_all(&framed_in).unwrap();
    let mut out_bytes = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut out_bytes)
        .unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "native messaging allow status={status:?}");
    let mut cursor = std::io::Cursor::new(out_bytes);
    let reply = read_native_messaging_frame(&mut cursor, 64 * 1024).expect("decode nm reply");
    let reply_str = String::from_utf8(reply).unwrap();
    assert!(
        reply_str.contains("\"permissionDecision\":\"allow\""),
        "{reply_str}"
    );

    use grdr_crypto::SigningKeypair;
    use grdr_hook::dialect::is_shell_tool;
    use grdr_hook::floor_fallback::evaluate_signed_floor_fallback;
    use grdr_hook::provider_exec::{
        CommandHookOutput, ProviderFailureMode, ProviderIndexEntry, evaluate_command_hook_outcome,
        execute_command_hook, lookup_provider_index, read_native_messaging_frame_bounded,
    };

    assert!(is_shell_tool("pwsh"));
    assert!(!is_shell_tool("Read"));

    let entry = parse_provider_index_entry(
        "com.example.dlp\t/usr/bin/dlp-hook\t--check,--json\t1500\tfail_closed\n",
        "com.example.dlp",
    )
    .expect("provider index entry parses");
    assert_eq!(entry.timeout_ms, 1000);
    assert_eq!(entry.on_failure, ProviderFailureMode::FailClosed);

    // StepUp on_failure column is preserved, never coerced to Ignore.
    let stepup_entry = parse_provider_index_entry(
        "com.example.dlp\t/usr/bin/dlp-hook\t\t500\tstep_up\n",
        "com.example.dlp",
    )
    .expect("step_up entry parses");
    assert_eq!(stepup_entry.on_failure, ProviderFailureMode::StepUp);
    assert!(stepup_entry.is_fail_closed());

    // Relative command path fails closed.
    assert!(parse_provider_index_entry("p\tdlp-hook\t\t100\tfail_closed\n", "p").is_err());

    // Unsigned provider-index.tsv fails closed; signed Ed25519 index passes; tampered footer fails.
    let kp = SigningKeypair::generate().unwrap();
    fs::write(
        dir.join("floor.pub"),
        format!("{}:{}", kp.key_id(), kp.public_key_b64()),
    )
    .unwrap();
    let idx_body = "# header\ncom.example.dlp\t/usr/bin/dlp-hook\t--check\t200\tstep_up\n";
    fs::write(dir.join("provider-index.tsv"), idx_body).unwrap();
    assert!(lookup_provider_index(&dir, "com.example.dlp", false).is_err());
    let sig = kp.sign_bytes("grdr.provider-index.v1", idx_body.as_bytes());
    fs::write(
        dir.join("provider-index.tsv"),
        format!("{idx_body}# sig_v1:{}:{sig}\n", kp.key_id()),
    )
    .unwrap();
    let verified = lookup_provider_index(&dir, "com.example.dlp", false).expect("signed index ok");
    assert_eq!(verified.on_failure, ProviderFailureMode::StepUp);
    fs::write(
        dir.join("provider-index.tsv"),
        format!(
            "{idx_body}# sig_v1:{}:{sig}\nevil\t/bin/sh\t\t10\tignore\n",
            kp.key_id()
        ),
    )
    .unwrap();
    assert!(lookup_provider_index(&dir, "com.example.dlp", false).is_err());

    // Command hook stdout decision parsing + overrun + malformed fail-closed checks.
    let deny_json = evaluate_command_hook_outcome(
        &verified,
        &CommandHookOutput {
            provider_id: "com.example.dlp".into(),
            exit_code: 0,
            stdout_bounded: br#"{"decision":"deny","reason":"dlp hit"}"#.to_vec(),
            stdout_truncated: false,
            timed_out: false,
        },
    );
    assert_eq!(deny_json.verdict, WireVerdict::Block);
    let overrun_stepup = evaluate_command_hook_outcome(
        &verified,
        &CommandHookOutput {
            provider_id: "com.example.dlp".into(),
            exit_code: 0,
            stdout_bounded: b"{}".to_vec(),
            stdout_truncated: true,
            timed_out: false,
        },
    );
    assert_eq!(overrun_stepup.verdict, WireVerdict::Ask);
    let malformed = evaluate_command_hook_outcome(
        &entry,
        &CommandHookOutput {
            provider_id: "com.example.dlp".into(),
            exit_code: 0,
            stdout_bounded: b"not-json".to_vec(),
            stdout_truncated: false,
            timed_out: false,
        },
    );
    assert_eq!(malformed.verdict, WireVerdict::Block);

    // Exit-0 empty stdout applies entry.on_failure (never Allow under FailClosed/StepUp).
    let empty_fail_closed = evaluate_command_hook_outcome(
        &entry,
        &CommandHookOutput {
            provider_id: "com.example.dlp".into(),
            exit_code: 0,
            stdout_bounded: b"  \r\n ".to_vec(),
            stdout_truncated: false,
            timed_out: false,
        },
    );
    assert_eq!(empty_fail_closed.verdict, WireVerdict::Block);
    assert_eq!(
        empty_fail_closed.degraded_reason,
        "provider.command_hook.empty_stdout"
    );
    let empty_stepup = evaluate_command_hook_outcome(
        &verified,
        &CommandHookOutput {
            provider_id: "com.example.dlp".into(),
            exit_code: 0,
            stdout_bounded: Vec::new(),
            stdout_truncated: false,
            timed_out: false,
        },
    );
    assert_eq!(empty_stepup.verdict, WireVerdict::Ask);
    assert_eq!(
        empty_stepup.degraded_reason,
        "provider.command_hook.empty_stdout"
    );

    // Subprocess checks for execute_command_hook: path trust, .env_clear(), stdout cap, and timeout kill.
    let non_file_entry = ProviderIndexEntry {
        provider_id: "p.dir".into(),
        command: dir.to_string_lossy().into_owned(),
        args: Vec::new(),
        timeout_ms: 200,
        on_failure: ProviderFailureMode::FailClosed,
    };
    assert!(execute_command_hook(&non_file_entry, b"{}", false).is_err());

    #[cfg(unix)]
    {
        let sym_target = dir.join("real_hook.sh");
        fs::write(&sym_target, b"#!/bin/sh\nexit 0\n").unwrap();
        let sym_path = dir.join("sym_hook.sh");
        std::os::unix::fs::symlink(&sym_target, &sym_path).unwrap();
        let sym_entry = ProviderIndexEntry {
            provider_id: "p.symlink".into(),
            command: sym_path.to_string_lossy().into_owned(),
            args: Vec::new(),
            timeout_ms: 200,
            on_failure: ProviderFailureMode::FailClosed,
        };
        assert!(execute_command_hook(&sym_entry, b"{}", false).is_err());
    }

    #[cfg(unix)]
    let (shell_cmd, env_args, flood_args, sleep_cmd, sleep_args) = {
        let canon_sh =
            std::fs::canonicalize("/bin/sh").unwrap_or_else(|_| PathBuf::from("/bin/sh"));
        (
            canon_sh.clone(),
            vec![
                "-c".into(),
                "if [ -n \"$CARGO_MANIFEST_DIR\" ] || [ -n \"$HOME\" ]; then echo LEAK; else echo CLEAN; fi".into(),
            ],
            vec!["-c".into(), "head -c 70000 /dev/zero | tr '\\0' 'A'".into()],
            canon_sh,
            vec!["-c".into(), "sleep 5".into()],
        )
    };
    #[cfg(windows)]
    let (shell_cmd, env_args, flood_args, sleep_cmd, sleep_args) = {
        let sys_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let cmd_exe = sys_root.join(r"System32\cmd.exe");
        let chunk = "A".repeat(1000);
        (
            cmd_exe.clone(),
            vec![
                "/Q".into(),
                "/C".into(),
                "if defined CARGO_MANIFEST_DIR (echo LEAK) else (echo CLEAN)".into(),
            ],
            vec![
                "/Q".into(),
                "/C".into(),
                format!("for /L %i in (1,1,80) do @echo {chunk}"),
            ],
            cmd_exe,
            vec![
                "/Q".into(),
                "/C".into(),
                "for /L %i in (1,1,50000000) do @echo off".into(),
            ],
        )
    };
    if shell_cmd.is_file() {
        let shell_str = shell_cmd.to_string_lossy().into_owned();
        let env_entry = ProviderIndexEntry {
            provider_id: "p.env".into(),
            command: shell_str.clone(),
            args: env_args,
            timeout_ms: 3_000,
            on_failure: ProviderFailureMode::FailClosed,
        };
        let env_out = execute_command_hook(&env_entry, b"{}", false).expect("env check runs");
        assert!(!env_out.timed_out);
        assert_eq!(env_out.exit_code, 0);
        let env_stdout = String::from_utf8_lossy(&env_out.stdout_bounded);
        assert_eq!(env_stdout.trim(), "CLEAN");

        let flood_entry = ProviderIndexEntry {
            provider_id: "p.flood".into(),
            command: shell_str,
            args: flood_args,
            timeout_ms: 3_000,
            on_failure: ProviderFailureMode::FailClosed,
        };
        let flood_out = execute_command_hook(&flood_entry, b"{}", false).expect("flood check runs");
        assert!(!flood_out.timed_out);
        assert!(flood_out.stdout_truncated);
        assert_eq!(
            evaluate_command_hook_outcome(&flood_entry, &flood_out).verdict,
            WireVerdict::Block
        );
    }
    if sleep_cmd.is_file() {
        let sleep_entry = ProviderIndexEntry {
            provider_id: "p.sleep".into(),
            command: sleep_cmd.to_string_lossy().into_owned(),
            args: sleep_args,
            timeout_ms: 100,
            on_failure: ProviderFailureMode::FailClosed,
        };
        let started = std::time::Instant::now();
        let sleep_out = execute_command_hook(&sleep_entry, b"{}", false).expect("timeout runs");
        assert!(sleep_out.timed_out, "expected timeout, got {sleep_out:?}");
        assert!(started.elapsed() < Duration::from_secs(4));
        assert_eq!(
            evaluate_command_hook_outcome(&sleep_entry, &sleep_out).verdict,
            WireVerdict::Block
        );
    }

    // Stateless floor fallback omits retry_token even for StepUp rules.
    write_test_floor(
        &dir,
        vec![grdr_wire::floor_bin::FloorRuleRecord {
            action_class: grdr_fastpath::FastActionClass::Exec,
            verdict: grdr_fastpath::FastVerdict::StepUp,
            match_kind: grdr_wire::floor_bin::FloorMatchKind::Contains,
            rule_id: "R-STEPUP".into(),
            pattern: "danger".into(),
            agents: Vec::new(),
        }],
        None,
    )
    .unwrap();
    let stepup_input = grdr_hook::scan_hook_json(
        br#"{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"run danger"}}"#,
        "claude",
    )
    .unwrap();
    let floor_out = evaluate_signed_floor_fallback(&stepup_input, &dir, false, "down");
    assert_eq!(floor_out.verdict, WireVerdict::Ask);
    assert!(floor_out.retry_token.is_none());

    // Bounded native messaging stdin rejects empty/EOF within deadline.
    let err = read_native_messaging_frame_bounded(
        std::io::Cursor::new(Vec::<u8>::new()),
        1024,
        Duration::from_millis(50),
    );
    assert!(err.is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oversized_bash_command_is_blocked_whole_without_floor_fallback() {
    let res = run_oversized_request_check();
    assert!(res.is_ok(), "{res:?}");
}

fn run_oversized_request_check() -> Result<(), Box<dyn Error>> {
    let exe = env!("CARGO_BIN_EXE_grdr-hook");
    let state_dir = temp_state_dir("oversized")?;
    // A floor that would allow the command, so an answer from it would show as Allow.
    write_test_floor(
        &state_dir,
        vec![FloorRuleRecord {
            action_class: FastActionClass::Exec,
            verdict: FastVerdict::Deny,
            match_kind: FloorMatchKind::Contains,
            rule_id: "FLOOR-RM-RF".into(),
            pattern: "rm -rf /".into(),
            agents: Vec::new(),
        }],
        None,
    )?;
    let missing_sock_buf;
    let missing_sock: &str = if cfg!(windows) {
        r"\.\pipe\grdr-nonexistent-oversized-pipe-9999"
    } else {
        missing_sock_buf = state_dir.join("no.sock").to_string_lossy().into_owned();
        &missing_sock_buf
    };
    let field_max = grdr_wire::limits::embedded_limits()?.decide_field_max_bytes;
    let command = format!("echo {}", "a".repeat(field_max));
    let stdin = format!(
        r#"{{"session_id":"s-oversized","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"{command}"}}}}"#
    );
    let out = run_hook_with_stdin(
        exe,
        &["--agent", "claude", "--socket", missing_sock, "--state-dir"],
        &state_dir,
        stdin.as_bytes(),
    )?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if out.status.code() != Some(0) || !stdout.contains("\"permissionDecision\":\"deny\"") {
        return Err(format!(
            "expected a deny reply with exit 0, got {:?}: {stdout}",
            out.status.code()
        )
        .into());
    }
    if !stdout.contains("GRDR-HOOK-0008") || stdout.contains("aaaaaaaa") {
        return Err(format!("expected a coded reason without the command: {stdout}").into());
    }
    let spool = fs::read_to_string(state_dir.join("hook-offline-spool.jsonl"))?;
    if !spool.contains("\"verdict\":\"block\"")
        || !spool.contains("GRDR-HOOK-0008")
        || spool.contains("floor")
        || spool.contains("aaaa")
    {
        return Err(format!("expected a fail-closed record, not a floor answer: {spool}").into());
    }
    let _ = fs::remove_dir_all(&state_dir);
    Ok(())
}

#[test]
fn hook_bound_pre_event_never_takes_the_post_action_offline_allow() {
    let exe = env!("CARGO_BIN_EXE_grdr-hook");
    let state_dir = temp_state_dir("bound-phase").expect("temp dir");
    let missing_sock = if cfg!(windows) {
        r"\\.\pipe\grdr-nonexistent-phase-9992".to_string()
    } else {
        state_dir
            .join("missing.sock")
            .to_string_lossy()
            .into_owned()
    };
    let post_payload = br#"{"hook_event_name":"PostToolUse","session_id":"s-phase","tool_name":"Bash","tool_input":{"command":"rm -rf /"}}"#;

    let unbound = run_hook_with_stdin(
        exe,
        &[
            "--agent",
            "claude",
            "--socket",
            &missing_sock,
            "--state-dir",
        ],
        &state_dir,
        post_payload,
    )
    .expect("run grdr-hook");
    assert_eq!(
        unbound.status.code(),
        Some(0),
        "an unbound post-action event is logged offline and allowed"
    );

    for bound in ["pre", "PreToolUse"] {
        let out = run_hook_with_stdin(
            exe,
            &[
                "--agent",
                "claude",
                "--event",
                bound,
                "--socket",
                &missing_sock,
                "--state-dir",
            ],
            &state_dir,
            post_payload,
        )
        .expect("run grdr-hook");
        assert_eq!(
            out.status.code(),
            Some(2),
            "--event {bound} with unconfirmed payload event PostToolUse must deny and exit 2"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("\"permissionDecision\":\"deny\""),
            "{stdout}"
        );
    }
    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn hook_refuses_ambiguous_payloads_with_a_coded_reason() {
    let exe = env!("CARGO_BIN_EXE_grdr-hook");
    let state_dir = temp_state_dir("ambiguous").expect("temp dir");
    for payload in [
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /","cmd":"id"}}"#.as_slice(),
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /"},"args":{"command":"id"}}"#,
    ] {
        let out = run_hook_with_stdin(
            exe,
            &["--agent", "claude", "--event", "PreToolUse", "--state-dir"],
            &state_dir,
            payload,
        )
        .expect("run grdr-hook");
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("GRDR-HOOK-0006"), "{stderr}");
    }
    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn hook_protected_offline_spool_writes_into_state_dir_dropbox_not_user_home() {
    use grdr_hook::floor_fallback::HookVerdictOutcome;
    use grdr_hook::offline_spool::{
        OfflineSpoolEntry, enqueue_offline_entry, resolve_offline_spool_dir,
    };
    use grdr_hook::respond::{fail_no_hook_format, record_offline};
    use grdr_wire::hook_spool::{HOOK_OFFLINE_DROPBOX_DIR, HOOK_OFFLINE_SPOOL_FILE};

    let state_dir = temp_state_dir("prot-dropbox").expect("temp state dir");
    let dropbox = state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    grdr_peer_os::hook_spool_fs::ensure_protected_spool_dropbox_dir(&dropbox)
        .expect("init protected dropbox");

    let user_spool = resolve_offline_spool_dir(false, &state_dir);
    assert_eq!(user_spool, state_dir);

    let prot_spool = resolve_offline_spool_dir(true, &state_dir);
    assert!(
        prot_spool.starts_with(&dropbox),
        "protected offline spool {} must live under dropbox {}",
        prot_spool.display(),
        dropbox.display()
    );
    assert_ne!(prot_spool, dropbox, "bucket uses per-principal subdir");

    enqueue_offline_entry(
        true,
        &prot_spool,
        OfflineSpoolEntry {
            agent: "claude-code",
            session_id: "sess-prot-timeout",
            target: "watchdog-timeout",
            verdict: "hook-timeout-open",
            reason: "watchdog-deadline",
            ts_unix_ms: 1001,
        },
    )
    .expect("timeout fallback write in protected mode");

    let scanned = scan_hook_json(
        br#"{"session_id":"sess-prot-floor","tool_name":"Bash","tool_input":{"command":"echo hi"}}"#,
        "claude",
    )
    .expect("scan json");
    let outcome = HookVerdictOutcome {
        verdict: WireVerdict::Block,
        rule_id: "FLOOR-RM-RF".to_string(),
        reason: "daemon-unreachable".to_string(),
        receipt_id: String::new(),
        floor_fallback: true,
        degraded_reason: "daemon-unreachable".to_string(),
        retry_token: None,
        approval_request_id: None,
        required_grade: None,
        binding_code: None,
        modified_target: None,
        run_provider_ids: Vec::new(),
    };
    record_offline(true, &prot_spool, &scanned, &outcome);

    let code = fail_no_hook_format(
        false,
        true,
        &state_dir,
        "unknown-agent",
        Some("sess-prot-hf"),
    );
    assert_eq!(code, std::process::ExitCode::from(2));

    let raw =
        fs::read_to_string(prot_spool.join(HOOK_OFFLINE_SPOOL_FILE)).expect("protected spool file");
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "expected timeout, floor fallback, and health alert: {raw}"
    );
    assert!(raw.contains("hook-timeout-open"));
    assert!(raw.contains("FLOOR-RM-RF") || raw.contains("daemon-unreachable"));
    assert!(raw.contains("hook-no-format"));
    assert!(!state_dir.join(HOOK_OFFLINE_SPOOL_FILE).exists());

    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn hook_protected_offline_spool_falls_back_on_squatted_canonical_and_reuses_bucket() {
    use grdr_hook::offline_spool::{
        OfflineSpoolEntry, enqueue_offline_entry_with_pointer_dir, resolve_offline_spool_dir,
    };
    use grdr_wire::hook_spool::{
        HOOK_OFFLINE_BUCKET_POINTER_FILE, HOOK_OFFLINE_DROPBOX_DIR, HOOK_OFFLINE_SPOOL_FILE,
        parse_protected_bucket_name,
    };

    let state_dir = temp_state_dir("prot-fallback").expect("temp state dir");
    let pointer_dir = temp_state_dir("prot-fallback-ptr").expect("temp pointer dir");
    let dropbox = state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    grdr_peer_os::hook_spool_fs::ensure_protected_spool_dropbox_dir(&dropbox)
        .expect("init protected dropbox");

    let canonical = resolve_offline_spool_dir(true, &state_dir);
    fs::write(&canonical, b"foreign-obstacle").expect("squat canonical");

    let first = enqueue_offline_entry_with_pointer_dir(
        true,
        &canonical,
        Some(&pointer_dir),
        OfflineSpoolEntry {
            agent: "claude-code",
            session_id: "sess-fb-1",
            target: "echo first",
            verdict: "allow",
            reason: "offline-fallback",
            ts_unix_ms: 1001,
        },
    )
    .expect("first write falls back");
    let first_bucket = first.path.parent().expect("bucket dir");
    assert_ne!(first_bucket, canonical.as_path());
    assert!(first_bucket.starts_with(&dropbox));
    let bucket_name = first_bucket
        .file_name()
        .and_then(|n| n.to_str())
        .expect("bucket name");
    assert!(
        parse_protected_bucket_name(bucket_name).is_some_and(|p| p.is_fallback),
        "expected <principal>-<32hex> fallback bucket, got {bucket_name}"
    );
    assert!(pointer_dir.join(HOOK_OFFLINE_BUCKET_POINTER_FILE).exists());

    let second = enqueue_offline_entry_with_pointer_dir(
        true,
        &canonical,
        Some(&pointer_dir),
        OfflineSpoolEntry {
            agent: "claude-code",
            session_id: "sess-fb-2",
            target: "echo second",
            verdict: "block",
            reason: "offline-fallback",
            ts_unix_ms: 1002,
        },
    )
    .expect("second write reuses fallback");
    assert_eq!(second.path, first.path);
    assert_eq!(
        second.path.file_name().and_then(|n| n.to_str()),
        Some(HOOK_OFFLINE_SPOOL_FILE)
    );
    let body = fs::read_to_string(&second.path).expect("read fallback spool");
    assert_eq!(body.lines().count(), 2);

    let _ = fs::remove_dir_all(&pointer_dir);
    let _ = fs::remove_dir_all(&state_dir);
}

fn floor_with_rm_rf_deny(tag: &str) -> Result<(PathBuf, String), Box<dyn Error>> {
    let state_dir = temp_state_dir(tag)?;
    write_test_floor(
        &state_dir,
        vec![FloorRuleRecord {
            action_class: FastActionClass::Exec,
            verdict: FastVerdict::Deny,
            match_kind: FloorMatchKind::Contains,
            rule_id: "FLOOR-RM-RF".into(),
            pattern: "rm -rf /".into(),
            agents: Vec::new(),
        }],
        None,
    )?;
    let socket = if cfg!(windows) {
        format!(r"\\.\pipe\grdr-nonexistent-{tag}-9994")
    } else {
        state_dir
            .join("missing.sock")
            .to_string_lossy()
            .into_owned()
    };
    Ok((state_dir, socket))
}

#[test]
fn a_block_ends_the_way_the_agent_reads_it() {
    let exe = env!("CARGO_BIN_EXE_grdr-hook");
    let (state_dir, socket) = floor_with_rm_rf_deny("block-signal").expect("floor");
    let claude = br#"{"hook_event_name":"PreToolUse","session_id":"s-1","tool_name":"Bash","tool_input":{"command":"rm -rf /etc"}}"#;
    let cline = br#"{"hookName":"PreToolUse","taskId":"task-1","preToolUse":{"toolName":"execute_command","parameters":{"command":"rm -rf /etc"}}}"#;
    let windsurf = br#"{"agent_action_name":"pre_run_command","trajectory_id":"t-1","tool_info":{"command_line":"rm -rf /etc","cwd":"/repo"}}"#;
    let codex = br#"{"thread_id":"th-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /etc"}}"#;
    for (agent, payload, exit, reply) in [
        (
            "claude-code",
            claude.as_slice(),
            0,
            "\"permissionDecision\":\"deny\"",
        ),
        ("cline", cline.as_slice(), 0, "\"cancel\":true"),
        ("windsurf", windsurf.as_slice(), 2, "\"decision\":\"deny\""),
        (
            "codex",
            codex.as_slice(),
            2,
            "\"permissionDecision\":\"deny\"",
        ),
    ] {
        let out = run_hook_with_stdin(
            exe,
            &["--agent", agent, "--socket", &socket, "--state-dir"],
            &state_dir,
            payload,
        )
        .expect("run grdr-hook");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(exit), "{agent}: {stdout}");
        assert!(stdout.contains(reply), "{agent}: {stdout}");
        assert!(
            !String::from_utf8_lossy(&out.stderr).is_empty(),
            "{agent}: the reason is also written to stderr"
        );
    }
    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn cline_is_told_to_continue_with_cancel_false_when_the_action_is_allowed() {
    let exe = env!("CARGO_BIN_EXE_grdr-hook");
    let (state_dir, socket) = floor_with_rm_rf_deny("cline-allow").expect("floor");
    let out = run_hook_with_stdin(
        exe,
        &["--agent", "cline", "--socket", &socket, "--state-dir"],
        &state_dir,
        br#"{"hookName":"PreToolUse","preToolUse":{"toolName":"read_file","parameters":{"path":"README.md"}}}"#,
    )
    .expect("run grdr-hook");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "{\"cancel\":false}"
    );
    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn windsurf_reads_and_writes_get_the_verdicts_claude_code_gets() {
    let pairs = [
        ("pre_read_code", "Read", ".env.production", true),
        ("pre_write_code", "Write", ".windsurf/hooks.json", true),
        ("pre_read_code", "Read", "README.md", false),
    ];
    for (event, tool, path, protected) in pairs {
        let windsurf = format!(
            r#"{{"agent_action_name":"{event}","trajectory_id":"t-1","tool_info":{{"file_path":"{path}"}}}}"#
        );
        let claude = format!(
            r#"{{"hook_event_name":"PreToolUse","session_id":"s-1","tool_name":"{tool}","tool_input":{{"file_path":"{path}"}}}}"#
        );
        let ws = scan_hook_json(windsurf.as_bytes(), "windsurf").expect("windsurf payload");
        let cl = scan_hook_json(claude.as_bytes(), "claude").expect("claude payload");
        assert_eq!(ws.action_class, cl.action_class, "{path}");
        assert_eq!(ws.target, cl.target, "{path}");
        assert_eq!(ws.target, path);
        let verdict = |class, target: &str| {
            grdr_fastpath::evaluate_failsafe(class, target).map(|hit| hit.verdict)
        };
        assert_eq!(
            verdict(ws.action_class, &ws.target),
            verdict(cl.action_class, &cl.target),
            "{path}"
        );
        assert_eq!(
            verdict(ws.action_class, &ws.target).is_some(),
            protected,
            "{path}"
        );
    }
}

#[test]
fn a_tool_named_twice_inside_the_input_is_refused() {
    let conflicting = br#"{"hookName":"PreToolUse","preToolUse":{"parameters":{"toolName":"read_file","path":"a"},"toolName":"execute_command"}}"#;
    assert!(matches!(
        scan_hook_json(conflicting, "cline"),
        Err(grdr_hook::HookCodecError::AmbiguousPayload { .. })
    ));
}
