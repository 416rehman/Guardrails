// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Thin fail-closed endpoint hook binary (`grdr-hook`) over OS IPC and signed binary floor cache.

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use clap::Parser;
use grdr_crypto::sha256_hex;
use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::WireVerdict;

use grdr_hook_capture::{AUTO_AGENT, AgentSelection, HookCodecError, HookDialect, is_shell_tool};

use grdr_hook::dialect::{
    DecisionRenderExtras, PRE_ACTION_POINT, ScannedHookInput, bound_control_point, classify_action,
    reply_block_supported, scan_hook_json,
};
use grdr_hook::floor_fallback::HookVerdictOutcome;
use grdr_hook::ipc_client::{evaluate_against_daemon_or_floor, is_protected_profile_active};
use grdr_hook::max_hook_stdin_bytes;
use grdr_hook::native_messaging::{
    HookLaunchMode, NativeHostOptions, classify_launch_mode, run_browser_native_host,
};
use grdr_hook::offline_spool::{
    OfflineSpoolEntry, enqueue_offline_entry_within, resolve_offline_spool_dir,
    resolve_protected_state_dir, shim_deadline_from,
};
use grdr_hook::provider_exec::read_native_messaging_frame_bounded;
use grdr_hook::rehost::{apply_rehosted_providers, provider_deadline};
use grdr_hook::respond::{
    emit_response, emit_response_to, fail_no_hook_format_within, record_offline_within,
};
use grdr_hook::watchdog::{WatchdogWait, WorkerMessage, wait_for_worker};

#[derive(Debug, Parser)]
#[command(name = "grdr-hook", about = "Thin fail-closed endpoint hook shim")]
struct Args {
    #[arg(long, default_value = AUTO_AGENT)]
    agent: String,
    /// The agent event this hook entry is installed for; it fixes the pre- or post-action phase.
    #[arg(long)]
    event: Option<String>,
    #[arg(long)]
    action: Option<String>,
    #[arg(long)]
    target: Option<String>,
    #[arg(long)]
    session_id: Option<String>,
    #[arg(long)]
    socket: Option<String>,
    #[arg(long)]
    state_dir: Option<String>,
    #[arg(long)]
    strict: bool,
    #[arg(long)]
    native_messaging: bool,
    /// Passed by Chromium on Windows after the extension origin; the host does not use it.
    #[arg(long = "parent-window")]
    parent_window: Option<String>,
    /// The extension origin or ID, when a launcher cannot pass it as a positional argument.
    #[arg(long)]
    extension_origin: Option<String>,
    /// The extension origin (Chromium) or the manifest path and extension ID (Firefox) a browser
    /// appends when it launches a native messaging host.
    #[arg(value_name = "BROWSER_ARG")]
    browser_args: Vec<String>,
}

type HeldVerdict = (Box<ScannedHookInput>, Box<HookVerdictOutcome>);

enum WorkerResult {
    Evaluated(HeldVerdict),
    InputRejected {
        dialect: Option<HookDialect>,
        message: String,
    },
    NoHookFormat,
}

enum InvocationError {
    NoHookFormat,
    Rejected(String),
}

fn main() -> ExitCode {
    let args = Args::parse();
    let started = Instant::now();
    let protected = is_protected_profile_active();
    let selection = AgentSelection::from_cli(&args.agent);
    let cli_dialect = selection.known();

    if protected && has_protected_override_tamper(&args) {
        if !emit_response(
            args.native_messaging,
            cli_dialect,
            args.event.as_deref(),
            WireVerdict::Block,
            "protected profile rejects custom --state-dir, --socket, or environment overrides",
            "HOOK-FAIL-CLOSED",
            DecisionRenderExtras::default(),
        ) {
            eprintln!("failed writing tamper rejection response");
        }
        return ExitCode::from(2);
    }

    let state_dir = if protected {
        resolve_protected_state_dir(true)
    } else {
        args.state_dir
            .as_ref()
            .map_or_else(|| resolve_protected_state_dir(false), PathBuf::from)
    };
    let sock_override = (!protected).then(|| args.socket.clone()).flatten();
    let has_cli_action = args.action.is_some() && args.target.is_some();

    match classify_launch_mode(
        protected,
        args.parent_window.as_deref(),
        args.extension_origin.as_deref(),
        &args.browser_args,
    ) {
        HookLaunchMode::BrowserNativeHost { caller } => {
            return run_browser_native_host(NativeHostOptions {
                state_dir: &state_dir,
                socket_override: sock_override.as_deref(),
                protected,
                caller,
            });
        }
        HookLaunchMode::RefusedBrowserCaller { detail } => {
            eprintln!("{detail}");
            return ExitCode::from(2);
        }
        HookLaunchMode::SingleShotHook => {}
    }

    if selection == AgentSelection::Unknown {
        return fail_no_hook_format_within(
            args.native_messaging,
            protected,
            &state_dir,
            &args.agent,
            args.session_id.as_deref(),
            shim_deadline_from(started),
        );
    }

    if !has_cli_action && !args.native_messaging && std::io::stdin().is_terminal() {
        if !emit_response(
            false,
            cli_dialect,
            args.event.as_deref(),
            WireVerdict::Block,
            "grdr-hook requires JSON on stdin or explicit --action and --target",
            "HOOK-FAIL-CLOSED",
            DecisionRenderExtras::default(),
        ) {
            eprintln!("failed writing terminal usage rejection");
        }
        return ExitCode::from(2);
    }

    let limits = match embedded_limits() {
        Ok(limits) => limits,
        Err(err) => {
            eprintln!("{err}");
            if !emit_response(
                args.native_messaging,
                cli_dialect,
                args.event.as_deref(),
                WireVerdict::Block,
                "hook operational limits unavailable",
                "HOOK-FAIL-CLOSED",
                DecisionRenderExtras::default(),
            ) {
                eprintln!("failed writing limits rejection response");
            }
            return ExitCode::from(2);
        }
    };
    let watchdog_ms = limits
        .shim_hang_max_ms
        .saturating_sub(limits.watchdog_margin_ms);
    let watchdog_deadline = started
        .checked_add(Duration::from_millis(watchdog_ms))
        .unwrap_or(started);
    let shim_deadline = started
        .checked_add(Duration::from_millis(limits.shim_hang_max_ms))
        .unwrap_or(started);
    let provider_deadline =
        provider_deadline(started, watchdog_deadline, limits.watchdog_margin_ms);
    let remaining_watchdog = watchdog_deadline.saturating_duration_since(Instant::now());

    let (tx, rx) = mpsc::channel::<WorkerMessage<HeldVerdict, WorkerResult>>();
    let state_worker = state_dir.clone();
    let cli_action = args.action;
    let cli_target = args.target;
    let cli_session = args.session_id.clone();
    let worker_session = args.session_id;
    let cli_event = args.event.clone();
    let worker_event = args.event;
    let cli_agent_label = args.agent.clone();
    let cli_agent = args.agent;
    let cli_native_msg = args.native_messaging;
    let cli_strict = args.strict || protected;
    let now_wall = SystemClock::new()
        .now_wall()
        .unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    let req_id = format!("hk-{}-{}", std::process::id(), now_wall.as_millisecond());

    let _worker = std::thread::spawn(move || {
        let result = match parse_invocation(
            &cli_agent,
            worker_event.as_deref(),
            cli_action.as_deref(),
            cli_target.as_deref(),
            worker_session.as_deref(),
            cli_native_msg,
            remaining_watchdog,
        ) {
            Ok((input, raw_bytes)) => {
                let mut outcome = evaluate_against_daemon_or_floor(
                    &input,
                    &state_worker,
                    sock_override.as_deref(),
                    protected,
                    &req_id,
                    1,
                    started,
                );
                let mut publish = |held: Option<&HookVerdictOutcome>| {
                    let message = match held {
                        Some(verdict) => WorkerMessage::Interim((
                            Box::new(input.clone()),
                            Box::new(verdict.clone()),
                        )),
                        None => WorkerMessage::Cleared,
                    };
                    if let Err(err) = tx.send(message) {
                        eprintln!("hook worker interim delivery stopped: {err}");
                    }
                };
                if outcome.verdict != WireVerdict::Allow {
                    publish(Some(&outcome));
                }
                apply_rehosted_providers(
                    &state_worker,
                    protected,
                    &raw_bytes,
                    provider_deadline,
                    &mut outcome,
                    &mut publish,
                );
                WorkerResult::Evaluated((Box::new(input), Box::new(outcome)))
            }
            Err(InvocationError::NoHookFormat) => WorkerResult::NoHookFormat,
            Err(InvocationError::Rejected(message)) => WorkerResult::InputRejected {
                dialect: cli_dialect,
                message,
            },
        };
        if let Err(err) = tx.send(WorkerMessage::Done(result)) {
            eprintln!("hook worker result delivery stopped: {err}");
        }
    });

    match wait_for_worker(&rx, watchdog_deadline) {
        WatchdogWait::Done(WorkerResult::Evaluated((input, outcome)))
        | WatchdogWait::TimedOutHolding((input, outcome)) => finish_evaluated(
            cli_native_msg,
            protected,
            &state_dir,
            &input,
            &outcome,
            shim_deadline,
        ),
        WatchdogWait::Done(WorkerResult::NoHookFormat) => {
            if let Some(dialect) = cli_dialect {
                if !emit_response(
                    cli_native_msg,
                    Some(dialect),
                    cli_event.as_deref(),
                    WireVerdict::Block,
                    &HookCodecError::NoHookFormat.to_string(),
                    "HOOK-FAIL-CLOSED",
                    DecisionRenderExtras::default(),
                ) {
                    let _ = writeln!(std::io::stderr(), "failed writing no-hook-format response");
                }
                ExitCode::from(2)
            } else {
                fail_no_hook_format_within(
                    cli_native_msg,
                    protected,
                    &state_dir,
                    &cli_agent_label,
                    cli_session.as_deref(),
                    shim_deadline,
                )
            }
        }
        WatchdogWait::Done(WorkerResult::InputRejected { dialect, message }) => {
            if !emit_response(
                cli_native_msg,
                dialect,
                cli_event.as_deref(),
                WireVerdict::Block,
                &message,
                "HOOK-FAIL-CLOSED",
                DecisionRenderExtras::default(),
            ) {
                eprintln!("failed writing input rejection response");
            }
            ExitCode::from(2)
        }
        WatchdogWait::TimedOutEmpty => {
            let timeout_reason = if cli_strict {
                "hook exceeded watchdog deadline in strict mode; failing closed"
            } else {
                "hook-timeout-open: watchdog deadline elapsed in non-strict mode"
            };
            let timeout_verdict = if cli_strict {
                WireVerdict::Block
            } else {
                WireVerdict::Allow
            };
            let emitted = emit_response(
                cli_native_msg,
                cli_dialect,
                cli_event.as_deref(),
                timeout_verdict,
                timeout_reason,
                if cli_strict {
                    "HOOK-STRICT-TIMEOUT"
                } else {
                    "HOOK-TIMEOUT-OPEN"
                },
                DecisionRenderExtras::default(),
            );
            if !cli_strict {
                let spool_dir = resolve_offline_spool_dir(protected, &state_dir);
                if let Err(err) = enqueue_offline_entry_within(
                    protected,
                    &spool_dir,
                    OfflineSpoolEntry {
                        agent: cli_dialect.map_or(AUTO_AGENT, HookDialect::as_agent_str),
                        session_id: cli_session.as_deref().unwrap_or_default(),
                        target: "watchdog-timeout",
                        verdict: "hook-timeout-open",
                        reason: timeout_reason,
                        ts_unix_ms: now_wall.as_millisecond(),
                    },
                    shim_deadline,
                ) {
                    eprintln!("hook timeout offline spool write failed: {}", err.kind());
                }
            }
            if cli_strict || !emitted {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
    }
}

/// Writes the verdict first; the offline spool record follows so disk I/O cannot delay a verdict.
fn finish_evaluated(
    native_messaging: bool,
    protected: bool,
    state_dir: &Path,
    input: &ScannedHookInput,
    outcome: &HookVerdictOutcome,
    deadline: Instant,
) -> ExitCode {
    let code = emit_evaluated(native_messaging, input, outcome);
    if outcome.floor_fallback || !outcome.degraded_reason.is_empty() {
        let spool_dir = resolve_offline_spool_dir(protected, state_dir);
        record_offline_within(protected, &spool_dir, input, outcome, deadline);
    }
    code
}

fn emit_evaluated(
    native_messaging: bool,
    input: &ScannedHookInput,
    outcome: &HookVerdictOutcome,
) -> ExitCode {
    emit_evaluated_to(
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
        native_messaging,
        input,
        outcome,
    )
}

fn emit_evaluated_to(
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
    native_messaging: bool,
    input: &ScannedHookInput,
    outcome: &HookVerdictOutcome,
) -> ExitCode {
    if !emit_response_to(
        out,
        err,
        native_messaging,
        Some(input.dialect),
        Some(&input.event_name),
        outcome.verdict,
        &outcome.reason,
        &outcome.rule_id,
        DecisionRenderExtras {
            retry_token: outcome.retry_token.as_deref(),
            approval_request_id: outcome.approval_request_id.as_deref(),
            required_grade: outcome.required_grade.as_deref(),
            binding_code: outcome.binding_code.as_deref(),
            modified_target: outcome.modified_target.as_deref(),
        },
    ) {
        return ExitCode::from(2);
    }
    if outcome.verdict == WireVerdict::Allow
        || reply_block_supported(input.dialect, &input.event_name)
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn has_protected_override_tamper(args: &Args) -> bool {
    has_protected_override_tamper_with(args, |key| {
        std::env::var_os(key).is_some_and(|v| !v.is_empty())
    })
}

fn has_protected_override_tamper_with<F>(args: &Args, env_non_empty: F) -> bool
where
    F: Fn(&str) -> bool,
{
    args.state_dir.is_some()
        || args.socket.is_some()
        || env_non_empty("GRDR_DATA_DIR")
        || env_non_empty("GRDR_STATE_DIR")
        || env_non_empty("GRDR_DECIDE_ENDPOINT")
}

fn parse_invocation(
    agent: &str,
    event_override: Option<&str>,
    action: Option<&str>,
    target: Option<&str>,
    session_id: Option<&str>,
    native_messaging: bool,
    stdin_timeout: Duration,
) -> Result<(ScannedHookInput, Vec<u8>), InvocationError> {
    if let (Some(action), Some(target)) = (action, target) {
        if action.trim().is_empty() || target.trim().is_empty() {
            return Err(InvocationError::Rejected(
                "hook --action and --target cannot be empty".to_string(),
            ));
        }
        let dialect = AgentSelection::from_cli(agent)
            .known()
            .ok_or(InvocationError::NoHookFormat)?;
        let event_name = event_override
            .unwrap_or_else(|| dialect.default_event())
            .to_string();
        let is_shell = is_shell_tool(action);
        let raw_bytes = format!("{action}:{target}").into_bytes();
        return Ok((
            ScannedHookInput {
                dialect,
                session_id: session_id.unwrap_or_default().to_string(),
                event_name: event_name.clone(),
                tool_name: action.to_string(),
                target: target.to_string(),
                command_line: if is_shell {
                    target.to_string()
                } else {
                    String::new()
                },
                cwd: process_cwd(),
                payload_sha256: sha256_hex(&raw_bytes),
                raw_payload: String::new(),
                search_rules: Vec::new(),
                search_hidden: false,
                action_class: classify_action(action, &event_name, ""),
                control_point: PRE_ACTION_POINT,
            },
            raw_bytes,
        ));
    }

    let max_stdin = max_hook_stdin_bytes();
    let raw = if native_messaging {
        read_native_messaging_frame_bounded(std::io::stdin(), max_stdin, stdin_timeout)
            .map_err(|e| InvocationError::Rejected(e.to_string()))?
    } else {
        let mut buf = Vec::new();
        std::io::stdin()
            .take(u64::try_from(max_stdin.saturating_add(1)).unwrap_or(u64::MAX))
            .read_to_end(&mut buf)
            .map_err(|err| {
                InvocationError::Rejected(format!("hook stdin read error (fail-closed): {err}"))
            })?;
        buf
    };

    let mut scanned = scan_hook_json(&raw, agent).map_err(|err| match err {
        HookCodecError::NoHookFormat => InvocationError::NoHookFormat,
        other => InvocationError::Rejected(other.to_string()),
    })?;
    scanned.control_point = bound_control_point(event_override, &scanned.event_name);
    fill_missing_cwd(&mut scanned);
    if scanned.event_name.is_empty()
        && let Some(ev) = event_override
    {
        scanned.event_name = ev.to_string();
    }
    Ok((scanned, raw))
}

// Payload `cwd` is an untrusted agent hint; process_cwd() is only a fallback when omitted.
// When both are empty, downstream policy marks relative search-tool FileRead scopes as unresolved.
fn fill_missing_cwd(scanned: &mut ScannedHookInput) {
    if scanned.cwd.trim().is_empty() {
        scanned.cwd = process_cwd();
    }
}

fn process_cwd() -> String {
    std::env::current_dir()
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_override_tamper_blocks_data_state_and_endpoint_overrides() {
        let clean = Args::parse_from(["grdr-hook"]);
        assert!(!has_protected_override_tamper_with(&clean, |_| false));
        for blocked in ["GRDR_DATA_DIR", "GRDR_STATE_DIR", "GRDR_DECIDE_ENDPOINT"] {
            assert!(
                has_protected_override_tamper_with(&clean, |key| key == blocked),
                "{blocked} must be refused in Protected mode"
            );
        }
    }

    #[test]
    fn payload_without_cwd_uses_process_working_directory() {
        let expected = process_cwd();
        assert!(!expected.is_empty());

        let Ok((cli_scanned, _)) = parse_invocation(
            "claude",
            Some("PreToolUse"),
            Some("Bash"),
            Some("rg token"),
            Some("s-1"),
            false,
            Duration::from_secs(1),
        ) else {
            panic!("cli invocation failed");
        };
        assert_eq!(cli_scanned.cwd, expected);

        let mut payload_scanned = cli_scanned;
        payload_scanned.cwd = "   ".to_owned();
        fill_missing_cwd(&mut payload_scanned);
        assert_eq!(payload_scanned.cwd, expected);

        payload_scanned.cwd = "/explicit/dir".to_owned();
        fill_missing_cwd(&mut payload_scanned);
        assert_eq!(payload_scanned.cwd, "/explicit/dir");
    }

    #[test]
    fn emit_evaluated_falls_back_to_exit_two_on_write_failure_or_unconfirmed_event() {
        struct FailWriter;
        impl std::io::Write for FailWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken pipe",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let outcome = HookVerdictOutcome {
            verdict: WireVerdict::Block,
            rule_id: "R1".into(),
            reason: "blocked".into(),
            receipt_id: String::new(),
            floor_fallback: false,
            degraded_reason: String::new(),
            retry_token: None,
            approval_request_id: None,
            required_grade: None,
            binding_code: None,
            modified_target: None,
            run_provider_ids: Vec::new(),
        };
        let mut input = scan_hook_json(
            br#"{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"id"}}"#,
            "claude-code",
        )
        .expect("scan");
        let mut err = Vec::new();
        assert_eq!(
            emit_evaluated_to(&mut FailWriter, &mut err, false, &input, &outcome),
            ExitCode::from(2)
        );
        let mut ok_out = Vec::new();
        assert_eq!(
            emit_evaluated_to(&mut ok_out, &mut err, false, &input, &outcome),
            ExitCode::SUCCESS
        );
        input.event_name = "PostToolUse".into();
        ok_out.clear();
        assert_eq!(
            emit_evaluated_to(&mut ok_out, &mut err, false, &input, &outcome),
            ExitCode::from(2)
        );
    }
}
