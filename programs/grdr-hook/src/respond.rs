// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Writes the shim's answer in the agent's own hook format, and the health records that go with it.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::messages::WireVerdict;

use grdr_hook_capture::{HookCodecError, HookDialect};

use crate::dialect::{DecisionRenderExtras, ScannedHookInput, format_dialect_decision_ext};
use crate::floor_fallback::HookVerdictOutcome;
use crate::offline_spool::{
    OfflineSpoolEntry, enqueue_offline_entry_within, resolve_offline_spool_dir, shim_deadline_from,
};
use crate::provider_exec::write_native_messaging_frame;

const NO_HOOK_FORMAT_LABEL: &str = "hook-no-format";
const MAX_RECORDED_AGENT_ID_CHARS: usize = 64;

pub fn record_offline(
    protected: bool,
    spool_dir: &Path,
    input: &ScannedHookInput,
    outcome: &HookVerdictOutcome,
) {
    record_offline_within(
        protected,
        spool_dir,
        input,
        outcome,
        shim_deadline_from(Instant::now()),
    );
}

pub fn record_offline_within(
    protected: bool,
    spool_dir: &Path,
    input: &ScannedHookInput,
    outcome: &HookVerdictOutcome,
    deadline: Instant,
) {
    let verdict_label = match outcome.verdict {
        WireVerdict::Allow => "allow",
        WireVerdict::Ask => "ask",
        WireVerdict::Block | WireVerdict::Unspecified => "block",
    };
    if let Err(err) = enqueue_offline_entry_within(
        protected,
        spool_dir,
        OfflineSpoolEntry {
            agent: input.dialect.as_agent_str(),
            session_id: &input.session_id,
            target: &input.target,
            verdict: verdict_label,
            reason: &outcome.reason,
            ts_unix_ms: wall_clock_ms(),
        },
        deadline,
    ) {
        eprintln!("hook offline spool write failed: {}", err.kind());
    }
}

/// Without a known format nothing is written to stdout: exit status and stderr are the only
/// answer every hook-capable agent understands, so no agent is answered in another's format.
pub fn emit_response(
    native_messaging: bool,
    dialect: Option<HookDialect>,
    event_name: Option<&str>,
    verdict: WireVerdict,
    reason: &str,
    rule_id: &str,
    extras: DecisionRenderExtras<'_>,
) -> bool {
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    emit_response_to(
        &mut out,
        &mut err,
        native_messaging,
        dialect,
        event_name,
        verdict,
        reason,
        rule_id,
        extras,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn emit_response_to(
    mut out: &mut dyn Write,
    err: &mut dyn Write,
    native_messaging: bool,
    dialect: Option<HookDialect>,
    event_name: Option<&str>,
    verdict: WireVerdict,
    reason: &str,
    rule_id: &str,
    extras: DecisionRenderExtras<'_>,
) -> bool {
    let Some(dialect) = dialect else {
        if !matches!(verdict, WireVerdict::Allow) {
            let _ = writeln!(err, "{reason}");
        }
        return true;
    };
    let event_name = event_name.unwrap_or_else(|| dialect.default_event());
    let body = format_dialect_decision_ext(dialect, event_name, verdict, reason, rule_id, extras);
    if native_messaging {
        if let Err(io_err) = write_native_messaging_frame(&mut out, body.as_bytes()) {
            let _ = writeln!(err, "native messaging stdout write failed: {io_err}");
            return false;
        }
    } else if let Err(io_err) = writeln!(out, "{body}").and_then(|()| out.flush()) {
        let _ = writeln!(err, "hook stdout write failed: {io_err}");
        return false;
    }
    if !matches!(verdict, WireVerdict::Allow) {
        let _ = writeln!(err, "{reason}");
    }
    true
}

pub fn fail_no_hook_format(
    native_messaging: bool,
    protected: bool,
    state_dir: &Path,
    requested_agent: &str,
    session_id: Option<&str>,
) -> ExitCode {
    fail_no_hook_format_within(
        native_messaging,
        protected,
        state_dir,
        requested_agent,
        session_id,
        shim_deadline_from(Instant::now()),
    )
}

pub fn fail_no_hook_format_within(
    native_messaging: bool,
    protected: bool,
    state_dir: &Path,
    requested_agent: &str,
    session_id: Option<&str>,
    deadline: Instant,
) -> ExitCode {
    let agent_label = recordable_agent_id(requested_agent);
    let reason = format!("{} (agent id {agent_label})", HookCodecError::NoHookFormat);
    emit_response(
        native_messaging,
        None,
        None,
        WireVerdict::Block,
        &reason,
        "HOOK-FAIL-CLOSED",
        DecisionRenderExtras::default(),
    );
    let spool_dir = resolve_offline_spool_dir(protected, state_dir);
    if let Err(err) = enqueue_offline_entry_within(
        protected,
        &spool_dir,
        OfflineSpoolEntry {
            agent: &agent_label,
            session_id: session_id.unwrap_or_default(),
            target: NO_HOOK_FORMAT_LABEL,
            verdict: NO_HOOK_FORMAT_LABEL,
            reason: &reason,
            ts_unix_ms: wall_clock_ms(),
        },
        deadline,
    ) {
        eprintln!("hook health spool write failed: {}", err.kind());
    }
    ExitCode::from(2)
}

fn wall_clock_ms() -> i64 {
    SystemClock::new()
        .now_wall()
        .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
        .as_millisecond()
}

/// The agent id is caller-supplied, so only a short identifier-shaped value is recorded.
fn recordable_agent_id(raw: &str) -> String {
    let trimmed = raw.trim();
    let identifier_shaped = !trimmed.is_empty()
        && trimmed.chars().count() <= MAX_RECORDED_AGENT_ID_CHARS
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if identifier_shaped {
        trimmed.to_ascii_lowercase()
    } else {
        "unrecognised".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_identifier_shaped_agent_ids_are_recorded() {
        assert_eq!(recordable_agent_id(" Foo-Bar_1.2 "), "foo-bar_1.2");
        assert_eq!(recordable_agent_id("foo; rm -rf /"), "unrecognised");
        assert_eq!(recordable_agent_id(""), "unrecognised");
        assert_eq!(recordable_agent_id(&"a".repeat(65)), "unrecognised");
    }

    #[test]
    fn record_offline_within_returns_immediately_on_expired_deadline() {
        use grdr_peer_os::fs_open::{
            OpenNofollowAccess, create_private_dir_all, open_nofollow_file,
        };
        use grdr_wire::hook_spool::{HOOK_OFFLINE_SPOOL_LOCK_FILE, lock_spool_within};
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = crate::offline_spool::tests::private_test_base()
            .join(format!(".grdr-respond-deadline-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        create_private_dir_all(&dir).expect("create temp state dir");
        let lock_path = dir.join(HOOK_OFFLINE_SPOOL_LOCK_FILE);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let holder = std::thread::spawn(move || {
            let lock = open_nofollow_file(&lock_path, OpenNofollowAccess::ReadWriteCreate, 0o600)
                .expect("open lock");
            assert!(lock_spool_within(&lock, Duration::from_secs(2)).expect("lock"));
            ready_tx.send(()).expect("ready");
            let _ = release_rx.recv();
        });
        ready_rx.recv().expect("held");

        let scanned = crate::dialect::scan_hook_json(
            br#"{"session_id":"s-resp","tool_name":"Bash","tool_input":{"command":"echo ok"}}"#,
            "claude",
        )
        .expect("scan");
        let outcome = HookVerdictOutcome {
            verdict: WireVerdict::Allow,
            rule_id: "FLOOR-ALLOW".into(),
            reason: "offline".into(),
            receipt_id: String::new(),
            floor_fallback: true,
            degraded_reason: "daemon-down".into(),
            retry_token: None,
            approval_request_id: None,
            required_grade: None,
            binding_code: None,
            modified_target: None,
            run_provider_ids: Vec::new(),
        };
        let started = Instant::now();
        let expired = started
            .checked_sub(Duration::from_millis(10))
            .unwrap_or(started);
        record_offline_within(false, &dir, &scanned, &outcome, expired);
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "expired deadline took {:?}",
            started.elapsed()
        );
        let _ = release_tx.send(());
        holder.join().expect("holder");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn emit_response_to_returns_false_on_stdout_write_or_flush_error() {
        struct FailWrite {
            fail_flush: bool,
        }
        impl Write for FailWrite {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.fail_flush {
                    Ok(buf.len())
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "broken pipe",
                    ))
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                if self.fail_flush {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "flush failed",
                    ))
                } else {
                    Ok(())
                }
            }
        }
        let claude = HookDialect::from_cli_name("claude-code").expect("claude dialect");
        for fail_flush in [false, true] {
            let mut out = FailWrite { fail_flush };
            let mut err = Vec::new();
            assert!(!emit_response_to(
                &mut out,
                &mut err,
                false,
                Some(claude),
                Some("PreToolUse"),
                WireVerdict::Block,
                "blocked",
                "R1",
                DecisionRenderExtras::default(),
            ));
            assert!(
                String::from_utf8_lossy(&err).contains("hook stdout write failed"),
                "{}",
                String::from_utf8_lossy(&err)
            );
        }
    }
}
