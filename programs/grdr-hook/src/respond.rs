// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Writes the shim's answer in the agent's own hook format, and the health records that go with it.

use std::path::Path;
use std::process::ExitCode;

use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::messages::WireVerdict;

use crate::dialect::{DecisionRenderExtras, HookDialect, format_dialect_decision_ext};
use crate::floor_fallback::HookVerdictOutcome;
use crate::json_scan::{HookCodecError, ScannedHookInput};
use crate::offline_spool::{OfflineSpoolEntry, enqueue_offline_entry, resolve_offline_spool_dir};
use crate::provider_exec::write_native_messaging_frame;

const NO_HOOK_FORMAT_LABEL: &str = "hook-no-format";
const MAX_RECORDED_AGENT_ID_CHARS: usize = 64;

pub fn record_offline(
    protected: bool,
    spool_dir: &Path,
    input: &ScannedHookInput,
    outcome: &HookVerdictOutcome,
) {
    let verdict_label = match outcome.verdict {
        WireVerdict::Allow => "allow",
        WireVerdict::Ask => "ask",
        WireVerdict::Block | WireVerdict::Unspecified => "block",
    };
    if let Err(err) = enqueue_offline_entry(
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
    let Some(dialect) = dialect else {
        if !matches!(verdict, WireVerdict::Allow) {
            eprintln!("{reason}");
        }
        return true;
    };
    let event_name = event_name.unwrap_or_else(|| dialect.default_event());
    let body = format_dialect_decision_ext(dialect, event_name, verdict, reason, rule_id, extras);
    if native_messaging {
        if let Err(err) = write_native_messaging_frame(&mut std::io::stdout(), body.as_bytes()) {
            eprintln!("native messaging stdout write failed: {err}");
            return false;
        }
    } else {
        println!("{body}");
    }
    if !matches!(verdict, WireVerdict::Allow) {
        eprintln!("{reason}");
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
    if let Err(err) = enqueue_offline_entry(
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
}
