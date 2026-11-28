// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use grdr_model::{DecisionReceipt, InstallProfile, Verdict};
use serde::Serialize;

use crate::cli_contract::{CliErrorDetail, emit_json_error, emit_json_success};
use crate::cli_term::{ExitStatusCode, TermKit, detect_install_profile};
use crate::fs_safe::read_bounded_utf8;

const MAX_WAL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SNAPSHOT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Args)]
pub struct OutputFlags {
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub plain: bool,
}

#[derive(Debug, Args)]
pub struct WhyArgs {
    #[arg(long)]
    pub last: bool,
    pub reference: Option<String>,
    #[arg(long)]
    pub session: Option<String>,
    #[arg(long)]
    pub context: Option<String>,
    #[command(flatten)]
    pub output: OutputFlags,
}

#[derive(Debug, Subcommand)]
pub enum SessionsCommand {
    /// List locally recorded agent sessions.
    List {
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Show details for a session identifier.
    Show {
        id: String,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Show ordered decision timeline for a session identifier.
    Timeline {
        id: String,
        #[command(flatten)]
        output: OutputFlags,
    },
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WhyResult {
    pub receipt_id: String,
    pub attempt_id: String,
    pub session_id: String,
    pub agent_name: String,
    pub verdict: String,
    pub rule_id: String,
    pub target: String,
    pub reason: String,
    pub next_step: String,
    pub receipt_digest: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AgentWhyNoticePayload {
    pub reference: String,
    pub verdict: String,
    pub notice: String,
    pub agent_caller: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSummaryItem {
    pub session_id: String,
    pub agent_name: String,
    pub receipt_count: usize,
    pub blocked_count: usize,
    pub step_up_count: usize,
}

#[must_use]
pub fn default_data_dir() -> PathBuf {
    if detect_install_profile() != InstallProfile::Protected
        && let Ok(env_dir) = std::env::var("GRDR_STATE_DIR")
        && !env_dir.trim().is_empty()
    {
        return PathBuf::from(env_dir);
    }
    #[cfg(windows)]
    {
        if detect_install_profile() != InstallProfile::Protected
            && let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
        {
            return PathBuf::from(local).join("Guardrails").join("data");
        }
        PathBuf::from(r"C:\ProgramData\Guardrails\data")
    }
    #[cfg(not(windows))]
    {
        if detect_install_profile() != InstallProfile::Protected
            && let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home).join(".local/state/guardrails/data");
        }
        PathBuf::from("/var/lib/guardrails")
    }
}

pub fn load_local_receipts(data_dir: &Path) -> Result<Vec<DecisionReceipt>, String> {
    if !data_dir.exists() {
        return Err("local daemon data directory does not exist".to_owned());
    }
    let mut receipts = Vec::new();
    let wal_path = data_dir.join("receipts.wal.jsonl");
    if wal_path.exists()
        && let Ok(raw) = read_bounded_utf8(&wal_path, MAX_WAL_BYTES)
    {
        for line in raw.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty()
                && let Ok(parsed) = serde_json::from_str::<DecisionReceipt>(trimmed)
            {
                receipts.push(parsed);
            }
        }
    }
    let snapshot_path = data_dir.join("state.json");
    if receipts.is_empty()
        && snapshot_path.exists()
        && let Ok(raw) = read_bounded_utf8(&snapshot_path, MAX_SNAPSHOT_BYTES)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(arr) = val.get("receipts").and_then(|v| v.as_array())
    {
        for entry in arr {
            if let Ok(parsed) = serde_json::from_value::<DecisionReceipt>(entry.clone()) {
                receipts.push(parsed);
            }
        }
    }
    Ok(receipts)
}

pub fn fetch_receipts_ipc_or_user(data_dir: &Path) -> Result<Vec<DecisionReceipt>, String> {
    match crate::cli_term::send_daemon_ipc(
        grdr_wire::messages::LocalCommandKind::ListReceipts,
        String::new(),
        Vec::new(),
        256,
    ) {
        Ok(resp) if resp.ok => {
            if resp.payload.is_empty() {
                return Ok(Vec::new());
            }
            grdr_store_local::daemon_codecs::decode_receipt_list_json(&resp.payload)
                .map_err(|e| format!("invalid daemon receipt payload: {e}"))
        }
        Ok(resp) => Err(if resp.message.trim().is_empty() {
            "daemon rejected ListReceipts request".to_owned()
        } else {
            resp.message
        }),
        Err(ipc_err) => {
            if detect_install_profile() == InstallProfile::Protected {
                return Err(format!(
                    "daemon IPC unavailable under Protected profile ({ipc_err})"
                ));
            }
            load_local_receipts(data_dir)
        }
    }
}

pub fn handle_why(args: WhyArgs) -> ExitCode {
    let data_dir = default_data_dir();
    let receipts = match fetch_receipts_ipc_or_user(&data_dir) {
        Ok(list) => list,
        Err(err) => {
            if args.output.json {
                return emit_json_error(
                    "why.explain",
                    CliErrorDetail {
                        code: "GRDR-CLI-0001",
                        reason: "DAEMON_UNREACHABLE",
                        class: "UNAVAILABLE",
                        message: err,
                        message_id: "DAEMON_UNREACHABLE",
                        fix: "Start grdr-daemon or verify GRDR_STATE_DIR before running grdr why.",
                    },
                    args.context.as_deref(),
                    ExitStatusCode::Unreachable,
                );
            }
            eprintln!("GRDR-CLI-0001: {err}");
            return ExitStatusCode::Unreachable.into_exit_code();
        }
    };

    let matched = if let Some(ref ref_id) = args.reference {
        receipts.iter().rev().find(|r| {
            r.receipt_id == *ref_id
                || r.attempt_id == *ref_id
                || r.receipt_digest.starts_with(ref_id)
        })
    } else if let Some(ref sess_id) = args.session {
        receipts.iter().rev().find(|r| r.session_id == *sess_id)
    } else if args.last || args.reference.is_none() {
        receipts.last()
    } else {
        None
    };

    let Some(r) = matched else {
        let msg = "No matching decision receipt found in local ledger.";
        if args.output.json {
            return emit_json_error(
                "why.explain",
                CliErrorDetail {
                    code: "GRDR-CLI-0001",
                    reason: "RECEIPT_NOT_FOUND",
                    class: "NOT_FOUND",
                    message: msg.to_owned(),
                    message_id: "RECEIPT_NOT_FOUND",
                    fix: "Run `grdr sessions list` or trigger an agent call first.",
                },
                args.context.as_deref(),
                ExitStatusCode::NegativeAnswer,
            );
        }
        eprintln!("{msg}");
        return ExitStatusCode::NegativeAnswer.into_exit_code();
    };

    let verdict_str = format!("{:?}", r.verdict);
    let next_cmd = if r.verdict == Verdict::StepUp {
        format!("grdr approvals approve {}", r.receipt_id)
    } else {
        r.next_step.clone()
    };
    let result = WhyResult {
        receipt_id: r.receipt_id.clone(),
        attempt_id: r.attempt_id.clone(),
        session_id: r.session_id.clone(),
        agent_name: r.agent_name.clone(),
        verdict: verdict_str.clone(),
        rule_id: r.rule_id.clone().unwrap_or_else(|| "none".to_owned()),
        target: r.target.clone(),
        reason: r.reason.clone(),
        next_step: next_cmd.clone(),
        receipt_digest: r.receipt_digest.clone(),
    };

    let exit = match r.verdict {
        Verdict::Allow | Verdict::Modify => ExitStatusCode::Success,
        Verdict::StepUp | Verdict::Defer | Verdict::Deny => ExitStatusCode::NegativeAnswer,
    };

    if crate::cli_term::detect_caller_origin() == crate::cli_term::CallerOrigin::AgentLineage {
        let notice = build_agent_why_notice(r, &result.rule_id, &result.reason);
        if args.output.json {
            return emit_json_success(
                "why.explain",
                AgentWhyNoticePayload {
                    reference: result.receipt_id,
                    verdict: verdict_str,
                    notice,
                    agent_caller: true,
                },
                args.context.as_deref(),
                exit,
            );
        }
        println!("{notice}");
        return exit.into_exit_code();
    }

    if args.output.json {
        return emit_json_success("why.explain", result, args.context.as_deref(), exit);
    }

    let term = TermKit::new(args.output.plain);
    println!("{}", term.kv("Decision", &term.badge(&verdict_str)));
    println!("{}", term.kv("Receipt", &result.receipt_id));
    println!("{}", term.kv("Agent", &result.agent_name));
    println!("{}", term.kv("Rule", &result.rule_id));
    println!("{}", term.kv("Target", &result.target));
    println!("{}", term.kv("Reason", &result.reason));
    println!("{}", term.kv("Next", &next_cmd));
    exit.into_exit_code()
}

pub(crate) fn check_sessions_caller(
    origin: crate::cli_term::CallerOrigin,
    action: &SessionsCommand,
) -> Result<(), ExitCode> {
    if origin != crate::cli_term::CallerOrigin::AgentLineage {
        return Ok(());
    }
    let json_mode = matches!(
        action,
        SessionsCommand::List { output }
            | SessionsCommand::Show { output, .. }
            | SessionsCommand::Timeline { output, .. }
            if output.json
    );
    Err(crate::cli_ops::emit_cli_err(
        "sessions",
        CliErrorDetail {
            code: "GRDR-CLI-0001",
            reason: "AGENT_CALLER_REFUSED",
            class: "PERMISSION_DENIED",
            message: "Agent callers cannot inspect local user session histories.".to_owned(),
            message_id: "AGENT_CALLER_REFUSED",
            fix: "Use `grdr why <REFERENCE>` for redacted notice details on your own call.",
        },
        ExitStatusCode::Refused,
        json_mode,
    ))
}

pub fn handle_sessions(action: SessionsCommand) -> ExitCode {
    if let Err(code) = check_sessions_caller(crate::cli_term::detect_caller_origin(), &action) {
        return code;
    }
    let data_dir = default_data_dir();
    let receipts = match fetch_receipts_ipc_or_user(&data_dir) {
        Ok(list) => list,
        Err(err) => {
            eprintln!("GRDR-CLI-0001: {err}");
            return ExitStatusCode::Unreachable.into_exit_code();
        }
    };

    match action {
        SessionsCommand::List { output } => {
            let mut map: BTreeMap<String, SessionSummaryItem> = BTreeMap::new();
            for r in &receipts {
                let entry = map
                    .entry(r.session_id.clone())
                    .or_insert_with(|| SessionSummaryItem {
                        session_id: r.session_id.clone(),
                        agent_name: r.agent_name.clone(),
                        receipt_count: 0,
                        blocked_count: 0,
                        step_up_count: 0,
                    });
                entry.receipt_count = entry.receipt_count.saturating_add(1);
                if r.verdict == Verdict::Deny {
                    entry.blocked_count = entry.blocked_count.saturating_add(1);
                } else if r.verdict == Verdict::StepUp {
                    entry.step_up_count = entry.step_up_count.saturating_add(1);
                }
            }
            let list: Vec<SessionSummaryItem> = map.into_values().collect();
            if output.json {
                return emit_json_success("sessions.list", list, None, ExitStatusCode::Success);
            }
            let term = TermKit::new(output.plain);
            if list.is_empty() {
                println!("No local sessions recorded.");
            } else {
                for s in &list {
                    println!(
                        "{}",
                        term.kv(
                            &s.session_id,
                            &format!(
                                "{} (total={}, blocked={}, ask={})",
                                s.agent_name, s.receipt_count, s.blocked_count, s.step_up_count
                            )
                        )
                    );
                }
            }
            ExitStatusCode::Success.into_exit_code()
        }
        SessionsCommand::Show { id, output } | SessionsCommand::Timeline { id, output } => {
            let rows: Vec<DecisionReceipt> = receipts
                .into_iter()
                .filter(|r| r.session_id == id)
                .collect();
            if rows.is_empty() {
                if output.json {
                    return emit_json_error(
                        "sessions.show",
                        CliErrorDetail {
                            code: "GRDR-CLI-0001",
                            reason: "SESSION_NOT_FOUND",
                            class: "NOT_FOUND",
                            message: format!("No local receipts recorded for session '{id}'."),
                            message_id: "SESSION_NOT_FOUND",
                            fix: "Verify session ID with `grdr sessions list`.",
                        },
                        None,
                        ExitStatusCode::NegativeAnswer,
                    );
                }
                eprintln!("No local receipts recorded for session '{id}'.");
                return ExitStatusCode::NegativeAnswer.into_exit_code();
            }
            if output.json {
                return emit_json_success("sessions.timeline", rows, None, ExitStatusCode::Success);
            }
            let term = TermKit::new(output.plain);
            for r in &rows {
                println!(
                    "{}",
                    term.kv(
                        &r.receipt_id,
                        &format!(
                            "{} {} ({})",
                            term.badge(&format!("{:?}", r.verdict)),
                            r.rule_id.as_deref().unwrap_or("policy"),
                            r.target
                        )
                    )
                );
            }
            ExitStatusCode::Success.into_exit_code()
        }
    }
}

fn build_agent_why_notice(r: &DecisionReceipt, rule_id: &str, reason: &str) -> String {
    let verb = if matches!(r.verdict, Verdict::Deny) {
        "blocked"
    } else {
        "held"
    };
    let next = if r.verdict == Verdict::StepUp {
        "Approval was requested from the user. Do not try a different command, path or tool to reach the same result. When you are told it was approved, retry the identical call once."
    } else {
        "Do not try a different command, path or tool to reach the same result. Ask the user to review this block if needed."
    };
    let clean_reason = reason.replace(['\r', '\n'], " ");
    format!(
        "Guardrails {verb} this {:?} [GRDR-DEC; rule {rule_id}; ref {}].\nReason: {clean_reason}\nNext: {next}",
        r.action_class, r.receipt_id
    )
    .chars()
    .take(600)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::{ActionClass, ControlPoint};

    #[test]
    fn agent_why_notice_is_three_lines_and_omits_target_and_session() {
        let receipt = DecisionReceipt {
            receipt_id: "rcpt-42".to_owned(),
            attempt_id: "att-1".to_owned(),
            session_id: "secret-session-xyz".to_owned(),
            device_id: "dev-1".to_owned(),
            agent_name: "claude-code".to_owned(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "/home/alice/.ssh/id_ed25519".to_owned(),
            verdict: Verdict::Deny,
            would_be: None,
            rule_id: Some("essentials.cred-store.read".to_owned()),
            pack_id: Some("grdr.essentials".to_owned()),
            mode_applied: None,
            grant_id: None,
            reason: "Blocked local SSH private key read\nwith extra newline".to_owned(),
            next_step: "Ask user".to_owned(),
            receipt_digest: "deadbeef".to_owned(),
            decided_at: jiff::Timestamp::UNIX_EPOCH,
            key_id: None,
            signature: None,
            signature_verified: None,
        };
        let notice =
            build_agent_why_notice(&receipt, "essentials.cred-store.read", &receipt.reason);
        assert_eq!(notice.lines().count(), 3);
        assert!(notice.chars().count() <= 600);
        assert!(!notice.contains("id_ed25519"));
        assert!(!notice.contains("secret-session-xyz"));
        assert!(notice.contains("essentials.cred-store.read"));
        assert!(notice.contains("rcpt-42"));
    }

    #[test]
    fn sessions_commands_refuse_agent_lineage_callers() {
        let list = SessionsCommand::List {
            output: OutputFlags {
                json: true,
                plain: true,
            },
        };
        assert_eq!(
            check_sessions_caller(crate::cli_term::CallerOrigin::AgentLineage, &list),
            Err(ExitStatusCode::Refused.into_exit_code())
        );
        let show = SessionsCommand::Show {
            id: "sess-1".to_owned(),
            output: OutputFlags {
                json: false,
                plain: true,
            },
        };
        assert_eq!(
            check_sessions_caller(crate::cli_term::CallerOrigin::AgentLineage, &show),
            Err(ExitStatusCode::Refused.into_exit_code())
        );
        assert_eq!(
            check_sessions_caller(crate::cli_term::CallerOrigin::HumanTerminal, &list),
            Ok(())
        );
    }
}
