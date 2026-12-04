// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::{Command as ProcessCommand, ExitCode};

use clap::Subcommand;
use grdr_model::Verdict;
use serde::Serialize;

use crate::cli_commands::{CliModeArg, RuleModeAppliedPayload};
use crate::cli_contract::{CliErrorDetail, emit_json_error, emit_json_success};
use crate::cli_inspect::{OutputFlags, default_data_dir, fetch_receipts_ipc_or_user};
use crate::cli_term::ModeApplyError;
use crate::cli_term::{ExitStatusCode, TermKit};

#[derive(Debug, Subcommand)]
pub enum ApprovalsCommand {
    /// List pending approval receipts awaiting human verification.
    List {
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Hand off approval request to the OS-native confirmation surface.
    Approve {
        id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum PromptsCommand {
    /// Show approval arming and toast limits.
    Budget {
        #[command(flatten)]
        output: OutputFlags,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConsoleCommand {
    /// Open or print the local web console launch command.
    Open {
        #[arg(long, default_value = "home")]
        route: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PromptBudgetPayload {
    arm_default_ms: u64,
    arm_irreversible_ms: u64,
    max_snooze_minutes: u64,
    block_toast_cooldown_seconds: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConsoleLaunchPayload {
    route: String,
    launched: bool,
}

pub fn handle_approvals(cmd: ApprovalsCommand) -> ExitCode {
    match cmd {
        ApprovalsCommand::List { output } => {
            let Ok(receipts) = fetch_receipts_ipc_or_user(&default_data_dir()) else {
                if output.json {
                    return emit_json_error(
                        "approvals.list",
                        CliErrorDetail {
                            code: "GRDR-CLI-0001",
                            reason: "DAEMON_UNREACHABLE",
                            class: "UNAVAILABLE",
                            message: "Local daemon ledger unavailable.".to_owned(),
                            message_id: "DAEMON_UNREACHABLE",
                            fix: "Start grdr-daemon first.",
                        },
                        None,
                        ExitStatusCode::Unreachable,
                    );
                }
                eprintln!("Local daemon ledger unavailable.");
                return ExitStatusCode::Unreachable.into_exit_code();
            };
            let waiting: Vec<_> = receipts
                .into_iter()
                .filter(|r| r.verdict == Verdict::StepUp)
                .collect();
            if output.json {
                return emit_json_success("approvals.list", waiting, None, ExitStatusCode::Success);
            }
            let term = TermKit::new(output.plain);
            if waiting.is_empty() {
                println!("No pending approvals.");
            } else {
                for r in &waiting {
                    println!(
                        "{}",
                        term.kv(&r.receipt_id, &format!("{} ({})", r.reason, r.agent_name))
                    );
                }
            }
            ExitStatusCode::Success.into_exit_code()
        }
        ApprovalsCommand::Approve { id, json } => {
            if id.trim().is_empty()
                || id.trim() != id
                || id.starts_with('-')
                || id.chars().any(char::is_control)
            {
                return emit_cli_err(
                    "approvals.approve",
                    CliErrorDetail {
                        code: "GRDR-CLI-0002",
                        reason: "INVALID_ARGUMENT",
                        class: "USAGE",
                        message: "Invalid receipt identifier for approval.".to_owned(),
                        message_id: "INVALID_ARGUMENT",
                        fix: "Provide a valid receipt identifier without leading '-' or control characters.",
                    },
                    ExitStatusCode::Usage,
                    json,
                );
            }
            if crate::lineage::caller_in_agent_lineage() {
                let msg = "Agent callers cannot approve waiting actions.";
                if json {
                    return emit_json_error(
                        "approvals.approve",
                        CliErrorDetail {
                            code: "GRDR-CLI-0001",
                            reason: "AGENT_CALLER_REFUSED",
                            class: "PERMISSION_DENIED",
                            message: msg.to_owned(),
                            message_id: "AGENT_CALLER_REFUSED",
                            fix: "Ask a human operator to approve.",
                        },
                        None,
                        ExitStatusCode::Refused,
                    );
                }
                eprintln!("GRDR-CLI-0001: {msg}");
                return ExitStatusCode::Refused.into_exit_code();
            }
            let bin = match crate::cli_term::resolve_sibling_binary("grdr-approve") {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("GRDR-CLI-0005: {err}");
                    return ExitStatusCode::Unreachable.into_exit_code();
                }
            };
            let status = ProcessCommand::new(bin).args(["--receipt", &id]).status();
            match status {
                Ok(s) if s.success() => ExitStatusCode::Success.into_exit_code(),
                Ok(_) => ExitStatusCode::NegativeAnswer.into_exit_code(),
                Err(err) => {
                    eprintln!("GRDR-CLI-0003: failed launching approval UI: {err}");
                    ExitStatusCode::Unreachable.into_exit_code()
                }
            }
        }
    }
}

pub fn handle_prompts(cmd: PromptsCommand) -> ExitCode {
    match cmd {
        PromptsCommand::Budget { output } => {
            let (arm_default_ms, arm_irreversible_ms, cooldown_s) =
                match grdr_core::prompt_budget_limits() {
                    Ok(limits) => limits,
                    Err(err) => return emit_prompts_limits_err(err.to_string(), output.json),
                };
            let max_snooze_minutes = match grdr_wire::limits::embedded_limits() {
                Ok(limits) => limits.tray_snooze_long_min,
                Err(err) => return emit_prompts_limits_err(err.to_string(), output.json),
            };
            let payload = PromptBudgetPayload {
                arm_default_ms,
                arm_irreversible_ms,
                max_snooze_minutes,
                block_toast_cooldown_seconds: cooldown_s,
            };
            if output.json {
                return emit_json_success("prompts.budget", payload, None, ExitStatusCode::Success);
            }
            let term = TermKit::new(output.plain);
            println!(
                "{}",
                term.kv("Arm default", &format!("{arm_default_ms} ms"))
            );
            println!(
                "{}",
                term.kv("Arm widening", &format!("{arm_irreversible_ms} ms"))
            );
            println!(
                "{}",
                term.kv("Snooze cap", &format!("{max_snooze_minutes} minutes"))
            );
            ExitStatusCode::Success.into_exit_code()
        }
    }
}

pub fn handle_console(cmd: ConsoleCommand) -> ExitCode {
    match cmd {
        ConsoleCommand::Open { route, json } => {
            if !matches!(
                route.as_str(),
                "home" | "first-run" | "activity" | "sessions" | "rules" | "privacy" | "settings"
            ) {
                if json {
                    return emit_json_error(
                        "console.open",
                        CliErrorDetail {
                            code: "GRDR-CLI-0002",
                            reason: "INVALID_ROUTE",
                            class: "INVALID_ARGUMENT",
                            message: format!("Unknown desktop route `{route}`."),
                            message_id: "INVALID_ROUTE",
                            fix: "Use one of: home, first-run, activity, sessions, rules, privacy, settings.",
                        },
                        None,
                        ExitStatusCode::Usage,
                    );
                }
                eprintln!(
                    "GRDR-CLI-0002: unknown desktop route `{route}` (expected home, first-run, activity, sessions, rules, privacy, or settings)"
                );
                return ExitStatusCode::Usage.into_exit_code();
            }
            let launch_res =
                crate::cli_term::resolve_sibling_binary("grdr-desktop").and_then(|bin| {
                    ProcessCommand::new(bin)
                        .args(["--route", &route])
                        .spawn()
                        .map(|_| ())
                        .map_err(|e| format!("failed launching grdr-desktop: {e}"))
                });
            let launched = launch_res.is_ok();
            if json {
                if let Err(err) = launch_res {
                    return emit_json_error(
                        "console.open",
                        CliErrorDetail {
                            code: "GRDR-CLI-0005",
                            reason: "DESKTOP_UNAVAILABLE",
                            class: "UNAVAILABLE",
                            message: err,
                            message_id: "DESKTOP_UNAVAILABLE",
                            fix: "Ensure grdr-desktop is installed alongside grdr.",
                        },
                        None,
                        ExitStatusCode::Unreachable,
                    );
                }
                return emit_json_success(
                    "console.open",
                    ConsoleLaunchPayload { route, launched },
                    None,
                    ExitStatusCode::Success,
                );
            }
            if let Err(err) = launch_res {
                eprintln!("GRDR-CLI-0005: {err}");
                return ExitStatusCode::Unreachable.into_exit_code();
            }
            println!("Console route /{route} ready (desktop launched={launched}).");
            ExitStatusCode::Success.into_exit_code()
        }
    }
}

fn emit_prompts_limits_err(message: String, json: bool) -> ExitCode {
    emit_cli_err(
        "prompts.budget",
        CliErrorDetail {
            code: "GRDR-CLI-0001",
            reason: "LIMITS_UNAVAILABLE",
            class: "UNAVAILABLE",
            message,
            message_id: "LIMITS_UNAVAILABLE",
            fix: "Install a build with valid policy limits.",
        },
        ExitStatusCode::Unreachable,
        json,
    )
}

pub(crate) fn emit_cli_err(
    cmd: &str,
    detail: CliErrorDetail,
    exit: ExitStatusCode,
    json: bool,
) -> ExitCode {
    if json {
        return emit_json_error(cmd, detail, None, exit);
    }
    eprintln!("{}: {}", detail.code, detail.message);
    exit.into_exit_code()
}

pub(crate) fn confirm_widening_or_deny(
    cmd: &str,
    rule_id: &str,
    canonical_call: &str,
    why: &str,
    json: bool,
) -> Result<(), ExitCode> {
    confirm_with_args(cmd, rule_id, canonical_call, why, &[], json)
}

/// A rule's mode change: the dialog names the rule and both modes.
pub(crate) fn confirm_mode_widening_or_deny(
    cmd: &str,
    rule_id: &str,
    from_mode: &str,
    to_mode: &str,
    why: &str,
    json: bool,
) -> Result<(), ExitCode> {
    let extra = [
        "--target-pattern".to_owned(),
        grdr_wire::messages::SetRuleModeFrame::approval_target(rule_id, to_mode),
        "--from-mode".to_owned(),
        from_mode.to_owned(),
        "--to-mode".to_owned(),
        to_mode.to_owned(),
    ];
    confirm_with_args(cmd, rule_id, to_mode, why, &extra, json)
}

fn confirm_with_args(
    cmd: &str,
    rule_id: &str,
    canonical_call: &str,
    why: &str,
    extra_args: &[String],
    json: bool,
) -> Result<(), ExitCode> {
    match crate::cli_term::spawn_sibling_widening_prompt(rule_id, canonical_call, why, extra_args) {
        Ok(true) => Ok(()),
        Ok(false) => Err(emit_cli_err(
            cmd,
            CliErrorDetail {
                code: "GRDR-CLI-0001",
                reason: "CONFIRMATION_DENIED",
                class: "DENIED",
                message: format!("Confirmation denied for {rule_id}"),
                message_id: "CONFIRMATION_DENIED",
                fix: "Approve the step-up prompt to continue.",
            },
            ExitStatusCode::NegativeAnswer,
            json,
        )),
        Err(err) => Err(emit_cli_err(
            cmd,
            CliErrorDetail {
                code: "GRDR-CLI-0005",
                reason: "APPROVAL_SURFACE_UNAVAILABLE",
                class: "UNAVAILABLE",
                message: err,
                message_id: "APPROVAL_SURFACE_UNAVAILABLE",
                fix: "Ensure grdr-approve is installed alongside grdr.",
            },
            ExitStatusCode::Unreachable,
            json,
        )),
    }
}

pub(crate) fn apply_rule_mode_checked(
    cmd: &str,
    rule: String,
    mode: CliModeArg,
    label: &'static str,
    json: bool,
) -> ExitCode {
    let effective = match crate::cli_term::apply_mode_via_daemon_ipc(&rule, label) {
        Ok(effective) => effective,
        Err(ModeApplyError::Unreachable(err)) => {
            return emit_cli_err(
                cmd,
                CliErrorDetail {
                    code: "GRDR-CLI-0001",
                    reason: "DAEMON_UNREACHABLE",
                    class: "UNAVAILABLE",
                    message: err,
                    message_id: "DAEMON_UNREACHABLE",
                    fix: "Start grdr-daemon before modifying policy modes.",
                },
                ExitStatusCode::Unreachable,
                json,
            );
        }
        Err(ModeApplyError::Refused(err)) => {
            return emit_cli_err(
                cmd,
                CliErrorDetail {
                    code: "GRDR-CLI-0005",
                    reason: "DAEMON_REFUSED",
                    class: "REFUSED",
                    message: err,
                    message_id: "DAEMON_REFUSED",
                    fix: "Change a locked or weaker rule through the native approval prompt.",
                },
                ExitStatusCode::Refused,
                json,
            );
        }
    };
    if json {
        return emit_json_success(
            cmd,
            RuleModeAppliedPayload {
                rule,
                mode,
                applied: true,
            },
            None,
            ExitStatusCode::Success,
        );
    }
    println!("Updated rule {rule} -> {effective}");
    ExitStatusCode::Success.into_exit_code()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_open_rejects_unknown_route() {
        let code = handle_console(ConsoleCommand::Open {
            route: "unknown-route".to_owned(),
            json: true,
        });
        assert_eq!(code, ExitStatusCode::Usage.into_exit_code());
    }

    #[test]
    fn prompts_budget_reads_embedded_limits() {
        let schema_limits = grdr_schema::limits::load_embedded_limits().expect("embedded limits");
        let core_prompts = grdr_core::prompt_budget_limits().expect("core prompt limits");
        assert_eq!(
            core_prompts,
            (
                schema_limits.endpoint.prompts.arm_default_ms,
                schema_limits.endpoint.prompts.arm_irreversible_ms,
                schema_limits.endpoint.prompts.block_toast_cooldown_s,
            )
        );
        let code = handle_prompts(PromptsCommand::Budget {
            output: OutputFlags {
                json: true,
                plain: true,
            },
        });
        assert_eq!(code, ExitStatusCode::Success.into_exit_code());
    }

    #[test]
    fn a_rule_mode_change_is_never_reported_applied_for_a_rule_the_daemon_does_not_hold() {
        let code = apply_rule_mode_checked(
            "mode.set",
            "no.such.rule".to_owned(),
            CliModeArg::Block,
            "block",
            true,
        );
        assert_ne!(code, ExitStatusCode::Success.into_exit_code());
    }

    #[test]
    fn approvals_approve_rejects_leading_hyphen_identifier() {
        let code = handle_approvals(ApprovalsCommand::Approve {
            id: "--evil-flag".to_owned(),
            json: true,
        });
        assert_eq!(code, ExitStatusCode::Usage.into_exit_code());
    }
}
