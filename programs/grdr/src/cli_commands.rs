// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::ExitCode;

use clap::{Args, Subcommand, ValueEnum};
use grdr_agents::discover_local_agents;
use grdr_core::policy::{
    CompileOptions, CompiledPolicyBundle, compile_packs_with_options, essentials_pack,
};
use grdr_model::{InstallProfile, KillSwitchState, Mode};
use serde::Serialize;

use crate::cli_contract::{CliErrorDetail, emit_json_error, emit_json_success};
use crate::cli_inspect::OutputFlags;
use grdr_schema::special_actions::{SpecialActionClass, rule_id_for_class};

use crate::cli_ops::{
    apply_rule_mode_checked, confirm_mode_widening_or_deny, confirm_widening_or_deny, emit_cli_err,
};
use crate::cli_term::{ExitStatusCode, TermKit};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CliModeArg {
    Off,
    Watch,
    Ask,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProposalState {
    AwaitingApproval,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    #[command(flatten)]
    pub output: OutputFlags,
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// List bundled baseline policy rules and modes.
    List {
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Compile and validate baseline Essentials policy packs.
    Check {
        #[command(flatten)]
        output: OutputFlags,
    },
}

#[derive(Debug, Subcommand)]
pub enum ModeCommand {
    /// Inspect effective enforcement profile on this device.
    Get {
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Set rule enforcement mode (narrowing applies locally; widening requires confirmation).
    Set {
        #[arg(long)]
        rule: String,
        #[arg(long, value_enum)]
        mode: CliModeArg,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProtectionCommand {
    /// Show current endpoint protection status.
    Status {
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Request step-up pause of local protection (refused for agent callers).
    Pause {
        #[arg(long)]
        json: bool,
    },
    /// Request lowering endpoint profile from Protected to User.
    LowerProfile {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum PrivacyCommand {
    /// Show local privacy disclosures and telemetry egress boundary.
    Show {
        #[command(flatten)]
        output: OutputFlags,
    },
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalSummary {
    pub proposal_id: String,
    pub target_id: String,
    pub desired_mode: &'static str,
    pub state: ProposalState,
    pub agent_caller: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyListPayload {
    rule_count: usize,
    rules: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyCheckPayload {
    valid: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleModeAppliedPayload {
    pub rule: String,
    pub mode: CliModeArg,
    pub applied: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfilePayload {
    install_profile: &'static str,
    active: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PrivacySummary {
    capture_scope: &'static str,
    retention_days: u16,
    telemetry_destination: &'static str,
    agent_caller: bool,
}

#[derive(serde::Deserialize)]
struct StatusRuleModes {
    #[serde(default)]
    rules: Vec<StatusRuleMode>,
}

#[derive(Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum StatusRuleModeValue {
    Off,
    Watch,
    Ask,
    Block,
    #[serde(other)]
    Other,
}

#[derive(serde::Deserialize)]
struct StatusRuleMode {
    id: String,
    mode: StatusRuleModeValue,
}

fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Off => "off",
        Mode::Watch => "watch",
        Mode::Ask => "ask",
        Mode::Block => "block",
    }
}

fn mode_label(mode: CliModeArg) -> (&'static str, Mode) {
    match mode {
        CliModeArg::Off => ("off", Mode::Off),
        CliModeArg::Watch => ("watch", Mode::Watch),
        CliModeArg::Ask => ("ask", Mode::Ask),
        CliModeArg::Block => ("block", Mode::Block),
    }
}

fn compile_essentials_bundle() -> Result<CompiledPolicyBundle, String> {
    let pack = essentials_pack();
    compile_packs_with_options(
        &[pack],
        &KillSwitchState::Inactive,
        "cli-check",
        "local",
        &CompileOptions::default(),
        jiff::Timestamp::now(),
    )
    .map_err(|e| e.to_string())
}

pub fn handle_init(args: InitArgs) -> ExitCode {
    let install_profile = crate::cli_term::detect_install_profile();
    let report = discover_local_agents(install_profile, "grdr-hook", &grdr_peer_os::OsLocalFs);
    if args.output.json {
        return emit_json_success("init.scan", report, None, ExitStatusCode::Success);
    }
    let term = TermKit::new(args.output.plain);
    println!(
        "{}",
        term.kv("Agents found", &report.agents.len().to_string())
    );
    println!(
        "{}",
        term.kv(
            "Next",
            "Run `grdr doctor` then `grdr protect` to lock hooks."
        )
    );
    ExitStatusCode::Success.into_exit_code()
}

pub fn handle_policy(cmd: PolicyCommand) -> ExitCode {
    match cmd {
        PolicyCommand::List { output } => {
            let compiled = compile_essentials_bundle();
            match compiled {
                Ok(bundle) => {
                    if output.json {
                        let payload = PolicyListPayload {
                            rule_count: bundle.active_rules.len(),
                            rules: bundle
                                .active_rules
                                .iter()
                                .map(|r| r.rule_id.clone())
                                .collect(),
                        };
                        return emit_json_success(
                            "policy.list",
                            payload,
                            None,
                            ExitStatusCode::Success,
                        );
                    }
                    let term = TermKit::new(output.plain);
                    for r in &bundle.active_rules {
                        println!("{}", term.kv(&r.rule_id, r.reason_template.as_str()));
                    }
                    ExitStatusCode::Success.into_exit_code()
                }
                Err(err) => emit_json_error(
                    "policy.list",
                    CliErrorDetail {
                        code: "GRDR-CLI-0004",
                        reason: "POLICY_COMPILE_ERROR",
                        class: "INTERNAL",
                        message: err,
                        message_id: "POLICY_COMPILE_ERROR",
                        fix: "Inspect policy pack syntax.",
                    },
                    None,
                    ExitStatusCode::Usage,
                ),
            }
        }
        PolicyCommand::Check { output } => {
            let ok = compile_essentials_bundle().is_ok();
            let exit = if ok {
                ExitStatusCode::Success
            } else {
                ExitStatusCode::NegativeAnswer
            };
            if output.json {
                return emit_json_success(
                    "policy.check",
                    PolicyCheckPayload { valid: ok },
                    None,
                    exit,
                );
            }
            let term = TermKit::new(output.plain);
            println!(
                "{}",
                term.kv("Policy check", if ok { "valid" } else { "invalid" })
            );
            exit.into_exit_code()
        }
    }
}

fn mode_rank(mode: Mode) -> u8 {
    match mode {
        Mode::Off => 0,
        Mode::Watch => 1,
        Mode::Ask => 2,
        Mode::Block => 3,
    }
}

/// The mode the daemon holds for `rule` now, from its status reply; `None` when it lists no such
/// rule. A daemon that cannot be asked is an error, never a guess from the baseline pack.
fn current_rule_mode(rule: &str) -> Result<Option<Mode>, String> {
    use grdr_wire::messages::LocalCommandKind;
    let reply =
        crate::cli_term::send_daemon_ipc(LocalCommandKind::Status, String::new(), Vec::new(), 1)?;
    if !reply.ok {
        return Err(reply.message);
    }
    Ok(serde_json::from_slice::<StatusRuleModes>(&reply.payload)
        .ok()
        .and_then(|status| status.rules.into_iter().find(|entry| entry.id == rule))
        .and_then(|entry| match entry.mode {
            StatusRuleModeValue::Off => Some(Mode::Off),
            StatusRuleModeValue::Watch => Some(Mode::Watch),
            StatusRuleModeValue::Ask => Some(Mode::Ask),
            StatusRuleModeValue::Block => Some(Mode::Block),
            StatusRuleModeValue::Other => None,
        }))
}

fn is_rule_widening(current_mode: Option<Mode>, target: Mode) -> bool {
    match current_mode {
        Some(base) => mode_rank(target) < mode_rank(base),
        None => !matches!(target, Mode::Block),
    }
}

pub fn handle_mode(cmd: ModeCommand) -> ExitCode {
    match cmd {
        ModeCommand::Get { output } => {
            let profile_name = match crate::cli_term::detect_install_profile() {
                InstallProfile::Protected => "protected",
                InstallProfile::User => "user",
            };
            if output.json {
                return emit_json_success(
                    "mode.get",
                    ProfilePayload {
                        install_profile: profile_name,
                        active: true,
                    },
                    None,
                    ExitStatusCode::Success,
                );
            }
            let term = TermKit::new(output.plain);
            println!("{}", term.kv("Profile", profile_name));
            ExitStatusCode::Success.into_exit_code()
        }
        ModeCommand::Set { rule, mode, json } => {
            if crate::lineage::caller_in_agent_lineage() {
                return emit_cli_err(
                    "mode.set",
                    CliErrorDetail {
                        code: "GRDR-CLI-0001",
                        reason: "AGENT_CALLER_REFUSED",
                        class: "PERMISSION_DENIED",
                        message: "Agent callers cannot modify enforcement modes directly."
                            .to_owned(),
                        message_id: "AGENT_CALLER_REFUSED",
                        fix: "Use `grdr policy apply` to propose a change for human approval.",
                    },
                    ExitStatusCode::Refused,
                    json,
                );
            }
            let (label, parsed) = mode_label(mode);
            let current_mode = match current_rule_mode(&rule) {
                Ok(mode) => mode,
                Err(message) => {
                    return emit_cli_err(
                        "mode.set",
                        CliErrorDetail {
                            code: "GRDR-CLI-0001",
                            reason: "DAEMON_UNREACHABLE",
                            class: "UNAVAILABLE",
                            message,
                            message_id: "DAEMON_UNREACHABLE",
                            fix: "Start grdr-daemon before modifying policy modes.",
                        },
                        ExitStatusCode::Unreachable,
                        json,
                    );
                }
            };
            if is_rule_widening(current_mode, parsed)
                && let Err(code) = confirm_mode_widening_or_deny(
                    "mode.set",
                    &rule,
                    current_mode.map_or("ask", mode_name),
                    label,
                    "Confirm rule enforcement widening",
                    json,
                )
            {
                return code;
            }
            apply_rule_mode_checked("mode.set", rule, mode, label, json)
        }
    }
}

pub fn handle_protection(cmd: ProtectionCommand) -> ExitCode {
    match cmd {
        ProtectionCommand::Status { output } => {
            let label = match crate::cli_term::detect_install_profile() {
                InstallProfile::Protected => "Protected",
                InstallProfile::User => "User",
            };
            if output.json {
                return emit_json_success(
                    "protection.status",
                    ProfilePayload {
                        install_profile: label,
                        active: true,
                    },
                    None,
                    ExitStatusCode::Success,
                );
            }
            let term = TermKit::new(output.plain);
            println!("{}", term.kv("Protection", label));
            ExitStatusCode::Success.into_exit_code()
        }
        ProtectionCommand::Pause { json } => {
            if crate::lineage::caller_in_agent_lineage() {
                return emit_cli_err(
                    "protection.pause",
                    CliErrorDetail {
                        code: "GRDR-CLI-0001",
                        reason: "AGENT_CALLER_REFUSED",
                        class: "PERMISSION_DENIED",
                        message: "Agent callers cannot pause endpoint protection.".to_owned(),
                        message_id: "AGENT_CALLER_REFUSED",
                        fix: "Only a human user can confirm pausing protection.",
                    },
                    ExitStatusCode::Refused,
                    json,
                );
            }
            let kill_switch_rule =
                rule_id_for_class(SpecialActionClass::KillSwitch).unwrap_or_default();
            if let Err(code) = confirm_widening_or_deny(
                "protection.pause",
                kill_switch_rule,
                "Pause local endpoint protection",
                "Confirm emergency kill switch activation to pause local endpoint protection",
                json,
            ) {
                return code;
            }
            if json {
                let prop = ProposalSummary {
                    proposal_id: "prop-protection-pause".to_owned(),
                    target_id: kill_switch_rule.to_owned(),
                    desired_mode: "Paused",
                    state: ProposalState::AwaitingApproval,
                    agent_caller: false,
                };
                return emit_json_success("protection.pause", prop, None, ExitStatusCode::Success);
            }
            println!("Protection kill switch confirmed.");
            ExitStatusCode::Success.into_exit_code()
        }
        ProtectionCommand::LowerProfile { json } => {
            if crate::lineage::caller_in_agent_lineage() {
                return emit_cli_err(
                    "protection.lower_profile",
                    CliErrorDetail {
                        code: "GRDR-CLI-0001",
                        reason: "AGENT_CALLER_REFUSED",
                        class: "PERMISSION_DENIED",
                        message: "Agent callers cannot lower endpoint install profile.".to_owned(),
                        message_id: "AGENT_CALLER_REFUSED",
                        fix: "Only a human user can lower endpoint protection.",
                    },
                    ExitStatusCode::Refused,
                    json,
                );
            }
            if let Err(code) = confirm_widening_or_deny(
                "protection.lower_profile",
                "install_profile",
                "Lower install profile from Protected to User",
                "Confirm lowering endpoint install profile from Protected to User",
                json,
            ) {
                return code;
            }
            if json {
                let prop = ProposalSummary {
                    proposal_id: "prop-install-profile-user".to_owned(),
                    target_id: "install_profile".to_owned(),
                    desired_mode: "User (requires elevated handover)",
                    state: ProposalState::AwaitingApproval,
                    agent_caller: false,
                };
                return emit_json_success(
                    "protection.lower_profile",
                    prop,
                    None,
                    ExitStatusCode::ProposalCreated,
                );
            }
            println!(
                "Confirmation recorded for install_profile -> User. Complete elevated OS handover to drop Protected system paths."
            );
            ExitStatusCode::ProposalCreated.into_exit_code()
        }
    }
}

pub fn handle_privacy(cmd: PrivacyCommand) -> ExitCode {
    match cmd {
        PrivacyCommand::Show { output } => {
            let data = PrivacySummary {
                capture_scope: "Command names and redacted hashes stay local",
                retention_days: 30,
                telemetry_destination: "Local device only",
                agent_caller: crate::lineage::caller_in_agent_lineage(),
            };
            if output.json {
                return emit_json_success("privacy.show", data, None, ExitStatusCode::Success);
            }
            let term = TermKit::new(output.plain);
            println!("{}", term.kv("Capture", data.capture_scope));
            println!("{}", term.kv("Retention", "30 days"));
            println!("{}", term.kv("Destination", data.telemetry_destination));
            ExitStatusCode::Success.into_exit_code()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_status_codes_match_cli_contract() {
        assert_eq!(ExitStatusCode::Success.into_exit_code(), ExitCode::from(0));
        assert_eq!(
            ExitStatusCode::NegativeAnswer.into_exit_code(),
            ExitCode::from(1)
        );
        assert_eq!(ExitStatusCode::Usage.into_exit_code(), ExitCode::from(2));
        assert_eq!(
            ExitStatusCode::ProposalCreated.into_exit_code(),
            ExitCode::from(3)
        );
        assert_eq!(ExitStatusCode::Refused.into_exit_code(), ExitCode::from(4));
        assert_eq!(
            ExitStatusCode::Unreachable.into_exit_code(),
            ExitCode::from(5)
        );
    }

    #[test]
    fn term_kit_honors_plain_mode_and_truncates_to_80_columns() {
        let kit = TermKit::new(true);
        assert!(!kit.color);
        assert_eq!(kit.badge("allow"), "[ALLOW]");
        let long_val = "x".repeat(200);
        let line = kit.kv("Field", &long_val);
        assert!(line.len() <= 80);
    }

    #[test]
    fn policy_check_returns_zero_for_valid_essentials() {
        let code = handle_policy(PolicyCommand::Check {
            output: OutputFlags {
                json: true,
                plain: true,
            },
        });
        assert_eq!(code, ExitCode::from(0));
    }

    #[test]
    fn mode_widening_flags_block_to_ask_and_unknown_to_ask() {
        let modes = [Mode::Off, Mode::Watch, Mode::Ask, Mode::Block];
        for (bi, base) in modes.iter().enumerate() {
            for (ti, target) in modes.iter().enumerate() {
                assert_eq!(
                    is_rule_widening(Some(*base), *target),
                    ti < bi,
                    "pair ({base:?}, {target:?}) failed widening check"
                );
            }
        }
        assert!(is_rule_widening(None, Mode::Off));
        assert!(is_rule_widening(None, Mode::Watch));
        assert!(is_rule_widening(None, Mode::Ask));
        assert!(!is_rule_widening(None, Mode::Block));
    }
}
