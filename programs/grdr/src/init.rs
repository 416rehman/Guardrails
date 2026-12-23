// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr init`: scan this machine, show what would change, and on one confirmation turn
//! protection on for every agent found. It only sequences the scan, the plan and the apply.

use std::io::{BufRead, IsTerminal, Write};
use std::process::ExitCode;

use clap::{Args, ValueEnum};
use grdr_agents::{AgentCatalogue, detect_home_dir, detect_state_dir};
use grdr_model::InstallProfile;
use grdr_peer_os::OsLocalFs;
use serde::Serialize;

use crate::ProfileArg;
use crate::check::{active_default_profile, wire_to_install_profile};
use crate::cli_contract::{CliErrorDetail, emit_json_error, emit_json_success};
use crate::cli_inspect::OutputFlags;
use crate::cli_term::{ExitStatusCode, TermKit};
use crate::hook_binary::HookBinarySearch;
use crate::hook_plan::{
    ApplyReport, PlanEntry, apply_plan, catalogue_unreadable_message, changes, discovered_agents,
    home_missing_message, plan_hooks,
};
use crate::init_render::{render_apply, render_not_applied, render_plan, render_summary};
use crate::init_scan::{Scan, gather};

#[derive(Debug, Args)]
pub struct InitArgs {
    #[command(flatten)]
    pub output: OutputFlags,
    /// Turn protection on without asking.
    #[arg(long)]
    pub yes: bool,
    /// The protection level to set up.
    #[arg(long, value_enum, default_value_t = ProfileArg::Protected)]
    pub profile: ProfileArg,
    /// Full path of the `grdr-hook` program, when it is not next to `grdr`.
    #[arg(long)]
    pub command: Option<String>,
}

/// What a run found it could do, once the scan is shown.
pub(crate) enum Outlook {
    NoAgents,
    ProgramMissing(String),
    Planned {
        hook_command: String,
        plan: Vec<PlanEntry>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Apply,
    Declined,
    NotAsked,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InitReport<'a> {
    profile: String,
    agents: Vec<FoundAgent<'a>>,
    mcp_servers: usize,
    sessions: crate::init_scan::SessionTally,
    watches: crate::init_scan::Watches,
    leaves_machine: &'a crate::init_scan::EgressView,
    hook_command: Option<&'a str>,
    changes: Vec<&'a PlanEntry>,
    applied: Option<&'a ApplyReport>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FoundAgent<'a> {
    name: &'a str,
    hook_installed: bool,
    config_path: &'a str,
}

pub fn handle_init(args: InitArgs) -> ExitCode {
    let json = args.output.json;
    let Some(home) = detect_home_dir() else {
        return fail(
            json,
            "GRDR-CLI-0001",
            "HOME_NOT_SET",
            home_missing_message("run `grdr init` again"),
        );
    };
    let catalogue = match AgentCatalogue::embedded() {
        Ok(catalogue) => catalogue,
        Err(err) => {
            return fail(
                json,
                "GRDR-CLI-0004",
                "CATALOGUE_UNREADABLE",
                catalogue_unreadable_message(&err),
            );
        }
    };
    let fs = OsLocalFs;
    let scan = gather(install_profile(args.profile), &fs);
    let agents = discovered_agents(&scan.report, &catalogue);
    let outlook = if agents.is_empty() {
        Outlook::NoAgents
    } else {
        match HookBinarySearch::from_environment(args.command.as_deref()).resolve() {
            Err(err) => Outlook::ProgramMissing(err.to_string()),
            Ok(hook_command) => Outlook::Planned {
                plan: plan_hooks(&agents, &home, &hook_command, &catalogue, &fs),
                hook_command,
            },
        }
    };

    let term = TermKit::new(args.output.plain);
    if !json {
        render_summary(&term, &scan, args.profile, active_default_profile());
        render_plan(&term, &outlook);
    }
    let decision = decide(&args, &outlook);
    let applied = match (&outlook, decision) {
        (Outlook::Planned { hook_command, plan }, Decision::Apply) => Some(apply_plan(
            plan,
            &home,
            &detect_state_dir(&home),
            hook_command,
            &catalogue,
            &fs,
        )),
        _ => None,
    };
    if json {
        return match &outlook {
            Outlook::ProgramMissing(message) => fail(
                true,
                "GRDR-CLI-0007",
                "HOOK_PROGRAM_NOT_FOUND",
                message.clone(),
            ),
            _ => emit_report(&scan, &outlook, args.profile, applied.as_ref()),
        };
    }
    match (&outlook, applied.as_ref()) {
        (Outlook::Planned { plan, .. }, Some(report)) => render_apply(&term, plan, report),
        (Outlook::Planned { plan, .. }, None) => {
            render_not_applied(plan, decision == Decision::Declined);
        }
        _ => {}
    }
    exit_for(&outlook, decision, applied.as_ref())
}

fn install_profile(profile: ProfileArg) -> InstallProfile {
    match profile {
        ProfileArg::Protected => InstallProfile::Protected,
        ProfileArg::User => InstallProfile::User,
    }
}

fn decide(args: &InitArgs, outlook: &Outlook) -> Decision {
    let Outlook::Planned { plan, .. } = outlook else {
        return Decision::NotAsked;
    };
    let count = changes(plan).count();
    if count == 0 {
        return Decision::NotAsked;
    }
    if args.yes {
        return Decision::Apply;
    }
    if args.output.json || !std::io::stdin().is_terminal() {
        return Decision::NotAsked;
    }
    if confirm(count) {
        Decision::Apply
    } else {
        Decision::Declined
    }
}

fn confirm(count: usize) -> bool {
    let noun = if count == 1 { "agent" } else { "agents" };
    print!("Turn on protection for {count} {noun}? [y/N] ");
    if std::io::stdout().flush().is_err() {
        return false;
    }
    let mut answer = String::new();
    if std::io::stdin().lock().read_line(&mut answer).is_err() {
        return false;
    }
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn exit_for(outlook: &Outlook, decision: Decision, applied: Option<&ApplyReport>) -> ExitCode {
    let status = match (outlook, decision, applied) {
        (Outlook::ProgramMissing(_), _, _) | (_, _, Some(ApplyReport::RolledBack { .. })) => {
            ExitStatusCode::NegativeAnswer
        }
        (_, Decision::Declined, _) => ExitStatusCode::NegativeAnswer,
        _ => ExitStatusCode::Success,
    };
    status.into_exit_code()
}

fn emit_report(
    scan: &Scan,
    outlook: &Outlook,
    profile: ProfileArg,
    applied: Option<&ApplyReport>,
) -> ExitCode {
    let (hook_command, plan): (Option<&str>, &[PlanEntry]) = match outlook {
        Outlook::Planned { hook_command, plan } => (Some(hook_command), plan),
        Outlook::NoAgents | Outlook::ProgramMissing(_) => (None, &[]),
    };
    let report = InitReport {
        profile: profile
            .to_possible_value()
            .map_or_else(String::new, |value| value.get_name().to_owned()),
        agents: scan
            .report
            .agents
            .iter()
            .map(|agent| FoundAgent {
                name: &agent.name,
                hook_installed: agent.hook_installed,
                config_path: &agent.config_path,
            })
            .collect(),
        mcp_servers: scan.report.mcp_servers.len(),
        sessions: scan.sessions,
        watches: scan.watches,
        leaves_machine: &scan.egress,
        hook_command,
        changes: plan.iter().collect(),
        applied,
    };
    let status = match applied {
        Some(ApplyReport::RolledBack { .. }) => ExitStatusCode::NegativeAnswer,
        _ => ExitStatusCode::Success,
    };
    emit_json_success("init", report, None, status)
}

fn fail(json: bool, code: &'static str, reason: &'static str, message: String) -> ExitCode {
    if json {
        return emit_json_error(
            "init",
            CliErrorDetail {
                code,
                reason,
                class: "UNAVAILABLE",
                message,
                message_id: reason,
                fix: "Follow the message, then run `grdr init` again.",
            },
            None,
            ExitStatusCode::NegativeAnswer,
        );
    }
    eprintln!("{message}");
    ExitStatusCode::NegativeAnswer.into_exit_code()
}
