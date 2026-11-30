// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The commands that install or remove hooks and that file proposals. Each refuses an agent that
//! asks to change state, through the one lineage rule; the command table in `cli.toml` gates the
//! rest before dispatch.

use std::process::ExitCode;

use crate::{ExceptionsCommand, HookCommand, PolicyCommand, check, cli_commands, hook};

pub(crate) fn hook(action: HookCommand) -> ExitCode {
    match action {
        HookCommand::Status { agent, json } => hook::run_hook_status(&agent, json),
        HookCommand::Install {
            agent,
            command,
            apply,
        } => install_hook(&agent, &command, apply),
        HookCommand::Uninstall { agent } => uninstall_hook_as("hook uninstall", &agent),
    }
}

/// A preview is read-only; applying changes the agent's configuration.
pub(crate) fn install_hook(agent: &str, command: &str, apply: bool) -> ExitCode {
    if apply && let Some(code) = check::refuse_mutating_command_from_agent("install-hook --apply") {
        return code;
    }
    hook::run_install_hook(agent, command, apply)
}

pub(crate) fn uninstall_hook(agent: &str) -> ExitCode {
    uninstall_hook_as("uninstall-hook", agent)
}

fn uninstall_hook_as(label: &str, agent: &str) -> ExitCode {
    if let Some(code) = check::refuse_mutating_command_from_agent(label) {
        return code;
    }
    hook::run_uninstall_hook(agent)
}

pub(crate) fn policy(action: PolicyCommand) -> ExitCode {
    match action {
        PolicyCommand::List { output } => {
            cli_commands::handle_policy(cli_commands::PolicyCommand::List { output })
        }
        PolicyCommand::Check { output } => {
            cli_commands::handle_policy(cli_commands::PolicyCommand::Check { output })
        }
        PolicyCommand::Apply {
            target,
            reason,
            json,
        } => check::handle_proposal_command("policy apply", &target, &reason, json),
    }
}

pub(crate) fn exceptions(action: ExceptionsCommand) -> ExitCode {
    match action {
        ExceptionsCommand::Request {
            target,
            reason,
            json,
        } => check::handle_proposal_command("exceptions request", &target, &reason, json),
    }
}
