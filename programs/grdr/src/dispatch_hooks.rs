// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The commands that install or remove hooks and that file proposals. Each refuses an agent that
//! asks to change state, through the one lineage rule; the command table in `cli.toml` gates the
//! rest before dispatch.

use std::process::ExitCode;

use crate::agent_select::{AgentScope, resolve_agent};
use crate::{ExceptionsCommand, HookCommand, PolicyCommand, check, cli_commands, hook};

pub(crate) fn hook(action: HookCommand) -> ExitCode {
    match action {
        HookCommand::Status { agent, json } => {
            match resolve_agent(agent.as_deref(), AgentScope::HookTargets) {
                Ok(agent) => hook::run_hook_status(&agent, json),
                Err(code) => code,
            }
        }
        HookCommand::Install {
            agent,
            command,
            apply,
        } => install_hook(agent.as_deref(), &command, apply),
        HookCommand::Uninstall { agent } => uninstall_hook_as("hook uninstall", agent.as_deref()),
    }
}

/// A preview is read-only; applying changes the agent's configuration.
pub(crate) fn install_hook(agent: Option<&str>, command: &str, apply: bool) -> ExitCode {
    if apply && let Some(code) = check::refuse_mutating_command_from_agent("install-hook --apply") {
        return code;
    }
    match resolve_agent(agent, AgentScope::HookTargets) {
        Ok(agent) => hook::run_install_hook(&agent, command, apply),
        Err(code) => code,
    }
}

pub(crate) fn uninstall_hook(agent: Option<&str>) -> ExitCode {
    uninstall_hook_as("uninstall-hook", agent)
}

fn uninstall_hook_as(label: &str, agent: Option<&str>) -> ExitCode {
    if let Some(code) = check::refuse_mutating_command_from_agent(label) {
        return code;
    }
    match resolve_agent(agent, AgentScope::HookTargets) {
        Ok(agent) => hook::run_uninstall_hook(&agent),
        Err(code) => code,
    }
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
