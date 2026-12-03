// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Command contract key mapping and subcommand dispatch for `grdr`.

use std::process::ExitCode;

use grdr_agents::discover_local_agents;
use grdr_model::InstallProfile;
use grdr_wire::peer_auth::Profile;

use crate::{
    AuditCommand, Command, HookCommand, PolicyCommand, ProfileArg, airgap, audit, check,
    cli_commands, cli_inspect, cli_ops, comply, dispatch_hooks, doctor, egress, enrol, import,
    mcp_proxy, runner, server_cmd, status, support_bundle,
};

/// The name and verb the contract table lists this command under.
pub(crate) fn contract_key(command: &Command) -> (&'static str, Option<&'static str>) {
    match command {
        Command::Scan { .. } => ("scan", None),
        Command::Status { .. } => ("status", None),
        Command::Check { .. } => ("check", None),
        Command::Hook { action } => (
            "hook",
            Some(match action {
                HookCommand::Status { .. } => "status",
                HookCommand::Install { .. } => "install",
                HookCommand::Uninstall { .. } => "uninstall",
            }),
        ),
        Command::Audit { .. } => ("audit", Some("verify")),
        Command::InstallHook { .. } => ("install-hook", None),
        Command::UninstallHook { .. } => ("uninstall-hook", None),
        Command::McpProxy { .. } => ("mcp-proxy", None),
        Command::Run { .. } => ("run", None),
        Command::Doctor { .. } => ("doctor", None),
        Command::Egress(_) => ("egress", None),
        Command::SupportBundle(_) => ("support-bundle", None),
        Command::Comply { .. } => ("comply", None),
        Command::Import {
            action: import::ImportCommand::Run { .. },
        } => ("import", Some("run")),
        Command::Airgap { .. } => ("airgap", None),
        Command::VerifyArtefact(_) => ("verify-artefact", None),
        Command::Update { .. } => ("update", Some("import")),
        Command::Join(_) => ("join", None),
        Command::Leave(_) => ("leave", None),
        Command::Protect(_) => ("protect", None),
        Command::Server { .. } => ("server", None),
        Command::Policy { action } => (
            "policy",
            Some(match action {
                PolicyCommand::List { .. } => "list",
                PolicyCommand::Check { .. } => "check",
                PolicyCommand::Apply { .. } => "apply",
            }),
        ),
        Command::Init(_) => ("init", None),
        Command::Why(_) => ("why", None),
        Command::Mode { action } => (
            "mode",
            Some(match action {
                cli_commands::ModeCommand::Get { .. } => "get",
                cli_commands::ModeCommand::Set { .. } => "set",
            }),
        ),
        Command::Approvals { action } => (
            "approvals",
            Some(match action {
                cli_ops::ApprovalsCommand::List { .. } => "list",
                cli_ops::ApprovalsCommand::Approve { .. } => "approve",
            }),
        ),
        Command::Prompts { .. } => ("prompts", Some("budget")),
        Command::Protection { action } => (
            "protection",
            Some(match action {
                cli_commands::ProtectionCommand::Status { .. } => "status",
                cli_commands::ProtectionCommand::Pause { .. } => "pause",
                cli_commands::ProtectionCommand::LowerProfile { .. } => "lower-profile",
            }),
        ),
        Command::Sessions { action } => (
            "sessions",
            Some(match action {
                cli_inspect::SessionsCommand::List { .. } => "list",
                cli_inspect::SessionsCommand::Show { .. } => "show",
                cli_inspect::SessionsCommand::Timeline { .. } => "timeline",
            }),
        ),
        Command::Privacy { .. } => ("privacy", Some("get")),
        Command::Console { .. } => ("console", Some("open")),
        Command::Exceptions { .. } => ("exceptions", Some("request")),
    }
}

pub(crate) fn dispatch(command: Command) -> ExitCode {
    match command {
        Command::Scan { json, profile } => run_scan(json, profile),
        Command::Status {
            json,
            profile,
            endpoint,
            daemon,
        } => {
            let eff = endpoint.as_deref().or(daemon.as_deref());
            match check::resolve_requested_profile(
                profile.map(to_wire_profile),
                check::active_default_profile(),
            ) {
                Ok(resolved) => status::run_status(json, resolved, eff),
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::from(4)
                }
            }
        }
        Command::Check {
            action,
            target,
            agent,
            json,
            profile,
            endpoint,
            daemon,
        } => {
            let eff = endpoint.as_deref().or(daemon.as_deref());
            check::run_check(
                &action,
                &target,
                &agent,
                json,
                profile.map(to_wire_profile),
                eff,
            )
        }
        Command::Hook { action } => dispatch_hooks::hook(action),
        Command::Audit { action } => match action {
            AuditCommand::Verify { json, path } => audit::run_audit_verify(json, path),
        },
        Command::InstallHook {
            agent,
            command,
            apply,
        } => dispatch_hooks::install_hook(&agent, &command, apply),
        Command::UninstallHook { agent } => dispatch_hooks::uninstall_hook(&agent),
        Command::McpProxy {
            server_name,
            agent,
            session_id,
            profile,
            endpoint,
            daemon,
            command,
        } => {
            let eff = endpoint.as_deref().or(daemon.as_deref());
            mcp_proxy::run_mcp_proxy(
                &server_name,
                &agent,
                &session_id,
                profile.map(to_wire_profile),
                eff,
                &command,
            )
        }
        Command::Run {
            contain,
            workdir,
            agent,
            session_id,
            daemon,
            allow_env,
            command,
        } => runner::run_contained_command(
            contain,
            workdir,
            &agent,
            &session_id,
            &daemon,
            &allow_env,
            &command,
        ),
        Command::Policy { action } => dispatch_hooks::policy(action),
        Command::Exceptions { action } => dispatch_hooks::exceptions(action),
        Command::Doctor {
            json,
            profile,
            strict,
        } => {
            let install_profile = match profile {
                ProfileArg::User => InstallProfile::User,
                ProfileArg::Protected => InstallProfile::Protected,
            };
            doctor::run_doctor(json, install_profile, strict)
        }
        Command::Egress(args) => egress::handle_egress_args(args),
        Command::SupportBundle(args) => support_bundle::handle_support_bundle_args(args),
        Command::Comply { action } => comply::handle_comply_command(action),
        Command::Import { action } => import::handle_import_command(action),
        Command::Airgap { action } => airgap::handle_airgap_command(action),
        Command::VerifyArtefact(args) => {
            airgap::verify_artefact::handle_verify_artefact_args(*args)
        }
        Command::Update { action } => airgap::airgap_site_cmd::handle_update_command(action),
        Command::Join(args) => enrol::handle_join_args(args),
        Command::Leave(args) => enrol::handle_leave_args(args),
        Command::Protect(args) => enrol::handle_protect_args(args),
        Command::Server { action } => server_cmd::handle_server_command(action),
        Command::Init(args) => cli_commands::handle_init(args),
        Command::Why(args) => cli_inspect::handle_why(args),
        Command::Mode { action } => cli_commands::handle_mode(action),
        Command::Approvals { action } => cli_ops::handle_approvals(action),
        Command::Prompts { action } => cli_ops::handle_prompts(action),
        Command::Protection { action } => cli_commands::handle_protection(action),
        Command::Sessions { action } => cli_inspect::handle_sessions(action),
        Command::Privacy { action } => cli_commands::handle_privacy(action),
        Command::Console { action } => cli_ops::handle_console(action),
    }
}

fn run_scan(json: bool, profile: ProfileArg) -> ExitCode {
    let install_profile = match profile {
        ProfileArg::User => InstallProfile::User,
        ProfileArg::Protected => InstallProfile::Protected,
    };
    let report = discover_local_agents(install_profile, "grdr-hook", &grdr_peer_os::OsLocalFs);

    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(out) => {
                println!("{out}");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("Failed serializing discovery report: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    println!(
        "Guardrails ADR discovery ({}, {} / {}, profile: {:?})",
        report.device_name, report.os, report.arch, report.install_profile
    );
    if report.agents.is_empty() {
        println!("No local AI agents detected in standard paths.");
    } else {
        for agent in &report.agents {
            println!(
                "  - {} [{}] hook={} mcp={} ({})",
                agent.name,
                agent.assurance_level.label(),
                agent.hook_installed,
                agent.mcp_count,
                agent.config_path
            );
        }
    }
    if !report.mcp_servers.is_empty() {
        println!("MCP servers ({}):", report.mcp_servers.len());
        for server in &report.mcp_servers {
            println!(
                "  - {} ({}, cmd={}) from {}",
                server.name, server.transport, server.command, server.source_agent
            );
        }
    }
    ExitCode::SUCCESS
}

const fn to_wire_profile(profile: ProfileArg) -> Profile {
    match profile {
        ProfileArg::User => Profile::User,
        ProfileArg::Protected => Profile::Protected,
    }
}
