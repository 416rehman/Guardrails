// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Command contract key mapping and subcommand dispatch for `grdr`.

use std::process::ExitCode;

use grdr_agents::discover_local_agents_with;
use grdr_wire::peer_auth::Profile;

use crate::{
    AuditCommand, Command, HookCommand, PolicyCommand, ProfileArg, airgap, audit, check,
    cli_commands, cli_inspect, cli_ops, comply, dispatch_hooks, doctor, egress, enrol,
    enrol_install, import, intel, mcp_proxy, release_tuf, restore, runner, scan_catalogue,
    server_cmd, status, support_bundle, uninstall, version,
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
        Command::Doctor(_) => ("doctor", None),
        Command::Version(_) => ("version", None),
        Command::Egress(_) => ("egress", None),
        Command::SupportBundle(_) => ("support-bundle", None),
        Command::Comply { .. } => ("comply", None),
        Command::Import {
            action: import::ImportCommand::Run { .. },
        } => ("import", Some("run")),
        Command::Airgap { .. } => ("airgap", None),
        Command::Release { .. } => ("release", None),
        Command::VerifyArtefact(_) => ("verify-artefact", None),
        Command::Update { action } => ("update", Some(action.contract_verb())),
        Command::Install { .. } => ("install", Some("apply")),
        Command::Join(_) => ("join", None),
        Command::Leave(_) => ("leave", None),
        Command::Uninstall(_) => ("uninstall", None),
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
        Command::Approvals { action } => ("approvals", Some(action.verb())),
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
        Command::Intel { action } => ("intel", Some(action.verb())),
        Command::Exceptions { .. } => ("exceptions", Some("request")),
        Command::Restore(_) => ("restore", None),
    }
}

pub(crate) fn dispatch(command: Command) -> ExitCode {
    match command {
        Command::Scan {
            json,
            profile,
            pinned_key,
        } => run_scan(json, profile, &pinned_key),
        Command::Status {
            json,
            profile,
            endpoint,
        } => {
            match check::resolve_requested_profile(
                profile.map(to_wire_profile),
                check::active_default_profile(),
            ) {
                Ok(resolved) => status::run_status(json, resolved, endpoint.as_deref()),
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
        } => check::run_check(
            &action,
            &target,
            &agent,
            json,
            profile.map(to_wire_profile),
            endpoint.as_deref(),
        ),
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
            command,
        } => mcp_proxy::run_mcp_proxy(
            &server_name,
            &agent,
            &session_id,
            profile.map(to_wire_profile),
            endpoint.as_deref(),
            &command,
        ),
        Command::Run {
            contain,
            workdir,
            agent,
            session_id,
            endpoint,
            allow_env,
            command,
        } => runner::run_contained_command(
            contain,
            workdir,
            &agent,
            &session_id,
            endpoint.as_deref(),
            &allow_env,
            &command,
        ),
        Command::Policy { action } => dispatch_hooks::policy(action),
        Command::Exceptions { action } => dispatch_hooks::exceptions(action),
        Command::Doctor(args) => doctor::handle_doctor_args(args),
        Command::Version(args) => version::handle_version_args(args),
        Command::Egress(args) => egress::handle_egress_args(args),
        Command::SupportBundle(args) => support_bundle::handle_support_bundle_args(args),
        Command::Comply { action } => comply::handle_comply_command(action),
        Command::Import { action } => import::handle_import_command(action),
        Command::Airgap { action } => airgap::handle_airgap_command(action),
        Command::Release { action } => release_tuf::handle_release_command(action),
        Command::VerifyArtefact(args) => {
            airgap::verify_artefact::handle_verify_artefact_args(*args)
        }
        Command::Update { action } => airgap::airgap_site_cmd::handle_update_command(action),
        Command::Install { action } => enrol_install::handle_install_command(action),
        Command::Join(args) => enrol::handle_join_args(args),
        Command::Leave(args) => enrol::handle_leave_args(args),
        Command::Uninstall(args) => uninstall::handle_uninstall_args(args),
        Command::Protect(args) => enrol::handle_protect_args(args),
        Command::Server { action } => server_cmd::handle_server_command(action),
        Command::Init(args) => cli_commands::handle_init(args),
        Command::Why(args) => cli_inspect::handle_why(args),
        Command::Mode { action } => cli_commands::handle_mode(action),
        Command::Approvals { action } => crate::cli_approvals::handle_approvals(action),
        Command::Prompts { action } => cli_ops::handle_prompts(action),
        Command::Protection { action } => cli_commands::handle_protection(action),
        Command::Sessions { action } => cli_inspect::handle_sessions(action),
        Command::Privacy { action } => cli_commands::handle_privacy(action),
        Command::Console { action } => cli_ops::handle_console(action),
        Command::Intel { action } => intel::handle_intel_command(action),
        Command::Restore(args) => restore::handle_restore(args),
    }
}

fn run_scan(
    json: bool,
    profile: Option<ProfileArg>,
    pinned_key: &[grdr_model::TrustedKeyInfo],
) -> ExitCode {
    let resolved_wire = profile.map_or_else(check::active_default_profile, to_wire_profile);
    let install_profile = check::wire_to_install_profile(resolved_wire);
    let fs = grdr_peer_os::OsLocalFs;
    let (catalogue, pack_warnings) =
        match scan_catalogue::local_catalogue(&cli_inspect::default_data_dir(), &fs, pinned_key) {
            Ok(loaded) => loaded,
            Err(err) => {
                eprintln!("{}: {}", err.code, err.message);
                return ExitCode::FAILURE;
            }
        };
    let mut report = discover_local_agents_with(&catalogue, install_profile, "grdr-hook", &fs);
    report.warnings.extend(pack_warnings.iter().cloned());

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

    for warning in &pack_warnings {
        eprintln!("{warning}");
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
