// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod airgap;
mod airgap_bundle;
mod airgap_limits;
mod airgap_verify;
mod audit;
mod brand;
mod caller;
mod check;
mod cli_commands;
mod cli_contract;
mod cli_inspect;
mod cli_ops;
mod cli_term;
mod comply;
mod comply_evidence;
mod dispatch_hooks;
mod doctor;
mod egress;
mod enrol;
mod enrol_state;
mod fs_safe;
mod hook;
mod lineage;
mod mcp_proxy;
mod runner;
mod server_cmd;
mod server_migrate;
mod server_preflight;
mod status;
mod support_bundle;
mod support_redact;
mod tar_archive;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use grdr_agents::discover_local_agents;
use grdr_model::InstallProfile;
use grdr_wire::peer_auth::Profile;

use crate::caller::{Caller, Contract, Effect, Gate, detect_caller, gate};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProfileArg {
    User,
    Protected,
}

#[derive(Debug, Parser)]
#[command(name = "grdr", about = "Guardrails ADR endpoint CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum HookCommand {
    /// Report hook installation status for an agent harness.
    Status {
        #[arg(long, default_value = "claude-code")]
        agent: String,

        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Install or preview Guardrails ADR PreToolUse hooks for an agent harness.
    Install {
        #[arg(long, default_value = "claude-code")]
        agent: String,

        #[arg(long, default_value = "grdr-hook")]
        command: String,

        #[arg(long, default_value_t = false)]
        apply: bool,
    },
    /// Restore original agent configuration from backup journal and remove Guardrails hooks.
    Uninstall {
        #[arg(long, default_value = "claude-code")]
        agent: String,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// Verify the hash-chained JSONL local audit log.
    Verify {
        #[arg(long, default_value_t = false)]
        json: bool,

        #[arg(long)]
        path: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// List bundled baseline policy rules and modes.
    List {
        #[command(flatten)]
        output: cli_inspect::OutputFlags,
    },
    /// Compile and validate baseline Essentials policy packs.
    Check {
        #[command(flatten)]
        output: cli_inspect::OutputFlags,
    },
    /// Apply or propose a policy change (`exit 3` proposal from agent lineage).
    Apply {
        #[arg(long)]
        target: String,

        #[arg(long, default_value = "")]
        reason: String,

        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ExceptionsCommand {
    /// Request an exception (`exit 3` proposal from agent lineage).
    Request {
        #[arg(long)]
        target: String,

        #[arg(long, default_value = "")]
        reason: String,

        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Discover installed AI coding agents and MCP servers locally (read-only).
    Scan {
        #[arg(long, default_value_t = false)]
        json: bool,

        #[arg(long, value_enum, default_value_t = ProfileArg::User)]
        profile: ProfileArg,
    },
    /// Show status from the local grdr-daemon endpoint agent over OS peer IPC.
    Status {
        #[arg(long, default_value_t = false)]
        json: bool,

        #[arg(long, value_enum)]
        profile: Option<ProfileArg>,

        #[arg(long)]
        endpoint: Option<String>,

        #[arg(long, env = "GRDR_LOCAL_ENDPOINT", hide = true)]
        daemon: Option<String>,
    },
    /// Evaluate an action attempt via local daemon OS IPC or offline Essentials policy.
    #[command(visible_alias = "decide")]
    Check {
        #[arg(long)]
        action: String,

        #[arg(long)]
        target: String,

        #[arg(long, default_value = "claude-code")]
        agent: String,

        #[arg(long, default_value_t = false)]
        json: bool,

        #[arg(long, value_enum)]
        profile: Option<ProfileArg>,

        #[arg(long)]
        endpoint: Option<String>,

        #[arg(long, env = "GRDR_DECIDE_ENDPOINT", hide = true)]
        daemon: Option<String>,
    },
    /// Inspect, install, or uninstall agent hooks.
    Hook {
        #[command(subcommand)]
        action: HookCommand,
    },
    /// Verify local audit log integrity.
    Audit {
        #[command(subcommand)]
        action: AuditCommand,
    },
    /// Install or preview Guardrails ADR PreToolUse hooks for an agent harness.
    InstallHook {
        #[arg(long, default_value = "claude-code")]
        agent: String,

        #[arg(long, default_value = "grdr-hook")]
        command: String,

        #[arg(long, default_value_t = false)]
        apply: bool,
    },
    /// Restore original agent configuration from backup journal and remove Guardrails hooks.
    UninstallHook {
        #[arg(long, default_value = "claude-code")]
        agent: String,
    },
    /// Wrap a stdio MCP server via the hardened `grdr-mcp` broker.
    McpProxy {
        #[arg(long, default_value = "default")]
        server_name: String,

        #[arg(long, default_value = "claude-code")]
        agent: String,

        #[arg(long, default_value = "sess-mcp-proxy")]
        session_id: String,

        #[arg(long, value_enum)]
        profile: Option<ProfileArg>,

        #[arg(long)]
        endpoint: Option<String>,

        #[arg(long, env = "GRDR_DECIDE_ENDPOINT", hide = true)]
        daemon: Option<String>,

        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
    /// Launch a command with policy enforcement and environment secret stripping.
    Run {
        #[arg(long, default_value_t = true)]
        contain: bool,

        #[arg(long)]
        workdir: Option<PathBuf>,

        #[arg(long, default_value = "claude-code")]
        agent: String,

        #[arg(long, default_value = "sess-sandbox-run")]
        session_id: String,

        #[arg(long, env = "GRDR_DECIDE_ENDPOINT", default_value = "")]
        daemon: String,

        #[arg(long = "allow-env")]
        allow_env: Vec<String>,

        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
    /// Manage policy packs or submit a proposal from agent lineage (exits 3 on proposal).
    Policy {
        #[command(subcommand)]
        action: PolicyCommand,
    },
    /// Request an exception or grant (exits 3 on proposal from agent lineage).
    Exceptions {
        #[command(subcommand)]
        action: ExceptionsCommand,
    },
    /// Inspect local endpoint readiness, agent discovery, and Windows telemetry exposure (read-only).
    Doctor {
        #[arg(long, default_value_t = false)]
        json: bool,

        #[arg(long, value_enum, default_value_t = ProfileArg::User)]
        profile: ProfileArg,

        #[arg(long, default_value_t = false)]
        strict: bool,
    },
    /// Inspect effective outbound endpoint destinations (empty in isolated mode unless allow-listed).
    Egress(egress::EgressCliArgs),
    /// Build, preview, or inspect an on-device redacted support bundle.
    SupportBundle(support_bundle::SupportBundleCliArgs),
    /// Evaluate, export, verify, or generate RFP compliance artefacts.
    Comply {
        #[command(subcommand)]
        action: comply::ComplyCommand,
    },
    /// Build or verify offline air-gap pack bundles.
    Airgap {
        #[command(subcommand)]
        action: airgap::AirgapCommand,
    },
    /// Verify one release artefact offline against a Sigstore bundle and pinned trusted root.
    VerifyArtefact(Box<airgap::verify_artefact::VerifyArtefactCliArgs>),
    /// Import verified update bundles, exports or mirrors from removable media.
    Update {
        #[command(subcommand)]
        action: airgap::airgap_site_cmd::UpdateCommand,
    },
    /// Enrol this standalone endpoint to a Guardrails server while preserving local history.
    Join(enrol::JoinCliArgs),
    /// Return an enrolled endpoint to standalone mode while preserving local history.
    Leave(enrol::LeaveCliArgs),
    /// Upgrade User mode to Protected mode from a verified signed bundle or update source.
    Protect(enrol::ProtectCliArgs),
    /// Server storage preflight checks and profile migrations.
    Server {
        #[command(subcommand)]
        action: server_cmd::ServerCommand,
    },
    /// Guided initial read-only discovery and setup guidance.
    Init(cli_commands::InitArgs),
    /// Explain why an action attempt was allowed, held, or blocked.
    Why(cli_inspect::WhyArgs),
    /// Inspect or narrow enforcement modes on rules.
    Mode {
        #[command(subcommand)]
        action: cli_commands::ModeCommand,
    },
    /// List pending approvals or open the native confirmation surface.
    Approvals {
        #[command(subcommand)]
        action: cli_ops::ApprovalsCommand,
    },
    /// Inspect approval prompt budget and toast coalescing limits.
    Prompts {
        #[command(subcommand)]
        action: cli_ops::PromptsCommand,
    },
    /// Inspect or pause endpoint protection status.
    Protection {
        #[command(subcommand)]
        action: cli_commands::ProtectionCommand,
    },
    /// List or inspect recorded local agent sessions.
    Sessions {
        #[command(subcommand)]
        action: cli_inspect::SessionsCommand,
    },
    /// Inspect local privacy capture scope and telemetry disclosures.
    Privacy {
        #[command(subcommand)]
        action: cli_commands::PrivacyCommand,
    },
    /// Launch or inspect the local console route.
    Console {
        #[command(subcommand)]
        action: cli_ops::ConsoleCommand,
    },
}

/// The name and verb the contract table lists this command under.
fn contract_key(command: &Command) -> (&'static str, Option<&'static str>) {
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
        Command::Airgap { .. } => ("airgap", None),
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let contract = match Contract::load() {
        Ok(contract) => contract,
        Err(err) => {
            eprintln!("The CLI command table is unreadable: {err}");
            return ExitCode::FAILURE;
        }
    };
    let (name, verb) = contract_key(&cli.command);
    let effect = contract.effect_of(name, verb);
    let caller = match effect {
        Effect::Read => Caller::Person,
        Effect::Propose | Effect::Mutate => detect_caller(),
    };
    if gate(effect, &caller) == Gate::Refuse {
        eprintln!(
            "`grdr {name}` changes state, so an agent cannot run it. Ask a person to run it, or file a proposal where the command allows one."
        );
        return contract.refused_exit();
    }
    dispatch(cli.command)
}

fn dispatch(command: Command) -> ExitCode {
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

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;

    #[test]
    fn every_command_the_cli_accepts_is_in_the_contract_table() {
        let contract = Contract::load().unwrap();
        for sub in Cli::command().get_subcommands() {
            assert!(
                contract.has_command(sub.get_name()),
                "`{}` is missing from contracts/interface/cli.toml",
                sub.get_name()
            );
        }
    }
}
