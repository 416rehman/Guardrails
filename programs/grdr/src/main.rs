// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod airgap;
mod airgap_bundle;
mod airgap_limits;
mod airgap_pack;
mod airgap_verify;
mod audit;
mod brand;
mod caller;
mod check;
mod cli_approvals;
mod cli_commands;
mod cli_contract;
mod cli_dispatch;
mod cli_inspect;
mod cli_ops;
mod cli_term;
mod comply;
mod comply_evidence;
mod dispatch_hooks;
mod doctor;
mod egress;
mod egress_config;
mod egress_host;
mod enrol;
mod enrol_credential;
mod enrol_install;
mod enrol_install_status;
mod enrol_join;
mod enrol_output;
mod enrol_state;
mod enrol_tls;
mod fs_safe;
mod hook;
mod hook_binary;
mod hook_diff;
mod hook_plan;
mod import;
mod init;
mod init_render;
mod init_scan;
mod intel;
mod lineage;
mod mcp_proxy;
mod release_tuf;
mod restore;
mod runner;
mod scan_catalogue;
mod sensor_coverage;
mod server_cmd;
mod server_init;
mod server_lake;
mod server_migrate;
mod server_preflight;
mod status;
mod status_inventory;
mod support_bundle;
mod support_redact;
mod tar_archive;
mod uninstall;
mod uninstall_auth;
mod uninstall_host;
mod uninstall_plan;
mod uninstall_restore;
mod update_cli;
mod version;
mod version_install;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use crate::caller::{Caller, Contract, Effect, Gate, detect_caller, gate};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum ProfileArg {
    User,
    Protected,
}

#[derive(Debug, Parser)]
#[command(name = "grdr", version, about = "Guardrails ADR endpoint CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum HookCommand {
    /// Report hook installation status for the agents found, or the agents named.
    Status {
        /// An agent to check; repeat it for several. Without it, every agent found.
        #[arg(long)]
        agent: Vec<String>,

        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Preview, or with --apply install, Guardrails hooks for the agents found, or the agents named.
    Install {
        /// An agent to set up; repeat it for several. Without it, every agent found.
        #[arg(long)]
        agent: Vec<String>,

        /// Full path of the `grdr-hook` program, when it is not next to `grdr`.
        #[arg(long)]
        command: Option<String>,

        #[arg(long, default_value_t = false)]
        apply: bool,
    },
    /// Restore the original agent configuration from the backup journal and remove Guardrails hooks.
    Uninstall {
        /// An agent to restore; repeat it for several. Without it, every agent found.
        #[arg(long)]
        agent: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AuditCommand {
    /// Verify the hash-chained JSONL local audit log.
    Verify {
        #[arg(long, default_value_t = false)]
        json: bool,

        #[arg(long)]
        path: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum PolicyCommand {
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
pub(crate) enum ExceptionsCommand {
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
pub(crate) enum Command {
    /// Discover installed AI coding agents and MCP servers locally (read-only).
    Scan {
        #[arg(long, default_value_t = false)]
        json: bool,

        #[arg(long, value_enum)]
        profile: Option<ProfileArg>,

        /// Also match against the signed catalogue packs in the data directory that verify against
        /// this key, given as `<purpose>[,<purpose>]:<key_id>=<base64>` like the daemon's flag.
        #[arg(long = "pinned-key", value_parser = scan_catalogue::parse_pinned_key)]
        pinned_key: Vec<grdr_model::TrustedKeyInfo>,
    },
    /// Show status from the local grdr-daemon endpoint agent over OS peer IPC.
    Status {
        #[arg(long, default_value_t = false)]
        json: bool,

        #[arg(long, value_enum)]
        profile: Option<ProfileArg>,

        #[arg(long, env = "GRDR_LOCAL_ENDPOINT")]
        endpoint: Option<String>,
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

        #[arg(long, env = "GRDR_DECIDE_ENDPOINT")]
        endpoint: Option<String>,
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

        #[arg(long, env = "GRDR_DECIDE_ENDPOINT")]
        endpoint: Option<String>,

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

        #[arg(long, env = "GRDR_DECIDE_ENDPOINT")]
        endpoint: Option<String>,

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
    /// Inspect local endpoint readiness, service, daemon IPC, enrolment, hooks, updates, and network (read-only).
    Doctor(doctor::DoctorCliArgs),
    /// Print installed Guardrails ADR CLI and component versions.
    Version(version::VersionCliArgs),
    /// Inspect effective outbound endpoint destinations (empty in isolated mode unless allow-listed).
    Egress(egress::EgressCliArgs),
    /// Build, preview, or inspect an on-device redacted support bundle.
    SupportBundle(support_bundle::SupportBundleCliArgs),
    /// Evaluate, export, verify, or generate RFP compliance artefacts.
    Comply {
        #[command(subcommand)]
        action: comply::ComplyCommand,
    },
    /// Bring another product's settings in as a draft pack and an import report.
    Import {
        #[command(subcommand)]
        action: import::ImportCommand,
    },
    /// Build or verify offline air-gap pack bundles.
    Airgap {
        #[command(subcommand)]
        action: airgap::AirgapCommand,
    },
    /// Build, sign, check and publish the project TUF metadata of a release.
    Release {
        #[command(subcommand)]
        action: release_tuf::ReleaseCommand,
    },
    /// Verify one release artefact offline against a Sigstore bundle and pinned trusted root.
    VerifyArtefact(Box<airgap::verify_artefact::VerifyArtefactCliArgs>),
    /// Import verified update bundles, exports or mirrors from removable media.
    Update {
        #[command(subcommand)]
        action: airgap::airgap_site_cmd::UpdateCommand,
    },
    /// Apply the install settings file a silent install carries.
    Install {
        #[command(subcommand)]
        action: enrol_install::InstallCommand,
    },
    /// Enrol this standalone endpoint to a Guardrails server while preserving local history.
    Join(enrol::JoinCliArgs),
    /// Return an enrolled endpoint to standalone mode while preserving local history.
    Leave(enrol::LeaveCliArgs),
    /// Restore agent settings, remove services, accounts and data, then remove the package.
    Uninstall(uninstall::UninstallCliArgs),
    /// Upgrade User mode to Protected mode from a verified signed bundle or update source.
    Protect(enrol::ProtectCliArgs),
    /// Server storage preflight checks and profile migrations.
    Server {
        #[command(subcommand)]
        action: server_cmd::ServerCommand,
    },
    /// Scan this machine, show what will change, and turn protection on for every agent found.
    Init(init::InitArgs),
    /// Explain why an action attempt was allowed, held, or blocked.
    Why(cli_inspect::WhyArgs),
    /// Inspect or narrow enforcement modes on rules.
    Mode {
        #[command(subcommand)]
        action: cli_commands::ModeCommand,
    },
    /// List, show, approve, or deny local approval requests.
    Approvals {
        #[command(subcommand)]
        action: cli_approvals::ApprovalsCommand,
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
    /// Inspect, look up, import, export, or disable local threat intelligence packs.
    Intel {
        #[command(subcommand)]
        action: intel::IntelCommand,
    },
    /// Restore workspace files from a session snapshot.
    Restore(restore::RestoreArgs),
}

fn effective_effect(command: &Command, contract: &Contract) -> Effect {
    if matches!(command, Command::VerifyArtefact(args) if args.tuf_state_dir.is_some()) {
        return Effect::Mutate;
    }
    let (name, verb) = cli_dispatch::contract_key(command);
    contract.effect_of(name, verb)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if !matches!(cli.command, Command::Doctor(_))
        && let Err(err) = grdr_crypto::startup_crypto_self_test_from_env()
    {
        eprintln!("{err}");
        return ExitCode::FAILURE;
    }
    let contract = match Contract::load() {
        Ok(contract) => contract,
        Err(err) => {
            eprintln!("The CLI command table is unreadable: {err}");
            return ExitCode::FAILURE;
        }
    };
    let (name, _) = cli_dispatch::contract_key(&cli.command);
    let effect = effective_effect(&cli.command, &contract);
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
    cli_dispatch::dispatch(cli.command)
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

    #[test]
    fn every_command_the_contract_declares_is_a_subcommand_of_the_cli() {
        let contract = Contract::load().unwrap();
        let command = Cli::command();
        for name in contract.command_names() {
            assert!(
                command.find_subcommand(name).is_some(),
                "`{name}` is declared in contracts/interface/cli.toml but `grdr` has no such subcommand"
            );
        }
    }

    #[test]
    fn the_removed_duplicate_hook_commands_are_unknown() {
        for name in ["install-hook", "uninstall-hook"] {
            assert!(Cli::try_parse_from(["grdr", name]).is_err(), "{name}");
        }
    }

    #[test]
    fn verify_artefact_with_tuf_state_dir_is_mutating_for_agent_gate() {
        let contract = Contract::load().unwrap();
        let read_cmd = Cli::try_parse_from([
            "grdr",
            "verify-artefact",
            "--artefact",
            "a.bin",
            "--bundle",
            "a.sigstore.json",
            "--trusted-root",
            "tr.json",
        ])
        .unwrap();
        assert_eq!(effective_effect(&read_cmd.command, &contract), Effect::Read);

        let state_cmd = Cli::try_parse_from([
            "grdr",
            "verify-artefact",
            "--artefact",
            "a.bin",
            "--bundle",
            "a.sigstore.json",
            "--trusted-root",
            "tr.json",
            "--tuf-state-dir",
            "/tmp/tuf-state",
        ])
        .unwrap();
        assert_eq!(
            effective_effect(&state_cmd.command, &contract),
            Effect::Mutate
        );
        assert_eq!(gate(Effect::Mutate, &Caller::Agent), Gate::Refuse);
    }

    #[test]
    fn the_apply_line_deployment_templates_render_parses() {
        let apply = grdr_model::enrolment_join::InstallApplyCommand {
            program: "grdr",
            install_file: "/tmp/install.toml",
        };
        let cli = Cli::try_parse_from(apply.argv()).unwrap();
        let Command::Install {
            action: enrol_install::InstallCommand::Apply(args),
        } = cli.command
        else {
            panic!("`{:?}` did not parse as install apply", apply.argv());
        };
        assert_eq!(
            args.install_file.as_deref(),
            Some(std::path::Path::new("/tmp/install.toml"))
        );
        let command = Cli::command();
        let install = command.find_subcommand("install").unwrap();
        let apply = install.find_subcommand("apply").unwrap();
        assert!(
            apply.get_arguments().all(|arg| arg.get_id() != "key"),
            "the enrolment key never travels in argv"
        );
    }

    #[test]
    fn endpoint_flags_bind_expected_environment_variables() {
        let cmd = Cli::command();
        let expected = [
            ("status", "GRDR_LOCAL_ENDPOINT"),
            ("check", "GRDR_DECIDE_ENDPOINT"),
            ("mcp-proxy", "GRDR_DECIDE_ENDPOINT"),
            ("run", "GRDR_DECIDE_ENDPOINT"),
        ];
        for (subcommand, env_name) in expected {
            let sub = cmd
                .find_subcommand(subcommand)
                .expect("subcommand must exist");
            let arg = sub
                .get_arguments()
                .find(|a| a.get_id() == "endpoint")
                .expect("endpoint argument must exist");
            assert_eq!(
                arg.get_env().and_then(|s| s.to_str()),
                Some(env_name),
                "unexpected env binding for `{subcommand} --endpoint`"
            );
        }
    }
}
