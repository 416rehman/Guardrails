// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Command trees for site installs: `grdr server airgap|mirror|keys` and `grdr update import`.

use std::process::ExitCode;

use clap::{Args, Subcommand};

use crate::airgap::airgap_cli_args::print_json_pretty;
use crate::airgap::airgap_import::{ServerAirgapCommand, handle_server_airgap_command};
use crate::airgap::airgap_mirror::{
    KeysCeremonyArgs, MirrorExportArgs, MirrorSyncArgs, MirrorVouchArgs, run_keys_ceremony,
    run_mirror_export, run_mirror_sync, run_mirror_vouch,
};
use crate::airgap::airgap_update_import::{UpdateImportArgs, handle_update_import};
use crate::airgap::{AirgapCliError, exit_code_of};

#[derive(Debug, Subcommand)]
pub enum SiteServerCommand {
    /// Import a signed air-gap bundle into server storage with audited terms acceptance.
    Airgap {
        #[command(subcommand)]
        action: ServerAirgapCommand,
    },
    /// Sync a site TUF mirror, export delta, content or metadata bundles, or vouch for freshness.
    Mirror {
        #[command(subcommand)]
        action: MirrorCommand,
    },
    /// Create project or deployment trust roots.
    Keys {
        #[command(subcommand)]
        action: KeysCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum MirrorCommand {
    /// Synchronize a site TUF mirror from an upstream origin with immutable caching.
    Sync(MirrorSyncArgs),
    /// Export a delta, content, or metadata bundle from a site TUF mirror.
    Export(MirrorExportArgs),
    /// Issue a deployment-signed freshness statement for an imported TUF snapshot.
    Vouch(MirrorVouchArgs),
}

#[derive(Debug, Subcommand)]
pub enum KeysCommand {
    /// Run a multi-custodian root ceremony writing `1.root.json` and its transcript.
    Init(KeysInitArgs),
}

#[derive(Debug, Args)]
pub struct KeysInitArgs {
    /// Run the offline multi-custodian root ceremony.
    #[arg(long, default_value_t = false)]
    pub ceremony: bool,
    #[command(flatten)]
    pub ceremony_args: KeysCeremonyArgs,
}

#[derive(Debug, Subcommand)]
pub enum UpdateCommand {
    /// Inspect daemon update authority, A/B slot state, and pending rollout status.
    Status(crate::update_cli::UpdateControlArgs),
    /// Check configured update sources for signed updates without applying.
    Check(crate::update_cli::UpdateControlArgs),
    /// Verify, stage, and apply a signed endpoint update (`--dry-run` plans without swapping).
    Apply(crate::update_cli::UpdateApplyArgs),
    /// Revert to the previous known-good A/B slot.
    Rollback(crate::update_cli::UpdateReasonArgs),
    /// Pause automatic endpoint updates.
    Pause(crate::update_cli::UpdateReasonArgs),
    /// Resume automatic endpoint updates.
    Resume(crate::update_cli::UpdateControlArgs),
    /// Pin endpoint updates to a specific release version or clear with `--clear`.
    Pin(crate::update_cli::UpdatePinArgs),
    /// Verify a bundle, a mirror export or a directory offline and stage it as if downloaded.
    Import(Box<UpdateImportArgs>),
}

impl UpdateCommand {
    #[must_use]
    pub const fn contract_verb(&self) -> &'static str {
        match self {
            Self::Status(_) => "status",
            Self::Check(_) => "check",
            Self::Apply(_) => "apply",
            Self::Rollback(_) => "rollback",
            Self::Pause(_) => "pause",
            Self::Resume(_) => "resume",
            Self::Pin(_) => "pin",
            Self::Import(_) => "import",
        }
    }
}

pub fn handle_site_server_command(cmd: SiteServerCommand) -> ExitCode {
    match cmd {
        SiteServerCommand::Airgap { action } => handle_server_airgap_command(action),
        SiteServerCommand::Mirror { action } => exit_code_of(run_mirror_command(action)),
        SiteServerCommand::Keys { action } => exit_code_of(run_keys_command(action)),
    }
}

pub fn handle_update_command(cmd: UpdateCommand) -> ExitCode {
    match cmd {
        UpdateCommand::Status(ref args) => crate::update_cli::handle_update_status(args),
        UpdateCommand::Check(ref args) => crate::update_cli::handle_update_check(args),
        UpdateCommand::Apply(ref args) => crate::update_cli::handle_update_apply(args),
        UpdateCommand::Rollback(ref args) => crate::update_cli::handle_update_rollback(args),
        UpdateCommand::Pause(ref args) => crate::update_cli::handle_update_pause(args),
        UpdateCommand::Resume(ref args) => crate::update_cli::handle_update_resume(args),
        UpdateCommand::Pin(ref args) => crate::update_cli::handle_update_pin(args),
        UpdateCommand::Import(args) => handle_update_import(*args),
    }
}

fn run_mirror_command(cmd: MirrorCommand) -> Result<ExitCode, AirgapCliError> {
    match cmd {
        MirrorCommand::Sync(args) => {
            let summary = run_mirror_sync(&args)?;
            if args.json {
                print_json_pretty(&summary)?;
            } else {
                println!(
                    "Mirror sync: synced={} cache_hits={} converged={}",
                    summary.synced_files,
                    summary.cache_hits_immutable,
                    summary.active_snapshot_committed
                );
            }
        }
        MirrorCommand::Export(args) => {
            let summary = run_mirror_export(&args)?;
            if args.json {
                print_json_pretty(&summary)?;
            } else {
                println!(
                    "Mirror exported {} files -> {} (parts={})",
                    summary.files_exported, summary.out, summary.parts_count
                );
            }
        }
        MirrorCommand::Vouch(args) => {
            run_mirror_vouch(&args)?;
            println!(
                "Issued deployment freshness vouch -> {}",
                args.out.display()
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_keys_command(cmd: KeysCommand) -> Result<ExitCode, AirgapCliError> {
    let KeysCommand::Init(args) = cmd;
    if !args.ceremony {
        return Err(AirgapCliError::InvalidInput(
            "`keys init` runs the root ceremony only; pass --ceremony".into(),
        ));
    }
    let outcome = run_keys_ceremony(&args.ceremony_args)?;
    if args.ceremony_args.json {
        print_json_pretty(&outcome)?;
    } else {
        println!(
            "Ceremony {} phase `{}` wrote {}{}{}{}",
            args.ceremony_args.ceremony_id,
            outcome.phase,
            outcome.output,
            outcome
                .key_id
                .map(|k| format!(" (key {k})"))
                .unwrap_or_default(),
            outcome
                .contribution_sha256
                .map(|d| format!(" (contribution sha256 {d})"))
                .unwrap_or_default(),
            outcome
                .root_fingerprint
                .map(|fp| format!(" root fingerprint {fp}"))
                .unwrap_or_default()
        );
    }
    Ok(ExitCode::SUCCESS)
}
