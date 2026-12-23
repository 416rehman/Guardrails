// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Air-gap CLI commands and offline S-31 TUF/DSSE/Sigstore verification.

#[path = "airgap_bundle_online.rs"]
pub mod airgap_bundle_online;
#[path = "airgap_bundle_sign.rs"]
pub mod airgap_bundle_sign;
#[path = "airgap_bundle_tuf.rs"]
pub mod airgap_bundle_tuf;
#[path = "airgap_catalogue_packs.rs"]
pub mod airgap_catalogue_packs;
#[path = "airgap_ceremony.rs"]
pub mod airgap_ceremony;
#[path = "airgap_cli_args.rs"]
pub mod airgap_cli_args;
#[path = "airgap_custody.rs"]
pub mod airgap_custody;
#[cfg(test)]
#[path = "airgap_custody_tests.rs"]
mod airgap_custody_tests;
#[path = "airgap_import.rs"]
pub mod airgap_import;
#[path = "airgap_import_ops.rs"]
pub mod airgap_import_ops;
#[path = "airgap_mirror.rs"]
pub mod airgap_mirror;
#[path = "airgap_mirror_export.rs"]
pub mod airgap_mirror_export;
#[path = "airgap_mirror_origin.rs"]
pub mod airgap_mirror_origin;
#[path = "airgap_mirror_sync.rs"]
pub mod airgap_mirror_sync;
#[path = "airgap_mirror_vouch.rs"]
pub mod airgap_mirror_vouch;
#[path = "airgap_org_policy.rs"]
pub mod airgap_org_policy;
#[path = "airgap_policy.rs"]
pub mod airgap_policy;
#[path = "airgap_s31.rs"]
pub mod airgap_s31;
#[path = "airgap_s31_artefact.rs"]
pub mod airgap_s31_artefact;
#[path = "airgap_s31_authority.rs"]
pub mod airgap_s31_authority;
#[path = "airgap_s31_extended.rs"]
pub mod airgap_s31_extended;
#[path = "airgap_s31_mirror.rs"]
pub mod airgap_s31_mirror;
#[path = "airgap_site_cmd.rs"]
pub mod airgap_site_cmd;
#[path = "airgap_state.rs"]
pub mod airgap_state;
#[path = "airgap_update_import.rs"]
pub mod airgap_update_import;
#[path = "airgap_verify_flow.rs"]
pub mod airgap_verify_flow;
#[path = "server_keys.rs"]
pub mod server_keys;
#[path = "server_keys_cli.rs"]
pub mod server_keys_cli;
#[path = "server_keys_store.rs"]
pub mod server_keys_store;
#[cfg(test)]
#[path = "server_keys_tests.rs"]
mod server_keys_tests;
#[path = "verify_artefact.rs"]
pub mod verify_artefact;
#[path = "verify_artefact_refusal.rs"]
pub mod verify_artefact_refusal;
#[path = "verify_artefact_sigstore.rs"]
pub mod verify_artefact_sigstore;
#[path = "verify_artefact_statement.rs"]
pub mod verify_artefact_statement;
#[path = "verify_artefact_tuf.rs"]
pub mod verify_artefact_tuf;
#[path = "verify_artefact_types.rs"]
pub mod verify_artefact_types;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;
use grdr_update::UpdateError;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::airgap::airgap_bundle_online::{SignTargetsArgs, handle_sign_targets_args};
use crate::airgap::airgap_cli_args::{
    AirgapBuildArgs, AirgapVerifyArgs, SignManifestArgs, handle_build_args,
    handle_sign_manifest_args, handle_verify_args, print_json_pretty,
};
use crate::airgap::airgap_s31::run_s31_offline_suite;

#[derive(Debug, Subcommand)]
pub enum AirgapCommand {
    /// Package signed packs and optional site assets into an offline OCI-layout / POSIX tar bundle.
    Build(Box<AirgapBuildArgs>),
    /// Sign a staged bundle manifest with one custodian key, in that custodian's own environment.
    SignManifest(Box<SignManifestArgs>),
    /// Sign a staged bundle's `targets` with one custodian's targets key, in its own environment.
    SignTargets(Box<SignTargetsArgs>),
    /// Verify an air-gap bundle (or `.parts.json` split parts) offline against project TUF/DSSE roots.
    Verify(Box<AirgapVerifyArgs>),
    /// Execute offline S-31 air-gap supply-chain and verification conformance checks.
    S31 {
        #[arg(long)]
        work_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapRootReport {
    pub verified: bool,
    pub root_fingerprint: String,
    pub root_version: u64,
    pub root_expires: Timestamp,
    pub manifest_sha256: String,
    pub key_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AirgapCliError {
    #[error("GRDR-AIRGAP-0001: I/O failure on `{path}`: {detail}")]
    Io { path: String, detail: String },
    #[error("GRDR-AIRGAP-0002: {0}")]
    InvalidInput(String),
    #[error("GRDR-AIRGAP-0005: pack {pack:?}, file {file:?}: {detail}")]
    PackInput {
        pack: String,
        file: String,
        detail: String,
    },
    #[error("{refusal}: {detail}")]
    Sigstore {
        refusal: verify_artefact_refusal::SigstoreRefusal,
        detail: String,
    },
    #[error("{0}")]
    Update(#[from] UpdateError),
    #[error("{0} {next}", next = .0.error.next_step)]
    Keys(#[from] grdr_ports::KeyError),
    /// Refusals about the online deployment keys ([`CODE_ONLINE_KEYS`]).
    #[error("GRDR-AIRGAP-0017: {0}")]
    OnlineKeys(String),
    #[error("{0} {next}", next = .0.next_step)]
    Coded(#[from] grdr_model::CodedError),
}

/// Refusals about the online deployment keys and where the server keeps them.
pub const CODE_ONLINE_KEYS: &str = "GRDR-AIRGAP-0017";

pub fn handle_airgap_command(cmd: AirgapCommand) -> ExitCode {
    exit_code_of(run_airgap(cmd))
}

pub fn exit_code_of(result: Result<ExitCode, AirgapCliError>) -> ExitCode {
    result.unwrap_or_else(|err| {
        eprintln!("{err}");
        ExitCode::FAILURE
    })
}

fn run_airgap(cmd: AirgapCommand) -> Result<ExitCode, AirgapCliError> {
    match cmd {
        AirgapCommand::Build(args) => handle_build_args(&args),
        AirgapCommand::SignManifest(args) => handle_sign_manifest_args(&args),
        AirgapCommand::SignTargets(args) => handle_sign_targets_args(&args),
        AirgapCommand::Verify(args) => handle_verify_args(&args),
        AirgapCommand::S31 { work_dir, json } => {
            let dir = work_dir.unwrap_or_else(|| {
                std::env::temp_dir().join(format!("grdr-s31-cli-{}", uuid::Uuid::now_v7().simple()))
            });
            let report = run_s31_offline_suite(&dir)?;
            if json {
                print_json_pretty(&report)?;
            } else {
                println!("S-31 suite passed: {} scenarios", report.scenarios.len());
            }
            Ok(if report.all_passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
    }
}

#[cfg(test)]
#[path = "airgap_catalogue_packs_tests.rs"]
mod airgap_catalogue_packs_tests;
#[cfg(test)]
#[path = "airgap_org_policy_tests.rs"]
mod airgap_org_policy_tests;
#[cfg(test)]
#[path = "airgap_pack_tests.rs"]
mod airgap_pack_tests;
#[cfg(test)]
#[cfg(target_os = "linux")]
#[path = "verify_artefact_offline_tests.rs"]
mod verify_artefact_offline_tests;
