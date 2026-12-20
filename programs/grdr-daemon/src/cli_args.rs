// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! CLI argument parsing, directory resolution, and pre-start self-test / reset helpers for `grdr-daemon`.

use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use grdr_model::InstallProfile;
use thiserror::Error;

use crate::cli_startup::{resolve_dirs, resolve_profile};
use crate::self_test::{run_ephemeral_self_test, run_readonly_self_test};
use crate::state_reset;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub(crate) enum DaemonError {
    #[error("GRDR-DAEM-0001: daemon initialization failed: {0}")]
    InitFailed(String),
    #[error("GRDR-DAEM-0002: daemon supervision loop error: {0}")]
    RuntimeFailed(String),
    #[error(
        "GRDR-DAEM-0020: the Protected profile needs its policy engine, and no verified grdr-engine was found in the daemon's directory or the package worker directory ({0})"
    )]
    EngineMissing(String),
    #[error(
        "GRDR-DAEM-0024: this Windows host serves several people at once ({0}), so the daemon does not start enforcement here"
    )]
    UnsupportedHost(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliProfile {
    Protected,
    User,
}

#[derive(Debug, Parser)]
#[command(name = "grdr-daemon", about = "Privileged endpoint daemon")]
// grdr:allow-s4 independent CLI boolean flags parsed by clap
pub(crate) struct Args {
    #[arg(long, value_enum)]
    pub(crate) profile: Option<CliProfile>,
    #[arg(long)]
    pub(crate) data_dir: Option<PathBuf>,
    #[arg(long)]
    pub(crate) state_dir: Option<PathBuf>,
    #[arg(long)]
    pub(crate) decide_endpoint: Option<String>,
    #[arg(long)]
    pub(crate) local_endpoint: Option<String>,
    #[arg(long)]
    pub(crate) sensor_ingest_endpoint: Option<String>,
    #[arg(long)]
    pub(crate) engine_bin: Option<PathBuf>,
    #[arg(long)]
    pub(crate) uplink_bin: Option<PathBuf>,
    #[arg(long)]
    pub(crate) updater_bin: Option<PathBuf>,
    #[arg(long)]
    pub(crate) proxy_bin: Option<PathBuf>,
    #[arg(long)]
    pub(crate) proxy_http_port: Option<u16>,
    #[arg(long)]
    pub(crate) proxy_tunnel_port: Option<u16>,
    #[arg(long)]
    pub(crate) proxy_control_endpoint: Option<String>,
    #[arg(long)]
    pub(crate) infer_bin: Option<PathBuf>,
    #[arg(long)]
    pub(crate) server: Option<String>,
    /// Connect to the Windows Service Control Manager.
    #[cfg(windows)]
    #[arg(long, conflicts_with = "self_test")]
    pub(crate) service: bool,
    #[arg(long)]
    pub(crate) isolated: bool,
    #[arg(long)]
    pub(crate) deployment_id: Option<String>,
    #[arg(long)]
    pub(crate) pinned_key: Vec<String>,
    /// Register a public Windows Hello credential from an elevated terminal.
    #[arg(long, value_name = "FILE", conflicts_with = "self_test")]
    pub(crate) enrol_approver: Option<PathBuf>,
    /// Device ID shown by the daemon whose Windows Hello key is being registered.
    #[arg(long, requires = "enrol_approver")]
    pub(crate) approval_device_id: Option<String>,
    #[arg(long = "spki-pin")]
    pub(crate) spki_pin: Vec<String>,
    #[arg(long)]
    pub(crate) self_test: bool,
    /// Ask the daemon to move its saved state aside and seal an empty one at its next start; run
    /// with the service stopped.
    #[arg(long, conflicts_with_all = ["self_test", "enrol_approver"])]
    pub(crate) reset_state: bool,
    /// Seal a bounded single-use handover marker for the active update slot and exit.
    #[arg(long, conflicts_with_all = ["self_test", "enrol_approver", "reset_state"])]
    pub(crate) prepare_handover: bool,
    /// Resume after an in-place binary swap, adopting preserved listeners and consuming the handover marker.
    #[arg(long, conflicts_with_all = ["self_test", "enrol_approver", "reset_state", "prepare_handover"])]
    pub(crate) handover: bool,
}

pub(crate) fn run_self_test(args: &Args) -> Result<(), DaemonError> {
    grdr_crypto::startup_crypto_self_test_from_env()
        .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
    let (install_profile, _) = resolve_profile(args)?;
    if install_profile == InstallProfile::Protected {
        return Err(DaemonError::InitFailed(
            "Protected profile prohibits --self-test".to_string(),
        ));
    }
    if let Some(ref existing_data) = args.data_dir {
        let state_dir = args
            .state_dir
            .clone()
            .unwrap_or_else(|| existing_data.join("state"));
        return run_readonly_self_test(existing_data, &state_dir);
    }
    run_ephemeral_self_test(args.state_dir.as_deref())
}

pub(crate) fn run_state_reset(args: &Args) -> Result<(), DaemonError> {
    let (install_profile, profile) = resolve_profile(args)?;
    let (data_dir, _) = resolve_dirs(args, profile)?;
    let key_scope = crate::dir_guard::key_scope_for_profile(install_profile);
    let backup_dir =
        state_reset::request_state_reset(&data_dir, key_scope).map_err(DaemonError::InitFailed)?;
    println!(
        "Start the daemon service to reset its state. It moves the previous files into {} and starts healthy.",
        backup_dir.display()
    );
    Ok(())
}
