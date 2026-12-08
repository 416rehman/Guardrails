// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Command-line argument definition, profile selection, and state directory layout for
//! `grdr-daemon`.

use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use grdr_model::InstallProfile;
use grdr_wire::data_dirs::{DataDirs, data_dirs};
use grdr_wire::peer_auth::Profile;

use crate::DaemonError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliProfile {
    Protected,
    User,
}

#[derive(Debug, Parser)]
#[command(
    name = "grdr-daemon",
    about = "Guardrails ADR privileged endpoint daemon"
)]
// grdr:allow-s4 independent CLI boolean flags parsed by clap
pub(crate) struct Args {
    #[arg(long, value_enum, default_value = "user")]
    pub(crate) profile: CliProfile,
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
}

pub(crate) const fn profiles(profile: CliProfile) -> (InstallProfile, Profile) {
    match profile {
        CliProfile::Protected => (InstallProfile::Protected, Profile::Protected),
        CliProfile::User => (InstallProfile::User, Profile::User),
    }
}

pub(crate) fn resolve_dirs(
    args: &Args,
    profile: Profile,
) -> Result<(PathBuf, PathBuf), DaemonError> {
    let defaults = data_dirs(profile).ok_or_else(|| {
        DaemonError::InitFailed("brand manifest names no data directory".to_string())
    })?;
    let (data_dir, default_state_dir) = match args.data_dir.clone() {
        Some(dir) => {
            let under = DataDirs::under(dir);
            (under.data_dir, under.state_dir)
        }
        None => (defaults.data_dir, defaults.state_dir),
    };
    let state_dir = args.state_dir.clone().unwrap_or(default_state_dir);
    Ok((data_dir, state_dir))
}

pub(crate) fn has_protected_override(args: &Args) -> bool {
    args.decide_endpoint.is_some()
        || args.local_endpoint.is_some()
        || args.sensor_ingest_endpoint.is_some()
        || args.engine_bin.is_some()
        || args.uplink_bin.is_some()
        || args.updater_bin.is_some()
        || args.proxy_bin.is_some()
        || args.infer_bin.is_some()
        || args.server.is_some()
        || args.deployment_id.is_some()
}
