// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Command-line argument definition for `grdr-daemon`.

use std::path::PathBuf;

use clap::{Parser, ValueEnum};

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
