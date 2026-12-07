// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Privileged Guardrails ADR daemon (`grdr-daemon`): OS peer-authenticated IPC listeners,
//! inherited child supervision (`grdr-engine`/`grdr-uplink`/`grdr-updater`/`grdr-proxy`),
//! live OS sensor telemetry, snapshot sync, and signed binary floor cache (`docs/design/11`).

mod activity_reads;
mod admin_accounts;
#[cfg(test)]
mod approval_containment_tests;
mod approval_mutations;
mod approval_ops;
mod approval_streaks;
mod approvals;
mod approver_roster;
mod brand;
mod catalogue_guard;
mod child_loop;
mod daemon_runtime;
mod data_dir_lock;
mod decision;
mod decision_outcome;
mod dir_guard;
mod engine_bundle;
mod engine_findings;
mod engine_snapshot;
mod enrolment_record;
mod fleet_trust;
mod floor_compiler;
mod grant_ops;
mod grant_signer;
mod intel_packs;
mod ipc_server;
mod ladder_codec;
mod local_dispatch;
#[cfg(target_os = "linux")]
mod node_fronts;
#[cfg(target_os = "linux")]
mod node_sensor;
#[cfg(target_os = "linux")]
mod node_sensor_sync;
#[cfg(target_os = "linux")]
mod node_settings;
mod p8_scrub;
mod peer_lineage;
mod peer_transport;
mod pinned_keys;
mod queued_proofs;
mod receipt_audit;
#[cfg(test)]
mod receipt_ownership_tests;
mod rule_ops;
mod runtime_loops;
mod self_test;
mod sensor_health;
mod sensor_ingest;
mod sensor_loop;
mod server_pins;
mod session_owners;
mod snapshot_custody;
mod state;
mod state_health;
mod state_reset;
mod state_reset_ledger;
mod status_projection;
mod supervisor;
mod types;
#[cfg(unix)]
mod unix_endpoint;
mod uplink;
mod uplink_launch;
mod uplink_transport;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use grdr_model::InstallProfile;
use grdr_wire::data_dirs::{DataDirs, data_dirs};
use grdr_wire::peer_auth::Profile;
use thiserror::Error;

use crate::self_test::{run_ephemeral_self_test, run_readonly_self_test};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub(crate) enum DaemonError {
    #[error("GRDR-DAEM-0001: daemon initialization failed: {0}")]
    InitFailed(String),
    #[error("GRDR-DAEM-0002: daemon supervision loop error: {0}")]
    RuntimeFailed(String),
}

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

fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
    let args = Args::parse();

    let res = if let Some(path) = &args.enrol_approver {
        let (profile, _) = profiles(args.profile);
        approver_roster::enrol(profile, args.approval_device_id.as_deref(), path)
            .map_err(DaemonError::InitFailed)
    } else if args.self_test {
        run_self_test(&args)
    } else if args.reset_state {
        run_state_reset(&args)
    } else {
        daemon_runtime::launch_daemon(args)
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

fn run_self_test(args: &Args) -> Result<(), DaemonError> {
    grdr_crypto::startup_crypto_self_test_from_env()
        .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
    if args.profile == CliProfile::Protected {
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

fn run_state_reset(args: &Args) -> Result<(), DaemonError> {
    let (install_profile, profile) = profiles(args.profile);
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

#[cfg(test)]
#[path = "main_tests.rs"]
mod chart_tests;
