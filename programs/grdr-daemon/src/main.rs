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
mod browser_host;
mod browser_policy;
mod catalogue_guard;
mod catalogue_packs;
mod child_args;
mod child_loop;
mod cli_args;
mod cli_startup;
mod daemon_runtime;
mod data_dir_lock;
mod decision;
mod decision_mcp;
mod decision_outcome;
mod dir_guard;
mod engine_bundle;
mod engine_findings;
mod engine_snapshot;
mod enrol_files;
mod enrol_join;
mod enrol_settle;
mod enrol_shed;
mod enrolment_record;
mod fleet_root;
mod fleet_trust;
mod floor_compiler;
#[cfg(test)]
mod floor_grant_tests;
mod grant_ops;
mod grant_signer;
mod intel_packs;
mod intel_packs_plan;
mod inventory;
mod inventory_observations;
mod inventory_probe;
mod inventory_scan;
mod ipc_server;
mod ladder_codec;
mod local_dispatch;
mod local_queries;
mod managed_config;
mod mcp_obs;
#[cfg(target_os = "linux")]
mod node_fronts;
#[cfg(target_os = "linux")]
mod node_sensor;
#[cfg(target_os = "linux")]
mod node_settings;
mod p8_scrub;
mod peer_lineage;
mod peer_transport;
mod pinned_keys;
mod provider_ipc;
mod queued_proofs;
mod receipt_audit;
#[cfg(test)]
mod receipt_ownership_tests;
mod reconcile;
mod rule_ops;
mod rule_state_backup;
mod runtime_loops;
mod self_test;
mod sensor_attribution;
#[cfg(test)]
mod sensor_attribution_tests;
mod sensor_health;
mod sensor_ingest;
mod sensor_loop;
mod sensor_response;
mod server_pins;
mod session_claims;
mod session_host;
mod session_lineage;
mod session_membership;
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
mod update_commands;
mod update_handover;
mod update_ops;
mod update_stage;
mod uplink;
mod uplink_launch;
mod uplink_transport;
#[cfg(windows)]
mod win_egress;

use std::process::ExitCode;

use grdr_wire::peer_auth::Profile;

pub(crate) use crate::cli_args::{Args, DaemonError};
use crate::cli_args::{run_self_test, run_state_reset};
#[cfg(test)]
pub(crate) use crate::cli_startup::has_protected_override;
use crate::cli_startup::{resolve_dirs, resolve_profile};
use crate::runtime_loops::discover_trusted_worker_for_state_dir;
use clap::Parser;

fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
    let args = Args::parse();

    let res = if let Some(path) = &args.enrol_approver {
        match resolve_profile(&args) {
            Ok((profile, _)) => {
                approver_roster::enrol(profile, args.approval_device_id.as_deref(), path)
                    .map_err(DaemonError::InitFailed)
            }
            Err(err) => Err(err),
        }
    } else if args.self_test {
        run_self_test(&args)
    } else if args.reset_state {
        run_state_reset(&args)
    } else if args.prepare_handover {
        run_prepare_handover_cmd(&args)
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

fn run_prepare_handover_cmd(args: &Args) -> Result<(), DaemonError> {
    grdr_crypto::startup_crypto_self_test_from_env()
        .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
    let (install_profile, profile) = resolve_profile(args)?;
    let (data_dir, state_dir) = resolve_dirs(args, profile)?;
    let updater_bin = args.updater_bin.clone().or_else(|| {
        discover_trusted_worker_for_state_dir(
            "grdr-updater",
            profile == Profile::Protected,
            Some(&state_dir),
        )
        .ok()
    });
    update_handover::run_cli_prepare_handover(
        updater_bin.as_deref(),
        &state_dir,
        &data_dir,
        args.deployment_id.as_deref(),
        install_profile,
    )
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod chart_tests;
