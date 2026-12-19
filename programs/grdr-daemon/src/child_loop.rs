// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Child launch preparation (`grdr-engine`, `grdr-uplink`, `grdr-updater`) and CLI arg assembly.

use std::path::{Path, PathBuf};
use std::process::Command;

use grdr_model::InstallProfile;
use grdr_peer_os::fs_open::create_private_dir_all;
use grdr_sandbox_engine::spawn::{ContainedLaunch, prepare_contained_spawn};
use grdr_sandbox_engine::worker::engine_worker_spec;
use grdr_store_local::fs_hardening::redact_path_label;

use self::pinned_binary::{VerifiedBinary, verify_binary_ancestors_and_file};
use crate::DaemonError;
use crate::supervisor::{RestartSpec, SupervisorError};

#[cfg(test)]
mod containment_tests;
pub(crate) mod pinned_binary;
mod slot_supervision;
mod updater_child;

pub(crate) use self::slot_supervision::{kill_slot, live_link, retire_slot, supervise_children};
pub(crate) use self::updater_child::{
    UpdaterSpecConfig, build_updater_spec, reconcile_updater_child,
};

const SAFE_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "XDG_RUNTIME_DIR",
    "RUST_LOG",
    grdr_crypto::FIPS_REQUIRE_VALIDATED_ENV,
];

pub(crate) struct UplinkArgSpec<'a> {
    pub state_dir: &'a Path,
    pub device_id: &'a str,
    pub server: Option<&'a str>,
    pub isolated: bool,
    pub protected: bool,
    pub deployment_id: Option<&'a str>,
    pub pinned_keys: &'a [String],
    pub spki_pins: &'a [String],
    pub tls_ca_file: Option<&'a Path>,
}

/// A child command ready to start, with the checked binary handle it must be started from and,
/// for the engine, the containment that must be attached to it and outlive it.
pub(crate) struct PreparedChild {
    pub(crate) command: Command,
    pub(crate) containment: Option<ContainedLaunch>,
    pub(crate) binary: VerifiedBinary,
}

pub(crate) fn minimal_child_env() -> Vec<(String, String)> {
    SAFE_ENV_ALLOWLIST
        .iter()
        .filter_map(|&key| {
            std::env::var(key)
                .ok()
                .filter(|v| !v.is_empty())
                .map(|val| (key.to_string(), val))
        })
        .collect()
}

pub(crate) fn build_child_command(spec: &RestartSpec) -> Result<PreparedChild, SupervisorError> {
    let binary = verify_binary_ancestors_and_file(&spec.bin_path, spec.protected_profile)
        .map_err(SupervisorError::ChildError)?;

    let safe_env = minimal_child_env();
    if spec.role == crate::supervisor::ChildRole::Engine {
        create_private_dir_all(&spec.work_dir).map_err(|e| {
            SupervisorError::ChildError(format!(
                "create engine workdir {}: {e}",
                redact_path_label(&spec.work_dir)
            ))
        })?;
        let prog_str = binary
            .launch_program()
            .map_err(SupervisorError::ChildError)?
            .to_string_lossy()
            .into_owned();
        let install_dirs = install_dirs(spec);
        let sandbox = engine_worker_spec(spec.work_dir.clone(), install_dirs)
            .map_err(|err| SupervisorError::ChildError(format!("engine sandbox spec: {err}")))?;
        let mut contained =
            prepare_contained_spawn(&prog_str, &spec.extra_args, &sandbox, &safe_env).map_err(
                |err| SupervisorError::ChildError(format!("sandbox prepare failed: {err}")),
            )?;
        binary.name_process(&mut contained.command);
        return Ok(PreparedChild {
            command: contained.command,
            containment: Some(contained.launch),
            binary,
        });
    }

    let mut command = binary.command().map_err(SupervisorError::ChildError)?;
    command.args(&spec.extra_args);
    command.env_clear();
    for (k, v) in safe_env {
        command.env(k, v);
    }
    Ok(PreparedChild {
        command,
        containment: None,
        binary,
    })
}

/// The folders of the child's binary and of every helper it starts, each once.
fn install_dirs(spec: &RestartSpec) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for bin in std::iter::once(&spec.bin_path).chain(&spec.helper_bins) {
        if let Some(dir) = bin.parent()
            && !dirs.iter().any(|known| known == dir)
        {
            dirs.push(dir.to_path_buf());
        }
    }
    dirs
}

/// Whether an install must run the policy engine. The one answer for startup (a Protected
/// daemon never serves without one) and for the floor's engine-unavailable rows (D-15).
pub(crate) const fn engine_required(profile: InstallProfile) -> bool {
    matches!(profile, InstallProfile::Protected)
}

pub(crate) fn resolve_engine_bin(
    cli_engine_bin: Option<PathBuf>,
    profile: InstallProfile,
    state_dir: Option<&Path>,
) -> Result<Option<PathBuf>, DaemonError> {
    if !engine_required(profile) {
        return Ok(cli_engine_bin);
    }
    crate::runtime_loops::discover_trusted_worker_for_state_dir("grdr-engine", true, state_dir)
        .map(Some)
        .map_err(DaemonError::EngineMissing)
}

pub(crate) fn build_engine_args(
    device_id: &str,
    infer_bin: Option<&Path>,
    protected: bool,
) -> Vec<String> {
    let mut args = vec![
        "--device-id".to_string(),
        device_id.to_string(),
        "--profile".to_string(),
        if protected {
            "protected".to_string()
        } else {
            "user".to_string()
        },
    ];
    if let Some(infer) = infer_bin {
        args.push("--infer-bin".to_string());
        args.push(infer.display().to_string());
    }
    args
}

pub(crate) fn build_uplink_args(spec: UplinkArgSpec<'_>) -> Vec<String> {
    let staging = spec.state_dir.join("uplink-staging");
    let mut args = vec![
        "daemon-worker".to_string(),
        "--staging-root".to_string(),
        staging.display().to_string(),
        "--device-id".to_string(),
        spec.device_id.to_string(),
    ];
    if spec.isolated {
        args.push("--isolated".to_string());
    }
    if spec.protected {
        args.push("--protected".to_string());
    }
    if let Some(srv) = spec.server {
        args.push("--server".to_string());
        args.push(srv.to_string());
        args.push("--allow".to_string());
        args.push(srv.to_string());
    }
    if let Some(dep) = spec.deployment_id {
        args.push("--deployment-id".to_string());
        args.push(dep.to_string());
        for pk in spec.pinned_keys {
            args.push("--pinned-key".to_string());
            args.push(pk.clone());
        }
    }
    for pin in spec.spki_pins {
        args.push("--spki-pin".to_string());
        args.push(pin.clone());
    }
    if let Some(ca_file) = spec.tls_ca_file {
        args.push("--tls-ca-file".to_string());
        args.push(ca_file.display().to_string());
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_env_allowlist_preserves_fips_mode_var() {
        assert!(
            SAFE_ENV_ALLOWLIST.contains(&grdr_crypto::FIPS_REQUIRE_VALIDATED_ENV),
            "uplink and child processes must inherit FIPS enforcement policy"
        );
    }
}
