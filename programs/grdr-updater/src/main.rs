// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Privileged Guardrails ADR update verifier and A/B slot activator (`grdr-updater`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use grdr_model::InstallProfile;
use grdr_os_clock::{Clock as _, SystemClock};
use grdr_update::{FipsMode, RootMetadata, SignedMetadata, UpdateSlot};
use tracing_subscriber::EnvFilter;

use grdr_updater::cohort_fips::{detect_host_os_profile, enforce_fips_startup};
use grdr_updater::confine::confine_path_under_root;
use grdr_updater::fs_safe::{ensure_safe_dir, path_exists_nofollow, read_bounded_bytes};
use grdr_updater::handover::{
    DEFAULT_HANDOVER_WINDOW_MS, HandoverCoordinator, run_updater_self_test,
};
use grdr_updater::journal_key::{
    JournalKeyCreation, JournalKeyRemoval, load_journal_signer, platform_journal_key_store,
    remove_journal_key,
};
use grdr_updater::slots::{SlotActivationManager, UpdateAuthority};
use grdr_updater::state_lock::StateLock;
use grdr_updater::worker::{
    UpdaterWorkerConfig, UpdaterWorkerRuntimeOptions, run_stdio_daemon_worker_with_runtime,
};
use grdr_wire::data_dirs::updater_state_root;
use grdr_wire::peer_auth::Profile;

const EXIT_UNREACHABLE: u8 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CliExit {
    Success,
    Unreachable,
}

#[derive(Debug, Parser)]
#[command(
    name = "grdr-updater",
    version,
    about = "Guardrails ADR update verifier and slot activator"
)]
struct Cli {
    #[command(subcommand)]
    command: UpdaterCommand,
}

#[derive(Debug, Subcommand)]
enum UpdaterCommand {
    /// Prepare a `<= 2s` atomic handover marker pointing to the verified active slot binary.
    PrepareHandover {
        #[arg(long)]
        state_root: PathBuf,
        #[arg(long, default_value = "self")]
        authority: String,
        /// Install profile (`user` or `protected`); decides where the journal key lives.
        #[arg(long)]
        install_profile: InstallProfile,
        #[arg(long)]
        slot: String,
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        expected_sha256: String,
        #[arg(long, default_value_t = DEFAULT_HANDOVER_WINDOW_MS)]
        window_ms: u64,
        /// Optional `<state_dir>` where co-resident `grdr-hook` reads signed `handover` + `handover.pub`.
        #[arg(long)]
        handover_dir: Option<PathBuf>,
    },
    /// Validate and single-use consume an active handover marker on startup.
    ConsumeHandover {
        #[arg(long)]
        state_root: PathBuf,
        #[arg(long)]
        install_profile: InstallProfile,
        /// Optional `<state_dir>` where co-resident `grdr-hook` reads signed `handover` + `handover.pub`.
        #[arg(long)]
        handover_dir: Option<PathBuf>,
    },
    /// Report configured update authority mode cleanly.
    InspectAuthority {
        #[arg(long, default_value = "self")]
        authority: String,
    },
    /// Verify clock, compatibility matrix defaults, and handover bounds locally.
    SelfTest,
    /// Run FIPS 140-3 startup known-answer self-tests for the active host OS profile.
    FipsSelfTest {
        #[arg(long, default_value_t = false)]
        required: bool,
    },
    /// Uninstall: remove the journal key, from the hardware store too, and the state it sealed.
    RemoveJournalKey {
        /// The updater state folder; defaults to the install profile's own.
        #[arg(long)]
        state_root: Option<PathBuf>,
        /// Install profile (`user` or `protected`); decides where the journal key lives.
        #[arg(long)]
        install_profile: InstallProfile,
    },
    /// Run supervised inherited-IPC worker loop attached to `grdr-daemon`.
    DaemonWorker {
        #[arg(long)]
        state_root: PathBuf,
        #[arg(long, default_value = "self")]
        authority: String,
        /// Install profile (`user` or `protected`); decides where the journal key lives.
        #[arg(long)]
        install_profile: InstallProfile,
        #[arg(long)]
        project_root_json: Option<PathBuf>,
        #[arg(long)]
        deployment_root_json: Option<PathBuf>,
        #[arg(long)]
        deployment_id: Option<String>,
        #[arg(long)]
        handover_dir: Option<PathBuf>,
        #[arg(long)]
        pgp_keyring: Option<PathBuf>,
        #[arg(long, default_value = "stable")]
        channel: String,
    },
}

impl CliExit {
    fn into_exit_code(self) -> ExitCode {
        match self {
            Self::Success => ExitCode::SUCCESS,
            Self::Unreachable => ExitCode::from(EXIT_UNREACHABLE),
        }
    }
}

fn main() -> ExitCode {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init()
        .is_err()
    {
        tracing::debug!("tracing subscriber already initialized");
    }
    if let Err(error) = grdr_peer_os::process_name::adopt_launch_name() {
        tracing::debug!(%error, "cannot set the process name");
    }

    let cli = Cli::parse();
    match run_cli(cli) {
        Ok(outcome) => outcome.into_exit_code(),
        Err(msg) => {
            tracing::error!("{msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli(cli: Cli) -> Result<CliExit, String> {
    grdr_crypto::startup_crypto_self_test_from_env().map_err(|e| e.to_string())?;
    let clock = SystemClock::new();
    match cli.command {
        UpdaterCommand::PrepareHandover {
            state_root,
            authority,
            install_profile,
            slot,
            binary,
            expected_sha256,
            window_ms,
            handover_dir,
        } => {
            let parsed_auth = parse_authority(&authority)?;
            if parsed_auth == UpdateAuthority::Image {
                return Err("UpdateAuthority::Image forbids binary handover".to_string());
            }
            let parsed_slot = match slot.to_ascii_lowercase().as_str() {
                "a" | "slot_a" | "slota" => UpdateSlot::SlotA,
                "b" | "slot_b" | "slotb" => UpdateSlot::SlotB,
                _ => return Err(format!("invalid slot '{slot}' (expected slot_a or slot_b)")),
            };
            ensure_safe_dir(&state_root).map_err(|e| e.to_string())?;
            let _state_lock = StateLock::acquire(&state_root).map_err(|e| e.to_string())?;
            let canonical_root = std::fs::canonicalize(&state_root)
                .map_err(|e| format!("failed to canonicalize state root: {e}"))?;
            let confined_bin =
                confine_path_under_root(&canonical_root, &binary).map_err(|e| e.to_string())?;
            let journal_path = state_root.join("slots.journal.json");
            let signer = load_journal_signer(
                install_profile,
                &state_root,
                JournalKeyCreation::FirstStart,
                &platform_journal_key_store(&state_root),
            )
            .map_err(|e| e.to_string())?;
            if parsed_auth == UpdateAuthority::SelfManaged
                || path_exists_nofollow(&journal_path).map_err(|e| e.to_string())?
            {
                let mgr = SlotActivationManager::open_existing(
                    state_root.clone(),
                    parsed_auth,
                    signer.clone(),
                )
                .map_err(|e| e.to_string())?;
                let active = mgr.active_slot();
                if active.slot != parsed_slot || active.sha256 != expected_sha256 {
                    return Err(format!(
                        "handover target {:?} ({}) does not match active slot {:?} ({})",
                        parsed_slot, expected_sha256, active.slot, active.sha256
                    ));
                }
                let expected_path = std::fs::canonicalize(mgr.slot_binary_path(parsed_slot))
                    .map_err(|e| format!("active slot binary unreadable: {e}"))?;
                if confined_bin != expected_path {
                    return Err(format!(
                        "handover binary {} must match active slot binary {}",
                        confined_bin.display(),
                        expected_path.display()
                    ));
                }
            }
            let export_dir = handover_dir.or_else(|| {
                state_root
                    .parent()
                    .filter(|_| state_root.file_name().is_some_and(|n| n == "updater-slots"))
                    .map(PathBuf::from)
            });
            let coord = HandoverCoordinator::new(&state_root).with_signing(signer, export_dir);
            let marker = coord
                .prepare_handover(
                    parsed_slot,
                    &confined_bin,
                    &expected_sha256,
                    window_ms,
                    &clock,
                )
                .map_err(|e| e.to_string())?;
            tracing::info!(
                slot = ?marker.target_slot,
                expires_mono_ms = marker.expires_mono_ms,
                "handover marker prepared"
            );
            Ok(CliExit::Success)
        }
        UpdaterCommand::ConsumeHandover {
            state_root,
            install_profile,
            handover_dir,
        } => {
            ensure_safe_dir(&state_root).map_err(|e| e.to_string())?;
            let _state_lock = StateLock::acquire(&state_root).map_err(|e| e.to_string())?;
            let signer = load_journal_signer(
                install_profile,
                &state_root,
                JournalKeyCreation::ExistingOnly,
                &platform_journal_key_store(&state_root),
            )
            .map_err(|e| e.to_string())?;
            let export_dir = handover_dir.or_else(|| {
                state_root
                    .parent()
                    .filter(|_| state_root.file_name().is_some_and(|n| n == "updater-slots"))
                    .map(PathBuf::from)
            });
            let coord = HandoverCoordinator::new(&state_root).with_signing(signer, export_dir);
            let marker = coord
                .validate_and_consume(&clock)
                .map_err(|e| e.to_string())?;
            tracing::info!(
                slot = ?marker.target_slot,
                sha256 = %marker.target_sha256,
                "handover marker consumed"
            );
            Ok(CliExit::Success)
        }
        UpdaterCommand::InspectAuthority { authority } => {
            let parsed = parse_authority(&authority)?;
            tracing::info!(authority = ?parsed, "validated update authority mode");
            Ok(CliExit::Success)
        }
        UpdaterCommand::SelfTest => {
            run_updater_self_test(&clock).map_err(|e| e.to_string())?;
            tracing::info!("grdr-updater self-test passed");
            Ok(CliExit::Success)
        }
        UpdaterCommand::FipsSelfTest { required } => {
            let now = clock.now_wall().map_err(|e| e.to_string())?;
            let mode = if required {
                FipsMode::Required
            } else {
                FipsMode::Disabled
            };
            let report = enforce_fips_startup(detect_host_os_profile(), mode, now)
                .map_err(|e| e.to_string())?;
            tracing::info!(fips_state = ?report.state, "grdr-updater FIPS self-test complete");
            Ok(CliExit::Success)
        }
        UpdaterCommand::DaemonWorker {
            state_root,
            authority,
            install_profile,
            project_root_json,
            deployment_root_json,
            deployment_id,
            handover_dir,
            pgp_keyring,
            channel,
        } => {
            let parsed_auth = parse_authority(&authority)?;
            if let Some(ref dep_id) = deployment_id {
                grdr_update::validate_deployment_id(dep_id).map_err(|e| e.to_string())?;
            }
            let max_root_bytes = grdr_schema::limits::load_embedded_limits()
                .map_err(|e| e.to_string())?
                .airgap
                .max_root_metadata_bytes;
            let project_root = match project_root_json {
                Some(path) => {
                    let bytes =
                        read_bounded_bytes(&path, max_root_bytes).map_err(|e| e.to_string())?;
                    let meta: SignedMetadata<RootMetadata> =
                        serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                    Some(meta)
                }
                None => None,
            };
            let deployment_root = match deployment_root_json {
                Some(path) => {
                    let bytes =
                        read_bounded_bytes(&path, max_root_bytes).map_err(|e| e.to_string())?;
                    let meta: SignedMetadata<RootMetadata> =
                        serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                    Some(meta)
                }
                None => None,
            };
            let keyring_bytes = match pgp_keyring {
                Some(path) => {
                    Some(read_bounded_bytes(&path, max_root_bytes).map_err(|e| e.to_string())?)
                }
                None => None,
            };
            run_stdio_daemon_worker_with_runtime(
                &state_root,
                UpdaterWorkerConfig {
                    authority: parsed_auth,
                    install_profile,
                    project_root,
                    deployment_root,
                    deployment_id,
                    journal_key_store: platform_journal_key_store(&state_root),
                },
                UpdaterWorkerRuntimeOptions {
                    handover_dir,
                    pgp_keyring: keyring_bytes,
                    channel,
                    ..UpdaterWorkerRuntimeOptions::default()
                },
            )
            .map(|()| CliExit::Success)
        }
        UpdaterCommand::RemoveJournalKey {
            state_root,
            install_profile,
        } => {
            let state_root =
                state_root.unwrap_or_else(|| updater_state_root(wire_profile(install_profile)));
            if path_exists_nofollow(&state_root).map_err(|e| e.to_string())? {
                ensure_safe_dir(&state_root).map_err(|e| e.to_string())?;
            }
            let probe = platform_journal_key_store(&state_root);
            run_remove_journal_key_with_probe(install_profile, &state_root, &probe)
        }
    }
}

fn run_remove_journal_key_with_probe(
    install_profile: InstallProfile,
    state_root: &std::path::Path,
    probe: &grdr_updater::journal_key::JournalKeyStoreProbe,
) -> Result<CliExit, String> {
    match remove_journal_key(install_profile, state_root, probe).map_err(|e| e.to_string())? {
        JournalKeyRemoval::Complete => {
            tracing::info!("removed the journal key and the updater state it sealed");
            Ok(CliExit::Success)
        }
        JournalKeyRemoval::StoreNotChecked { reason } => {
            tracing::warn!(
                %reason,
                "removed the updater state and the key file, but the hardware key store did \
                 not answer; a journal key it holds is left behind"
            );
            Ok(CliExit::Unreachable)
        }
    }
}

const fn wire_profile(profile: InstallProfile) -> Profile {
    match profile {
        InstallProfile::User => Profile::User,
        InstallProfile::Protected => Profile::Protected,
    }
}

fn parse_authority(authority: &str) -> Result<UpdateAuthority, String> {
    authority
        .parse::<UpdateAuthority>()
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use grdr_updater::journal_key::JournalKeyStoreProbe;

    use super::*;

    #[test]
    fn remove_journal_key_cli_exits_5_when_store_not_checked_and_0_when_complete() {
        let dir = std::env::temp_dir().join(format!(
            "grdr-updater-cli-remove-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let not_checked = run_remove_journal_key_with_probe(
            InstallProfile::User,
            &dir,
            &JournalKeyStoreProbe::NotAnswering {
                reason: "TPM busy".into(),
                key_may_remain: true,
            },
        )
        .unwrap();
        assert_eq!(not_checked, CliExit::Unreachable);
        assert_eq!(not_checked.into_exit_code(), ExitCode::from(5));

        let nothing_left = run_remove_journal_key_with_probe(
            InstallProfile::User,
            &dir,
            &JournalKeyStoreProbe::Unusable {
                reason: "no TPM device".into(),
                key_may_remain: false,
            },
        )
        .unwrap();
        assert_eq!(nothing_left, CliExit::Success);

        let complete = run_remove_journal_key_with_probe(
            InstallProfile::User,
            &dir,
            &JournalKeyStoreProbe::NotOnThisHost,
        )
        .unwrap();
        assert_eq!(complete, CliExit::Success);
        assert_eq!(complete.into_exit_code(), ExitCode::SUCCESS);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
