// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr install apply`: the one step a silent install runs once the service is up. It reads the
//! install settings file a package, an MDM or a person placed, keeps its settings, and enrols
//! the machine through the same code path as `grdr join`. The credential sources the file names
//! are deleted once the join is accepted; a file that cannot be applied leaves the machine
//! standalone and records a coded error for `grdr doctor`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use grdr_model::enrolment::DeviceLifecycleState;
use grdr_model::enrolment_join::JOIN_KEY_ENV;
use grdr_wire::data_dirs::{DirEnv, current_platform, data_dirs};
use grdr_wire::defaults::ENV_INSTALL_FILE;
use grdr_wire::install_file::{InstallFile, InstallFileError};
use grdr_wire::install_settings::{InstallNetworkMode, install_config_candidates, os_config_dir};
use jiff::Timestamp;
use serde::Serialize;
use url::Url;
use zeroize::Zeroizing;

use crate::check::wire_to_install_profile;
use crate::cli_term::detect_wire_profile;
use crate::egress::NetworkMode;
use crate::enrol::EnrolCliError;
use crate::enrol_credential::{JoinSources, delete_enrolment_file};
use crate::enrol_install_status::InstallApplyRecord;
use crate::enrol_join::{JoinOptions, JoinOutcome, Prompt, execute_join};
use crate::enrol_state::{load_or_init_state, resolve_state_dir};
use crate::fs_safe::{atomic_write_bytes, path_exists_nofollow, read_bounded_utf8};

const CODE_INSTALL_APPLY_FAILED: &str = "GRDR-INST-0002";
const INSTALL_FILE_NAME: &str = "install.toml";

#[derive(Debug, Clone, Subcommand)]
pub enum InstallCommand {
    /// Apply the install settings file: keep its settings and enrol the machine it names.
    Apply(InstallApplyArgs),
}

#[derive(Debug, Clone, Args)]
pub struct InstallApplyArgs {
    /// The install settings file. Without it the command reads `GRDR_INSTALL_FILE`, then the
    /// machine's protected configuration folder, and does nothing when there is no file.
    #[arg(long)]
    pub install_file: Option<PathBuf>,
    /// Keep this machine's state, and the settings the file carries, in this folder instead of
    /// the default one.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// The folders the apply reads and writes; tests point them at a scratch folder.
struct ApplyPlaces {
    state_dir: PathBuf,
    /// Where the machine's other programs read `install.toml`.
    config_dir: Option<PathBuf>,
    /// Where a package or an MDM leaves the file, in the order they are tried.
    search: Vec<PathBuf>,
}

/// What the apply did, as the command reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ApplyOutcome {
    NoInstallFile,
    SettingsKept,
    Enrolled {
        server_url: String,
        waiting_for_approval: bool,
    },
    AlreadyEnrolled {
        server_url: String,
    },
}

#[derive(Debug, thiserror::Error)]
enum ApplyError {
    #[error("{0}")]
    Settings(InstallFileError),
    #[error("{CODE_INSTALL_APPLY_FAILED}: {0}")]
    Enrol(EnrolCliError),
    #[error("{CODE_INSTALL_APPLY_FAILED}: {0}")]
    Local(String),
}

impl ApplyError {
    fn code(&self) -> &'static str {
        match self {
            Self::Settings(_) => grdr_wire::install_file::CODE_INSTALL_FILE_INVALID,
            Self::Enrol(_) | Self::Local(_) => CODE_INSTALL_APPLY_FAILED,
        }
    }
}

impl ApplyPlaces {
    fn resolve(state_dir_override: Option<&Path>) -> Result<Self, ApplyError> {
        let state_dir = resolve_state_dir(state_dir_override).map_err(ApplyError::Enrol)?;
        let wire_profile = detect_wire_profile();
        let profile = wire_to_install_profile(wire_profile);
        let search = data_dirs(wire_profile).map_or_else(Vec::new, |dirs| {
            install_config_candidates(
                profile,
                current_platform(),
                &dirs.data_dir,
                Some(&state_dir),
            )
        });
        let config_dir = match state_dir_override {
            Some(_) => Some(state_dir.clone()),
            None => os_config_dir(profile, current_platform(), &DirEnv::from_process()),
        };
        Ok(Self {
            config_dir,
            state_dir,
            search,
        })
    }
}

pub fn handle_install_command(command: InstallCommand) -> ExitCode {
    match command {
        InstallCommand::Apply(args) => run_apply(&args),
    }
}

fn run_apply(args: &InstallApplyArgs) -> ExitCode {
    match apply(args.install_file.as_deref(), args.state_dir.as_deref()) {
        Ok(outcome) => print_outcome(&outcome, args.json),
        Err(err) => print_error(&err, args.json),
    }
}

fn apply(explicit: Option<&Path>, state_dir: Option<&Path>) -> Result<ApplyOutcome, ApplyError> {
    let places = ApplyPlaces::resolve(state_dir)?;
    let Some(source) = locate_install_file(explicit, &places)? else {
        return Ok(ApplyOutcome::NoInstallFile);
    };
    apply_recorded(&source, &places)
}

fn apply_recorded(source: &Path, places: &ApplyPlaces) -> Result<ApplyOutcome, ApplyError> {
    let result = apply_file(source, places);
    let record = match &result {
        Ok(outcome) => InstallApplyRecord::Applied {
            source: source.display().to_string(),
            enrolled: matches!(
                outcome,
                ApplyOutcome::Enrolled { .. } | ApplyOutcome::AlreadyEnrolled { .. }
            ),
            applied_at: Timestamp::now(),
        },
        Err(err) => InstallApplyRecord::Failed {
            code: err.code().to_owned(),
            reason: err.to_string(),
            source: source.display().to_string(),
            failed_at: Timestamp::now(),
        },
    };
    if let Err(detail) = record.write(&places.state_dir) {
        eprintln!(
            "{CODE_INSTALL_APPLY_FAILED}: the result could not be recorded for `grdr doctor`: {detail}"
        );
    }
    result
}

fn apply_file(source: &Path, places: &ApplyPlaces) -> Result<ApplyOutcome, ApplyError> {
    let file = read_install_file(source)?;
    keep_settings(&file, source, places.config_dir.as_deref())?;
    let Some(enrolment) = file.enrolment.as_ref() else {
        return Ok(ApplyOutcome::SettingsKept);
    };
    let sources = [&enrolment.enrol_file, &enrolment.key_file];
    if let Some(server_url) = enrolled_origin(&places.state_dir, &enrolment.server_origin)? {
        remove_credential_sources(sources)?;
        return Ok(ApplyOutcome::AlreadyEnrolled { server_url });
    }
    let (network_mode, allow_patterns) = egress_of(&file);
    let joined = execute_join(
        &JoinOptions {
            server: enrolment.server_origin.clone(),
            sources: JoinSources {
                enrol_file: enrolment.enrol_file.clone(),
                key_file: enrolment.key_file.clone(),
                key_env: std::env::var(JOIN_KEY_ENV).ok().map(Zeroizing::new),
                server_fingerprint: enrolment.server_fingerprint.clone(),
            },
            backfill: false,
            network_mode,
            allow_patterns,
        },
        &Prompt::for_terminal(true),
    )
    .map_err(ApplyError::Enrol)?;
    remove_credential_sources(sources)?;
    Ok(ApplyOutcome::Enrolled {
        server_url: joined.server_url,
        waiting_for_approval: joined.outcome == JoinOutcome::WaitingForApproval,
    })
}

/// The file to apply: the one named, then `GRDR_INSTALL_FILE`, then the protected configuration
/// folder. A named file that is missing is an error; no file at all is not.
fn locate_install_file(
    explicit: Option<&Path>,
    places: &ApplyPlaces,
) -> Result<Option<PathBuf>, ApplyError> {
    let named = explicit.map(Path::to_path_buf).or_else(|| {
        std::env::var_os(ENV_INSTALL_FILE)
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty())
    });
    let Some(path) = named else {
        return Ok(places
            .search
            .iter()
            .find(|candidate| path_exists_nofollow(candidate).unwrap_or(false))
            .cloned());
    };
    match path_exists_nofollow(&path) {
        Ok(true) => Ok(Some(path)),
        Ok(false) => Err(ApplyError::Local(format!(
            "the install settings file `{}` does not exist",
            path.display()
        ))),
        Err(err) => Err(ApplyError::Local(err.to_string())),
    }
}

fn read_install_file(source: &Path) -> Result<InstallFile, ApplyError> {
    let limits = crate::brand::cli_limits().map_err(ApplyError::Local)?;
    let raw = read_bounded_utf8(source, limits.enrolment_credential_max_bytes)
        .map_err(|err| ApplyError::Local(err.to_string()))?;
    let file: InstallFile = toml::from_str(&raw).map_err(|err| {
        let line = err.span().map_or(0, |span| {
            raw.get(..span.start)
                .map_or(0, |before| before.matches('\n').count())
        });
        ApplyError::Settings(InstallFileError::new(format!(
            "line {}: {}",
            line.saturating_add(1),
            err.message()
        )))
    })?;
    file.validate().map_err(ApplyError::Settings)?;
    Ok(file.with_paths_relative_to(source.parent().unwrap_or_else(|| Path::new("."))))
}

/// Keeps the file's settings (update authority, network policy, first-run choice) where the
/// machine's other programs read them, without the one-time credential. A file already in that
/// place stays as it is, and a file that carries only an enrolment has nothing to keep.
fn keep_settings(
    file: &InstallFile,
    source: &Path,
    config_dir: Option<&Path>,
) -> Result<(), ApplyError> {
    let settings = file.without_enrolment();
    let Some(folder) = config_dir else {
        return Ok(());
    };
    let destination = folder.join(INSTALL_FILE_NAME);
    if destination == source || settings == InstallFile::default() {
        return Ok(());
    }
    let text = toml::to_string(&settings).map_err(|err| ApplyError::Local(err.to_string()))?;
    atomic_write_bytes(&destination, text.as_bytes(), false)
        .map_err(|err| ApplyError::Local(err.to_string()))
}

/// The server this machine already joined or is joining, when it is the one the file names.
fn enrolled_origin(state_dir: &Path, server_origin: &str) -> Result<Option<String>, ApplyError> {
    let wanted = Url::parse(server_origin.trim())
        .map_err(|_| ApplyError::Local("`enrolment.server_origin` is not a valid address".into()))?
        .origin()
        .ascii_serialization();
    let record = load_or_init_state(state_dir).map_err(ApplyError::Enrol)?;
    Ok(match record {
        DeviceLifecycleState::Enrolled { server_url, .. }
        | DeviceLifecycleState::Enrolling { server_url, .. }
            if server_url == wanted =>
        {
            Some(server_url)
        }
        _ => None,
    })
}

fn egress_of(file: &InstallFile) -> (NetworkMode, Vec<String>) {
    let mode = match file.network.mode {
        Some(InstallNetworkMode::Isolated) => NetworkMode::Isolated,
        Some(InstallNetworkMode::Standard) | None => NetworkMode::Standard,
    };
    (mode, file.network.allow.clone())
}

fn remove_credential_sources(sources: [&Option<PathBuf>; 2]) -> Result<(), ApplyError> {
    for path in sources.into_iter().flatten() {
        if path_exists_nofollow(path).unwrap_or(false) {
            delete_enrolment_file(path).map_err(ApplyError::Enrol)?;
        }
    }
    Ok(())
}

fn print_outcome(outcome: &ApplyOutcome, json: bool) -> ExitCode {
    if json {
        println!(
            "{}",
            serde_json::json!({
                "apiVersion": "grdr.cli.v1alpha1",
                "type": "install.apply",
                "applied": outcome,
            })
        );
        return ExitCode::SUCCESS;
    }
    match outcome {
        ApplyOutcome::NoInstallFile => println!("No install settings file to apply."),
        ApplyOutcome::SettingsKept => {
            println!("Install settings applied. This machine stays standalone.")
        }
        ApplyOutcome::Enrolled {
            server_url,
            waiting_for_approval: false,
        } => {
            println!("Install settings applied. Joined {server_url}.");
        }
        ApplyOutcome::Enrolled {
            server_url,
            waiting_for_approval: true,
        } => println!(
            "Install settings applied. Joined {server_url}; an administrator approves this machine before organisation rules apply."
        ),
        ApplyOutcome::AlreadyEnrolled { server_url } => {
            println!("Install settings applied. This machine already reports to {server_url}.");
        }
    }
    ExitCode::SUCCESS
}

fn print_error(err: &ApplyError, json: bool) -> ExitCode {
    if json {
        println!(
            "{}",
            serde_json::json!({
                "apiVersion": "grdr.cli.v1alpha1",
                "type": "install.apply.error",
                "code": err.code(),
                "error": err.to_string(),
            })
        );
    } else {
        eprintln!("{err}\nThis machine stays standalone. `grdr doctor` shows this result.");
    }
    ExitCode::FAILURE
}

#[cfg(test)]
#[path = "enrol_install_tests.rs"]
mod tests;
