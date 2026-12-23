// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr uninstall`: put every agent setting back, remove the services, accounts and data, and
//! remove the package, asking an enrolled Protected machine for its console-signed authorisation
//! first (D-31; docs/design/24 section 3; docs/design/11 section 11).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
#[cfg(any(windows, test))]
use std::time::Duration;

use clap::Args;
use grdr_model::InstallProfile;
use grdr_model::enrolment::{DeviceLifecycleState, ENROLMENT_RECORD_FILE, FleetTrust};
use grdr_model::enrolment_seal::SignedEnrolmentRecord;
use grdr_peer_os::OsLocalFs;
use grdr_strings::BRAND_NAME;
use grdr_wire::data_dirs::{DataDirs, current_platform, data_dirs};
use grdr_wire::endpoint::PlatformKind;
use grdr_wire::peer_auth::Profile;
use jiff::Timestamp;
use serde::Serialize;

use crate::brand::cli_limits;
use crate::fs_safe::{
    path_exists_nofollow, read_bounded_regular, remove_dir_tree_nofollow_status,
    remove_regular_file_nofollow_status,
};
use crate::uninstall_auth::{AuthorisationError, verify_authorisation};
#[cfg(test)]
use crate::uninstall_host::MacOsDaemonState;
#[cfg(any(windows, test))]
use crate::uninstall_host::WindowsServiceState;
use crate::uninstall_host::{Host, OsHost};
use crate::uninstall_plan::{Manifest, PlanOptions, Step, manifest};
use crate::uninstall_restore::{RestoredFile, restore_all};

const UNINSTALL_TYPE: &str = "uninstall";
const API_VERSION: &str = "grdr.cli.v1alpha1";
const REFUSED_EXIT: u8 = 4;

// grdr:allow-s4 clap parses independent CLI flags (--keep-data, --package-removal, --json)
#[derive(Debug, Clone, Args)]
pub struct UninstallCliArgs {
    /// Keep this device's state and identity, so a reinstall finds the same device.
    #[arg(long, default_value_t = false)]
    pub keep_data: bool,
    /// The uninstall authorisation your console signed for this device. An enrolled Protected
    /// machine needs one.
    #[arg(long, env = "GRDR_UNINSTALL_AUTHORISATION")]
    pub authorisation: Option<PathBuf>,
    /// Set by the package removal scripts, which remove the package themselves.
    #[arg(long, hide = true, default_value_t = false)]
    pub package_removal: bool,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum UninstallError {
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
    #[error("GRDR-UNINSTALL-0003: agent settings were not restored, so nothing was removed: {}", .0.join("; "))]
    Restore(Vec<String>),
    #[error("GRDR-UNINSTALL-0004: {0}")]
    Step(String),
}

/// Where this machine keeps its things, so a test can point removal at a scratch directory.
pub(crate) struct Environment {
    pub(crate) platform: PlatformKind,
    pub(crate) protected: Option<DataDirs>,
    pub(crate) user: Option<DataDirs>,
    /// The current person's home and the directory their hook journals live in.
    pub(crate) current: Option<(PathBuf, PathBuf)>,
    pub(crate) now: Timestamp,
    pub(crate) manifest: Manifest,
}

#[derive(Debug, Default, Serialize)]
pub(crate) struct UninstallReport {
    pub(crate) restored: Vec<String>,
    pub(crate) removed: Vec<String>,
    pub(crate) kept_data: bool,
    pub(crate) notes: Vec<String>,
}

pub fn handle_uninstall_args(args: UninstallCliArgs) -> ExitCode {
    let json = args.json;
    let result = real_environment().and_then(|env| {
        let host = OsHost::new(args.authorisation.as_deref());
        execute(&args, &env, &host)
    });
    match result {
        Ok(report) => {
            print_report(&report, json);
            ExitCode::SUCCESS
        }
        Err(err) => {
            let refused = matches!(err, UninstallError::Authorisation(_));
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "apiVersion": API_VERSION,
                        "type": format!("{UNINSTALL_TYPE}.error"),
                        "error": err.to_string(),
                    })
                );
            } else {
                eprintln!("{err}");
            }
            ExitCode::from(if refused { REFUSED_EXIT } else { 1 })
        }
    }
}

fn real_environment() -> Result<Environment, UninstallError> {
    let home = grdr_agents::detect_home_dir();
    Ok(Environment {
        platform: current_platform(),
        protected: data_dirs(Profile::Protected),
        user: data_dirs(Profile::User),
        current: home.map(|h| {
            let state = grdr_agents::detect_state_dir(&h);
            (h, state)
        }),
        now: Timestamp::now(),
        manifest: manifest().map_err(UninstallError::Step)?,
    })
}

/// Checks the authorisation, restores agent settings, then removes services, accounts, data and
/// the package, in that order: a failed restore leaves everything else in place.
pub(crate) fn execute(
    args: &UninstallCliArgs,
    env: &Environment,
    host: &dyn Host,
) -> Result<UninstallReport, UninstallError> {
    let protected_dir = match env.protected.as_ref() {
        Some(dirs) => match path_exists_nofollow(&dirs.data_dir) {
            Ok(true) => Some(dirs),
            Ok(false) => None,
            Err(err) => {
                return Err(AuthorisationError::RecordUnreadable(format!(
                    "protected data directory {} check failed: {err}",
                    dirs.data_dir.display()
                ))
                .into());
            }
        },
        None => None,
    };
    if let Some(dirs) = protected_dir {
        require_authorisation(args, dirs, env.now, host)?;
    }

    let everyone = args.package_removal || protected_dir.is_some();
    let roots: &[PathBuf] = if everyone {
        env.manifest.home_roots(env.platform)
    } else {
        &[]
    };
    let restore = restore_all(env.current.clone(), roots, &OsLocalFs);
    if !restore.failures.is_empty() {
        return Err(UninstallError::Restore(restore.failures));
    }

    let mut report = UninstallReport {
        restored: restore
            .restored
            .iter()
            .map(|RestoredFile { agent, path }| format!("{agent}: {}", path.display()))
            .collect(),
        kept_data: args.keep_data,
        ..UninstallReport::default()
    };

    let mut data_dirs: Vec<PathBuf> = restore.state_dirs;
    data_dirs.extend(env.user.iter().map(|dirs| dirs.data_dir.clone()));
    data_dirs.extend(protected_dir.iter().map(|dirs| dirs.data_dir.clone()));
    let home = env.current.as_ref().map(|(home, _)| home.as_path());
    data_dirs.retain(|dir| is_removable(dir, home));

    // Services, accounts and the package belong to a system install. A per-user install has
    // only its own settings and data.
    let system_install = args.package_removal || protected_dir.is_some();
    let steps = if system_install {
        env.manifest.plan(
            env.platform,
            &PlanOptions {
                keep_data: args.keep_data,
                package_removal: args.package_removal,
                authorisation: args.authorisation.clone(),
                data_dirs,
            },
        )
    } else if args.keep_data {
        Vec::new()
    } else {
        data_dirs.into_iter().map(Step::RemoveTree).collect()
    };
    for step in &steps {
        run_step(step, host, &mut report)?;
    }
    if !args.keep_data
        && let Some(dirs) = protected_dir
        && let Err(err) = host.delete_device_key(&dirs.data_dir)
    {
        report.notes.push(format!(
            "The device key could not be deleted from its key store: {err}"
        ));
    }
    Ok(report)
}

fn require_authorisation(
    args: &UninstallCliArgs,
    dirs: &DataDirs,
    now: Timestamp,
    host: &dyn Host,
) -> Result<(), AuthorisationError> {
    let Some(trust) = enrolled_protected_trust(&dirs.state_dir)? else {
        return Ok(());
    };
    let file = args
        .authorisation
        .as_deref()
        .ok_or(AuthorisationError::Missing)?;
    let max = cli_limits()
        .map_err(AuthorisationError::RecordUnreadable)?
        .enrolment_credential_max_bytes;
    let raw = read_bounded_regular(file, max)
        .map_err(|_| AuthorisationError::Invalid("the file cannot be read"))?;
    let device = host
        .device_key_id(&dirs.data_dir)
        .map_err(|_| AuthorisationError::Invalid("this device's key cannot be read"))?;
    verify_authorisation(&raw, &trust, &device, now)
}

/// The deployment's trust when this machine is enrolled and Protected; `None` when it is
/// neither. A record that cannot be read refuses removal rather than waving it through.
fn enrolled_protected_trust(state_dir: &Path) -> Result<Option<FleetTrust>, AuthorisationError> {
    let path = state_dir.join(ENROLMENT_RECORD_FILE);
    match path_exists_nofollow(&path) {
        Ok(false) => return Ok(None),
        Ok(true) => {}
        Err(err) => return Err(AuthorisationError::RecordUnreadable(err.to_string())),
    }
    let max = cli_limits()
        .map_err(AuthorisationError::RecordUnreadable)?
        .enrolment_record_max_bytes;
    let raw = read_bounded_regular(&path, max)
        .map_err(|err| AuthorisationError::RecordUnreadable(err.to_string()))?;
    let state = SignedEnrolmentRecord::extract_record(&raw)
        .map_err(AuthorisationError::RecordUnreadable)?;
    Ok(match state {
        DeviceLifecycleState::Enrolled {
            profile: InstallProfile::Protected,
            fleet_trust,
            ..
        } => Some(*fleet_trust),
        _ => None,
    })
}

/// A data directory the removal may delete: never a filesystem root, and never the person's
/// home or a parent of it, which an overridden data directory could otherwise name.
pub(crate) fn is_removable(dir: &Path, home: Option<&Path>) -> bool {
    dir.parent().is_some() && dir.is_absolute() && home.is_none_or(|home| !home.starts_with(dir))
}

fn run_step(
    step: &Step,
    host: &dyn Host,
    report: &mut UninstallReport,
) -> Result<(), UninstallError> {
    match step {
        Step::Command {
            program,
            args,
            tolerate,
        } => match host.run(program, args) {
            Ok(0) => {}
            Ok(code) if *tolerate => report
                .notes
                .push(format!("`{program}` exited {code}; carried on")),
            Ok(code) => return Err(step_failed(program, &format!("exited {code}"))),
            Err(err) if *tolerate => report.notes.push(format!("`{program}`: {err}")),
            Err(err) => return Err(step_failed(program, &err)),
        },
        Step::StopLaunchDaemon {
            label,
            timeout_ms,
            poll_ms,
        } => {
            #[cfg(any(target_os = "macos", test))]
            if let Some(note) = crate::uninstall_host::stop_launch_daemon_and_wait(
                label,
                *timeout_ms,
                *poll_ms,
                host,
            )
            .map_err(|err| step_failed(label, &err))?
            {
                report.notes.push(note);
            }
            #[cfg(not(any(target_os = "macos", test)))]
            return Err(step_failed(
                label,
                &format!(
                    "macOS LaunchDaemon stop wait (timeout {timeout_ms} ms, poll {poll_ms} ms) is only supported on macOS"
                ),
            ));
        }
        Step::WaitServiceStopped {
            service,
            timeout_ms,
            poll_ms,
        } => {
            #[cfg(any(windows, test))]
            wait_for_service_stopped(service, *timeout_ms, *poll_ms, host)?;
            #[cfg(not(any(windows, test)))]
            return Err(step_failed(
                service,
                &format!(
                    "Windows SCM service stop wait (timeout {timeout_ms} ms, poll {poll_ms} ms) is only supported on Windows"
                ),
            ));
        }
        Step::RemoveNetworkFences => match host.remove_network_fences() {
            Ok(0) => {}
            Ok(count) => report
                .removed
                .push(format!("{count} persistent network filters")),
            Err(err) => return Err(step_failed("network filters", &err)),
        },
        Step::RemoveTree(dir) => {
            if remove_dir_tree_nofollow_status(dir)
                .map_err(|err| step_failed(&dir.display().to_string(), &err.to_string()))?
            {
                report.removed.push(dir.display().to_string());
            }
        }
        Step::RemoveFile(file) => {
            if remove_regular_file_nofollow_status(file)
                .map_err(|err| step_failed(&file.display().to_string(), &err.to_string()))?
            {
                report.removed.push(file.display().to_string());
            }
        }
        Step::RemovePackage(candidates) => {
            let mut removed = false;
            for (query, remove) in candidates {
                if host.run_argv(query) == Ok(0) {
                    require_success(remove, host)?;
                    report.removed.push(format!("the {BRAND_NAME} package"));
                    removed = true;
                    break;
                }
            }
            if !removed {
                report.notes.push(format!(
                    "No package manager lists {BRAND_NAME}, so no package was removed."
                ));
            }
        }
        Step::RemoveMsi {
            key,
            value,
            passthrough,
        } => match host.registry_value(key, value) {
            Some(code) => {
                let mut argv = vec![
                    "/x".to_owned(),
                    code,
                    "/qn".to_owned(),
                    "/norestart".to_owned(),
                ];
                argv.extend(passthrough.iter().cloned());
                match host.run("msiexec.exe", &argv) {
                    Ok(0 | 3010) => report.removed.push(format!("the {BRAND_NAME} package")),
                    Ok(code) => return Err(step_failed("msiexec", &format!("exited {code}"))),
                    Err(err) => return Err(step_failed("msiexec", &err)),
                }
            }
            None => report.notes.push(format!(
                "Windows lists no {BRAND_NAME} product, so no package was removed."
            )),
        },
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn wait_for_service_stopped(
    service: &str,
    timeout_ms: u64,
    poll_ms: u64,
    host: &dyn Host,
) -> Result<(), UninstallError> {
    let timeout = Duration::from_millis(timeout_ms);
    let poll = Duration::from_millis(poll_ms.max(1));
    let start = host.monotonic_time();
    loop {
        let state = host
            .windows_service_state(service)
            .map_err(|err| step_failed(service, &err))?;
        if matches!(
            state,
            WindowsServiceState::Stopped | WindowsServiceState::NotInstalled
        ) {
            return Ok(());
        }
        let remaining = timeout.checked_sub(host.monotonic_time().saturating_sub(start));
        match remaining {
            Some(rem) if !rem.is_zero() => host.sleep(poll.min(rem)),
            _ => {
                return Err(step_failed(
                    service,
                    &format!(
                        "service did not reach STOPPED within {timeout_ms} ms (last state: {})",
                        state.label()
                    ),
                ));
            }
        }
    }
}

fn require_success(argv: &[String], host: &dyn Host) -> Result<(), UninstallError> {
    match host.run_argv(argv) {
        Ok(0) => Ok(()),
        Ok(code) => Err(step_failed(&argv.join(" "), &format!("exited {code}"))),
        Err(err) => Err(step_failed(&argv.join(" "), &err)),
    }
}

fn step_failed(what: &str, detail: &str) -> UninstallError {
    UninstallError::Step(format!("{what}: {detail}"))
}

fn print_report(report: &UninstallReport, json: bool) {
    if json {
        println!(
            "{}",
            serde_json::json!({
                "apiVersion": API_VERSION,
                "type": UNINSTALL_TYPE,
                "data": report,
            })
        );
        return;
    }
    for line in &report.restored {
        println!("Restored {line}");
    }
    for line in &report.removed {
        println!("Removed {line}");
    }
    for line in &report.notes {
        println!("Note: {line}");
    }
    if report.kept_data {
        println!(
            "{BRAND_NAME} is removed. Your data is kept, so a reinstall finds this device again."
        );
    } else {
        println!("{BRAND_NAME} is removed from this machine.");
    }
}

#[cfg(test)]
#[path = "uninstall_tests.rs"]
mod tests;
