// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Host OS package installer invocation and Protected service confirmation for `grdr protect`.

use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

use grdr_model::InstallProfile;
use grdr_model::enrolment::{INSTALL_MODE_SCHEMA_VERSION, InstallModeRecord};
use grdr_wire::data_dirs::{
    INSTALL_MODE_MAX_BYTES, install_mode_record_path, install_profile_from_status_payload,
    parse_install_mode_record,
};
use grdr_wire::messages::LocalCommandKind;
use grdr_wire::peer_auth::Profile;
use jiff::Timestamp;

use crate::enrol::EnrolCliError;
use crate::protect_source::{HostPackagePlatform, VerifiedProtectPackage};

const SERVICE_CONFIRM_ATTEMPTS: usize = 30;
const SERVICE_CONFIRM_POLL_DELAY: Duration = Duration::from_millis(250);

/// Boundary for executing the verified OS installer and confirming service Protected mode.
pub trait ProtectHost {
    fn run_package_installer(&self, package: &VerifiedProtectPackage) -> Result<(), EnrolCliError>;
    fn confirm_service_protected(&self) -> Result<InstallModeRecord, EnrolCliError>;
}

/// Real OS host implementation for `grdr protect`.
pub struct OsProtectHost;

impl ProtectHost for OsProtectHost {
    fn run_package_installer(&self, package: &VerifiedProtectPackage) -> Result<(), EnrolCliError> {
        run_os_package_installer(&package.installer_path, package.platform)
    }

    fn confirm_service_protected(&self) -> Result<InstallModeRecord, EnrolCliError> {
        poll_service_protected(SERVICE_CONFIRM_ATTEMPTS, SERVICE_CONFIRM_POLL_DELAY)
    }
}

fn activation_err(msg: impl Into<String>) -> EnrolCliError {
    EnrolCliError::ProtectActivationFailed(msg.into())
}

fn strip_windows_verbatim_prefix(path: &Path) -> String {
    let raw = path.display().to_string();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        raw
    }
}

#[cfg(windows)]
fn run_os_package_installer(
    path: &Path,
    platform: HostPackagePlatform,
) -> Result<(), EnrolCliError> {
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};

    if platform != HostPackagePlatform::Windows {
        return Err(activation_err(
            "expected a `.msi` installer package on Windows",
        ));
    }
    let sys32 = grdr_peer_os::windows_system_directory()
        .map_err(|e| activation_err(format!("locate Windows system directory: {e}")))?;
    let msiexec = Path::new(&sys32).join("msiexec.exe");
    let exe_handle = open_nofollow_file(&msiexec, OpenNofollowAccess::ExecuteImage, 0o600)
        .map_err(|e| activation_err(format!("open msiexec.exe: {e}")))?;
    verify_open_file_trust(&exe_handle, true)
        .map_err(|e| activation_err(format!("verify msiexec.exe trust: {e}")))?;

    let msi_arg = strip_windows_verbatim_prefix(path);
    if msi_arg.contains('\0') {
        return Err(activation_err("installer path contains NUL byte"));
    }
    let status = Command::new(&msiexec)
        .args(["/i", &msi_arg])
        .status()
        .map_err(|e| activation_err(format!("launch Windows Installer (`msiexec.exe`): {e}")))?;
    drop(exe_handle);
    if !status.success() {
        let detail = status.code().map_or_else(
            || "terminated by signal".to_owned(),
            |c| format!("exit code {c}"),
        );
        return Err(activation_err(format!(
            "Windows Installer did not complete ({detail})"
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn run_os_package_installer(
    path: &Path,
    platform: HostPackagePlatform,
) -> Result<(), EnrolCliError> {
    if platform != HostPackagePlatform::MacOs {
        return Err(activation_err("expected a `.pkg` package on macOS"));
    }
    let path_str = path
        .to_str()
        .ok_or_else(|| activation_err("installer path must be valid UTF-8"))?;
    let is_root = is_effective_root();
    let status = if is_root {
        let installer = grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/sbin/installer"])
            .ok_or_else(|| activation_err("pinned `/usr/sbin/installer` is unavailable"))?;
        Command::new(installer)
            .args(["-pkg", path_str, "-target", "/"])
            .status()
    } else {
        let osascript =
            grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/osascript"])
                .ok_or_else(|| activation_err("pinned `/usr/bin/osascript` is unavailable"))?;
        Command::new(osascript)
            .args([
                "-e",
                "on run argv",
                "-e",
                "do shell script \"/usr/sbin/installer -pkg \" & quoted form of item 1 of argv & \" -target /\" with administrator privileges",
                "-e",
                "end run",
                path_str,
            ])
            .status()
    }
    .map_err(|e| activation_err(format!("launch macOS installer: {e}")))?;

    if !status.success() {
        let detail = status.code().map_or_else(
            || "terminated by signal".to_owned(),
            |c| format!("exit code {c}"),
        );
        return Err(activation_err(format!(
            "macOS installer did not complete ({detail})"
        )));
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn run_os_package_installer(
    path: &Path,
    platform: HostPackagePlatform,
) -> Result<(), EnrolCliError> {
    let path_str = path
        .to_str()
        .ok_or_else(|| activation_err("installer path must be valid UTF-8"))?;
    let (tool_candidates, mut args): (&[&str], Vec<&str>) = match platform {
        HostPackagePlatform::LinuxDeb => {
            if let Some(apt) =
                grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/apt-get"])
            {
                let _ = apt;
                (&["/usr/bin/apt-get"], vec!["install", "-y", path_str])
            } else {
                (&["/usr/bin/dpkg"], vec!["-i", path_str])
            }
        }
        HostPackagePlatform::LinuxRpm => {
            if let Some(dnf) = grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/dnf"])
            {
                let _ = dnf;
                (&["/usr/bin/dnf"], vec!["install", "-y", path_str])
            } else {
                (&["/usr/bin/rpm"], vec!["-Uvh", path_str])
            }
        }
        HostPackagePlatform::Windows | HostPackagePlatform::MacOs => {
            return Err(activation_err(
                "expected a `.deb` or `.rpm` package on Linux",
            ));
        }
    };

    let tool =
        grdr_peer_os::fs_open::resolve_pinned_posix_binary(tool_candidates).ok_or_else(|| {
            activation_err("system package manager (`apt-get`/`dpkg`/`dnf`/`rpm`) is unavailable")
        })?;
    let tool_str = tool
        .to_str()
        .ok_or_else(|| activation_err("system package manager path must be valid UTF-8"))?;

    let status = if is_effective_root() {
        Command::new(&tool).args(&args).status()
    } else if let Some(pkexec) =
        grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/pkexec"])
    {
        let mut full_args = Vec::with_capacity(args.len().saturating_add(1));
        full_args.push(tool_str);
        full_args.append(&mut args);
        Command::new(pkexec).args(&full_args).status()
    } else if let Some(sudo) =
        grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/sudo"])
    {
        let mut full_args = Vec::with_capacity(args.len().saturating_add(1));
        full_args.push(tool_str);
        full_args.append(&mut args);
        Command::new(sudo).args(&full_args).status()
    } else {
        return Err(activation_err(
            "cannot elevate package install (`pkexec` and `sudo` unavailable); re-run as root",
        ));
    }
    .map_err(|e| activation_err(format!("launch Linux package installer: {e}")))?;

    if !status.success() {
        let detail = status.code().map_or_else(
            || "terminated by signal".to_owned(),
            |c| format!("exit code {c}"),
        );
        return Err(activation_err(format!(
            "Linux package install did not complete ({detail})"
        )));
    }
    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn run_os_package_installer(
    _path: &Path,
    _platform: HostPackagePlatform,
) -> Result<(), EnrolCliError> {
    let _ = strip_windows_verbatim_prefix;
    Err(activation_err(
        "system package installation is unsupported on this operating system",
    ))
}

#[cfg(unix)]
fn is_effective_root() -> bool {
    grdr_peer_os::unix_path::current_effective_ids().is_some_and(|(euid, _)| euid == 0)
}

fn poll_service_protected(
    attempts: usize,
    delay: Duration,
) -> Result<InstallModeRecord, EnrolCliError> {
    let mut last_err =
        String::from("`grdr-daemon` did not respond on the Protected local endpoint");
    for attempt in 0..attempts {
        match probe_service_protected_once() {
            Ok(record) => return Ok(record),
            Err(err) => last_err = err,
        }
        if attempt.saturating_add(1) < attempts {
            thread::sleep(delay);
        }
    }
    Err(activation_err(format!(
        "system package installed, but the service has not confirmed Protected mode ({last_err}). Run `grdr doctor --profile protected`."
    )))
}

fn probe_service_protected_once() -> Result<InstallModeRecord, String> {
    let (_budget, timeout) = crate::brand::ipc_budget_ms().map_err(|e| e.to_string())?;
    let resp = crate::status::query_local_command(
        LocalCommandKind::Status,
        "",
        Vec::new(),
        Profile::Protected,
        None,
        timeout,
    )
    .map_err(|e| e.into_message())?;
    if !resp.ok {
        return Err(format!("{}: {}", resp.error_code, resp.message));
    }
    match install_profile_from_status_payload(&resp.payload) {
        Some(InstallProfile::Protected) => {}
        Some(InstallProfile::User) => {
            return Err("service responded on Protected endpoint with `user` mode".to_owned());
        }
        None => {
            return Err("service status response did not report `install_profile`".to_owned());
        }
    }
    Ok(extract_install_mode_from_status_and_disk(&resp.payload))
}

pub(crate) fn extract_install_mode_from_status_and_disk(payload: &[u8]) -> InstallModeRecord {
    if let Some(path) = install_mode_record_path(Profile::Protected)
        && let Ok(bytes) =
            grdr_peer_os::fs_open::read_trusted_file_bounded(&path, true, INSTALL_MODE_MAX_BYTES)
        && let Ok(record) = parse_install_mode_record(&bytes)
        && record.install_profile == InstallProfile::Protected
    {
        return record;
    }
    let parsed: serde_json::Value = serde_json::from_slice(payload).unwrap_or_default();
    let device_id = parsed
        .get("device_id")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown-device")
        .to_owned();
    let daemon_version = parsed
        .get("daemon_version")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_owned();
    InstallModeRecord {
        schema_version: INSTALL_MODE_SCHEMA_VERSION.to_owned(),
        install_profile: InstallProfile::Protected,
        device_id,
        daemon_version,
        updated_at: Timestamp::now(),
    }
}
