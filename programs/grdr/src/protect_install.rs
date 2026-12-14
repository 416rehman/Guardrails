// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Host OS package installer invocation and Protected service confirmation for `grdr protect`.

use std::path::Path;
#[cfg(all(unix, not(target_os = "macos")))]
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::Duration;

use grdr_model::InstallProfile;
use grdr_model::enrolment::InstallModeRecord;
use grdr_wire::data_dirs::{
    INSTALL_MODE_MAX_BYTES, install_mode_record_path, install_profile_from_status_payload,
    parse_install_mode_record,
};
use grdr_wire::messages::LocalCommandKind;
use grdr_wire::peer_auth::Profile;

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

const CODE_ENROL_PROTECT_ACTIVATE: &str = "GRDR-ENROL-0008";

enum ProbeProtectedError {
    Unreachable(String),
    InvalidState(String),
}

fn activation_err(msg: impl Into<String>) -> EnrolCliError {
    EnrolCliError::ProtectActivationFailed(msg.into())
}

#[cfg(windows)]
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
    if platform == HostPackagePlatform::LinuxDeb
        && let Some(_apt) =
            grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/apt-get"])
    {
        return run_apt_deb_with_verified_handoff(path);
    }
    let path_str = path
        .to_str()
        .ok_or_else(|| activation_err("installer path must be valid UTF-8"))?;
    let (tool_candidates, mut args): (&[&str], Vec<&str>) = match platform {
        HostPackagePlatform::LinuxDeb => (&["/usr/bin/dpkg"], vec!["-i", path_str]),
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
    Err(activation_err(
        "system package installation is unsupported on this operating system",
    ))
}

#[cfg(unix)]
fn is_effective_root() -> bool {
    grdr_peer_os::unix_path::current_effective_ids().is_some_and(|(euid, _)| euid == 0)
}

#[cfg(all(unix, not(target_os = "macos")))]
struct AptHandoffGuard {
    dir: PathBuf,
}

#[cfg(all(unix, not(target_os = "macos")))]
impl Drop for AptHandoffGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn run_apt_deb_with_verified_handoff(verified_deb: &Path) -> Result<(), EnrolCliError> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

    let handoff_dir = std::env::temp_dir().join(format!(
        "grdr-apt-handoff-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o755);
    builder
        .create(&handoff_dir)
        .map_err(|e| activation_err(format!("create apt deb handoff dir: {e}")))?;
    let _guard = AptHandoffGuard {
        dir: handoff_dir.clone(),
    };
    let deb_dest = handoff_dir.join("package.deb");
    std::fs::copy(verified_deb, &deb_dest)
        .map_err(|e| activation_err(format!("stage verified `.deb` for apt-get: {e}")))?;
    std::fs::set_permissions(&deb_dest, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| activation_err(format!("set apt `.deb` permissions: {e}")))?;

    let deb_str = deb_dest
        .to_str()
        .ok_or_else(|| activation_err("staged `.deb` path must be valid UTF-8"))?;
    let apt = grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/apt-get"])
        .ok_or_else(|| {
            activation_err("system package manager `/usr/bin/apt-get` is unavailable")
        })?;
    let apt_str = apt
        .to_str()
        .ok_or_else(|| activation_err("`/usr/bin/apt-get` path must be valid UTF-8"))?;
    let status = if is_effective_root() {
        Command::new(&apt).args(["install", "-y", deb_str]).status()
    } else if let Some(pkexec) =
        grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/pkexec"])
    {
        Command::new(pkexec)
            .args([apt_str, "install", "-y", deb_str])
            .status()
    } else if let Some(sudo) =
        grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/sudo"])
    {
        Command::new(sudo)
            .args([apt_str, "install", "-y", deb_str])
            .status()
    } else {
        return Err(EnrolCliError::ProtectRefused {
            code: CODE_ENROL_PROTECT_ACTIVATE,
            detail:
                "elevated privileges are required to install the system package; re-run with `sudo`"
                    .to_owned(),
        });
    };
    let status = status.map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            EnrolCliError::ProtectRefused {
                code: CODE_ENROL_PROTECT_ACTIVATE,
                detail: format!("launch `/usr/bin/apt-get` refused: {e}"),
            }
        } else {
            activation_err(format!("launch `/usr/bin/apt-get`: {e}"))
        }
    })?;
    if !status.success() {
        return Err(activation_err(format!(
            "`apt-get` failed with status {status}; re-run with administrator privileges"
        )));
    }
    Ok(())
}

fn poll_service_protected(
    attempts: usize,
    delay: Duration,
) -> Result<InstallModeRecord, EnrolCliError> {
    let mut last_err = ProbeProtectedError::Unreachable(String::from(
        "`grdr-daemon` did not respond on the Protected local endpoint",
    ));
    for attempt in 0..attempts {
        match probe_service_protected_once() {
            Ok(record) => return Ok(record),
            Err(err) => last_err = err,
        }
        if attempt.saturating_add(1) < attempts {
            thread::sleep(delay);
        }
    }
    match last_err {
        ProbeProtectedError::Unreachable(msg) => Err(EnrolCliError::ProtectUnreachable {
            code: CODE_ENROL_PROTECT_ACTIVATE,
            detail: format!(
                "system package installed, but Protected service endpoint is unreachable ({msg}). Run `grdr doctor --profile protected`."
            ),
        }),
        ProbeProtectedError::InvalidState(msg) => Err(activation_err(format!(
            "system package installed, but the service has not confirmed Protected mode ({msg}). Run `grdr doctor --profile protected`."
        ))),
    }
}

fn probe_service_protected_once() -> Result<InstallModeRecord, ProbeProtectedError> {
    let (_budget, timeout) = crate::brand::ipc_budget_ms()
        .map_err(|e| ProbeProtectedError::InvalidState(e.to_string()))?;
    let resp = crate::status::query_local_command(
        LocalCommandKind::Status,
        "",
        Vec::new(),
        Profile::Protected,
        None,
        timeout,
    )
    .map_err(|e| ProbeProtectedError::Unreachable(e.into_message()))?;
    if !resp.ok {
        return Err(ProbeProtectedError::InvalidState(format!(
            "{}: {}",
            resp.error_code, resp.message
        )));
    }
    match install_profile_from_status_payload(&resp.payload) {
        Some(InstallProfile::Protected) => {}
        Some(InstallProfile::User) => {
            return Err(ProbeProtectedError::InvalidState(
                "service responded on Protected endpoint with `user` mode".to_owned(),
            ));
        }
        None => {
            return Err(ProbeProtectedError::InvalidState(
                "service status response did not report `install_profile`".to_owned(),
            ));
        }
    }
    extract_install_mode_from_status_and_disk(&resp.payload)
        .map_err(ProbeProtectedError::InvalidState)
}

pub(crate) fn extract_install_mode_from_status_and_disk(
    payload: &[u8],
) -> Result<InstallModeRecord, String> {
    let path = install_mode_record_path(Profile::Protected).ok_or_else(|| {
        "protected install mode record path is unavailable on this platform".to_owned()
    })?;
    extract_install_mode_from_record_path(&path, payload, true)
}

pub(crate) fn extract_install_mode_from_record_path(
    path: &Path,
    payload: &[u8],
    require_trusted_owner: bool,
) -> Result<InstallModeRecord, String> {
    if install_profile_from_status_payload(payload) != Some(InstallProfile::Protected) {
        return Err("service status response did not report Protected mode".to_owned());
    }
    let bytes = if require_trusted_owner {
        grdr_peer_os::fs_open::read_trusted_file_bounded(path, true, INSTALL_MODE_MAX_BYTES)
            .map_err(|e| {
                format!(
                    "read protected install mode record `{}`: {e}",
                    path.display()
                )
            })?
    } else {
        crate::fs_safe::read_bounded_regular(path, INSTALL_MODE_MAX_BYTES).map_err(|e| {
            format!(
                "read protected install mode record `{}`: {e}",
                path.display()
            )
        })?
    };
    let record = parse_install_mode_record(&bytes).map_err(|e| {
        format!(
            "parse protected install mode record `{}`: {e}",
            path.display()
        )
    })?;
    if record.install_profile != InstallProfile::Protected {
        return Err(format!(
            "install mode record `{}` reports `{:?}`, expected Protected",
            path.display(),
            record.install_profile
        ));
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::enrolment::INSTALL_MODE_SCHEMA_VERSION;
    use grdr_wire::data_dirs::encode_install_mode_record;
    use jiff::Timestamp;

    #[test]
    fn extract_install_mode_requires_valid_protected_record_without_fabrication() {
        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-protect-mode-rec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::fs_safe::ensure_safe_dir_all(&dir, false).expect("create test dir");
        let rec_path = dir.join("mode-record.json");
        let payload =
            br#"{"install_profile":"protected","device_id":"dev-x","daemon_version":"0.9.9"}"#;

        let missing = extract_install_mode_from_record_path(&rec_path, payload, false);
        assert!(
            missing.is_err(),
            "missing record must fail without fallback"
        );

        std::fs::write(&rec_path, b"not-json").expect("write bad json");
        let corrupt = extract_install_mode_from_record_path(&rec_path, payload, false);
        assert!(corrupt.is_err(), "corrupt record must fail");

        let user_rec = InstallModeRecord {
            schema_version: INSTALL_MODE_SCHEMA_VERSION.to_owned(),
            install_profile: InstallProfile::User,
            device_id: "dev-user".to_owned(),
            daemon_version: "0.9.9".to_owned(),
            updated_at: Timestamp::now(),
        };
        std::fs::write(
            &rec_path,
            encode_install_mode_record(&user_rec).expect("encode"),
        )
        .expect("write user record");
        let wrong_profile = extract_install_mode_from_record_path(&rec_path, payload, false);
        assert!(
            wrong_profile.is_err(),
            "user record must not confirm Protected"
        );

        let prot_rec = InstallModeRecord {
            schema_version: INSTALL_MODE_SCHEMA_VERSION.to_owned(),
            install_profile: InstallProfile::Protected,
            device_id: "dev-disk-1".to_owned(),
            daemon_version: "1.2.3".to_owned(),
            updated_at: Timestamp::now(),
        };
        std::fs::write(
            &rec_path,
            encode_install_mode_record(&prot_rec).expect("encode"),
        )
        .expect("write protected record");
        let valid = extract_install_mode_from_record_path(&rec_path, payload, false)
            .expect("valid protected record");
        assert_eq!(valid.install_profile, InstallProfile::Protected);
        assert_eq!(valid.device_id, "dev-disk-1");
        assert_eq!(valid.daemon_version, "1.2.3");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
