// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Host OS package installer invocation and Protected service confirmation for `grdr protect`.

use std::path::Path;
#[cfg(any(all(unix, not(target_os = "macos")), all(unix, test)))]
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::Duration;

use grdr_model::InstallProfile;
use grdr_model::enrolment::InstallModeRecord;
use grdr_wire::data_dirs::{
    install_mode_max_bytes, install_mode_record_path, install_profile_from_status_payload,
    parse_install_mode_record,
};
use grdr_wire::messages::LocalCommandKind;
use grdr_wire::peer_auth::Profile;

use crate::enrol::EnrolCliError;
use crate::protect_source::{HostPackagePlatform, VerifiedProtectPackage};

const CODE_ENROL_PROTECT_ACTIVATE: &str = "GRDR-ENROL-0008";

enum ProbeProtectedError {
    Unreachable(String),
    InvalidState(String),
}

#[cfg(any(all(unix, not(target_os = "macos")), all(unix, test)))]
struct AptHandoffGuard {
    dir: PathBuf,
}

#[cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinuxElevationMethod {
    DirectRoot,
    Pkexec,
    Sudo,
}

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
        let limits = crate::brand::cli_limits()
            .map_err(|e| activation_err(format!("load embedded limits: {e}")))?;
        poll_service_protected(
            limits.service_confirm_attempts,
            Duration::from_millis(limits.service_confirm_poll_delay_ms),
        )
    }
}

#[cfg(any(all(unix, not(target_os = "macos")), all(unix, test)))]
impl Drop for AptHandoffGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn format_exit_status_detail(code: Option<i32>) -> String {
    code.map_or_else(
        || "terminated by signal".to_owned(),
        |c| format!("exit code {c}"),
    )
}

#[cfg_attr(not(windows), allow(dead_code))]
fn classify_windows_installer_failure(code: Option<i32>) -> EnrolCliError {
    let detail = format_exit_status_detail(code);
    match code {
        Some(1602 | 1223) => refused_activate_err(format!(
            "Windows Installer cancelled by the user ({detail})"
        )),
        Some(5 | 740 | 1625) => refused_activate_err(format!(
            "Windows Installer refused due to insufficient privileges or policy ({detail})"
        )),
        _ => activation_err(format!("Windows Installer did not complete ({detail})")),
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn classify_macos_installer_failure(code: Option<i32>, is_root: bool) -> EnrolCliError {
    let detail = format_exit_status_detail(code);
    match code {
        Some(126 | 77) => refused_activate_err(
            "macOS installer authorization was cancelled or refused; re-run with administrator privileges"
                .to_owned(),
        ),
        _ if is_root => activation_err(format!(
            "macOS installer failed while running as root ({detail})"
        )),
        _ => activation_err(format!("macOS installer did not complete ({detail})")),
    }
}

#[cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]
fn classify_linux_installer_failure(
    tool_label: &str,
    method: LinuxElevationMethod,
    code: Option<i32>,
) -> EnrolCliError {
    let detail = format_exit_status_detail(code);
    match method {
        LinuxElevationMethod::Pkexec => match code {
            Some(126) => refused_activate_err(format!(
                "`pkexec` authorization was dismissed or refused for {tool_label} ({detail}); re-run with administrator privileges"
            )),
            Some(127) => refused_activate_err(format!(
                "`pkexec` could not authorize {tool_label} ({detail}); re-run with `sudo` or as root"
            )),
            _ => activation_err(format!(
                "{tool_label} failed after `pkexec` elevation ({detail}); inspect package manager output"
            )),
        },
        LinuxElevationMethod::Sudo => match code {
            Some(126) => refused_activate_err(format!(
                "`sudo` refused permission to execute {tool_label} ({detail}); re-run with administrator privileges"
            )),
            _ => activation_err(format!(
                "{tool_label} failed after `sudo` elevation ({detail}); check sudo authorization and package manager output"
            )),
        },
        LinuxElevationMethod::DirectRoot => activation_err(format!(
            "{tool_label} failed while running as root ({detail}); inspect package manager output"
        )),
    }
}

fn activation_err(msg: impl Into<String>) -> EnrolCliError {
    EnrolCliError::ProtectActivationFailed(msg.into())
}

fn refused_activate_err(msg: impl Into<String>) -> EnrolCliError {
    EnrolCliError::ProtectRefused {
        code: CODE_ENROL_PROTECT_ACTIVATE,
        detail: msg.into(),
    }
}

fn map_installer_spawn_err(label: &str, err: &std::io::Error) -> EnrolCliError {
    if err.kind() == std::io::ErrorKind::PermissionDenied
        || (cfg!(windows) && err.raw_os_error() == Some(740))
    {
        refused_activate_err(format!("launch {label} refused: {err}"))
    } else {
        activation_err(format!("launch {label}: {err}"))
    }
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
        .map_err(|e| map_installer_spawn_err("Windows Installer (`msiexec.exe`)", &e))?;
    drop(exe_handle);
    if !status.success() {
        return Err(classify_windows_installer_failure(status.code()));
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
                .ok_or_else(|| {
                    refused_activate_err(
                        "elevated privileges are required (`osascript` unavailable); re-run with `sudo`",
                    )
                })?;
        Command::new(osascript)
            .args([
                "-e",
                "on run argv",
                "-e",
                "try",
                "-e",
                "do shell script \"/usr/sbin/installer -pkg \" & quoted form of item 1 of argv & \" -target /\" with administrator privileges",
                "-e",
                "on error errMsg number errNum",
                "-e",
                "if errNum is -128 or errNum is -60005 or errNum is -60006 then do shell script \"exit 126\"",
                "-e",
                "error errMsg number errNum",
                "-e",
                "end try",
                "-e",
                "end run",
                path_str,
            ])
            .status()
    }
    .map_err(|e| map_installer_spawn_err("macOS installer", &e))?;

    if !status.success() {
        return Err(classify_macos_installer_failure(status.code(), is_root));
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
    let (tool_candidates, args): (&[&str], Vec<&str>) = match platform {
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
    let (status, method) = run_elevated_linux_tool(&tool, &args, "Linux package installer")?;

    if !status.success() {
        return Err(classify_linux_installer_failure(
            "Linux package installer",
            method,
            status.code(),
        ));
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
fn run_elevated_linux_tool(
    tool: &Path,
    args: &[&str],
    label: &str,
) -> Result<(std::process::ExitStatus, LinuxElevationMethod), EnrolCliError> {
    let tool_str = tool
        .to_str()
        .ok_or_else(|| activation_err("system package manager path must be valid UTF-8"))?;
    let (status, method) = if is_effective_root() {
        (
            Command::new(tool).args(args).status(),
            LinuxElevationMethod::DirectRoot,
        )
    } else if let Some(pkexec) =
        grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/pkexec"])
    {
        let mut full_args = Vec::with_capacity(args.len().saturating_add(1));
        full_args.push(tool_str);
        full_args.extend_from_slice(args);
        (
            Command::new(pkexec).args(&full_args).status(),
            LinuxElevationMethod::Pkexec,
        )
    } else if let Some(sudo) =
        grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/sudo"])
    {
        let mut full_args = Vec::with_capacity(args.len().saturating_add(1));
        full_args.push(tool_str);
        full_args.extend_from_slice(args);
        (
            Command::new(sudo).args(&full_args).status(),
            LinuxElevationMethod::Sudo,
        )
    } else {
        return Err(refused_activate_err(
            "elevated privileges are required to install the system package; re-run with `sudo`",
        ));
    };
    let exit_status = status.map_err(|e| map_installer_spawn_err(label, &e))?;
    Ok((exit_status, method))
}

#[cfg(any(all(unix, not(target_os = "macos")), all(unix, test)))]
fn stage_apt_deb_for_handoff(
    verified_deb: &Path,
) -> Result<(AptHandoffGuard, PathBuf), EnrolCliError> {
    use std::os::unix::fs::PermissionsExt as _;

    let handoff_dir = std::env::temp_dir().join(format!(
        "grdr-apt-handoff-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::fs_safe::reject_symlinks_on_existing_prefixes(&handoff_dir)
        .map_err(|e| activation_err(format!("unsafe apt deb handoff parent: {e}")))?;
    crate::fs_safe::ensure_safe_dir_all(&handoff_dir, false)
        .map_err(|e| activation_err(format!("create apt deb handoff dir: {e}")))?;
    let guard = AptHandoffGuard {
        dir: handoff_dir.clone(),
    };
    let dir_handle = grdr_peer_os::fs_open::open_nofollow_dir(&handoff_dir)
        .map_err(|e| activation_err(format!("open apt deb handoff dir: {e}")))?;
    grdr_peer_os::fs_open::restrict_dir_mode_value(&dir_handle, 0o755)
        .map_err(|e| activation_err(format!("set apt handoff dir permissions: {e}")))?;
    drop(dir_handle);

    let deb_dest = handoff_dir.join("package.deb");
    let limits = crate::airgap_limits::airgap_limits()
        .map_err(|e| activation_err(format!("load artefact limits: {e}")))?;
    let bytes = crate::fs_safe::read_bounded_regular(verified_deb, limits.max_artefact_bytes)
        .map_err(|e| activation_err(format!("read verified `.deb`: {e}")))?;
    crate::fs_safe::atomic_write_bytes(&deb_dest, &bytes, false)
        .map_err(|e| activation_err(format!("stage verified `.deb` for apt-get: {e}")))?;
    let file_handle = grdr_peer_os::fs_open::open_nofollow_file(
        &deb_dest,
        grdr_peer_os::fs_open::OpenNofollowAccess::ReadOnly,
        0o644,
    )
    .map_err(|e| activation_err(format!("open staged `.deb` handle: {e}")))?;
    file_handle
        .set_permissions(std::fs::Permissions::from_mode(0o644))
        .map_err(|e| activation_err(format!("set apt `.deb` permissions: {e}")))?;
    drop(file_handle);
    Ok((guard, deb_dest))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn run_apt_deb_with_verified_handoff(verified_deb: &Path) -> Result<(), EnrolCliError> {
    let (_guard, deb_dest) = stage_apt_deb_for_handoff(verified_deb)?;
    let deb_str = deb_dest
        .to_str()
        .ok_or_else(|| activation_err("staged `.deb` path must be valid UTF-8"))?;
    let apt = grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/apt-get"])
        .ok_or_else(|| {
            activation_err("system package manager `/usr/bin/apt-get` is unavailable")
        })?;
    let (status, method) =
        run_elevated_linux_tool(&apt, &["install", "-y", deb_str], "`/usr/bin/apt-get`")?;
    if !status.success() {
        return Err(classify_linux_installer_failure(
            "`apt-get`",
            method,
            status.code(),
        ));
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
    let max_bytes = install_mode_max_bytes().map_err(|e| format!("load embedded limits: {e}"))?;
    let bytes = if require_trusted_owner {
        grdr_peer_os::fs_open::read_trusted_file_bounded(path, true, max_bytes).map_err(|e| {
            format!(
                "read protected install mode record `{}`: {e}",
                path.display()
            )
        })?
    } else {
        crate::fs_safe::read_bounded_regular(path, max_bytes).map_err(|e| {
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

    #[test]
    fn installer_permission_errors_map_uniformly_to_protect_refused() {
        let perm_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        assert!(matches!(
            map_installer_spawn_err("installer", &perm_err),
            EnrolCliError::ProtectRefused {
                code: CODE_ENROL_PROTECT_ACTIVATE,
                ..
            }
        ));
        let not_found = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
        assert!(matches!(
            map_installer_spawn_err("installer", &not_found),
            EnrolCliError::ProtectActivationFailed(_)
        ));
        #[cfg(windows)]
        {
            let elev_err = std::io::Error::from_raw_os_error(740);
            assert!(matches!(
                map_installer_spawn_err("msiexec.exe", &elev_err),
                EnrolCliError::ProtectRefused {
                    code: CODE_ENROL_PROTECT_ACTIVATE,
                    ..
                }
            ));
        }

        for code in [1602, 1223, 5, 740, 1625] {
            assert!(matches!(
                classify_windows_installer_failure(Some(code)),
                EnrolCliError::ProtectRefused {
                    code: CODE_ENROL_PROTECT_ACTIVATE,
                    ..
                }
            ));
        }
        assert!(matches!(
            classify_windows_installer_failure(Some(1603)),
            EnrolCliError::ProtectActivationFailed(_)
        ));

        assert!(matches!(
            classify_macos_installer_failure(Some(126), false),
            EnrolCliError::ProtectRefused {
                code: CODE_ENROL_PROTECT_ACTIVATE,
                ..
            }
        ));
        assert!(matches!(
            classify_macos_installer_failure(Some(1), true),
            EnrolCliError::ProtectActivationFailed(ref msg) if msg.contains("while running as root")
        ));

        for pk_code in [126, 127] {
            assert!(matches!(
                classify_linux_installer_failure(
                    "`apt-get`",
                    LinuxElevationMethod::Pkexec,
                    Some(pk_code)
                ),
                EnrolCliError::ProtectRefused {
                    code: CODE_ENROL_PROTECT_ACTIVATE,
                    ..
                }
            ));
        }
        assert!(matches!(
            classify_linux_installer_failure("`apt-get`", LinuxElevationMethod::Pkexec, Some(100)),
            EnrolCliError::ProtectActivationFailed(ref msg) if msg.contains("after `pkexec` elevation") && !msg.contains("re-run with administrator privileges")
        ));
        assert!(matches!(
            classify_linux_installer_failure("`apt-get`", LinuxElevationMethod::DirectRoot, Some(100)),
            EnrolCliError::ProtectActivationFailed(ref msg) if msg.contains("while running as root") && !msg.contains("administrator privileges")
        ));
        assert!(matches!(
            classify_linux_installer_failure("`apt-get`", LinuxElevationMethod::Sudo, Some(126)),
            EnrolCliError::ProtectRefused {
                code: CODE_ENROL_PROTECT_ACTIVATE,
                ..
            }
        ));
        assert!(matches!(
            classify_linux_installer_failure("`apt-get`", LinuxElevationMethod::Sudo, Some(1)),
            EnrolCliError::ProtectActivationFailed(ref msg) if msg.contains("after `sudo` elevation")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn stage_apt_deb_for_handoff_sets_explicit_modes_and_refuses_symlinks() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-apt-stage-{}", uuid::Uuid::now_v7().simple()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::fs_safe::ensure_safe_dir_all(&dir, true).expect("create test dir");

        let src_deb = dir.join("source.deb");
        std::fs::write(&src_deb, b"deb-payload").expect("write source deb");
        let link_deb = dir.join("link.deb");
        symlink(&src_deb, &link_deb).expect("create symlink deb");
        assert!(matches!(
            stage_apt_deb_for_handoff(&link_deb),
            Err(EnrolCliError::ProtectActivationFailed(_))
        ));

        let (guard, staged_deb) = stage_apt_deb_for_handoff(&src_deb).expect("stage deb");
        let dir_mode = std::fs::symlink_metadata(&guard.dir)
            .expect("handoff dir meta")
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::symlink_metadata(&staged_deb)
            .expect("staged deb meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o755);
        assert_eq!(file_mode, 0o644);
        assert_eq!(
            std::fs::read(&staged_deb).expect("read staged deb"),
            b"deb-payload"
        );

        let handoff_path = guard.dir.clone();
        drop(guard);
        assert!(!handoff_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
