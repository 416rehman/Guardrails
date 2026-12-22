// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Per-OS runners that hand the verified package to the host installer: `msiexec` on Windows,
//! `installer` on macOS and the distribution package manager on Linux.

#[cfg(not(target_os = "macos"))]
use std::path::Path;
use std::process::Command;

use super::{activation_err, refused_activate_err};
use crate::enrol::EnrolCliError;
use crate::protect_source::{HostPackagePlatform, VerifiedProtectPackage};

/// Runs as root: copies the package into a root-owned directory, re-checks its SHA-256 there and
/// only then starts the installer, so a package swapped after verification never runs elevated.
/// Arguments: scratch base, package path, expected SHA-256, extension, then the installer command
/// in which `@PKG@` stands for the verified copy.
#[cfg_attr(not(unix), allow(dead_code))]
const VERIFIED_INSTALL_SCRIPT: &str = r#"set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 022
base=$1; src=$2; want=$3; ext=$4
shift 4
if [ -L "$src" ] || [ ! -f "$src" ]; then
  echo "package source must be a regular non-symlink file" >&2
  exit 65
fi
dir=$(mktemp -d "$base/grdr-protect.XXXXXX")
trap 'rm -rf "$dir"' EXIT HUP INT TERM
chmod 755 "$dir"
pkg="$dir/package.$ext"
cp -- "$src" "$pkg"
chmod 644 "$pkg"
if [ -x /usr/bin/sha256sum ]; then got=$(/usr/bin/sha256sum "$pkg"); else got=$(/usr/bin/shasum -a 256 "$pkg"); fi
got=${got%% *}
if [ "$got" != "$want" ]; then
  echo "package digest changed after verification" >&2
  exit 65
fi
for arg in "$@"; do
  shift
  if [ "$arg" = "@PKG@" ]; then set -- "$@" "$pkg"; else set -- "$@" "$arg"; fi
done
"$@"
"#;

#[cfg(unix)]
const DIGEST_CHANGED_EXIT: i32 = 65;

#[cfg(all(unix, not(target_os = "macos")))]
const ROOT_SCRATCH_BASE: &str = "/var/tmp";
#[cfg(target_os = "macos")]
const ROOT_SCRATCH_BASE: &str = "/private/var/tmp";

#[cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LinuxElevationMethod {
    DirectRoot,
    Pkexec,
    Sudo,
}

fn format_exit_status_detail(code: Option<i32>) -> String {
    code.map_or_else(
        || "terminated by signal".to_owned(),
        |c| format!("exit code {c}"),
    )
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn classify_windows_installer_failure(code: Option<i32>) -> EnrolCliError {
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
pub(super) fn classify_macos_installer_failure(code: Option<i32>, is_root: bool) -> EnrolCliError {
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
pub(super) fn classify_linux_installer_failure(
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

pub(super) fn map_installer_spawn_err(label: &str, err: &std::io::Error) -> EnrolCliError {
    if err.kind() == std::io::ErrorKind::PermissionDenied
        || (cfg!(windows) && err.raw_os_error() == Some(740))
    {
        refused_activate_err(format!("launch {label} refused: {err}"))
    } else {
        activation_err(format!("launch {label}: {err}"))
    }
}

/// Fails closed when the elevated step reports that the package no longer matches its digest.
#[cfg(unix)]
fn digest_changed_err(code: Option<i32>) -> Option<EnrolCliError> {
    (code == Some(DIGEST_CHANGED_EXIT)).then(|| {
        EnrolCliError::ProtectVerificationFailed(
            "the package changed after it was verified; nothing was installed".to_owned(),
        )
    })
}

#[cfg(unix)]
fn is_effective_root() -> bool {
    grdr_peer_os::unix_path::current_effective_ids().is_some_and(|(euid, _)| euid == 0)
}

#[cfg(unix)]
fn verified_install_args<'a>(
    base: &'a str,
    package: &'a VerifiedProtectPackage,
    path_str: &'a str,
    ext: &'a str,
    installer: &[&'a str],
) -> Vec<&'a str> {
    let mut args = vec![
        "-c",
        VERIFIED_INSTALL_SCRIPT,
        "grdr-protect",
        base,
        path_str,
        package.package_sha256.as_str(),
        ext,
    ];
    args.extend_from_slice(installer);
    args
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

/// Holds the package open for reading only (no writers, renamers or deleters) and re-hashes the
/// bytes through that handle, so the file `msiexec` reads is the one that was verified.
#[cfg(windows)]
fn pin_verified_msi(package: &VerifiedProtectPackage) -> Result<std::fs::File, EnrolCliError> {
    use std::io::Read as _;

    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};

    let mut handle = open_nofollow_file(
        &package.installer_path,
        OpenNofollowAccess::ExecuteImage,
        0o600,
    )
    .map_err(|e| activation_err(format!("open verified package: {e}")))?;
    let limits = crate::airgap_limits::airgap_limits()
        .map_err(|e| activation_err(format!("load artefact limits: {e}")))?;
    let mut bytes = Vec::new();
    (&mut handle)
        .take(limits.max_artefact_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| activation_err(format!("read verified package: {e}")))?;
    let actual = grdr_update::canonical_sha256(&bytes);
    if !grdr_crypto::constant_time_eq(actual.as_bytes(), package.package_sha256.as_bytes()) {
        return Err(EnrolCliError::ProtectVerificationFailed(
            "the package changed after it was verified; nothing was installed".to_owned(),
        ));
    }
    Ok(handle)
}

#[cfg(windows)]
pub(super) fn run_os_package_installer(
    package: &VerifiedProtectPackage,
) -> Result<(), EnrolCliError> {
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};

    if package.platform != HostPackagePlatform::Windows {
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
    let package_handle = pin_verified_msi(package)?;

    let msi_arg = strip_windows_verbatim_prefix(&package.installer_path);
    if msi_arg.contains('\0') {
        return Err(activation_err("installer path contains NUL byte"));
    }
    let status = Command::new(&msiexec)
        .args(["/i", &msi_arg])
        .status()
        .map_err(|e| map_installer_spawn_err("Windows Installer (`msiexec.exe`)", &e))?;
    drop(package_handle);
    drop(exe_handle);
    if !status.success() {
        return Err(classify_windows_installer_failure(status.code()));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn run_os_package_installer(
    package: &VerifiedProtectPackage,
) -> Result<(), EnrolCliError> {
    if package.platform != HostPackagePlatform::MacOs {
        return Err(activation_err("expected a `.pkg` package on macOS"));
    }
    let path_str = package
        .installer_path
        .to_str()
        .ok_or_else(|| activation_err("installer path must be valid UTF-8"))?;
    let installer = grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/sbin/installer"])
        .ok_or_else(|| activation_err("pinned `/usr/sbin/installer` is unavailable"))?;
    let installer_str = installer
        .to_str()
        .ok_or_else(|| activation_err("installer path must be valid UTF-8"))?;
    let is_root = is_effective_root();
    let script_args = verified_install_args(
        ROOT_SCRATCH_BASE,
        package,
        path_str,
        "pkg",
        &[installer_str, "-pkg", "@PKG@", "-target", "/"],
    );
    let sh = grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/bin/sh"])
        .ok_or_else(|| activation_err("pinned `/bin/sh` is unavailable"))?;
    let status = if is_root {
        Command::new(sh).args(&script_args).status()
    } else {
        let osascript =
            grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/osascript"])
                .ok_or_else(|| {
                    refused_activate_err(
                        "elevated privileges are required (`osascript` unavailable); re-run with `sudo`",
                    )
                })?;
        let sh_str = sh
            .to_str()
            .ok_or_else(|| activation_err("shell path must be valid UTF-8"))?;
        let mut cmd = Command::new(osascript);
        cmd.args([
            "-e",
            "on run argv",
            "-e",
            "try",
            "-e",
            "set cmd to quoted form of item 1 of argv",
            "-e",
            "repeat with i from 2 to count of argv",
            "-e",
            "set cmd to cmd & \" \" & quoted form of item i of argv",
            "-e",
            "end repeat",
            "-e",
            "do shell script cmd with administrator privileges",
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
            sh_str,
        ]);
        cmd.args(&script_args);
        cmd.status()
    }
    .map_err(|e| map_installer_spawn_err("macOS installer", &e))?;

    if !status.success() {
        return Err(digest_changed_err(status.code())
            .unwrap_or_else(|| classify_macos_installer_failure(status.code(), is_root)));
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(super) fn run_os_package_installer(
    package: &VerifiedProtectPackage,
) -> Result<(), EnrolCliError> {
    let path_str = package
        .installer_path
        .to_str()
        .ok_or_else(|| activation_err("installer path must be valid UTF-8"))?;
    let (installer, ext, label): (Vec<&str>, &str, &str) = match package.platform {
        HostPackagePlatform::LinuxDeb => {
            if grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/apt-get"]).is_some() {
                (
                    vec!["/usr/bin/apt-get", "install", "-y", "@PKG@"],
                    "deb",
                    "`apt-get`",
                )
            } else {
                (vec!["/usr/bin/dpkg", "-i", "@PKG@"], "deb", "`dpkg`")
            }
        }
        HostPackagePlatform::LinuxRpm => {
            if grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/usr/bin/dnf"]).is_some() {
                (
                    vec!["/usr/bin/dnf", "install", "-y", "@PKG@"],
                    "rpm",
                    "`dnf`",
                )
            } else {
                (vec!["/usr/bin/rpm", "-Uvh", "@PKG@"], "rpm", "`rpm`")
            }
        }
        HostPackagePlatform::Windows | HostPackagePlatform::MacOs => {
            return Err(activation_err(
                "expected a `.deb` or `.rpm` package on Linux",
            ));
        }
    };
    let manager = installer
        .first()
        .copied()
        .ok_or_else(|| activation_err("no system package manager command"))?;
    grdr_peer_os::fs_open::resolve_pinned_posix_binary(&[manager]).ok_or_else(|| {
        activation_err("system package manager (`apt-get`/`dpkg`/`dnf`/`rpm`) is unavailable")
    })?;
    let sh = grdr_peer_os::fs_open::resolve_pinned_posix_binary(&["/bin/sh", "/usr/bin/sh"])
        .ok_or_else(|| activation_err("pinned `/bin/sh` is unavailable"))?;
    let script_args = verified_install_args(ROOT_SCRATCH_BASE, package, path_str, ext, &installer);
    let (status, method) = run_elevated_linux_tool(&sh, &script_args, label)?;

    if !status.success() {
        return Err(digest_changed_err(status.code())
            .unwrap_or_else(|| classify_linux_installer_failure(label, method, status.code())));
    }
    Ok(())
}

#[cfg(not(any(windows, unix)))]
pub(super) fn run_os_package_installer(
    _package: &VerifiedProtectPackage,
) -> Result<(), EnrolCliError> {
    Err(activation_err(
        "system package installation is unsupported on this operating system",
    ))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrol::CODE_ENROL_PROTECT_ACTIVATE;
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

    #[cfg(windows)]
    #[test]
    fn pinned_msi_blocks_writers_and_rejects_a_swapped_file() {
        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-pinned-msi-{}", uuid::Uuid::now_v7().simple()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::fs_safe::ensure_safe_dir_all(&dir, true).expect("test dir");
        let path = dir.join("package.msi");
        std::fs::write(&path, b"msi-bytes").expect("write package");
        let package = VerifiedProtectPackage {
            installer_path: path.clone(),
            platform: HostPackagePlatform::Windows,
            package_sha256: grdr_update::canonical_sha256(b"msi-bytes"),
            source_label: "package file",
            source_display: String::new(),
            verification_detail: String::new(),
            expected_version: None,
            pending_commit: None,
            _staging: None,
        };

        let handle = pin_verified_msi(&package).expect("pin verified package");
        assert!(
            std::fs::OpenOptions::new().write(true).open(&path).is_err(),
            "no writer may open a pinned package"
        );
        assert!(
            std::fs::remove_file(&path).is_err(),
            "a pinned package cannot be deleted"
        );
        assert!(
            std::fs::rename(&path, dir.join("other.msi")).is_err(),
            "a pinned package cannot be renamed away"
        );
        drop(handle);

        std::fs::write(&path, b"swapped-bytes").expect("swap package");
        assert!(matches!(
            pin_verified_msi(&package),
            Err(EnrolCliError::ProtectVerificationFailed(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verified_install_script_pins_path_and_rejects_symlinks_before_copy() {
        let path_pos = VERIFIED_INSTALL_SCRIPT
            .find("PATH=/usr/sbin:/usr/bin:/sbin:/bin")
            .expect("script must pin PATH");
        let guard_pos = VERIFIED_INSTALL_SCRIPT
            .find(r#"if [ -L "$src" ] || [ ! -f "$src" ]; then"#)
            .expect("script must reject symlink or non-regular source");
        let cp_pos = VERIFIED_INSTALL_SCRIPT
            .find(r#"cp -- "$src" "$pkg""#)
            .expect("script copies source");
        assert!(path_pos < guard_pos);
        assert!(guard_pos < cp_pos);
        assert!(VERIFIED_INSTALL_SCRIPT.contains("/usr/bin/sha256sum"));
        assert!(VERIFIED_INSTALL_SCRIPT.contains("/usr/bin/shasum"));
    }

    #[cfg(unix)]
    mod verified_install_script {
        use super::super::VERIFIED_INSTALL_SCRIPT;
        use std::process::Command;

        fn run(
            base: &std::path::Path,
            src: &std::path::Path,
            want: &str,
            marker: &std::path::Path,
        ) -> Option<i32> {
            let record = format!("cat \"$0\" > '{}'", marker.display());
            Command::new("/bin/sh")
                .args(["-c", VERIFIED_INSTALL_SCRIPT, "grdr-protect"])
                .arg(base)
                .arg(src)
                .arg(want)
                .arg("deb")
                .args(["/bin/sh", "-c", &record, "@PKG@"])
                .status()
                .expect("run script")
                .code()
        }

        #[test]
        fn installs_only_a_copy_whose_digest_matches_and_cleans_up() {
            let dir = crate::fs_safe::private_test_base_dir().join(format!(
                "grdr-verified-install-{}",
                uuid::Uuid::now_v7().simple()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            crate::fs_safe::ensure_safe_dir_all(&dir, true).expect("test dir");
            let base = dir.join("base");
            crate::fs_safe::ensure_safe_dir_all(&base, true).expect("base dir");
            let src = dir.join("pkg.deb");
            std::fs::write(&src, b"verified-bytes").expect("write package");
            let good = grdr_update::canonical_sha256(b"verified-bytes");
            let marker = dir.join("ran");

            assert_eq!(run(&base, &src, &good, &marker), Some(0));
            assert_eq!(
                std::fs::read(&marker).expect("installer saw package"),
                b"verified-bytes"
            );
            assert_eq!(
                std::fs::read_dir(&base).expect("base").count(),
                0,
                "copy removed"
            );

            std::fs::remove_file(&marker).expect("reset marker");
            std::fs::write(&src, b"swapped-after-verification").expect("swap package");
            assert_eq!(
                run(&base, &src, &good, &marker),
                Some(super::super::DIGEST_CHANGED_EXIT)
            );
            assert!(
                !marker.exists(),
                "a swapped package must never reach the installer"
            );
            assert_eq!(
                std::fs::read_dir(&base).expect("base").count(),
                0,
                "copy removed"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
