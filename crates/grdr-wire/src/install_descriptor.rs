// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The read-only install descriptor a package carries beside its programs, and how the endpoint
//! names the way it was installed (`docs/design/24` section 3, `docs/design/11` section 7).

use std::path::Path;

use serde::Serialize;

use crate::endpoint::PlatformKind;
use crate::install_layout::{
    BoundedReadError, InstallLayout, MAX_INSTALL_META_BYTES, UpdateAuthorityKind,
    read_bounded_regular_file_checked, strip_toml_comment,
};

/// File name of the descriptor, written by the MSIX renderer (`deploy/packaging/msix/contents.toml`).
pub const DESCRIPTOR_FILENAME: &str = "install-descriptor.toml";

const CARGO_TARGET_DIR: &str = "target";

/// How the programs on this machine arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallMethod {
    Msix,
    Msi,
    Archive,
    Source,
    Unknown,
}

/// What a package declares about itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallDescriptor {
    pub install_method: InstallMethod,
    pub update_authority: UpdateAuthorityKind,
}

/// The result of looking for a descriptor beside a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorState {
    Absent,
    Present(InstallDescriptor),
    Invalid,
}

impl InstallMethod {
    /// Stable lowercase token used in the descriptor and in `grdr doctor --json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Msix => "msix",
            Self::Msi => "msi",
            Self::Archive => "archive",
            Self::Source => "source",
            Self::Unknown => "unknown",
        }
    }

    /// A method a package may declare; `unknown` is never declared.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "msix" => Some(Self::Msix),
            "msi" => Some(Self::Msi),
            "archive" => Some(Self::Archive),
            "source" => Some(Self::Source),
            _ => None,
        }
    }
}

impl DescriptorState {
    #[must_use]
    pub const fn descriptor(self) -> Option<InstallDescriptor> {
        match self {
            Self::Present(descriptor) => Some(descriptor),
            Self::Absent | Self::Invalid => None,
        }
    }
}

/// Returns whether `package_full_name` starts with `<expected_package_name>_` and has a non-empty suffix.
#[must_use]
pub fn matches_brand_package_identity(
    package_full_name: &str,
    expected_package_name: &str,
) -> bool {
    let expected = expected_package_name.trim();
    if expected.is_empty() {
        return false;
    }
    let prefix_len = expected.len();
    let Some((head, tail)) = package_full_name
        .get(..prefix_len)
        .zip(package_full_name.get(prefix_len..))
    else {
        return false;
    };
    head.eq_ignore_ascii_case(expected)
        && tail.strip_prefix('_').is_some_and(|rest| !rest.is_empty())
}

/// Returns whether `package_full_name` matches the embedded brand's `os_identity.windows_package_name`.
#[must_use]
pub fn has_verified_brand_package_identity(package_full_name: Option<&str>) -> bool {
    let Some(full_name) = package_full_name else {
        return false;
    };
    grdr_schema::brand::embedded().ok().is_some_and(|brand| {
        matches_brand_package_identity(full_name, &brand.os_identity.windows_package_name)
    })
}

/// Reads the descriptor in the directory of `exe_path`. Only `NotFound` is [`DescriptorState::Absent`];
/// permission, symlink/reparse, IO, size, and parse errors fail closed to [`DescriptorState::Invalid`].
#[must_use]
pub fn read_descriptor_beside(exe_path: &Path) -> DescriptorState {
    let Some(path) = exe_path.parent().map(|dir| dir.join(DESCRIPTOR_FILENAME)) else {
        return DescriptorState::Absent;
    };
    match read_bounded_regular_file_checked(&path, MAX_INSTALL_META_BYTES) {
        Ok(raw) => {
            parse_descriptor(&raw).map_or(DescriptorState::Invalid, DescriptorState::Present)
        }
        Err(BoundedReadError::NotFound) => DescriptorState::Absent,
        Err(BoundedReadError::Invalid) => DescriptorState::Invalid,
    }
}

/// The authority the package beside `exe_path` fixes for its own updates. A descriptor that
/// cannot be read fixes `managed`, so a damaged package never has its binaries rewritten.
#[must_use]
pub fn packaged_update_authority(exe_path: &Path) -> Option<UpdateAuthorityKind> {
    match read_descriptor_beside(exe_path) {
        DescriptorState::Present(descriptor) => Some(descriptor.update_authority),
        DescriptorState::Invalid => Some(UpdateAuthorityKind::Managed),
        DescriptorState::Absent => None,
    }
}

/// Strictly parses root `install_method` and `[updates] authority` with no extra sections, keys,
/// or duplicates. `msix` must pair with `managed`.
#[must_use]
pub fn parse_descriptor(raw: &str) -> Option<InstallDescriptor> {
    let mut section = "";
    let mut seen_updates = false;
    let mut install_method: Option<InstallMethod> = None;
    let mut update_authority: Option<UpdateAuthorityKind> = None;

    for raw_line in raw.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let name = rest.strip_suffix(']')?.trim();
            if name != "updates" || seen_updates {
                return None;
            }
            seen_updates = true;
            section = "updates";
            continue;
        }
        let (raw_key, raw_value) = line.split_once('=')?;
        let key = raw_key.trim();
        let scalar = parse_strict_toml_string(raw_value)?;
        match (section, key) {
            ("", "install_method") if install_method.is_none() => {
                install_method = Some(InstallMethod::parse(scalar)?);
            }
            ("updates", "authority") if update_authority.is_none() => {
                update_authority = Some(UpdateAuthorityKind::parse(scalar)?);
            }
            _ => return None,
        }
    }

    let install_method = install_method?;
    let update_authority = update_authority?;
    if install_method == InstallMethod::Msix && update_authority != UpdateAuthorityKind::Managed {
        return None;
    }
    Some(InstallDescriptor {
        install_method,
        update_authority,
    })
}

fn parse_strict_toml_string(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return (!inner.contains('"') && !inner.contains('\\')).then_some(inner);
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return (!inner.contains('\'')).then_some(inner);
    }
    None
}

/// How the programs at `exe_path` were installed: what a package declares, else what the layout shows.
#[must_use]
pub fn detect_install_method(
    exe_path: &Path,
    layout: &InstallLayout,
    descriptor: DescriptorState,
) -> InstallMethod {
    if let Some(declared) = descriptor.descriptor() {
        return declared.install_method;
    }
    let Some(exe_dir) = exe_path.parent() else {
        return InstallMethod::Unknown;
    };
    if layout.is_system_or_slot_exe_dir(exe_dir) {
        return match layout.platform {
            PlatformKind::Windows => InstallMethod::Msi,
            PlatformKind::Linux | PlatformKind::MacOs => InstallMethod::Unknown,
        };
    }
    if layout.is_installed_exe_dir(exe_dir) {
        return InstallMethod::Archive;
    }
    let in_cargo_target = exe_dir
        .ancestors()
        .skip(1)
        .take(2)
        .any(|dir| dir.file_name().is_some_and(|name| name == CARGO_TARGET_DIR));
    if in_cargo_target {
        InstallMethod::Source
    } else {
        InstallMethod::Unknown
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::install_layout::{BrandInstallNames, install_layout_for};

    const MSIX_DESCRIPTOR: &str =
        "# package\ninstall_method = \"msix\"\n\n[updates]\nauthority = \"managed\"\n";

    fn layout(platform: PlatformKind) -> InstallLayout {
        install_layout_for(
            platform,
            &BrandInstallNames {
                namespace: "grdr".to_owned(),
                windows_program_dir: "Guardrails ADR".to_owned(),
                windows_data_dir: "grdr".to_owned(),
            },
        )
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("grdr-descriptor-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn parses_the_package_descriptor() {
        assert_eq!(
            parse_descriptor(MSIX_DESCRIPTOR),
            Some(InstallDescriptor {
                install_method: InstallMethod::Msix,
                update_authority: UpdateAuthorityKind::Managed,
            })
        );
    }

    #[test]
    fn methods_serialise_as_their_tokens() {
        for method in [
            InstallMethod::Msix,
            InstallMethod::Msi,
            InstallMethod::Archive,
            InstallMethod::Source,
            InstallMethod::Unknown,
        ] {
            assert_eq!(
                serde_json::to_value(method).expect("method json"),
                serde_json::Value::String(method.as_str().to_owned())
            );
        }
    }

    #[test]
    fn a_descriptor_needs_both_a_method_and_an_authority() {
        assert_eq!(parse_descriptor("install_method = \"msix\"\n"), None);
        assert_eq!(
            parse_descriptor("[updates]\nauthority = \"managed\"\n"),
            None
        );
        assert_eq!(
            parse_descriptor("install_method = \"deb\"\n[updates]\nauthority = \"managed\"\n"),
            None
        );
        assert_eq!(
            parse_descriptor("install_method = \"unknown\"\n[updates]\nauthority = \"managed\"\n"),
            None
        );
        assert_eq!(
            parse_descriptor("[updates]\ninstall_method = \"msix\"\nauthority = \"managed\"\n"),
            None
        );
        for invalid in [
            "install_method = \"msix\"\nextra = \"1\"\n[updates]\nauthority = \"managed\"\n",
            "install_method = \"msix\"\n[updates]\nauthority = \"managed\"\nchannel = \"stable\"\n",
            "install_method = \"msix\"\n[extra]\nk = \"v\"\n[updates]\nauthority = \"managed\"\n",
            "install_method = \"msix\"\ninstall_method = \"msix\"\n[updates]\nauthority = \"managed\"\n",
            "install_method = \"msix\"\n[updates]\nauthority = \"managed\"\n[updates]\nauthority = \"managed\"\n",
            "install_method = \"msix\"\n[updates]\nauthority = \"managed\"\nauthority = \"managed\"\n",
            "install_method = msix\n[updates]\nauthority = \"managed\"\n",
            "install_method = \"msix\" trailing\n[updates]\nauthority = \"managed\"\n",
            "install_method = \"msix\"\n[updates]\nauthority = \"self\"\n",
            "install_method = \"msix\"\n[updates]\nauthority = \"image\"\n",
            "install_method = \"msix\"\n[updates] junk\nauthority = \"managed\"\n",
        ] {
            assert_eq!(parse_descriptor(invalid), None, "must reject: {invalid:?}");
        }
    }

    #[test]
    fn brand_package_identity_requires_prefix_underscore_and_suffix() {
        assert!(matches_brand_package_identity(
            "Vendor.Product_1.0.0.0_x64__abc",
            "Vendor.Product"
        ));
        assert!(matches_brand_package_identity(
            "vendor.product_1.0.0.0_x64__abc",
            "Vendor.Product"
        ));
        for wrong in [
            "Vendor.Product",
            "Vendor.Product_",
            "Vendor.ProductEvil_1.0.0.0_x64__abc",
            "Other.Product_1.0.0.0_x64__abc",
            "",
        ] {
            assert!(
                !matches_brand_package_identity(wrong, "Vendor.Product"),
                "must reject: {wrong:?}"
            );
        }
        assert!(!matches_brand_package_identity("Vendor.Product_1.0", ""));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_descriptor_is_invalid() {
        let dir = scratch("symlink");
        let target = dir.join("real.toml");
        fs::write(&target, MSIX_DESCRIPTOR).expect("target");
        std::os::unix::fs::symlink(&target, dir.join(DESCRIPTOR_FILENAME)).expect("symlink");
        assert_eq!(
            read_descriptor_beside(&dir.join("grdr-daemon")),
            DescriptorState::Invalid
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_reparse_or_unreadable_descriptor_fails_closed() {
        let dir = scratch("win-invalid");
        let target = dir.join("real.toml");
        fs::write(&target, MSIX_DESCRIPTOR).expect("target");
        let link = dir.join(DESCRIPTOR_FILENAME);
        if std::os::windows::fs::symlink_file(&target, &link).is_ok() {
            assert_eq!(
                read_descriptor_beside(&dir.join("grdr-daemon.exe")),
                DescriptorState::Invalid
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_absent_present_and_invalid_descriptors_beside_the_program() {
        let dir = scratch("read");
        let exe = dir.join("grdr-daemon.exe");
        assert_eq!(read_descriptor_beside(&exe), DescriptorState::Absent);
        fs::write(dir.join(DESCRIPTOR_FILENAME), MSIX_DESCRIPTOR).expect("descriptor");
        assert_eq!(
            read_descriptor_beside(&exe),
            DescriptorState::Present(InstallDescriptor {
                install_method: InstallMethod::Msix,
                update_authority: UpdateAuthorityKind::Managed,
            })
        );
        fs::write(dir.join(DESCRIPTOR_FILENAME), "install_method = \"msix\"\n").expect("partial");
        assert_eq!(read_descriptor_beside(&exe), DescriptorState::Invalid);
        fs::write(dir.join(DESCRIPTOR_FILENAME), vec![b'#'; 128 * 1024]).expect("oversized");
        assert_eq!(read_descriptor_beside(&exe), DescriptorState::Invalid);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_package_fixes_its_authority_and_a_damaged_one_is_managed() {
        let dir = scratch("authority");
        let exe = dir.join("grdr-daemon.exe");
        assert_eq!(packaged_update_authority(&exe), None);
        fs::write(
            dir.join(DESCRIPTOR_FILENAME),
            "install_method = \"archive\"\n[updates]\nauthority = \"self\"\n",
        )
        .expect("descriptor");
        assert_eq!(
            packaged_update_authority(&exe),
            Some(UpdateAuthorityKind::SelfManaged)
        );
        fs::write(dir.join(DESCRIPTOR_FILENAME), "garbage").expect("damaged");
        assert_eq!(
            packaged_update_authority(&exe),
            Some(UpdateAuthorityKind::Managed)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_directory_in_place_of_the_descriptor_is_invalid() {
        let dir = scratch("dir");
        fs::create_dir(dir.join(DESCRIPTOR_FILENAME)).expect("directory");
        assert_eq!(
            read_descriptor_beside(&dir.join("grdr-daemon.exe")),
            DescriptorState::Invalid
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_declared_method_wins_over_the_layout() {
        let present =
            DescriptorState::Present(parse_descriptor(MSIX_DESCRIPTOR).expect("descriptor"));
        let exe = PathBuf::from("/usr/bin/grdr-daemon");
        assert_eq!(
            detect_install_method(&exe, &layout(PlatformKind::Linux), present),
            InstallMethod::Msix
        );
        assert_eq!(
            detect_install_method(&exe, &layout(PlatformKind::Linux), DescriptorState::Invalid),
            InstallMethod::Unknown
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_program_files_is_msi_and_a_user_bin_is_an_archive() {
        let win = layout(PlatformKind::Windows);
        let absent = DescriptorState::Absent;
        assert_eq!(
            detect_install_method(
                Path::new(r"C:\Program Files\Guardrails ADR\grdr.exe"),
                &win,
                absent
            ),
            InstallMethod::Msi
        );
        assert_eq!(
            detect_install_method(
                Path::new(r"C:\Users\ada\AppData\Local\grdr\bin\grdr.exe"),
                &win,
                absent
            ),
            InstallMethod::Archive
        );
        assert_eq!(
            detect_install_method(Path::new(r"E:\repo\target\debug\grdr.exe"), &win, absent),
            InstallMethod::Source
        );
        assert_eq!(
            detect_install_method(Path::new(r"D:\tools\grdr.exe"), &win, absent),
            InstallMethod::Unknown
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_prefix_bin_is_an_archive_and_a_cargo_build_is_source() {
        let linux = layout(PlatformKind::Linux);
        let absent = DescriptorState::Absent;
        assert_eq!(
            detect_install_method(Path::new("/usr/bin/grdr"), &linux, absent),
            InstallMethod::Unknown
        );
        assert_eq!(
            detect_install_method(
                Path::new("/home/ada/.local/share/grdr/bin/grdr"),
                &linux,
                absent
            ),
            InstallMethod::Archive
        );
        assert_eq!(
            detect_install_method(Path::new("/repo/target/release/grdr"), &linux, absent),
            InstallMethod::Source
        );
        assert_eq!(
            detect_install_method(Path::new("/srv/unpacked/grdr"), &linux, absent),
            InstallMethod::Unknown
        );
    }
}
