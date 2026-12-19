// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The read-only install descriptor a package carries beside its programs, and how the endpoint
//! names the way it was installed (`docs/design/24` section 3, `docs/design/11` section 7).

use std::path::Path;

use serde::Serialize;

use crate::endpoint::PlatformKind;
use crate::install_layout::{
    InstallLayout, MAX_INSTALL_META_BYTES, UpdateAuthorityKind, parse_update_authority_toml,
    read_bounded_regular_file, strip_toml_comment, unquote_toml_scalar,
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

/// Reads the descriptor in the directory of `exe_path`. A file that is not a small regular file,
/// or that names no valid method and authority, is [`DescriptorState::Invalid`].
#[must_use]
pub fn read_descriptor_beside(exe_path: &Path) -> DescriptorState {
    let Some(path) = exe_path.parent().map(|dir| dir.join(DESCRIPTOR_FILENAME)) else {
        return DescriptorState::Absent;
    };
    if std::fs::symlink_metadata(&path).is_err() {
        return DescriptorState::Absent;
    }
    read_bounded_regular_file(&path, MAX_INSTALL_META_BYTES)
        .and_then(|raw| parse_descriptor(&raw))
        .map_or(DescriptorState::Invalid, DescriptorState::Present)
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

/// Parses `install_method = "<method>"` and `[updates] authority = "<authority>"`; both are required.
#[must_use]
pub fn parse_descriptor(raw: &str) -> Option<InstallDescriptor> {
    let install_method = parse_install_method_toml(raw)?;
    let update_authority = parse_update_authority_toml(raw)?;
    Some(InstallDescriptor {
        install_method,
        update_authority,
    })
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

fn parse_install_method_toml(raw: &str) -> Option<InstallMethod> {
    let mut in_root = true;
    for raw_line in raw.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.starts_with('[') {
            in_root = false;
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if in_root && key.trim() == "install_method" {
            return InstallMethod::parse(&unquote_toml_scalar(value));
        }
    }
    None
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
