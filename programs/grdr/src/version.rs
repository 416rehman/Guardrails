// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Installed component version inventory (`grdr version --json`) and read-only
//! local installation metadata inspection (`install.toml`, `slots.journal.json`,
//! `release-manifest.json`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use grdr_model::{InstallProfile, UpdateAuthority};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, is_admin_protected_dir, open_nofollow_file, verify_open_file_trust,
};
use grdr_peer_os::win_registry::read_windows_update_authority;
use grdr_wire::data_dirs::{current_platform, data_dirs};
use grdr_wire::install_descriptor::{
    DescriptorState, InstallMethod, has_verified_brand_package_identity, read_descriptor_beside,
};
use grdr_wire::install_layout::UpdateAuthorityKind as WireAuthorityKind;
use grdr_wire::install_settings::{default_update_authority, resolve_update_environment};
use grdr_wire::peer_auth::Profile as WireProfile;
use serde::{Deserialize, Serialize};

use crate::brand::brand_paths;
use crate::cli_contract::emit_json_success;
use crate::cli_term::{ExitStatusCode, TermKit, detect_install_profile};
use crate::egress::NetworkMode;
pub use crate::version_install::{
    load_local_install_config, load_local_install_config_for_protect,
};
use crate::version_install::{load_release_manifest_summary, load_slot_journal_summary};

pub const VERSION_SCHEMA_VERSION: &str = "grdr.version.v1";

pub const COMPONENT_CATALOG: &[ComponentSpec] = &[
    ComponentSpec {
        name: "grdr",
        role: "Endpoint CLI",
        core: true,
    },
    ComponentSpec {
        name: "grdr-daemon",
        role: "Endpoint supervision daemon",
        core: true,
    },
    ComponentSpec {
        name: "grdr-hook",
        role: "Agent hook shim",
        core: true,
    },
    ComponentSpec {
        name: "grdr-engine",
        role: "Policy and detection engine",
        core: true,
    },
    ComponentSpec {
        name: "grdr-uplink",
        role: "Fleet uplink worker",
        core: false,
    },
    ComponentSpec {
        name: "grdr-proxy",
        role: "Local proxy and MCP broker",
        core: false,
    },
    ComponentSpec {
        name: "grdr-updater",
        role: "Signed A/B slot updater",
        core: false,
    },
    ComponentSpec {
        name: "grdr-approve",
        role: "Native step-up confirmation helper",
        core: false,
    },
    ComponentSpec {
        name: "grdr-mcp",
        role: "MCP stdio relay",
        core: false,
    },
    ComponentSpec {
        name: "grdr-run",
        role: "Contained process launcher",
        core: false,
    },
    ComponentSpec {
        name: "grdr-tray",
        role: "System tray status helper",
        core: false,
    },
    ComponentSpec {
        name: "grdr-server",
        role: "Self-hosted control server",
        core: false,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentSpec {
    pub name: &'static str,
    pub role: &'static str,
    pub core: bool,
}

#[derive(Debug, Clone, Args)]
pub struct VersionCliArgs {
    #[arg(long, default_value_t = false)]
    pub json: bool,

    #[arg(long, default_value_t = false)]
    pub plain: bool,

    #[arg(long)]
    pub state_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateAuthorityKind {
    #[serde(rename = "self", alias = "self_managed")]
    SelfManaged,
    Managed,
    Image,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentInstallState {
    Installed,
    NotInstalled,
    Untrusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionSource {
    Compiled,
    DaemonIpc,
    ReleaseManifest,
    SlotJournal,
    BinaryPresent,
    NotInstalled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackDigestSummary {
    pub channel: String,
    pub active_version: String,
    pub active_generation: u64,
    pub active_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lkg_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lkg_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentVersionEntry {
    pub name: String,
    pub role: String,
    pub core: bool,
    pub install_state: ComponentInstallState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub version_source: VersionSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionReport {
    pub schema_version: String,
    pub cli_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<String>,
    pub os: String,
    pub arch: String,
    pub install_profile: InstallProfile,
    pub update_authority: UpdateAuthorityKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_slot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_floor: Option<u64>,
    pub pack_channels: Vec<PackDigestSummary>,
    pub components: Vec<ComponentVersionEntry>,
    #[serde(default)]
    pub project_root_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing_project_root_reason: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalInstallConfig {
    pub profile: Option<InstallProfile>,
    pub update_authority: Option<UpdateAuthorityKind>,
    pub network_mode: Option<NetworkMode>,
    pub network_allow: Vec<String>,
    pub updates_enabled: Option<bool>,
    pub consistent_snapshots: Option<bool>,
    pub update_sources: Vec<String>,
    pub update_sources_presence: grdr_wire::install_settings::UpdateSourcesPresence,
    pub update_sources_config_path: Option<String>,
    pub updates_root_fingerprint: Option<String>,
    pub project_root_path: Option<PathBuf>,
    pub config_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotJournalSummary {
    pub authority: UpdateAuthorityKind,
    pub active_slot: String,
    pub active_version: String,
    pub security_floor: u64,
    pub pack_channels: Vec<PackDigestSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseManifestSummary {
    pub bundle_version: String,
    pub component_versions: BTreeMap<String, String>,
}

impl UpdateAuthorityKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SelfManaged => "self",
            Self::Managed => "managed",
            Self::Image => "image",
        }
    }
}

pub fn handle_version_args(args: VersionCliArgs) -> ExitCode {
    let host_profile = detect_install_profile();
    let report = collect_version_report(host_profile, args.state_dir.as_deref(), None);

    if args.json {
        return emit_json_success("version.show", &report, None, ExitStatusCode::Success);
    }

    let term = TermKit::new(args.plain);
    let product = brand_paths().map_or(grdr_strings::BRAND_NAME, |p| p.product_name);
    println!("{product} {}", report.cli_version);
    println!(
        "{}",
        term.kv("Platform", &format!("{} / {}", report.os, report.arch))
    );
    println!(
        "{}",
        term.kv("Profile", &format!("{:?}", report.install_profile))
    );
    println!(
        "{}",
        term.kv("Update authority", report.update_authority.as_str())
    );
    if let Some(ref bundle) = report.bundle_version {
        println!("{}", term.kv("Bundle", bundle));
    }
    if let Some(ref slot) = report.active_slot {
        println!("{}", term.kv("Active slot", slot));
    }
    println!("Components:");
    for comp in &report.components {
        let state_str = match comp.install_state {
            ComponentInstallState::Installed => comp.version.as_deref().unwrap_or("installed"),
            ComponentInstallState::NotInstalled => "not installed",
            ComponentInstallState::Untrusted => "untrusted",
        };
        println!("  {:<14} {:<16} {}", comp.name, state_str, comp.role);
    }
    ExitStatusCode::Success.into_exit_code()
}

#[must_use]
pub fn collect_version_report(
    profile: InstallProfile,
    state_dir: Option<&Path>,
    daemon_version: Option<&str>,
) -> VersionReport {
    let data_dir = effective_data_dir(profile, state_dir);
    let env_auth = std::env::var("GRDR_UPDATE_AUTHORITY").ok();
    let registry_auth = read_windows_update_authority();
    let mut update_env = resolve_update_environment(
        profile,
        &data_dir,
        state_dir,
        registry_auth,
        env_auth.as_deref(),
    );
    if profile == InstallProfile::User
        && update_env.project_root_path.is_none()
        && let Some(sd) = state_dir
        && sd != data_dir
    {
        let fallback_env =
            resolve_update_environment(profile, sd, state_dir, registry_auth, env_auth.as_deref());
        if fallback_env.project_root_path.is_some() {
            update_env.project_root_path = fallback_env.project_root_path;
            update_env.missing_project_root_reason = None;
        }
    }
    let mut install_cfg = load_local_install_config(profile, state_dir);
    let env_override = env_auth
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<UpdateAuthority>().ok());
    if profile == InstallProfile::User
        && let Some(auth) = env_override
    {
        install_cfg.update_authority = Some(from_wire_authority(auth));
    } else if install_cfg.update_authority.is_none()
        && (update_env.settings.update_authority.is_some()
            || registry_auth.is_some()
            || env_override.is_some())
    {
        install_cfg.update_authority = Some(from_wire_authority(update_env.authority));
    }
    if let Ok(exe) = std::env::current_exe() {
        let descriptor = read_descriptor_beside(&exe);
        let verified_msix = has_verified_brand_package_identity(
            grdr_peer_os::win_package::current_package_full_name().as_deref(),
        );
        let admin_protected_exe = exe.parent().is_some_and(is_admin_protected_dir);
        apply_descriptor_authority(
            profile,
            &mut install_cfg,
            registry_auth,
            descriptor,
            verified_msix,
            admin_protected_exe,
        );
    } else if profile == InstallProfile::User
        && let Some(reg) = registry_auth
    {
        install_cfg.update_authority = Some(from_wire_authority(reg));
    }
    let slot_journal = load_slot_journal_summary(profile, state_dir);
    let manifest = load_release_manifest_summary(profile, state_dir);
    let bin_dir = std::env::current_exe()
        .ok()
        .and_then(|p| crate::version_install::canonical_exe_bin_dir(&p));
    let mut report = build_version_report_from_parts(
        profile,
        &install_cfg,
        slot_journal.as_ref(),
        manifest.as_ref(),
        bin_dir.as_deref(),
        daemon_version,
    );
    report.project_root_present = update_env.project_root_path.is_some();
    report.missing_project_root_reason = update_env.missing_project_root_reason;
    report
}

#[must_use]
pub fn build_version_report_from_parts(
    profile: InstallProfile,
    install_cfg: &LocalInstallConfig,
    slot_journal: Option<&SlotJournalSummary>,
    manifest: Option<&ReleaseManifestSummary>,
    bin_dir: Option<&Path>,
    daemon_version: Option<&str>,
) -> VersionReport {
    let update_authority = resolve_update_authority(profile, install_cfg, slot_journal);
    let protected = profile == InstallProfile::Protected;
    let components = COMPONENT_CATALOG
        .iter()
        .map(|spec| {
            inspect_component(
                spec,
                bin_dir,
                protected,
                daemon_version,
                manifest,
                slot_journal,
            )
        })
        .collect();

    VersionReport {
        schema_version: VERSION_SCHEMA_VERSION.to_owned(),
        cli_version: env!("CARGO_PKG_VERSION").to_owned(),
        bundle_version: manifest.map(|m| m.bundle_version.clone()),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        install_profile: profile,
        update_authority,
        active_slot: slot_journal.map(|j| j.active_slot.clone()),
        security_floor: slot_journal.map(|j| j.security_floor),
        pack_channels: slot_journal
            .map(|j| j.pack_channels.clone())
            .unwrap_or_default(),
        components,
        project_root_present: false,
        missing_project_root_reason: None,
    }
}

#[must_use]
pub fn resolve_update_authority(
    profile: InstallProfile,
    install_cfg: &LocalInstallConfig,
    slot_journal: Option<&SlotJournalSummary>,
) -> UpdateAuthorityKind {
    if let Some(auth) = install_cfg.update_authority {
        return auth;
    }
    if let Some(journal) = slot_journal {
        return journal.authority;
    }
    from_wire_authority(default_update_authority(profile, current_platform()))
}

fn apply_descriptor_authority(
    profile: InstallProfile,
    install_cfg: &mut LocalInstallConfig,
    registry_auth: Option<UpdateAuthority>,
    descriptor: DescriptorState,
    verified_msix: bool,
    admin_protected_exe: bool,
) {
    match descriptor {
        DescriptorState::Invalid => {
            install_cfg.update_authority = Some(UpdateAuthorityKind::Managed);
        }
        DescriptorState::Present(declared)
            if (declared.install_method == InstallMethod::Msix && verified_msix)
                || (declared.install_method != InstallMethod::Msix && admin_protected_exe) =>
        {
            install_cfg.update_authority =
                Some(from_wire_install_authority(declared.update_authority));
        }
        DescriptorState::Absent | DescriptorState::Present(_) => {
            if profile == InstallProfile::User
                && let Some(reg) = registry_auth
            {
                install_cfg.update_authority = Some(from_wire_authority(reg));
            }
        }
    }
}

const fn from_wire_install_authority(auth: WireAuthorityKind) -> UpdateAuthorityKind {
    match auth {
        WireAuthorityKind::SelfManaged => UpdateAuthorityKind::SelfManaged,
        WireAuthorityKind::Managed => UpdateAuthorityKind::Managed,
        WireAuthorityKind::Image => UpdateAuthorityKind::Image,
    }
}

const fn from_wire_authority(auth: UpdateAuthority) -> UpdateAuthorityKind {
    match auth {
        UpdateAuthority::SelfManaged => UpdateAuthorityKind::SelfManaged,
        UpdateAuthority::Managed => UpdateAuthorityKind::Managed,
        UpdateAuthority::Image => UpdateAuthorityKind::Image,
    }
}

fn effective_data_dir(profile: InstallProfile, state_dir: Option<&Path>) -> PathBuf {
    if profile == InstallProfile::User
        && let Some(sd) = state_dir
    {
        if sd.file_name().is_some_and(|n| n == "state")
            && let Some(parent) = sd.parent()
        {
            return parent.to_path_buf();
        }
        return sd.to_path_buf();
    }
    let wire_profile = match profile {
        InstallProfile::Protected => WireProfile::Protected,
        InstallProfile::User => WireProfile::User,
    };
    data_dirs(wire_profile)
        .map(|d| d.data_dir)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn inspect_component(
    spec: &ComponentSpec,
    bin_dir: Option<&Path>,
    protected: bool,
    daemon_version: Option<&str>,
    manifest: Option<&ReleaseManifestSummary>,
    slot_journal: Option<&SlotJournalSummary>,
) -> ComponentVersionEntry {
    if spec.name == "grdr" {
        let exe_path = std::env::current_exe()
            .ok()
            .map(|p| p.display().to_string());
        return ComponentVersionEntry {
            name: spec.name.to_owned(),
            role: spec.role.to_owned(),
            core: spec.core,
            install_state: ComponentInstallState::Installed,
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            version_source: VersionSource::Compiled,
            path: exe_path,
        };
    }

    let file_name = if cfg!(windows) {
        format!("{}.exe", spec.name)
    } else {
        spec.name.to_owned()
    };
    let candidate = bin_dir.map(|d| d.join(&file_name));
    let (install_state, resolved_path) = match candidate {
        Some(ref path) => match open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600) {
            Ok(file) => match verify_open_file_trust(&file, protected) {
                Ok(()) => (
                    ComponentInstallState::Installed,
                    Some(path.display().to_string()),
                ),
                Err(_) => (
                    ComponentInstallState::Untrusted,
                    Some(path.display().to_string()),
                ),
            },
            Err(_) => (ComponentInstallState::NotInstalled, None),
        },
        None => (ComponentInstallState::NotInstalled, None),
    };

    let (version, version_source) = resolve_component_version(
        spec.name,
        install_state,
        daemon_version,
        manifest,
        slot_journal,
    );

    ComponentVersionEntry {
        name: spec.name.to_owned(),
        role: spec.role.to_owned(),
        core: spec.core,
        install_state,
        version,
        version_source,
        path: resolved_path,
    }
}

fn resolve_component_version(
    name: &str,
    install_state: ComponentInstallState,
    daemon_version: Option<&str>,
    manifest: Option<&ReleaseManifestSummary>,
    slot_journal: Option<&SlotJournalSummary>,
) -> (Option<String>, VersionSource) {
    if name == "grdr-daemon"
        && let Some(ver) = daemon_version.map(str::trim).filter(|s| !s.is_empty())
    {
        return (Some(ver.to_owned()), VersionSource::DaemonIpc);
    }
    if install_state != ComponentInstallState::Installed {
        return (None, VersionSource::NotInstalled);
    }
    if let Some(ver) = manifest.and_then(|m| m.component_versions.get(name)) {
        return (Some(ver.clone()), VersionSource::ReleaseManifest);
    }
    if let Some(journal) = slot_journal {
        return (
            Some(journal.active_version.clone()),
            VersionSource::SlotJournal,
        );
    }
    (None, VersionSource::BinaryPresent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version_install::parse_install_toml_minimal;

    #[test]
    fn parses_install_toml_and_resolves_authority_and_manifest_versions() {
        let cfg = parse_install_toml_minimal(
            r#"
            profile = "protected"
            update_authority = "managed"
            [network]
            mode = "isolated"
            allow = [".airgap.test", "10.77.0.0/16"]
            [updates]
            enabled = false
            "#,
        );
        assert_eq!(cfg.profile, Some(InstallProfile::Protected));
        assert_eq!(cfg.update_authority, Some(UpdateAuthorityKind::Managed));
        assert_eq!(cfg.network_mode, Some(NetworkMode::Isolated));
        assert_eq!(cfg.network_allow, vec![".airgap.test", "10.77.0.0/16"]);
        assert_eq!(cfg.updates_enabled, Some(false));

        let manifest = ReleaseManifestSummary {
            bundle_version: "0.2.0".to_owned(),
            component_versions: BTreeMap::from([("grdr-daemon".to_owned(), "0.2.1".to_owned())]),
        };
        let report = build_version_report_from_parts(
            InstallProfile::Protected,
            &cfg,
            None,
            Some(&manifest),
            None,
            Some("0.2.2"),
        );
        assert_eq!(report.schema_version, VERSION_SCHEMA_VERSION);
        assert_eq!(report.update_authority, UpdateAuthorityKind::Managed);
        assert_eq!(report.bundle_version.as_deref(), Some("0.2.0"));
        let cli = report
            .components
            .iter()
            .find(|c| c.name == "grdr")
            .expect("grdr entry");
        assert_eq!(cli.install_state, ComponentInstallState::Installed);
        assert_eq!(cli.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
        let daemon = report
            .components
            .iter()
            .find(|c| c.name == "grdr-daemon")
            .expect("daemon entry");
        assert_eq!(daemon.version.as_deref(), Some("0.2.2"));
        assert_eq!(daemon.version_source, VersionSource::DaemonIpc);

        let dir = std::env::temp_dir().join(format!("grdr-ver-slots-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let slots_sub = dir.join("updater-slots");
        std::fs::create_dir_all(&slots_sub).expect("slots subdir");
        std::fs::write(
            slots_sub.join("slots.journal.json"),
            r#"{"journal":{"authority":"managed","security_floor":3,"active":{"slot":"slot_a","version":"0.4.2"},"pack_channels":{}}}"#,
        )
        .expect("write slots.journal.json");
        let loaded = load_slot_journal_summary(InstallProfile::User, Some(&dir))
            .expect("loads updater-slots/slots.journal.json");
        assert_eq!(loaded.authority, UpdateAuthorityKind::Managed);
        assert_eq!(loaded.security_floor, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn canonical_exe_bin_dir_resolves_homebrew_style_symlink_target_dir() {
        let root = std::env::temp_dir().join(format!("grdr-sym-bin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cellar_bin = root.join("Cellar/grdr/0.1.0/bin");
        let brew_bin = root.join("bin");
        std::fs::create_dir_all(&cellar_bin).expect("create cellar bin");
        std::fs::create_dir_all(&brew_bin).expect("create brew bin");
        let real_exe = cellar_bin.join("grdr");
        std::fs::write(&real_exe, b"bin").expect("write real exe");
        let link_exe = brew_bin.join("grdr");
        std::os::unix::fs::symlink("../Cellar/grdr/0.1.0/bin/grdr", &link_exe).expect("symlink");

        let resolved =
            crate::version_install::canonical_exe_bin_dir(&link_exe).expect("resolved parent dir");
        assert_eq!(resolved, std::fs::canonicalize(&cellar_bin).expect("canon"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn collect_version_report_tracks_missing_and_present_project_root() {
        let dir =
            std::env::temp_dir().join(format!("grdr-version-root-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let missing = collect_version_report(InstallProfile::User, Some(&dir), None);
        assert!(!missing.project_root_present);
        assert!(missing.missing_project_root_reason.is_some());

        std::fs::write(dir.join("project-root.json"), b"{}\n").unwrap();
        let present = collect_version_report(InstallProfile::User, Some(&dir), None);
        assert!(present.project_root_present);
        assert!(present.missing_project_root_reason.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unverified_descriptor_never_outranks_registry_authority() {
        use grdr_wire::install_descriptor::InstallDescriptor;

        let mut user_cfg = LocalInstallConfig {
            update_authority: Some(UpdateAuthorityKind::SelfManaged),
            ..Default::default()
        };
        let spoofed_msix = DescriptorState::Present(InstallDescriptor {
            install_method: InstallMethod::Msix,
            update_authority: WireAuthorityKind::Managed,
        });
        apply_descriptor_authority(
            InstallProfile::User,
            &mut user_cfg,
            Some(UpdateAuthority::SelfManaged),
            spoofed_msix,
            false,
            false,
        );
        assert_eq!(
            user_cfg.update_authority,
            Some(UpdateAuthorityKind::SelfManaged)
        );

        let user_archive = DescriptorState::Present(InstallDescriptor {
            install_method: InstallMethod::Archive,
            update_authority: WireAuthorityKind::SelfManaged,
        });
        apply_descriptor_authority(
            InstallProfile::User,
            &mut user_cfg,
            Some(UpdateAuthority::Managed),
            user_archive,
            false,
            false,
        );
        assert_eq!(
            user_cfg.update_authority,
            Some(UpdateAuthorityKind::Managed)
        );

        apply_descriptor_authority(
            InstallProfile::User,
            &mut user_cfg,
            Some(UpdateAuthority::SelfManaged),
            spoofed_msix,
            false,
            true,
        );
        assert_eq!(
            user_cfg.update_authority,
            Some(UpdateAuthorityKind::SelfManaged)
        );

        apply_descriptor_authority(
            InstallProfile::User,
            &mut user_cfg,
            Some(UpdateAuthority::SelfManaged),
            spoofed_msix,
            true,
            false,
        );
        assert_eq!(
            user_cfg.update_authority,
            Some(UpdateAuthorityKind::Managed)
        );

        apply_descriptor_authority(
            InstallProfile::User,
            &mut user_cfg,
            Some(UpdateAuthority::SelfManaged),
            user_archive,
            false,
            true,
        );
        assert_eq!(
            user_cfg.update_authority,
            Some(UpdateAuthorityKind::SelfManaged)
        );

        apply_descriptor_authority(
            InstallProfile::User,
            &mut user_cfg,
            Some(UpdateAuthority::SelfManaged),
            DescriptorState::Invalid,
            false,
            false,
        );
        assert_eq!(
            user_cfg.update_authority,
            Some(UpdateAuthorityKind::Managed)
        );
    }
}
