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
use grdr_model::InstallProfile;
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
use serde::{Deserialize, Serialize};

use crate::brand::brand_paths;
use crate::cli_contract::emit_json_success;
use crate::cli_term::{ExitStatusCode, TermKit, detect_install_profile};
use crate::egress::NetworkMode;
use crate::fs_safe::read_bounded_utf8;

pub const VERSION_SCHEMA_VERSION: &str = "grdr.version.v1";

const MAX_LOCAL_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_JOURNAL_META_BYTES: u64 = 512 * 1024;
const MAX_RELEASE_MANIFEST_BYTES: u64 = 512 * 1024;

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
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalInstallConfig {
    pub profile: Option<InstallProfile>,
    pub update_authority: Option<UpdateAuthorityKind>,
    pub network_mode: Option<NetworkMode>,
    pub network_allow: Vec<String>,
    pub updates_enabled: Option<bool>,
    pub updates_source: Option<String>,
    pub updates_root_fingerprint: Option<String>,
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

#[derive(Debug, Deserialize)]
struct SignedSlotJournalDoc {
    journal: SlotJournalDoc,
}

#[derive(Debug, Deserialize)]
struct SlotJournalDoc {
    authority: UpdateAuthorityKind,
    security_floor: u64,
    active: SlotSnapshotDoc,
    #[serde(default)]
    pack_channels: BTreeMap<String, PackChannelDoc>,
}

#[derive(Debug, Deserialize)]
struct SlotSnapshotDoc {
    slot: String,
    version: String,
}

#[derive(Debug, Deserialize)]
struct PackChannelDoc {
    channel: String,
    active_version: String,
    active_generation: u64,
    active_sha256: String,
    lkg_version: Option<String>,
    lkg_sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ReleaseManifestDoc {
    bundle_version: String,
    #[serde(default)]
    components: BTreeMap<String, ReleaseComponentDoc>,
}

#[derive(Debug, Deserialize)]
struct ReleaseComponentDoc {
    version: String,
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
    let install_cfg = load_local_install_config(profile, state_dir);
    let slot_journal = load_slot_journal_summary(profile, state_dir);
    let manifest = load_release_manifest_summary(profile, state_dir);
    let bin_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    build_version_report_from_parts(
        profile,
        &install_cfg,
        slot_journal.as_ref(),
        manifest.as_ref(),
        bin_dir.as_deref(),
        daemon_version,
    )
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
    if profile == InstallProfile::Protected && cfg!(target_os = "linux") {
        return UpdateAuthorityKind::Managed;
    }
    UpdateAuthorityKind::SelfManaged
}

#[must_use]
pub fn load_local_install_config(
    profile: InstallProfile,
    state_dir: Option<&Path>,
) -> LocalInstallConfig {
    let candidates = install_config_candidates(profile, state_dir);
    for path in candidates {
        if let Ok(raw) = read_bounded_utf8(&path, MAX_LOCAL_CONFIG_BYTES) {
            let mut parsed = parse_install_toml_minimal(&raw);
            parsed.config_path = Some(path.display().to_string());
            return parsed;
        }
    }
    LocalInstallConfig::default()
}

#[must_use]
pub fn load_slot_journal_summary(
    profile: InstallProfile,
    state_dir: Option<&Path>,
) -> Option<SlotJournalSummary> {
    for dir in candidate_state_dirs(profile, state_dir) {
        let path = dir.join("slots.journal.json");
        let Ok(raw) = read_bounded_utf8(&path, MAX_JOURNAL_META_BYTES) else {
            continue;
        };
        if let Ok(signed) = serde_json::from_str::<SignedSlotJournalDoc>(&raw) {
            return Some(slot_doc_to_summary(signed.journal));
        }
        if let Ok(plain) = serde_json::from_str::<SlotJournalDoc>(&raw) {
            return Some(slot_doc_to_summary(plain));
        }
    }
    None
}

#[must_use]
pub fn load_release_manifest_summary(
    profile: InstallProfile,
    state_dir: Option<&Path>,
) -> Option<ReleaseManifestSummary> {
    let mut candidates = candidate_state_dirs(profile, state_dir);
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        candidates.push(parent.to_path_buf());
    }
    for dir in candidates {
        let path = dir.join("release-manifest.json");
        let Ok(raw) = read_bounded_utf8(&path, MAX_RELEASE_MANIFEST_BYTES) else {
            continue;
        };
        if let Ok(doc) = serde_json::from_str::<ReleaseManifestDoc>(&raw) {
            let component_versions = doc
                .components
                .into_iter()
                .map(|(k, v)| (k, v.version))
                .collect();
            return Some(ReleaseManifestSummary {
                bundle_version: doc.bundle_version,
                component_versions,
            });
        }
    }
    None
}

pub fn parse_install_toml_minimal(raw: &str) -> LocalInstallConfig {
    let mut cfg = LocalInstallConfig::default();
    let mut section = String::new();
    for raw_line in raw.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(sec) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = sec.trim().to_ascii_lowercase();
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim().to_ascii_lowercase();
        let val = rhs.trim();
        apply_install_kv(&mut cfg, &section, &key, val);
    }
    cfg
}

fn apply_install_kv(cfg: &mut LocalInstallConfig, section: &str, key: &str, val: &str) {
    match (section, key) {
        ("" | "install", "profile") => {
            if let Some(s) = unquote_toml(val) {
                cfg.profile = match s.to_ascii_lowercase().as_str() {
                    "protected" => Some(InstallProfile::Protected),
                    "user" => Some(InstallProfile::User),
                    _ => cfg.profile,
                };
            }
        }
        ("" | "install", "update_authority") => {
            if let Some(s) = unquote_toml(val) {
                cfg.update_authority = match s.to_ascii_lowercase().as_str() {
                    "self" | "self_managed" => Some(UpdateAuthorityKind::SelfManaged),
                    "managed" => Some(UpdateAuthorityKind::Managed),
                    "image" => Some(UpdateAuthorityKind::Image),
                    _ => cfg.update_authority,
                };
            }
        }
        ("network", "mode") | ("" | "install", "network.mode") => {
            if let Some(s) = unquote_toml(val) {
                cfg.network_mode = match s.to_ascii_lowercase().as_str() {
                    "isolated" => Some(NetworkMode::Isolated),
                    "standard" => Some(NetworkMode::Standard),
                    _ => cfg.network_mode,
                };
            }
        }
        ("network", "allow") | ("" | "install", "network.allow") => {
            let items = parse_toml_string_array(val);
            if !items.is_empty() {
                cfg.network_allow = items;
            }
        }
        ("updates", "enabled") | ("" | "install", "updates.enabled") => match val {
            "true" => cfg.updates_enabled = Some(true),
            "false" => cfg.updates_enabled = Some(false),
            _ => {}
        },
        ("updates", "source") | ("" | "install", "updates.source") => {
            if let Some(s) = unquote_toml(val).filter(|s| !s.is_empty()) {
                cfg.updates_source = Some(s);
            }
        }
        ("updates", "root_fingerprint") | ("" | "install", "updates.root_fingerprint") => {
            if let Some(s) = unquote_toml(val).filter(|s| !s.is_empty()) {
                cfg.updates_root_fingerprint = Some(s);
            }
        }
        _ => {}
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '#' {
            return line.get(..idx).unwrap_or(line);
        }
    }
    line
}

fn unquote_toml(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(unescape_basic_toml(inner.trim()));
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return Some(inner.trim().to_owned());
    }
    None
}

fn unescape_basic_toml(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && let Some(next) = chars.next()
        {
            match next {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let Some(inner) = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    else {
        return Vec::new();
    };
    inner
        .split(',')
        .filter_map(unquote_toml)
        .filter(|s| !s.is_empty())
        .collect()
}

fn slot_doc_to_summary(doc: SlotJournalDoc) -> SlotJournalSummary {
    let pack_channels = doc
        .pack_channels
        .into_values()
        .map(|p| PackDigestSummary {
            channel: p.channel,
            active_version: p.active_version,
            active_generation: p.active_generation,
            active_sha256: p.active_sha256,
            lkg_version: p.lkg_version,
            lkg_sha256: p.lkg_sha256,
        })
        .collect();
    SlotJournalSummary {
        authority: doc.authority,
        active_slot: doc.active.slot,
        active_version: doc.active.version,
        security_floor: doc.security_floor,
        pack_channels,
    }
}

fn install_config_candidates(profile: InstallProfile, state_dir: Option<&Path>) -> Vec<PathBuf> {
    if let Some(dir) = state_dir {
        return vec![dir.join("install.toml")];
    }
    let mut out = Vec::new();
    let ns = brand_paths().map_or("grdr", |p| p.namespace);
    if profile == InstallProfile::Protected {
        #[cfg(windows)]
        {
            let data_dir = brand_paths().map_or("grdr", |p| p.windows_data_dir);
            out.push(
                PathBuf::from(r"C:\ProgramData")
                    .join(data_dir)
                    .join("install.toml"),
            );
        }
        #[cfg(target_os = "macos")]
        {
            out.push(
                PathBuf::from("/Library/Application Support")
                    .join(ns)
                    .join("install.toml"),
            );
        }
        #[cfg(target_os = "linux")]
        {
            out.push(PathBuf::from("/etc").join(ns).join("install.toml"));
        }
    }
    let _ = ns;
    for dir in candidate_state_dirs(profile, None) {
        out.push(dir.join("install.toml"));
    }
    out
}

fn candidate_state_dirs(profile: InstallProfile, state_dir: Option<&Path>) -> Vec<PathBuf> {
    if let Some(dir) = state_dir {
        return vec![dir.to_path_buf()];
    }
    let mut dirs = Vec::new();
    let ns = brand_paths().map_or("grdr", |p| p.namespace);
    if profile == InstallProfile::Protected {
        #[cfg(windows)]
        {
            let data_dir = brand_paths().map_or("grdr", |p| p.windows_data_dir);
            dirs.push(PathBuf::from(r"C:\ProgramData").join(data_dir));
            dirs.push(
                PathBuf::from(r"C:\ProgramData")
                    .join(data_dir)
                    .join("state"),
            );
        }
        #[cfg(target_os = "macos")]
        {
            dirs.push(
                PathBuf::from("/Library/Application Support")
                    .join(ns)
                    .join("state"),
            );
        }
        #[cfg(target_os = "linux")]
        {
            dirs.push(PathBuf::from("/var/lib").join(ns).join("state"));
        }
    }
    if let Some(home) = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
    {
        dirs.push(home.join(".local").join("share").join(ns).join("state"));
        dirs.push(home.join(".local").join("state").join(ns));
    }
    dirs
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
    }
}
