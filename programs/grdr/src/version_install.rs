// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Read-only inspection of `install.toml`, updater slot journals, and release manifests
//! across protected, user, and Homebrew/package prefix paths.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grdr_model::InstallProfile;
use serde::Deserialize;

use crate::brand::brand_paths;
use crate::egress::NetworkMode;
use crate::fs_safe::read_bounded_utf8;
use crate::version::{
    LocalInstallConfig, PackDigestSummary, ReleaseManifestSummary, SlotJournalSummary,
    UpdateAuthorityKind,
};

const MAX_LOCAL_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_JOURNAL_META_BYTES: u64 = 512 * 1024;
const MAX_RELEASE_MANIFEST_BYTES: u64 = 512 * 1024;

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

#[must_use]
pub fn load_local_install_config(
    profile: InstallProfile,
    state_dir: Option<&Path>,
) -> LocalInstallConfig {
    let candidates = install_config_candidates(profile, state_dir);
    let mut primary: Option<LocalInstallConfig> = None;
    for path in candidates {
        if let Ok(raw) = read_bounded_utf8(&path, MAX_LOCAL_CONFIG_BYTES) {
            let mut parsed = parse_install_toml_minimal(&raw);
            parsed.config_path = Some(path.display().to_string());
            match primary.as_mut() {
                None => {
                    if parsed.update_authority.is_some() {
                        return parsed;
                    }
                    primary = Some(parsed);
                }
                Some(_) => {
                    if parsed.update_authority.is_some()
                        && let Some(mut existing) = primary.take()
                    {
                        existing.update_authority = parsed.update_authority;
                        return existing;
                    }
                }
            }
        }
    }
    primary.unwrap_or_default()
}

#[must_use]
pub fn load_slot_journal_summary(
    profile: InstallProfile,
    state_dir: Option<&Path>,
) -> Option<SlotJournalSummary> {
    for dir in candidate_state_dirs(profile, state_dir) {
        for path in [
            dir.join("slots.journal.json"),
            dir.join("updater-slots").join("slots.journal.json"),
        ] {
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
    }
    None
}

#[must_use]
pub(crate) fn canonical_exe_bin_dir(exe: &Path) -> Option<PathBuf> {
    let resolved = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    resolved.parent().map(Path::to_path_buf)
}

#[must_use]
pub fn load_release_manifest_summary(
    profile: InstallProfile,
    state_dir: Option<&Path>,
) -> Option<ReleaseManifestSummary> {
    let mut candidates = candidate_state_dirs(profile, state_dir);
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = canonical_exe_bin_dir(&exe)
    {
        candidates.push(parent);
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
        ("" | "install", "update_authority")
        | ("updates", "authority")
        | ("" | "install", "updates.authority") => {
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
    for dir in candidate_state_dirs(profile, None) {
        let cfg = dir.join("install.toml");
        if !out.contains(&cfg) {
            out.push(cfg);
        }
    }
    let wire_profile = match profile {
        InstallProfile::Protected => grdr_wire::peer_auth::Profile::Protected,
        InstallProfile::User => grdr_wire::peer_auth::Profile::User,
    };
    if let Some(dirs) = grdr_wire::data_dirs::data_dirs(wire_profile) {
        let data_cfg = dirs.data_dir.join("install.toml");
        if !out.contains(&data_cfg) {
            out.push(data_cfg);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for cfg in grdr_wire::install_layout::prefix_install_config_paths(&exe, ns) {
            if !out.contains(&cfg) {
                out.push(cfg);
            }
        }
    }
    out
}

fn candidate_state_dirs(profile: InstallProfile, state_dir: Option<&Path>) -> Vec<PathBuf> {
    if let Some(dir) = state_dir {
        return vec![dir.to_path_buf()];
    }
    let mut dirs = Vec::new();
    let ns = brand_paths().map_or("grdr", |p| p.namespace);
    let wire_profile = match profile {
        InstallProfile::Protected => grdr_wire::peer_auth::Profile::Protected,
        InstallProfile::User => grdr_wire::peer_auth::Profile::User,
    };
    if let Some(data_dirs) = grdr_wire::data_dirs::data_dirs(wire_profile) {
        dirs.push(data_dirs.state_dir);
    }
    if profile == InstallProfile::Protected {
        #[cfg(windows)]
        {
            let data_dir = brand_paths().map_or("grdr", |p| p.windows_data_dir);
            let prog_data = PathBuf::from(r"C:\ProgramData").join(data_dir);
            if !dirs.contains(&prog_data) {
                dirs.push(prog_data.clone());
            }
            let prog_state = prog_data.join("state");
            if !dirs.contains(&prog_state) {
                dirs.push(prog_state);
            }
        }
        #[cfg(target_os = "macos")]
        {
            let mac_state = PathBuf::from("/Library/Application Support")
                .join(ns)
                .join("state");
            if !dirs.contains(&mac_state) {
                dirs.push(mac_state);
            }
        }
        #[cfg(target_os = "linux")]
        {
            let linux_state = PathBuf::from("/var/lib").join(ns).join("state");
            if !dirs.contains(&linux_state) {
                dirs.push(linux_state);
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
    {
        for legacy in [
            home.join(".local").join("share").join(ns).join("state"),
            home.join(".local").join("state").join(ns),
        ] {
            if !dirs.contains(&legacy) {
                dirs.push(legacy);
            }
        }
    }
    dirs
}
