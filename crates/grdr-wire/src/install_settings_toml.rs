// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Minimal bounded `install.toml` parser helpers for endpoint update configuration.

use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use grdr_model::{InstallProfile, UpdateAuthority};

use crate::install_settings::{InstallNetworkMode, InstallSettings};

/// Parse strict minimal TOML keys defined by `install.toml` without pulling an extra parser crate.
#[must_use]
pub fn parse_install_toml(raw: &str) -> InstallSettings {
    let mut cfg = InstallSettings::default();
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

pub(crate) fn is_safe_path_str(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.chars().any(char::is_control)
        && !raw.contains('\0')
        && !Path::new(raw)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
}

pub(crate) fn is_existing_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
}

pub(crate) fn is_existing_bounded_regular_file(path: &Path, max_bytes: u64) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    meta.len() > 0 && meta.len() <= max_bytes
}

pub(crate) fn read_regular_bounded_utf8(path: &Path, max_bytes: usize) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    file.take(u64::try_from(cap).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn parse_toml_bool(val: &str) -> Option<bool> {
    match val {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn apply_install_kv(cfg: &mut InstallSettings, section: &str, key: &str, val: &str) {
    match (section, key) {
        ("" | "install", "profile") => {
            if let Some(s) = unquote_toml(val)
                && let Ok(p) = s.trim().to_ascii_lowercase().parse::<InstallProfile>()
            {
                cfg.profile = Some(p);
            }
        }
        ("" | "install", "update_authority")
        | ("updates", "authority")
        | ("" | "install", "updates.authority") => {
            if let Some(s) = unquote_toml(val)
                && let Ok(a) = s.parse::<UpdateAuthority>()
            {
                cfg.update_authority = Some(a);
            }
        }
        ("updates", "enabled") | ("" | "install", "updates.enabled") => {
            if let Some(flag) = parse_toml_bool(val) {
                cfg.updates_enabled = Some(flag);
            }
        }
        ("updates", "channel") | ("" | "install", "updates.channel") => {
            if let Some(s) = unquote_toml(val)
                && !s.trim().is_empty()
            {
                cfg.channel = Some(s.trim().to_owned());
            }
        }
        ("updates", "pin") | ("updates", "pin_version") => {
            if let Some(s) = unquote_toml(val)
                && !s.trim().is_empty()
            {
                cfg.pin_version = Some(s.trim().to_owned());
            }
        }
        ("updates", "paused") => {
            if let Some(flag) = parse_toml_bool(val) {
                cfg.paused = Some(flag);
            }
        }
        ("updates", "consistent_snapshots") | ("" | "install", "updates.consistent_snapshots") => {
            if let Some(flag) = parse_toml_bool(val) {
                cfg.consistent_snapshots = Some(flag);
            }
        }
        ("updates", "sources") | ("" | "install", "updates.sources") => {
            let items = parse_toml_string_array(val);
            if !items.is_empty() {
                cfg.update_sources = items;
            }
        }
        ("updates", "project_root") | ("updates", "project_root_path") => {
            if let Some(s) = unquote_toml(val)
                && !s.trim().is_empty()
            {
                cfg.project_root_path = Some(PathBuf::from(s.trim()));
            }
        }
        ("updates", "pgp_keyring")
        | ("updates", "pgp_keyring_path")
        | ("" | "install", "pgp_keyring")
        | ("" | "install", "pgp_keyring_path")
        | ("" | "install", "updates.pgp_keyring")
        | ("" | "install", "updates.pgp_keyring_path") => {
            if let Some(s) = unquote_toml(val) {
                let trimmed = s.trim();
                if is_safe_path_str(trimmed) {
                    cfg.pgp_keyring_path = Some(PathBuf::from(trimmed));
                }
            }
        }
        ("network", "mode") | ("" | "install", "network.mode") => {
            if let Some(s) = unquote_toml(val) {
                cfg.network_mode = match s.trim().to_ascii_lowercase().as_str() {
                    "isolated" => Some(InstallNetworkMode::Isolated),
                    "standard" => Some(InstallNetworkMode::Standard),
                    _ => cfg.network_mode,
                };
            }
        }
        ("discovery", "scan_interval_s") | ("" | "install", "discovery.scan_interval_s") => {
            if let Ok(secs) = val.trim().parse::<u64>() {
                cfg.discovery_scan_interval_s = Some(secs);
            }
        }
        ("network", "allow") | ("" | "install", "network.allow") => {
            let items = parse_toml_string_array(val);
            if !items.is_empty() {
                cfg.network_allow = items;
            }
        }
        _ => {}
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && ch == '#' {
            return line.get(..idx).unwrap_or(line);
        }
    }
    line
}

fn unquote_toml(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(inner.replace("\\\"", "\"").replace("\\\\", "\\"));
    }
    trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .map(str::to_owned)
}

fn parse_toml_string_array(val: &str) -> Vec<String> {
    let trimmed = val.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Vec::new();
    };
    inner
        .split(',')
        .filter_map(unquote_toml)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}
