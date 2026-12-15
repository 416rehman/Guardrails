// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded `install.toml` parser and regular-file helpers for endpoint update configuration.

use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use grdr_model::{InstallProfile, UpdateAuthority};

use crate::install_settings::{
    InstallNetworkMode, InstallSettings, NetworkAllowPresence, UpdateSourcesPresence,
};

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[derive(Default)]
enum TomlQuoteState {
    #[default]
    Unquoted,
    SingleQuoted,
    DoubleQuoted {
        escaped: bool,
    },
}

impl TomlQuoteState {
    fn consume(&mut self, ch: char) -> bool {
        match *self {
            Self::Unquoted => {
                if ch == '"' {
                    *self = Self::DoubleQuoted { escaped: false };
                    return true;
                }
                if ch == '\'' {
                    *self = Self::SingleQuoted;
                    return true;
                }
                false
            }
            Self::SingleQuoted => {
                if ch == '\'' {
                    *self = Self::Unquoted;
                }
                true
            }
            Self::DoubleQuoted { escaped: true } => {
                *self = Self::DoubleQuoted { escaped: false };
                true
            }
            Self::DoubleQuoted { escaped: false } => {
                if ch == '\\' {
                    *self = Self::DoubleQuoted { escaped: true };
                } else if ch == '"' {
                    *self = Self::Unquoted;
                }
                true
            }
        }
    }
}

/// Parse strict minimal TOML keys defined by `install.toml` without pulling an extra parser crate.
#[must_use]
pub fn parse_install_toml(raw: &str) -> InstallSettings {
    let mut cfg = InstallSettings::default();
    let mut section = String::new();
    let mut pending_array: Option<(String, String)> = None;
    for raw_line in raw.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((key, mut buf)) = pending_array.take() {
            if !buf.is_empty() {
                buf.push(' ');
            }
            buf.push_str(line);
            if array_brackets_closed(&buf) {
                apply_install_kv(&mut cfg, &section, &key, &buf);
            } else {
                pending_array = Some((key, buf));
            }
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
        if val.starts_with('[') && !array_brackets_closed(val) {
            pending_array = Some((key, val.to_owned()));
            continue;
        }
        apply_install_kv(&mut cfg, &section, &key, val);
    }
    cfg
}

pub(crate) fn is_safe_path_str(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.chars().any(char::is_control)
        && !raw.split(['/', '\\']).any(|seg| seg == "..")
        && !Path::new(raw)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
}

pub(crate) fn is_existing_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| is_regular_non_symlink_meta(&meta))
}

pub(crate) fn is_existing_bounded_regular_file(path: &Path, max_bytes: u64) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    is_regular_non_symlink_meta(&meta) && meta.len() > 0 && meta.len() <= max_bytes
}

pub(crate) fn read_regular_bounded_utf8(path: &Path, max_bytes: usize) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !is_regular_non_symlink_meta(&meta) {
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

fn is_regular_non_symlink_meta(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    true
}

fn parse_toml_bool(val: &str) -> Option<bool> {
    match val {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn array_brackets_closed(raw: &str) -> bool {
    let mut state = TomlQuoteState::default();
    for ch in raw.chars() {
        if !state.consume(ch) && ch == ']' {
            return true;
        }
    }
    false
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
            let trimmed = val.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                cfg.update_sources = parse_toml_string_array(trimmed);
                cfg.update_sources_presence = UpdateSourcesPresence::Explicit;
            }
        }
        ("updates", "root_fingerprint") | ("" | "install", "updates.root_fingerprint") => {
            if let Some(s) = unquote_toml(val) {
                let fp = s.trim().to_ascii_lowercase();
                if !fp.is_empty() {
                    cfg.updates_root_fingerprint = Some(fp);
                }
            }
        }
        ("updates", "project_root")
        | ("updates", "project_root_path")
        | ("" | "install", "updates.project_root")
        | ("" | "install", "updates.project_root_path") => {
            if let Some(s) = unquote_toml(val) {
                let trimmed = s.trim();
                if is_safe_path_str(trimmed) {
                    cfg.project_root_path = Some(PathBuf::from(trimmed));
                }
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
        ("network", "allow") | ("" | "install", "network.allow") => {
            let trimmed = val.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                cfg.network_allow = parse_toml_string_array(trimmed);
                cfg.network_allow_presence = NetworkAllowPresence::Explicit;
            }
        }
        _ => {}
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut state = TomlQuoteState::default();
    for (idx, ch) in line.char_indices() {
        if !state.consume(ch) && ch == '#' {
            return line.get(..idx).unwrap_or(line);
        }
    }
    line
}

fn unquote_toml(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(unescape_basic_toml(inner));
    }
    trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .map(str::to_owned)
}

fn unescape_basic_toml(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            out.push(match ch {
                '\\' => '\\',
                '"' => '"',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                other => other,
            });
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        out.push(ch);
    }
    if escaped {
        out.push('\\');
    }
    out
}

fn parse_toml_string_array(val: &str) -> Vec<String> {
    let trimmed = val.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut state = TomlQuoteState::default();
    for ch in inner.chars() {
        if !state.consume(ch) && ch == ',' {
            push_unquoted_item(&mut items, &cur);
            cur.clear();
            continue;
        }
        cur.push(ch);
    }
    push_unquoted_item(&mut items, &cur);
    items
}

fn push_unquoted_item(items: &mut Vec<String>, raw: &str) {
    if let Some(parsed) = unquote_toml(raw)
        && !parsed.trim().is_empty()
    {
        items.push(parsed.trim().to_owned());
    }
}
