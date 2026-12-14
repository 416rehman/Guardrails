// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Zero-dependency TOML key/value and string-array parser for endpoint `install.toml`.

use std::path::PathBuf;

use grdr_model::InstallProfile;

use super::{InstallNetworkMode, InstallSettings, NetworkAllowPresence, UpdateAuthority};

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

fn array_brackets_closed(raw: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if quote == Some('"') && ch == '\\' {
            escaped = true;
            continue;
        }
        if quote.is_none() && (ch == '"' || ch == '\'') {
            quote = Some(ch);
            continue;
        }
        if quote == Some(ch) {
            quote = None;
            continue;
        }
        if quote.is_none() && ch == ']' {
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
        ("updates", "enabled") | ("" | "install", "updates.enabled") => match val {
            "true" => cfg.updates_enabled = Some(true),
            "false" => cfg.updates_enabled = Some(false),
            _ => {}
        },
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
        ("updates", "paused") => match val {
            "true" => cfg.paused = Some(true),
            "false" => cfg.paused = Some(false),
            _ => {}
        },
        ("updates", "sources") | ("" | "install", "updates.sources") => {
            let items = parse_toml_string_array(val);
            if !items.is_empty() {
                cfg.update_sources = items;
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
            if let Some(s) = unquote_toml(val)
                && !s.trim().is_empty()
            {
                cfg.project_root_path = Some(PathBuf::from(s.trim()));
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
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if quote == Some('"') && ch == '\\' {
            escaped = true;
            continue;
        }
        if quote.is_none() && (ch == '"' || ch == '\'') {
            quote = Some(ch);
            continue;
        }
        if quote == Some(ch) {
            quote = None;
            continue;
        }
        if ch == '#' && quote.is_none() {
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
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            escaped = false;
            cur.push(ch);
            continue;
        }
        if quote == Some('"') && ch == '\\' {
            escaped = true;
            cur.push(ch);
            continue;
        }
        if quote.is_none() && (ch == '"' || ch == '\'') {
            quote = Some(ch);
            cur.push(ch);
            continue;
        }
        if quote == Some(ch) {
            quote = None;
            cur.push(ch);
            continue;
        }
        if quote.is_none() && ch == ',' {
            if let Some(parsed) = unquote_toml(&cur)
                && !parsed.trim().is_empty()
            {
                items.push(parsed.trim().to_owned());
            }
            cur.clear();
            continue;
        }
        cur.push(ch);
    }
    if let Some(parsed) = unquote_toml(&cur)
        && !parsed.trim().is_empty()
    {
        items.push(parsed.trim().to_owned());
    }
    items
}
