// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Zero-dependency TOML section parser for `contracts/defaults.toml` and override layers.

use std::collections::BTreeMap;

use crate::defaults_types::DefaultsError;

pub(crate) type DefaultsSections = BTreeMap<String, BTreeMap<String, (String, usize)>>;

pub(crate) const ALLOWED_OPTION_SECTIONS: &[&str] = &[
    "options.install_profiles",
    "options.capture_levels",
    "options.operator_capture_levels",
    "options.privacy_profiles",
    "options.retention_presets",
    "options.release_channels",
    "options.residency_zones",
    "options.deployment_key_profiles",
];

pub(crate) const ALLOWED_SETTING_SECTIONS: &[(&str, &[&str])] = &[
    ("", &["schema"]),
    (
        "install",
        &[
            "profile",
            "recommended_profile",
            "first_run",
            "local_org_id",
            "default_org_id",
            "default_residency_zone",
        ],
    ),
    ("capture", &["endpoint_level", "level", "operator_ceiling"]),
    (
        "retention",
        &[
            "preset",
            "content_days",
            "activity_days",
            "decision_days",
            "audit_days",
            "hot_days",
            "backup_days_max",
        ],
    ),
    ("privacy", &["profile", "identity_mode", "otlp_enabled"]),
    (
        "network",
        &[
            "mode",
            "updates_enabled",
            "update_authority",
            "entra_authority_url",
        ],
    ),
    (
        "baseline",
        &[
            "pack_mode",
            "detect_mode",
            "protected_detect_mode",
            "release_channel",
        ],
    ),
    (
        "deployment_key",
        &[
            "default_profile",
            "default_wave",
            "default_max_uses",
            "default_ttl_days",
            "max_uses_limit",
            "max_ttl_days_limit",
        ],
    ),
];

pub(crate) fn is_known_section(section: &str) -> bool {
    ALLOWED_SETTING_SECTIONS.iter().any(|(s, _)| *s == section)
        || ALLOWED_OPTION_SECTIONS.contains(&section)
}

pub(crate) fn is_known_key(section: &str, key: &str) -> bool {
    if ALLOWED_OPTION_SECTIONS.contains(&section) {
        return !key.is_empty();
    }
    ALLOWED_SETTING_SECTIONS
        .iter()
        .find(|(s, _)| *s == section)
        .is_some_and(|(_, keys)| keys.contains(&key))
}

pub(crate) fn parse_defaults_sections(
    src: &str,
    source_label: &str,
    allow_unknown: bool,
) -> Result<DefaultsSections, DefaultsError> {
    let clean = src.strip_prefix('\u{feff}').unwrap_or(src);
    let mut map: DefaultsSections = BTreeMap::new();
    let mut current_section = String::new();
    let mut pending_key: Option<(String, String, usize)> = None;

    for (idx, raw_line) in clean.lines().enumerate() {
        let line_no = idx.saturating_add(1);
        let stripped = strip_toml_comment(raw_line).trim();

        if let Some((ref key, ref mut acc, start_line)) = pending_key {
            if !stripped.is_empty() {
                acc.push(' ');
                acc.push_str(stripped);
            }
            if has_balanced_brackets(acc) {
                let finished_key = key.clone();
                let finished_val = acc.trim().to_owned();
                pending_key = None;
                insert_kv(
                    &mut map,
                    source_label,
                    &current_section,
                    &finished_key,
                    finished_val,
                    start_line,
                    allow_unknown,
                )?;
            }
            continue;
        }

        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') {
            let inner = stripped
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .map(str::trim)
                .ok_or_else(|| parse_err(source_label, line_no, "unclosed TOML section header"))?;
            if inner.is_empty() || inner.contains('[') || inner.contains(']') {
                return Err(parse_err(
                    source_label,
                    line_no,
                    "invalid TOML section header",
                ));
            }
            if !allow_unknown && !is_known_section(inner) {
                return Err(parse_err(
                    source_label,
                    line_no,
                    &format!("unknown defaults section `[{inner}]`"),
                ));
            }
            current_section = inner.to_owned();
            if is_known_section(&current_section) {
                map.entry(current_section.clone()).or_default();
            }
            continue;
        }

        let Some((raw_k, raw_v)) = stripped.split_once('=') else {
            return Err(parse_err(source_label, line_no, "expected `key = value`"));
        };
        let key = unquote_key(raw_k.trim());
        let val = raw_v.trim();
        if key.is_empty() || val.is_empty() {
            return Err(parse_err(source_label, line_no, "empty key or value"));
        }
        if val.starts_with('[') && !has_balanced_brackets(val) {
            pending_key = Some((key, val.to_owned(), line_no));
            continue;
        }
        insert_kv(
            &mut map,
            source_label,
            &current_section,
            &key,
            val.to_owned(),
            line_no,
            allow_unknown,
        )?;
    }

    if let Some((key, _, start_line)) = pending_key {
        return Err(parse_err(
            source_label,
            start_line,
            &format!("unclosed array for key `{key}`"),
        ));
    }

    Ok(map)
}

fn insert_kv(
    map: &mut DefaultsSections,
    source_label: &str,
    section: &str,
    key: &str,
    val: String,
    line_no: usize,
    allow_unknown: bool,
) -> Result<(), DefaultsError> {
    if !is_known_key(section, key) {
        if allow_unknown {
            if let Some((canon_sec, canon_key)) = map_install_alias(section, key) {
                let sec = map.entry(canon_sec.to_owned()).or_default();
                sec.insert(canon_key.to_owned(), (val, line_no));
            }
            return Ok(());
        }
        return Err(parse_err(
            source_label,
            line_no,
            &format!("unknown key `{}`", full_key(section, key)),
        ));
    }
    let sec = map.entry(section.to_owned()).or_default();
    if sec.contains_key(key) {
        return Err(parse_err(
            source_label,
            line_no,
            &format!("duplicate key `{key}` in [{section}]"),
        ));
    }
    sec.insert(key.to_owned(), (val, line_no));
    Ok(())
}

fn map_install_alias(section: &str, key: &str) -> Option<(&'static str, &'static str)> {
    match (section, key) {
        ("" | "install", "install_profile") | ("", "profile") => Some(("install", "profile")),
        ("" | "install", "update_authority") => Some(("network", "update_authority")),
        ("updates", "enabled") | ("" | "install", "updates.enabled") => {
            Some(("network", "updates_enabled"))
        }
        ("" | "install", "network.mode") => Some(("network", "mode")),
        _ => None,
    }
}

pub(crate) fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return line.get(..idx).unwrap_or(line),
            _ => {}
        }
    }
    line
}

fn has_balanced_brackets(raw: &str) -> bool {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut depth: i32 = 0;
    for ch in raw.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '[' if !in_double && !in_single => depth = depth.saturating_add(1),
            ']' if !in_double && !in_single => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth <= 0
}

fn unquote_key(raw: &str) -> String {
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.to_owned();
    }
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner.to_owned();
    }
    raw.to_owned()
}

pub(crate) fn parse_toml_string(raw: &str, key_path: &str) -> Result<String, DefaultsError> {
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Ok(unescape_double_quoted(inner));
    }
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Ok(inner.to_owned());
    }
    Err(DefaultsError::InvalidValue {
        key: key_path.to_owned(),
        reason: format!("expected quoted string, found `{raw}`"),
    })
}

pub(crate) fn parse_toml_bool(raw: &str, key_path: &str) -> Result<bool, DefaultsError> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(DefaultsError::InvalidValue {
            key: key_path.to_owned(),
            reason: format!("expected boolean `true` or `false`, found `{raw}`"),
        }),
    }
}

pub(crate) fn parse_toml_u32(raw: &str, key_path: &str) -> Result<u32, DefaultsError> {
    let cleaned = raw.replace('_', "");
    cleaned
        .parse::<u32>()
        .map_err(|_| DefaultsError::InvalidValue {
            key: key_path.to_owned(),
            reason: format!("expected unsigned 32-bit integer, found `{raw}`"),
        })
}

pub(crate) fn parse_toml_string_array(
    raw: &str,
    key_path: &str,
) -> Result<Vec<String>, DefaultsError> {
    let inner = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| DefaultsError::InvalidValue {
            key: key_path.to_owned(),
            reason: format!("expected string array `[...]` for `{raw}`"),
        })?;
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for ch in inner.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => {
                current.push(ch);
                escaped = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                current.push(ch);
            }
            '\'' if !in_double => {
                in_single = !in_single;
                current.push(ch);
            }
            ',' if !in_double && !in_single => {
                let trimmed = current.trim();
                if !trimmed.is_empty() {
                    items.push(parse_toml_string(trimmed, key_path)?);
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let tail = current.trim();
    if !tail.is_empty() {
        items.push(parse_toml_string(tail, key_path)?);
    }
    Ok(items)
}

fn unescape_double_quoted(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) fn full_key(section: &str, key: &str) -> String {
    if section.is_empty() {
        key.to_owned()
    } else {
        format!("{section}.{key}")
    }
}

fn parse_err(origin: &str, line: usize, message: &str) -> DefaultsError {
    DefaultsError::Parse {
        origin: origin.to_owned(),
        line,
        message: message.to_owned(),
    }
}
