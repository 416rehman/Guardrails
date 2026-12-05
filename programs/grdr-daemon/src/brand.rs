// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Brand identity and OS path resolution loaded dynamically from `contracts/interface/brand/brand.toml`.

const BRAND_TOML: &str = include_str!("../../../contracts/interface/brand/brand.toml");

pub(crate) struct BrandIdentity {
    pub(crate) short_name: &'static str,
    #[cfg(windows)]
    pub(crate) windows_daemon_service: &'static str,
}

pub(crate) fn brand_identity() -> Result<BrandIdentity, String> {
    Ok(BrandIdentity {
        short_name: require_toml_value("identity", "short_name")?,
        #[cfg(windows)]
        windows_daemon_service: require_toml_value("os_identity", "windows_daemon_service")?,
    })
}

/// The protocol namespace (`grdr`) that names the package worker directory.
pub(crate) fn namespace() -> Result<&'static str, String> {
    require_toml_value("identity", "namespace")
}

pub(crate) fn platform_hostname() -> String {
    for var in ["COMPUTERNAME", "HOSTNAME", "HOST"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    #[cfg(unix)]
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    std::env::consts::OS.to_owned()
}

fn require_toml_value(section: &str, key: &str) -> Result<&'static str, String> {
    read_toml_value(section, key)
        .filter(|val| !val.trim().is_empty())
        .ok_or_else(|| format!("missing `{section}.{key}` in embedded brand.toml"))
}

fn read_toml_value(section: &str, key: &str) -> Option<&'static str> {
    let mut current_section = "";
    for raw_line in BRAND_TOML.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(sec) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current_section = sec.trim();
            continue;
        }
        if current_section != section {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        if lhs.trim() != key {
            continue;
        }
        let val = rhs.trim();
        if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            return Some(inner);
        }
    }
    None
}
