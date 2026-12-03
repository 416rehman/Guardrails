// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Brand identity and OS path resolution loaded dynamically from `contracts/interface/brand/brand.toml`.

use std::path::PathBuf;

use grdr_wire::peer_auth::Profile;

const BRAND_TOML: &str = include_str!("../../../contracts/interface/brand/brand.toml");

pub(crate) struct BrandIdentity {
    #[cfg(not(windows))]
    pub(crate) namespace: &'static str,
    pub(crate) short_name: &'static str,
    #[cfg(windows)]
    pub(crate) windows_daemon_service: &'static str,
    #[cfg(windows)]
    pub(crate) windows_data_dir: &'static str,
}

pub(crate) fn brand_identity() -> Result<BrandIdentity, String> {
    Ok(BrandIdentity {
        #[cfg(not(windows))]
        namespace: require_toml_value("identity", "namespace")?,
        short_name: require_toml_value("identity", "short_name")?,
        #[cfg(windows)]
        windows_daemon_service: require_toml_value("os_identity", "windows_daemon_service")?,
        #[cfg(windows)]
        windows_data_dir: require_toml_value("os_identity", "windows_data_dir")?,
    })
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

pub(crate) fn default_data_dir(profile: Profile, brand: &BrandIdentity) -> PathBuf {
    if profile != Profile::Protected
        && let Ok(d) = std::env::var("GRDR_STATE_DIR")
        && !d.trim().is_empty()
    {
        return PathBuf::from(d);
    }
    #[cfg(windows)]
    {
        if profile != Profile::Protected
            && let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
        {
            return PathBuf::from(local)
                .join(brand.windows_data_dir)
                .join("data");
        }
        if profile != Profile::Protected
            && let Ok(program_data) = std::env::var("ProgramData")
            && !program_data.trim().is_empty()
        {
            return PathBuf::from(program_data)
                .join(brand.windows_data_dir)
                .join("data");
        }
        if profile == Profile::Protected {
            PathBuf::from(format!(r"C:\ProgramData\{}", brand.windows_data_dir))
        } else {
            PathBuf::from(format!(r"C:\ProgramData\{}\data", brand.windows_data_dir))
        }
    }
    #[cfg(not(windows))]
    {
        if profile != Profile::Protected
            && let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join(".local/state")
                .join(brand.namespace)
                .join("data");
        }
        if cfg!(target_os = "macos") {
            PathBuf::from(format!("/Library/Application Support/{}", brand.namespace))
        } else {
            PathBuf::from(format!("/var/lib/{}", brand.namespace))
        }
    }
}
