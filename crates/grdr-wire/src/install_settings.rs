// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Single source of truth for OS install settings (`install.toml`), project/deployment root
//! placement, and effective `UpdateAuthority` resolution (`D-22`, `D-48`, `docs/design/24`).

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use grdr_model::{InstallProfile, UpdateAuthority};

use crate::data_dirs::{DirEnv, brand_data_dirs, current_platform, protected_data_dir_for};
use crate::endpoint::PlatformKind;
use crate::peer_auth::Profile;

const MAX_INSTALL_CONFIG_BYTES: usize = 65_536;
const PROJECT_ROOT_FILENAME: &str = "project-root.json";
const DEPLOYMENT_ROOT_FILENAME: &str = "deployment-root.json";
const INSTALL_TOML_FILENAME: &str = "install.toml";
const LINUX_CONF_DIR: &str = "/etc";
const MACOS_CONF_DIR: &str = "/Library/Application Support";

/// Local egress policy mode configured in `install.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallNetworkMode {
    Standard,
    Isolated,
}

/// Parsed endpoint `install.toml` settings (`docs/design/24` section 4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallSettings {
    pub profile: Option<InstallProfile>,
    pub update_authority: Option<UpdateAuthority>,
    pub updates_enabled: Option<bool>,
    pub channel: Option<String>,
    pub pin_version: Option<String>,
    pub paused: Option<bool>,
    pub consistent_snapshots: Option<bool>,
    pub update_sources: Vec<String>,
    pub network_mode: Option<InstallNetworkMode>,
    pub network_allow: Vec<String>,
    pub project_root_path: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
}

/// Resolved update paths and effective authority for the current daemon/updater/CLI invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedUpdateEnvironment {
    pub authority: UpdateAuthority,
    pub settings: InstallSettings,
    pub project_root_path: Option<PathBuf>,
    pub deployment_root_path: Option<PathBuf>,
    pub missing_project_root_reason: Option<String>,
}

/// Default `UpdateAuthority` for `(profile, platform)` per `docs/design/24` section 3.
#[must_use]
pub const fn default_update_authority(
    profile: InstallProfile,
    platform: PlatformKind,
) -> UpdateAuthority {
    match (profile, platform) {
        (InstallProfile::Protected, PlatformKind::Linux) => UpdateAuthority::Managed,
        _ => UpdateAuthority::SelfManaged,
    }
}

/// Candidate `install.toml` paths for the given install profile and directories.
#[must_use]
pub fn install_config_candidates(
    profile: InstallProfile,
    platform: PlatformKind,
    data_dir: &Path,
    state_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let custom_dir = is_custom_data_dir(profile, platform, data_dir);
    let mut out = Vec::new();
    if let Some(dir) = state_dir {
        out.push(dir.join(INSTALL_TOML_FILENAME));
    }
    out.push(data_dir.join(INSTALL_TOML_FILENAME));
    if !custom_dir && let Some(cfg_dir) = os_config_dir(profile, platform, &DirEnv::from_process())
    {
        let candidate = cfg_dir.join(INSTALL_TOML_FILENAME);
        if !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    out
}

/// Candidate `project-root.json` paths ordered from OS protected config dir to `data_dir`.
#[must_use]
pub fn project_root_candidates(
    profile: InstallProfile,
    platform: PlatformKind,
    data_dir: &Path,
    settings: &InstallSettings,
) -> Vec<PathBuf> {
    let custom_dir = is_custom_data_dir(profile, platform, data_dir);
    let mut out = Vec::new();
    if let Some(explicit) = settings.project_root_path.as_ref()
        && (!custom_dir || profile == InstallProfile::User || explicit.starts_with(data_dir))
    {
        out.push(explicit.clone());
    }
    if !custom_dir && let Some(cfg_dir) = os_config_dir(profile, platform, &DirEnv::from_process())
    {
        out.push(cfg_dir.join(PROJECT_ROOT_FILENAME));
    }
    let data_candidate = data_dir.join(PROJECT_ROOT_FILENAME);
    if !out.contains(&data_candidate) {
        out.push(data_candidate);
    }
    out
}

/// Protected or per-user OS configuration directory (e.g., `/etc/grdr` on Linux Protected).
#[must_use]
pub fn os_config_dir(
    profile: InstallProfile,
    platform: PlatformKind,
    env: &DirEnv,
) -> Option<PathBuf> {
    let names = brand_data_dirs()?;
    match (profile, platform) {
        (InstallProfile::Protected, PlatformKind::Linux) => {
            Some(PathBuf::from(LINUX_CONF_DIR).join(&names.namespace))
        }
        (InstallProfile::Protected, PlatformKind::MacOs) => {
            Some(PathBuf::from(MACOS_CONF_DIR).join(&names.namespace))
        }
        (InstallProfile::Protected, PlatformKind::Windows) => {
            Some(protected_data_dir_for(platform, &names))
        }
        (InstallProfile::User, PlatformKind::Linux | PlatformKind::MacOs) => env
            .home
            .as_ref()
            .map(|h| h.join(".config").join(&names.namespace)),
        (InstallProfile::User, PlatformKind::Windows) => env
            .local_app_data
            .as_ref()
            .or(env.program_data.as_ref())
            .map(|root| root.join(&names.windows_data_dir)),
    }
}

/// Load the first valid `install.toml` along candidate locations, ignoring missing/symlinked files.
#[must_use]
pub fn load_install_settings(
    profile: InstallProfile,
    platform: PlatformKind,
    data_dir: &Path,
    state_dir: Option<&Path>,
) -> InstallSettings {
    for path in install_config_candidates(profile, platform, data_dir, state_dir) {
        if let Some(raw) = read_regular_bounded_utf8(&path, MAX_INSTALL_CONFIG_BYTES) {
            let mut parsed = parse_install_toml(&raw);
            parsed.config_path = Some(path);
            return parsed;
        }
    }
    InstallSettings::default()
}

/// Resolve the effective `UpdateAuthority` using install settings, OS/MSI overrides, `env`, and OS default.
#[must_use]
pub fn resolve_effective_authority(
    profile: InstallProfile,
    platform: PlatformKind,
    settings: &InstallSettings,
    platform_registry_authority: Option<UpdateAuthority>,
    env_authority: Option<&str>,
) -> UpdateAuthority {
    let env_parsed = env_authority
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<UpdateAuthority>().ok());
    if profile == InstallProfile::User {
        return env_parsed
            .or(settings.update_authority)
            .unwrap_or_else(|| default_update_authority(profile, platform));
    }
    settings
        .update_authority
        .or(platform_registry_authority)
        .or(env_parsed)
        .unwrap_or_else(|| default_update_authority(profile, platform))
}

/// Resolve both authority and root file presence for `data_dir` and `state_dir`.
#[must_use]
pub fn resolve_update_environment(
    profile: InstallProfile,
    data_dir: &Path,
    state_dir: Option<&Path>,
    platform_registry_authority: Option<UpdateAuthority>,
    env_authority: Option<&str>,
) -> ResolvedUpdateEnvironment {
    let platform = current_platform();
    let settings = load_install_settings(profile, platform, data_dir, state_dir);
    let authority = resolve_effective_authority(
        profile,
        platform,
        &settings,
        platform_registry_authority,
        env_authority,
    );
    let root_candidates = project_root_candidates(profile, platform, data_dir, &settings);
    let project_root_path = root_candidates
        .iter()
        .find(|p| is_existing_regular_file(p))
        .cloned();
    let missing_project_root_reason = if project_root_path.is_none() {
        let searched = root_candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        Some(format!(
            "pinned release project root `{PROJECT_ROOT_FILENAME}` not found (searched: {searched})"
        ))
    } else {
        None
    };
    let dep_candidate = data_dir.join(DEPLOYMENT_ROOT_FILENAME);
    let deployment_root_path = is_existing_regular_file(&dep_candidate).then_some(dep_candidate);
    ResolvedUpdateEnvironment {
        authority,
        settings,
        project_root_path,
        deployment_root_path,
        missing_project_root_reason,
    }
}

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
            let items = parse_toml_string_array(val);
            if !items.is_empty() {
                cfg.network_allow = items;
            }
        }
        _ => {}
    }
}

fn is_custom_data_dir(profile: InstallProfile, platform: PlatformKind, data_dir: &Path) -> bool {
    let Some(names) = brand_data_dirs() else {
        return true;
    };
    let wire_profile = match profile {
        InstallProfile::User => Profile::User,
        InstallProfile::Protected => Profile::Protected,
    };
    let expected = crate::data_dirs::resolve_data_dirs(
        wire_profile,
        platform,
        &DirEnv::from_process(),
        &names,
    );
    data_dir != expected.data_dir
}

fn is_existing_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
}

fn read_regular_bounded_utf8(path: &Path, max_bytes: usize) -> Option<String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_protected_defaults_to_managed_and_honours_install_toml() {
        assert_eq!(
            default_update_authority(InstallProfile::Protected, PlatformKind::Linux),
            UpdateAuthority::Managed
        );
        assert_eq!(
            default_update_authority(InstallProfile::Protected, PlatformKind::Windows),
            UpdateAuthority::SelfManaged
        );
        assert_eq!(
            default_update_authority(InstallProfile::User, PlatformKind::Linux),
            UpdateAuthority::SelfManaged
        );

        let parsed = parse_install_toml(
            r#"
            profile = "protected"
            update_authority = "image"
            [updates]
            enabled = true
            channel = "canary"
            pin = "1.2.3"
            paused = true
            [network]
            mode = "isolated"
            allow = ["https://updates.example.com"]
            "#,
        );
        assert_eq!(parsed.update_authority, Some(UpdateAuthority::Image));
        assert_eq!(parsed.updates_enabled, Some(true));
        assert_eq!(parsed.channel.as_deref(), Some("canary"));
        assert_eq!(parsed.pin_version.as_deref(), Some("1.2.3"));
        assert_eq!(parsed.paused, Some(true));
        assert_eq!(parsed.network_mode, Some(InstallNetworkMode::Isolated));
        assert_eq!(
            resolve_effective_authority(
                InstallProfile::Protected,
                PlatformKind::Linux,
                &parsed,
                Some(UpdateAuthority::SelfManaged),
                Some("self"),
            ),
            UpdateAuthority::Image
        );
    }

    #[test]
    fn registry_and_env_override_fill_authority_before_os_default() {
        let empty = InstallSettings::default();
        assert_eq!(
            resolve_effective_authority(
                InstallProfile::Protected,
                PlatformKind::Windows,
                &empty,
                Some(UpdateAuthority::Managed),
                Some("image"),
            ),
            UpdateAuthority::Managed
        );
        assert_eq!(
            resolve_effective_authority(
                InstallProfile::Protected,
                PlatformKind::Windows,
                &empty,
                None,
                Some("image"),
            ),
            UpdateAuthority::Image
        );
    }
}
