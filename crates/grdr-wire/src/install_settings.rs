// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Single source of truth for OS install settings (`install.toml`), project/deployment root
//! placement, and effective `UpdateAuthority` resolution (`D-22`, `D-48`, `docs/design/24`).

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use grdr_model::{InstallProfile, UpdateAuthority};
use grdr_schema::brand_data_dirs;

use crate::data_dirs::{DirEnv, current_platform, protected_data_dir_for};
use crate::endpoint::PlatformKind;
use crate::peer_auth::Profile;

#[path = "install_settings_parse.rs"]
mod parse;
pub use parse::parse_install_toml;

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
    pub update_sources: Vec<String>,
    pub updates_root_fingerprint: Option<String>,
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

/// Load and merge `InstallSettings` across `install_config_candidates`, ignoring missing/symlinked files.
#[must_use]
pub fn load_install_settings(
    profile: InstallProfile,
    platform: PlatformKind,
    data_dir: &Path,
    state_dir: Option<&Path>,
) -> InstallSettings {
    let candidates = install_config_candidates(profile, platform, data_dir, state_dir);
    load_install_settings_from_paths(&candidates)
}

/// Load and merge `InstallSettings` across an ordered list of candidate `install.toml` paths.
#[must_use]
pub fn load_install_settings_from_paths(candidates: &[PathBuf]) -> InstallSettings {
    let mut merged = InstallSettings::default();
    for path in candidates {
        if let Some(raw) = read_regular_bounded_utf8(path, MAX_INSTALL_CONFIG_BYTES) {
            let parsed = parse_install_toml(&raw);
            if merged.config_path.is_none() {
                merged.config_path = Some(path.clone());
            }
            merge_install_settings(&mut merged, parsed);
        }
    }
    merged
}

/// Fill unset fields in `primary` from `fallback`, preserving `Isolated` network restriction.
pub fn merge_install_settings(primary: &mut InstallSettings, fallback: InstallSettings) {
    primary.profile = primary.profile.or(fallback.profile);
    primary.update_authority = primary.update_authority.or(fallback.update_authority);
    primary.updates_enabled = primary.updates_enabled.or(fallback.updates_enabled);
    primary.channel = primary.channel.take().or(fallback.channel);
    primary.pin_version = primary.pin_version.take().or(fallback.pin_version);
    primary.paused = primary.paused.or(fallback.paused);
    if primary.update_sources.is_empty() {
        primary.update_sources = fallback.update_sources;
    }
    primary.updates_root_fingerprint = primary
        .updates_root_fingerprint
        .take()
        .or(fallback.updates_root_fingerprint);
    primary.project_root_path = primary
        .project_root_path
        .take()
        .or(fallback.project_root_path);
    match (primary.network_mode, fallback.network_mode) {
        (Some(InstallNetworkMode::Isolated), _) => {}
        (_, Some(InstallNetworkMode::Isolated)) => {
            primary.network_mode = Some(InstallNetworkMode::Isolated);
            if primary.network_allow.is_empty() {
                primary.network_allow = fallback.network_allow;
            }
        }
        (a, b) => {
            primary.network_mode = a.or(b);
            if primary.network_allow.is_empty() {
                primary.network_allow = fallback.network_allow;
            }
        }
    }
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

    #[test]
    fn parses_multiline_updates_sources_root_fingerprint_and_merges_candidates() {
        let parsed = parse_install_toml(
            r#"
            [updates]
            enabled = true
            root_fingerprint = "AABBCC"
            sources = [
              'dir:C:\mirror\guardrails', # literal windows dir
              "https://updates.example.com/tuf",
            ]
            "#,
        );
        assert_eq!(parsed.updates_enabled, Some(true));
        assert_eq!(parsed.updates_root_fingerprint.as_deref(), Some("aabbcc"));
        assert_eq!(
            parsed.update_sources,
            vec![
                r"dir:C:\mirror\guardrails".to_owned(),
                "https://updates.example.com/tuf".to_owned(),
            ]
        );

        let dir = std::env::temp_dir().join(format!("grdr-cfg-merge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let p1 = dir.join("1-install.toml");
        let p2 = dir.join("2-install.toml");
        fs::write(
            &p1,
            "update_authority = \"self\"\n[updates]\nenabled = true\n",
        )
        .expect("w1");
        fs::write(
            &p2,
            "[updates]\nsources = [\"dir:/opt/mirror\"]\nroot_fingerprint = \"1122\"\n[network]\nmode = \"isolated\"\nallow = [\".internal.test\"]\n",
        )
        .expect("w2");

        let merged = load_install_settings_from_paths(&[p1.clone(), p2]);
        assert_eq!(merged.config_path.as_deref(), Some(p1.as_path()));
        assert_eq!(merged.update_authority, Some(UpdateAuthority::SelfManaged));
        assert_eq!(merged.update_sources, vec!["dir:/opt/mirror".to_owned()]);
        assert_eq!(merged.updates_root_fingerprint.as_deref(), Some("1122"));
        assert_eq!(merged.network_mode, Some(InstallNetworkMode::Isolated));
        assert_eq!(merged.network_allow, vec![".internal.test".to_owned()]);

        let _ = fs::remove_dir_all(&dir);
    }
}
