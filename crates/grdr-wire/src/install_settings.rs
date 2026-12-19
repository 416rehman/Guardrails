// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Single source of truth for OS install settings (`install.toml`), project/deployment root
//! placement, and effective `UpdateAuthority` resolution (`D-22`, `D-48`, `docs/design/24`).

use std::path::{Path, PathBuf};

use grdr_model::{InstallProfile, UpdateAuthority};

use crate::data_dirs::{DirEnv, brand_data_dirs, current_platform, protected_data_dir_for};
use crate::endpoint::PlatformKind;
pub use crate::install_settings_toml::parse_install_toml;
use crate::install_settings_toml::{
    is_existing_bounded_regular_file, is_existing_regular_file, is_safe_path_str,
    read_regular_bounded_utf8,
};
use crate::peer_auth::Profile;

const MAX_INSTALL_CONFIG_BYTES: usize = 65_536;
const PROJECT_ROOT_FILENAME: &str = "project-root.json";
const DEPLOYMENT_ROOT_FILENAME: &str = "deployment-root.json";
const INSTALL_TOML_FILENAME: &str = "install.toml";
const RELEASE_SIGNING_KEYRING_FILENAME: &str = "release-signing.asc";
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
    /// Seconds between agent inventory scans, from `[discovery] scan_interval_s`; the daemon holds
    /// it within the bounds of `endpoint.discovery` in `contracts/limits.toml`.
    pub discovery_scan_interval_s: Option<u64>,
    pub project_root_path: Option<PathBuf>,
    pub pgp_keyring_path: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
}

/// Resolved update paths and effective authority for the current daemon/updater/CLI invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedUpdateEnvironment {
    pub authority: UpdateAuthority,
    pub settings: InstallSettings,
    pub project_root_path: Option<PathBuf>,
    pub deployment_root_path: Option<PathBuf>,
    pub pgp_keyring_path: Option<PathBuf>,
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

/// Candidate Linux release-signing PGP keyring paths in discovery priority order.
#[must_use]
pub fn pgp_keyring_candidates(
    profile: InstallProfile,
    platform: PlatformKind,
    data_dir: &Path,
    settings: &InstallSettings,
    dist_pgp_keyring_path: Option<&str>,
) -> Vec<PathBuf> {
    let custom_dir = is_custom_data_dir(profile, platform, data_dir);
    let mut out = Vec::new();
    let cfg_dir = if !custom_dir {
        os_config_dir(profile, platform, &DirEnv::from_process())
    } else {
        None
    };
    if let Some(explicit) = settings.pgp_keyring_path.as_ref()
        && (!custom_dir || profile == InstallProfile::User || explicit.starts_with(data_dir))
    {
        push_unique_path(&mut out, explicit.clone());
    }
    if let Some(raw_dist) = dist_pgp_keyring_path
        .map(str::trim)
        .filter(|s| is_safe_path_str(s))
    {
        let dist_pb = PathBuf::from(raw_dist);
        if dist_pb.is_absolute() {
            if !custom_dir || profile == InstallProfile::User || dist_pb.starts_with(data_dir) {
                push_unique_path(&mut out, dist_pb);
            }
        } else {
            if let Some(dir) = cfg_dir.as_ref() {
                push_unique_path(&mut out, dir.join(&dist_pb));
            }
            push_unique_path(&mut out, data_dir.join(&dist_pb));
        }
    }
    if let Some(dir) = cfg_dir {
        push_unique_path(&mut out, dir.join(RELEASE_SIGNING_KEYRING_FILENAME));
    }
    push_unique_path(&mut out, data_dir.join(RELEASE_SIGNING_KEYRING_FILENAME));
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
    resolve_update_environment_with_dist_keyring(
        profile,
        data_dir,
        state_dir,
        platform_registry_authority,
        env_authority,
        None,
    )
}

/// Resolve update authority, root files, and PGP keyring path with an optional `dist.toml` hint.
#[must_use]
pub fn resolve_update_environment_with_dist_keyring(
    profile: InstallProfile,
    data_dir: &Path,
    state_dir: Option<&Path>,
    platform_registry_authority: Option<UpdateAuthority>,
    env_authority: Option<&str>,
    dist_pgp_keyring_path: Option<&str>,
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
    let max_keyring_bytes = grdr_schema::limits::load_embedded_limits()
        .ok()
        .map(|l| l.airgap.max_root_metadata_bytes);
    let keyring_candidates = pgp_keyring_candidates(
        profile,
        platform,
        data_dir,
        &settings,
        dist_pgp_keyring_path,
    );
    let pgp_keyring_path = max_keyring_bytes.and_then(|limit| {
        keyring_candidates
            .into_iter()
            .find(|p| is_existing_bounded_regular_file(p, limit))
    });
    ResolvedUpdateEnvironment {
        authority,
        settings,
        project_root_path,
        deployment_root_path,
        pgp_keyring_path,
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

fn push_unique_path(out: &mut Vec<PathBuf>, candidate: PathBuf) {
    if !out.contains(&candidate) {
        out.push(candidate);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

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
            consistent_snapshots = true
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
        assert_eq!(parsed.consistent_snapshots, Some(true));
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
    fn resolves_and_discovers_bounded_pgp_keyring_candidates() {
        let base = std::env::temp_dir().join(format!(
            "grdr-wire-keyring-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let data_dir = base.join("data");
        let state_dir = base.join("state");
        fs::create_dir_all(&data_dir).expect("create data_dir");
        fs::create_dir_all(&state_dir).expect("create state_dir");

        let explicit_keyring = data_dir.join("custom.asc");
        fs::write(&explicit_keyring, b"test-keyring").expect("write custom keyring");
        let default_keyring = data_dir.join(RELEASE_SIGNING_KEYRING_FILENAME);
        fs::write(&default_keyring, b"default-keyring").expect("write default keyring");

        let install_toml = format!(
            "[updates]\npgp_keyring_path = \"{}\"\n",
            explicit_keyring.display().to_string().replace('\\', "\\\\")
        );
        fs::write(state_dir.join(INSTALL_TOML_FILENAME), install_toml).expect("write install.toml");

        let resolved = resolve_update_environment_with_dist_keyring(
            InstallProfile::Protected,
            &data_dir,
            Some(&state_dir),
            None,
            None,
            None,
        );
        assert_eq!(resolved.pgp_keyring_path, Some(explicit_keyring.clone()));

        // Oversized keyring file (> airgap.max_root_metadata_bytes) is rejected cleanly.
        let max_bytes = usize::try_from(
            grdr_schema::limits::load_embedded_limits()
                .expect("limits")
                .airgap
                .max_root_metadata_bytes,
        )
        .expect("max_bytes fits usize");
        let big = vec![b'A'; max_bytes.saturating_add(1)];
        fs::write(&explicit_keyring, &big).expect("write oversized keyring");
        let fallback = resolve_update_environment_with_dist_keyring(
            InstallProfile::Protected,
            &data_dir,
            Some(&state_dir),
            None,
            None,
            None,
        );
        assert_eq!(fallback.pgp_keyring_path, Some(default_keyring.clone()));

        // Empty 0-byte default keyring and traversal path in install.toml are rejected.
        fs::write(&default_keyring, b"").expect("truncate default keyring");
        fs::write(
            state_dir.join(INSTALL_TOML_FILENAME),
            "[updates]\npgp_keyring_path = \"../outside.asc\"\n",
        )
        .expect("write traversal install.toml");
        let empty_resolved = resolve_update_environment_with_dist_keyring(
            InstallProfile::Protected,
            &data_dir,
            Some(&state_dir),
            None,
            None,
            Some("../evil.asc"),
        );
        assert!(empty_resolved.pgp_keyring_path.is_none());

        // Relative dist.toml keyring path resolves under data_dir.
        let dist_rel = data_dir.join("dist-signing.asc");
        fs::write(&dist_rel, b"dist-keyring").expect("write dist keyring");
        let dist_resolved = resolve_update_environment_with_dist_keyring(
            InstallProfile::Protected,
            &data_dir,
            None,
            None,
            None,
            Some("dist-signing.asc"),
        );
        assert_eq!(dist_resolved.pgp_keyring_path, Some(dist_rel));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn install_toml_sets_the_discovery_scan_interval_and_ignores_text() {
        let set = parse_install_toml("[discovery]\nscan_interval_s = 600\n");
        assert_eq!(set.discovery_scan_interval_s, Some(600));
        let dotted = parse_install_toml("discovery.scan_interval_s = 90\n");
        assert_eq!(dotted.discovery_scan_interval_s, Some(90));
        let junk = parse_install_toml("[discovery]\nscan_interval_s = soon\n");
        assert_eq!(junk.discovery_scan_interval_s, None);
        assert_eq!(parse_install_toml("").discovery_scan_interval_s, None);
    }
}
