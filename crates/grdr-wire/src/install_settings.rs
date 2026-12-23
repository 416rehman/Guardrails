// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Single source of truth for OS install settings (`install.toml`), project/deployment root
//! placement, and effective `UpdateAuthority` resolution (`D-22`, `D-48`, `docs/design/24`).

use std::path::{Path, PathBuf};

use grdr_model::{HookInstallMode, InstallProfile, UpdateAuthority};
use serde::{Deserialize, Serialize};

use crate::data_dirs::{DirEnv, brand_data_dirs, current_platform, protected_data_dir_for};
use crate::endpoint::PlatformKind;
pub use crate::install_settings_toml::{
    OperatorEndpoints, parse_install_toml, parse_install_toml_strict,
};
use crate::install_settings_toml::{
    ReadDropin, is_existing_bounded_regular_file, is_existing_regular_file, is_safe_path_str,
    project_root_candidates_with_cfg_dir, push_anchored_candidate, push_unique_path,
    read_dropin_bounded_utf8,
};
use crate::peer_auth::Profile;

pub(crate) const MAX_INSTALL_CONFIG_BYTES: usize = 65_536;
pub(crate) const PROJECT_ROOT_FILENAME: &str = "project-root.json";
const DEPLOYMENT_ROOT_FILENAME: &str = "deployment-root.json";

/// Canonical path to the pinned deployment TUF root metadata under `data_dir`.
#[must_use]
pub fn deployment_root_path(data_dir: &Path) -> PathBuf {
    data_dir.join(DEPLOYMENT_ROOT_FILENAME)
}
const INSTALL_TOML_FILENAME: &str = "install.toml";
const CONFIG_DROPIN_DIR: &str = "config.d";
const CONFIG_DROPIN_EXTENSION: &str = "toml";
const RELEASE_SIGNING_KEYRING_FILENAME: &str = "release-signing.asc";
const LINUX_CONF_DIR: &str = "/etc";
const MACOS_CONF_DIR: &str = "/Library/Application Support";

/// Local egress policy mode configured in `install.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallNetworkMode {
    Standard,
    Isolated,
}

impl InstallNetworkMode {
    /// The mode a settings value names (`standard` or `isolated`, any case).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "standard" => Some(Self::Standard),
            "isolated" => Some(Self::Isolated),
            _ => None,
        }
    }
}

/// Non-update service origins from `[endpoints]` in `install.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallEndpoints {
    pub docs_origin: Option<String>,
    pub status_origin: Option<String>,
    pub enrol_origin: Option<String>,
    pub telemetry_origin: Option<String>,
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
    pub update_sources_set: bool,
    pub operator_sources: bool,
    pub endpoints: InstallEndpoints,
    pub operator_endpoints: OperatorEndpoints,
    pub network_mode: Option<InstallNetworkMode>,
    pub network_allow: Vec<String>,
    pub network_allow_set: bool,
    /// Seconds between agent inventory scans, from `[discovery] scan_interval_s`; the daemon holds
    /// it within the bounds of `endpoint.discovery` in `contracts/limits.toml`.
    pub discovery_scan_interval_s: Option<u64>,
    /// What the service does with an agent that has no working hook, from `[discovery]
    /// hook_install`. Unset, the daemon decides by whether the machine belongs to an organisation.
    pub discovery_hook_install: Option<HookInstallMode>,
    pub project_root_path: Option<PathBuf>,
    pub trusted_root_path: Option<PathBuf>,
    pub pgp_keyring_path: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
    pub has_dropin: bool,
    pub parse_error: Option<String>,
}

impl InstallSettings {
    /// `higher` wins field by field: a value it sets replaces this one, an unset one keeps it.
    /// Explicit lists (including empty `[]`) replace inherited lists; any parse error fails
    /// closed to `InstallNetworkMode::Isolated`.
    #[must_use]
    pub fn overlaid_with(self, higher: Self) -> Self {
        let (update_sources, update_sources_set) = if higher.update_sources_set {
            (higher.update_sources, true)
        } else {
            (self.update_sources, self.update_sources_set)
        };
        let (network_allow, network_allow_set) = if higher.network_allow_set {
            (higher.network_allow, true)
        } else {
            (self.network_allow, self.network_allow_set)
        };
        let parse_error = higher.parse_error.or(self.parse_error);
        let network_mode = if parse_error.is_some() {
            Some(InstallNetworkMode::Isolated)
        } else {
            higher.network_mode.or(self.network_mode)
        };
        Self {
            profile: higher.profile.or(self.profile),
            update_authority: higher.update_authority.or(self.update_authority),
            updates_enabled: higher.updates_enabled.or(self.updates_enabled),
            channel: higher.channel.or(self.channel),
            pin_version: higher.pin_version.or(self.pin_version),
            paused: higher.paused.or(self.paused),
            consistent_snapshots: higher.consistent_snapshots.or(self.consistent_snapshots),
            update_sources,
            update_sources_set,
            operator_sources: self.operator_sources || higher.operator_sources,
            endpoints: InstallEndpoints {
                docs_origin: higher.endpoints.docs_origin.or(self.endpoints.docs_origin),
                status_origin: higher
                    .endpoints
                    .status_origin
                    .or(self.endpoints.status_origin),
                enrol_origin: higher
                    .endpoints
                    .enrol_origin
                    .or(self.endpoints.enrol_origin),
                telemetry_origin: higher
                    .endpoints
                    .telemetry_origin
                    .or(self.endpoints.telemetry_origin),
            },
            operator_endpoints: self.operator_endpoints.merged(higher.operator_endpoints),
            network_mode,
            network_allow,
            network_allow_set,
            discovery_scan_interval_s: higher
                .discovery_scan_interval_s
                .or(self.discovery_scan_interval_s),
            discovery_hook_install: higher
                .discovery_hook_install
                .or(self.discovery_hook_install),
            project_root_path: higher.project_root_path.or(self.project_root_path),
            trusted_root_path: higher.trusted_root_path.or(self.trusted_root_path),
            pgp_keyring_path: higher.pgp_keyring_path.or(self.pgp_keyring_path),
            config_path: self.config_path.or(higher.config_path),
            has_dropin: self.has_dropin || higher.has_dropin,
            parse_error,
        }
    }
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

/// Candidate `project-root.json` paths ordered with OS-protected `cfg_dir/project-root.json`
/// authoritative ahead of any anchored explicit or `data_dir` fallback.
#[must_use]
pub fn project_root_candidates(
    profile: InstallProfile,
    platform: PlatformKind,
    data_dir: &Path,
    settings: &InstallSettings,
) -> Vec<PathBuf> {
    let custom_dir = is_custom_data_dir(profile, platform, data_dir);
    let cfg_dir = if !custom_dir {
        os_config_dir(profile, platform, &DirEnv::from_process())
    } else {
        None
    };
    project_root_candidates_with_cfg_dir(
        profile,
        data_dir,
        cfg_dir.as_deref(),
        custom_dir,
        settings,
    )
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
    if let Some(explicit) = settings.pgp_keyring_path.as_ref() {
        push_anchored_candidate(
            &mut out,
            explicit,
            cfg_dir.as_deref(),
            data_dir,
            custom_dir,
            profile,
        );
    }
    if let Some(raw_dist) = dist_pgp_keyring_path
        .map(str::trim)
        .filter(|s| is_safe_path_str(s))
    {
        push_anchored_candidate(
            &mut out,
            Path::new(raw_dist),
            cfg_dir.as_deref(),
            data_dir,
            custom_dir,
            profile,
        );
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
    let mut settings = InstallSettings::default();
    for path in install_config_candidates(profile, platform, data_dir, state_dir) {
        match read_dropin_bounded_utf8(&path, MAX_INSTALL_CONFIG_BYTES) {
            ReadDropin::Ok(raw) => {
                settings = parse_install_toml(&raw);
                settings.config_path = Some(path);
                break;
            }
            ReadDropin::Invalid(reason) => {
                settings = InstallSettings {
                    network_mode: Some(InstallNetworkMode::Isolated),
                    config_path: Some(path.clone()),
                    parse_error: Some(format!("{}: {reason}", path.display())),
                    ..InstallSettings::default()
                };
                break;
            }
            ReadDropin::Missing => {}
        }
    }
    if !is_custom_data_dir(profile, platform, data_dir)
        && let Some(cfg_dir) = os_config_dir(profile, platform, &DirEnv::from_process())
    {
        settings = merge_config_dropins(settings, &cfg_dir.join(CONFIG_DROPIN_DIR));
    }
    settings
}

/// Overlays the `*.toml` drop-in files of `dir` on `base`, in file-name order, so a later file
/// wins over an earlier one and every drop-in wins over `install.toml`. A missing folder or
/// symlink is skipped; oversized, invalid-UTF-8, or malformed drop-ins fail closed to `Isolated`.
#[must_use]
pub fn merge_config_dropins(base: InstallSettings, dir: &Path) -> InstallSettings {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return base;
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case(CONFIG_DROPIN_EXTENSION))
        })
        .collect();
    files.sort();
    files.into_iter().fold(base, |settings, path| {
        match read_dropin_bounded_utf8(&path, MAX_INSTALL_CONFIG_BYTES) {
            ReadDropin::Ok(raw) => {
                let mut dropin = parse_install_toml(&raw);
                dropin.has_dropin = true;
                dropin.operator_sources = dropin.update_sources_set;
                dropin.operator_endpoints = OperatorEndpoints::from_endpoints(&dropin.endpoints);
                settings.overlaid_with(dropin)
            }
            ReadDropin::Invalid(reason) => settings.overlaid_with(InstallSettings {
                network_mode: Some(InstallNetworkMode::Isolated),
                has_dropin: true,
                parse_error: Some(format!("{}: {reason}", path.display())),
                ..InstallSettings::default()
            }),
            ReadDropin::Missing => settings,
        }
    })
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
    let dep_candidate = deployment_root_path(data_dir);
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
    fn drop_ins_override_install_toml_in_file_name_order() {
        let dir = std::env::temp_dir().join(format!(
            "grdr-wire-dropins-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&dir).expect("create drop-in dir");
        fs::write(
            dir.join("20-late.toml"),
            "[updates]\nchannel = \"canary\"\n",
        )
        .expect("write");
        fs::write(
            dir.join("10-early.toml"),
            "[updates]\nchannel = \"beta\"\npin = \"1.2.3\"\n[network]\nmode = \"isolated\"\n",
        )
        .expect("write");
        fs::write(dir.join("README"), "[updates]\nchannel = \"ignored\"\n").expect("write");
        fs::write(dir.join("30-bad.toml"), [0xFF, 0xFE]).expect("write");

        let base = parse_install_toml(
            "update_authority = \"self\"\n[updates]\nchannel = \"stable\"\nenabled = true\n",
        );
        let merged = merge_config_dropins(base, &dir);
        assert_eq!(
            merged.channel.as_deref(),
            Some("canary"),
            "the later drop-in wins"
        );
        assert_eq!(merged.pin_version.as_deref(), Some("1.2.3"));
        assert_eq!(merged.network_mode, Some(InstallNetworkMode::Isolated));
        assert_eq!(
            merged.update_authority,
            Some(UpdateAuthority::SelfManaged),
            "unset keys keep install.toml"
        );
        assert_eq!(merged.updates_enabled, Some(true));
        assert!(
            merged.parse_error.is_some(),
            "non-UTF-8 drop-in must fail closed"
        );

        let missing = merge_config_dropins(InstallSettings::default(), &dir.join("absent"));
        assert_eq!(missing, InstallSettings::default());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_and_non_utf8_dropins_fail_closed_to_isolated() {
        let dir = std::env::temp_dir().join(format!(
            "grdr-wire-bad-dropins-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&dir).expect("create drop-in dir");
        fs::write(
            dir.join("10-big.toml"),
            vec![b'a'; MAX_INSTALL_CONFIG_BYTES.saturating_add(1)],
        )
        .expect("write oversized");
        let base = parse_install_toml("[network]\nmode = \"standard\"\n");
        let merged = merge_config_dropins(base.clone(), &dir);
        assert_eq!(merged.network_mode, Some(InstallNetworkMode::Isolated));
        assert!(
            merged
                .parse_error
                .as_deref()
                .is_some_and(|e| e.contains("exceeds"))
        );

        fs::remove_file(dir.join("10-big.toml")).expect("remove oversized");
        fs::write(dir.join("20-utf8.toml"), [0xFF, 0xFE]).expect("write invalid utf8");
        let merged_utf8 = merge_config_dropins(base, &dir);
        assert_eq!(merged_utf8.network_mode, Some(InstallNetworkMode::Isolated));
        assert!(
            merged_utf8
                .parse_error
                .as_deref()
                .is_some_and(|e| e.contains("UTF-8"))
        );
        let _ = fs::remove_dir_all(&dir);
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

    #[test]
    fn install_toml_sets_the_hook_install_mode_and_refuses_an_unknown_one() {
        for (raw, mode) in [
            ("auto", HookInstallMode::Auto),
            ("Ask", HookInstallMode::Ask),
            ("report", HookInstallMode::Report),
        ] {
            let set = parse_install_toml(&format!("[discovery]\nhook_install = \"{raw}\"\n"));
            assert_eq!(set.discovery_hook_install, Some(mode));
            assert_eq!(set.parse_error, None);
        }
        let unknown = parse_install_toml("[discovery]\nhook_install = \"always\"\n");
        assert_eq!(unknown.discovery_hook_install, None);
        assert!(unknown.parse_error.is_some_and(|e| e.contains("hook_install")));
        assert_eq!(parse_install_toml("").discovery_hook_install, None);
    }

    #[test]
    fn a_higher_settings_layer_wins_the_hook_install_mode() {
        let low = parse_install_toml("[discovery]\nhook_install = \"auto\"\n");
        let high = parse_install_toml("[discovery]\nhook_install = \"report\"\n");
        assert_eq!(
            low.clone().overlaid_with(high).discovery_hook_install,
            Some(HookInstallMode::Report)
        );
        assert_eq!(
            low.overlaid_with(InstallSettings::default()).discovery_hook_install,
            Some(HookInstallMode::Auto)
        );
    }

    #[test]
    fn parses_generated_default_install_toml_with_multiline_sources_endpoints_and_trust() {
        let raw = include_str!("../../../deploy/packaging/install.toml");
        let parsed = parse_install_toml(raw);
        assert!(parsed.parse_error.is_none());
        assert_eq!(parsed.channel.as_deref(), Some("stable"));
        assert_eq!(parsed.update_sources.len(), 3);
        assert_eq!(
            parsed.endpoints.docs_origin.as_deref(),
            Some("https://416rehman.github.io/Guardrails")
        );
        assert!(parsed.endpoints.status_origin.is_none());
        assert!(parsed.endpoints.enrol_origin.is_none());
        assert!(parsed.endpoints.telemetry_origin.is_none());
        assert_eq!(
            parsed.project_root_path.as_deref(),
            Some(Path::new("project-root.json"))
        );
        assert!(parsed.trusted_root_path.is_none());
        assert!(parsed.pgp_keyring_path.is_none());
    }

    #[test]
    fn strict_toml_parser_fails_closed_and_handles_edge_cases() {
        let unclosed = "[updates\n[network]\nmode = \"isolated\"\n";
        let failed = parse_install_toml(unclosed);
        assert_eq!(failed.network_mode, Some(InstallNetworkMode::Isolated));
        assert!(failed.parse_error.is_some());

        let dup = "[updates]\nchannel = \"a\"\nchannel = \"b\"\n";
        assert!(parse_install_toml_strict(dup).is_err());

        let arr_table = "[[updates]]\nchannel = \"a\"\n";
        assert!(parse_install_toml_strict(arr_table).is_err());

        let bad_mode = "[network]\nmode = \"isolatd\"\n";
        let bad_mode_parsed = parse_install_toml(bad_mode);
        assert_eq!(
            bad_mode_parsed.network_mode,
            Some(InstallNetworkMode::Isolated)
        );
        assert!(bad_mode_parsed.parse_error.is_some());

        let huge = format!(
            "[updates]\nchannel = \"{}\"\n",
            "a".repeat(MAX_INSTALL_CONFIG_BYTES)
        );
        assert!(parse_install_toml_strict(&huge).is_err());

        let tricky = concat!(
            "[updates]\n",
            "channel = \"quo\\\\\\\"ted\\u0021\"\n",
            "sources = [\n",
            "  'https://mirror.example/#frag',\n",
            "]\n",
        );
        let ok = parse_install_toml_strict(tricky).expect("valid TOML");
        assert_eq!(ok.channel.as_deref(), Some("quo\\\"ted!"));
        assert_eq!(ok.update_sources, ["https://mirror.example/#frag"]);

        let base = parse_install_toml(
            "[updates]\nsources = [\"https://a.example\"]\n[network]\nallow = [\".a.example\"]\n",
        );
        let clear = parse_install_toml("[updates]\nsources = []\n[network]\nallow = []\n");
        let merged = base.overlaid_with(clear);
        assert!(merged.update_sources.is_empty());
        assert!(merged.network_allow.is_empty());

        let poisoned = parse_install_toml("[network]\nmode = \"standard\"\n")
            .overlaid_with(parse_install_toml("[bad\n"));
        assert_eq!(poisoned.network_mode, Some(InstallNetworkMode::Isolated));
        assert!(poisoned.parse_error.is_some());

        for unknown in [
            "[network]\nmod = \"isolated\"\n",
            "[netowrk]\nmode = \"isolated\"\n",
            "[updates]\nchannl = \"stable\"\n",
        ] {
            let err_cfg = parse_install_toml(unknown);
            assert_eq!(err_cfg.network_mode, Some(InstallNetworkMode::Isolated));
            assert!(err_cfg.parse_error.is_some(), "{unknown}");
        }

        let empty_paths = parse_install_toml(
            "pgp_keyring = \"\"\n[updates]\nproject_root = \"\"\npgp_keyring = \"\"\n",
        );
        assert!(empty_paths.parse_error.is_none());
        assert!(empty_paths.project_root_path.is_none());
        assert!(empty_paths.pgp_keyring_path.is_none());
    }

    #[test]
    fn relative_project_root_cannot_shadow_os_protected_config_dir() {
        let cfg_dir = Path::new(if cfg!(windows) {
            r"C:\ProgramData\grdr"
        } else {
            "/etc/grdr"
        });
        let data_dir = Path::new(if cfg!(windows) {
            r"C:\ProgramData\grdr-data"
        } else {
            "/var/lib/grdr"
        });
        let settings = InstallSettings {
            project_root_path: Some(PathBuf::from("deploy/release/tuf/1.root.json")),
            ..InstallSettings::default()
        };
        let candidates = project_root_candidates_with_cfg_dir(
            InstallProfile::Protected,
            data_dir,
            Some(cfg_dir),
            false,
            &settings,
        );
        assert_eq!(candidates[0], cfg_dir.join(PROJECT_ROOT_FILENAME));
        assert!(candidates.iter().all(|c| c.is_absolute()));
        assert!(!candidates.contains(&PathBuf::from("deploy/release/tuf/1.root.json")));

        for unsafe_path in [
            r"\\server\share\root.json",
            "a\\b\\root.json",
            "./root.json",
            "sub/../root.json",
        ] {
            assert!(!is_safe_path_str(unsafe_path), "{unsafe_path}");
        }
    }
}
