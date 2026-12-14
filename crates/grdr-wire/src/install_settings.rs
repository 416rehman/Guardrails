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

/// Whether `network.allow` was explicitly configured in `install.toml` (including empty `[]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetworkAllowPresence {
    #[default]
    Omitted,
    Explicit,
}

/// Authority trust class of an `install.toml` candidate layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallConfigLayerTrust {
    OsProtected,
    UserLayer,
}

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
    pub update_sources_config_path: Option<PathBuf>,
    pub updates_root_fingerprint: Option<String>,
    pub network_mode: Option<InstallNetworkMode>,
    pub network_allow: Vec<String>,
    pub network_allow_presence: NetworkAllowPresence,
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
    if profile == InstallProfile::Protected {
        if !custom_dir
            && let Some(cfg_dir) = os_config_dir(profile, platform, &DirEnv::from_process())
        {
            push_unique_path(&mut out, cfg_dir.join(INSTALL_TOML_FILENAME));
        }
        push_unique_path(&mut out, data_dir.join(INSTALL_TOML_FILENAME));
        push_unique_path(&mut out, data_dir.join("state").join(INSTALL_TOML_FILENAME));
        if custom_dir && let Some(dir) = state_dir {
            push_unique_path(&mut out, dir.join(INSTALL_TOML_FILENAME));
        }
        return out;
    }
    if let Some(dir) = state_dir {
        push_unique_path(&mut out, dir.join(INSTALL_TOML_FILENAME));
    }
    push_unique_path(&mut out, data_dir.join(INSTALL_TOML_FILENAME));
    if !custom_dir && let Some(cfg_dir) = os_config_dir(profile, platform, &DirEnv::from_process())
    {
        push_unique_path(&mut out, cfg_dir.join(INSTALL_TOML_FILENAME));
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
    let layers: Vec<(PathBuf, InstallConfigLayerTrust)> = candidates
        .iter()
        .cloned()
        .map(|p| (p, InstallConfigLayerTrust::OsProtected))
        .collect();
    load_install_settings_with_trust(&layers, InstallProfile::User)
}

/// Load and merge `InstallSettings` across layered paths, stripping `security`-tagged keys from
/// non-OS-protected layers in `Protected` mode (`docs/design/03` section 9, `docs/design/11` section 5).
#[must_use]
pub fn load_install_settings_with_trust(
    layers: &[(PathBuf, InstallConfigLayerTrust)],
    profile: InstallProfile,
) -> InstallSettings {
    let mut merged = InstallSettings::default();
    for (path, trust) in layers {
        if let Some(raw) = read_regular_bounded_utf8(path, MAX_INSTALL_CONFIG_BYTES) {
            let mut parsed = parse_install_toml(&raw);
            if !parsed.update_sources.is_empty() {
                parsed.update_sources_config_path = Some(path.clone());
            }
            if let Some(ref mut proj_root) = parsed.project_root_path
                && proj_root.is_relative()
                && let Some(parent) = path.parent()
            {
                *proj_root = parent.join(&*proj_root);
            }
            if profile == InstallProfile::Protected && *trust == InstallConfigLayerTrust::UserLayer
            {
                strip_security_tagged_keys(&mut parsed);
            }
            if merged.config_path.is_none() {
                merged.config_path = Some(path.clone());
            }
            merge_install_settings(&mut merged, parsed);
        }
    }
    merged
}

/// Clear all `security`-tagged keys (`docs/design/11` section 5) from an untrusted config layer.
pub fn strip_security_tagged_keys(settings: &mut InstallSettings) {
    settings.profile = None;
    settings.update_authority = None;
    settings.updates_enabled = None;
    settings.update_sources.clear();
    settings.update_sources_config_path = None;
    settings.updates_root_fingerprint = None;
    settings.consistent_snapshots = None;
    settings.project_root_path = None;
    settings.pgp_keyring_path = None;
    settings.network_mode = None;
    settings.network_allow.clear();
    settings.network_allow_presence = NetworkAllowPresence::Omitted;
}

/// Fill unset fields in `primary` from `fallback`, preserving `Isolated` network restriction.
pub fn merge_install_settings(primary: &mut InstallSettings, fallback: InstallSettings) {
    primary.profile = primary.profile.or(fallback.profile);
    primary.update_authority = primary.update_authority.or(fallback.update_authority);
    primary.updates_enabled = primary.updates_enabled.or(fallback.updates_enabled);
    primary.channel = primary.channel.take().or(fallback.channel);
    primary.pin_version = primary.pin_version.take().or(fallback.pin_version);
    primary.paused = primary.paused.or(fallback.paused);
    primary.consistent_snapshots = primary
        .consistent_snapshots
        .or(fallback.consistent_snapshots);
    if primary.update_sources.is_empty() && !fallback.update_sources.is_empty() {
        primary.update_sources = fallback.update_sources;
        primary.update_sources_config_path = fallback.update_sources_config_path;
    }
    primary.updates_root_fingerprint = primary
        .updates_root_fingerprint
        .take()
        .or(fallback.updates_root_fingerprint);
    primary.project_root_path = primary
        .project_root_path
        .take()
        .or(fallback.project_root_path);
    primary.pgp_keyring_path = primary
        .pgp_keyring_path
        .take()
        .or(fallback.pgp_keyring_path);
    merge_network_settings(
        primary,
        fallback.network_mode,
        fallback.network_allow,
        fallback.network_allow_presence,
    );
}

fn merge_network_settings(
    primary: &mut InstallSettings,
    fallback_mode: Option<InstallNetworkMode>,
    fallback_allow: Vec<String>,
    fallback_allow_presence: NetworkAllowPresence,
) {
    let primary_has_allow = primary.network_allow_presence == NetworkAllowPresence::Explicit
        || !primary.network_allow.is_empty();
    let fallback_has_allow =
        fallback_allow_presence == NetworkAllowPresence::Explicit || !fallback_allow.is_empty();

    match (primary.network_mode, fallback_mode) {
        (Some(InstallNetworkMode::Isolated), Some(InstallNetworkMode::Isolated)) => {
            if !primary_has_allow {
                primary.network_allow = fallback_allow;
                primary.network_allow_presence = fallback_allow_presence;
            } else {
                primary.network_allow =
                    intersect_network_allow(&primary.network_allow, &fallback_allow);
                primary.network_allow_presence = NetworkAllowPresence::Explicit;
            }
        }
        (Some(InstallNetworkMode::Isolated), _) => {
            if !primary_has_allow {
                primary.network_allow.clear();
            }
        }
        (_, Some(InstallNetworkMode::Isolated)) => {
            primary.network_mode = Some(InstallNetworkMode::Isolated);
            primary.network_allow = fallback_allow;
            primary.network_allow_presence = fallback_allow_presence;
        }
        (a, b) => {
            primary.network_mode = a.or(b);
            if !primary_has_allow && fallback_has_allow {
                primary.network_allow = fallback_allow;
                primary.network_allow_presence = fallback_allow_presence;
            }
        }
    }
}

fn push_unique_path(out: &mut Vec<PathBuf>, candidate: PathBuf) {
    if !out.contains(&candidate) {
        out.push(candidate);
    }
}

fn normalize_allow_entry(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn suffix_body(pat: &str) -> Option<&str> {
    pat.strip_prefix("*.").or_else(|| pat.strip_prefix('.'))
}

fn pattern_covers(wider: &str, narrower: &str) -> bool {
    if wider == narrower {
        return true;
    }
    if let Some(body) = suffix_body(wider) {
        let dotted = format!(".{body}");
        if let Some(narrow_body) = suffix_body(narrower) {
            return narrow_body == body || narrow_body.ends_with(&dotted);
        }
        return narrower.ends_with(&dotted);
    }
    false
}

fn intersect_network_allow(primary: &[String], fallback: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for p_raw in primary {
        let p = normalize_allow_entry(p_raw);
        if p.is_empty() {
            continue;
        }
        for f_raw in fallback {
            let f = normalize_allow_entry(f_raw);
            if f.is_empty() {
                continue;
            }
            let picked = if pattern_covers(&f, &p) {
                Some(p.clone())
            } else if pattern_covers(&p, &f) {
                Some(f.clone())
            } else {
                None
            };
            if let Some(item) = picked
                && !out.contains(&item)
            {
                out.push(item);
            }
        }
    }
    out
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

        let merged = load_install_settings_from_paths(&[p1.clone(), p2.clone()]);
        assert_eq!(merged.config_path.as_deref(), Some(p1.as_path()));
        assert_eq!(
            merged.update_sources_config_path.as_deref(),
            Some(p2.as_path())
        );
        assert_eq!(merged.update_authority, Some(UpdateAuthority::SelfManaged));
        assert_eq!(merged.update_sources, vec!["dir:/opt/mirror".to_owned()]);
        assert_eq!(merged.updates_root_fingerprint.as_deref(), Some("1122"));
        assert_eq!(merged.network_mode, Some(InstallNetworkMode::Isolated));
        assert_eq!(merged.network_allow, vec![".internal.test".to_owned()]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_install_settings_never_widens_system_isolated_allowlist_and_enforces_protected_layers()
    {
        let dir = std::env::temp_dir().join(format!("grdr-cfg-isolated-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // User layer with mode=standard and attacker allowlist cannot widen system isolated allowlist.
        let mut standard_primary = parse_install_toml(
            "[network]\nmode = \"standard\"\nallow = [\"updates.attacker.example\"]\n",
        );
        let sys_isolated = parse_install_toml(
            "[network]\nmode = \"isolated\"\nallow = [\"updates.corp.internal\"]\n",
        );
        merge_install_settings(&mut standard_primary, sys_isolated.clone());
        assert_eq!(
            standard_primary.network_mode,
            Some(InstallNetworkMode::Isolated)
        );
        assert_eq!(
            standard_primary.network_allow,
            vec!["updates.corp.internal".to_owned()]
        );

        // User layer omitting mode with non-empty allow cannot widen system isolated allowlist.
        let mut omitted_mode_primary =
            parse_install_toml("[network]\nallow = [\"updates.attacker.example\"]\n");
        merge_install_settings(&mut omitted_mode_primary, sys_isolated.clone());
        assert_eq!(
            omitted_mode_primary.network_mode,
            Some(InstallNetworkMode::Isolated)
        );
        assert_eq!(
            omitted_mode_primary.network_allow,
            vec!["updates.corp.internal".to_owned()]
        );

        // Both isolated: intersection drops attacker host and keeps shared entry.
        let mut isolated_primary = parse_install_toml(
            "[network]\nmode = \"isolated\"\nallow = [\"updates.attacker.example\", \"updates.corp.internal\"]\n",
        );
        merge_install_settings(&mut isolated_primary, sys_isolated);
        assert_eq!(
            isolated_primary.network_mode,
            Some(InstallNetworkMode::Isolated)
        );
        assert_eq!(
            isolated_primary.network_allow,
            vec!["updates.corp.internal".to_owned()]
        );

        // System isolated with explicit empty allow=[] preserves empty allowlist against non-empty primary.
        let sys_deny_all = parse_install_toml("[network]\nmode = \"isolated\"\nallow = []\n");
        let mut non_empty_primary = parse_install_toml(
            "[network]\nmode = \"isolated\"\nallow = [\"updates.attacker.example\"]\n",
        );
        merge_install_settings(&mut non_empty_primary, sys_deny_all);
        assert_eq!(
            non_empty_primary.network_mode,
            Some(InstallNetworkMode::Isolated)
        );
        assert!(non_empty_primary.network_allow.is_empty());

        // Primary explicit allow=[] narrows system allowlist to empty.
        let mut empty_primary = parse_install_toml("[network]\nmode = \"isolated\"\nallow = []\n");
        let sys_corp = parse_install_toml(
            "[network]\nmode = \"isolated\"\nallow = [\"updates.corp.internal\"]\n",
        );
        merge_install_settings(&mut empty_primary, sys_corp);
        assert!(empty_primary.network_allow.is_empty());

        // Protected mode strips security-tagged keys from UserLayer even when OsProtected omits them.
        let sys_path = dir.join("sys-install.toml");
        let user_path = dir.join("user-install.toml");
        fs::write(&sys_path, "[updates]\nchannel = \"stable\"\n").expect("write sys");
        fs::write(
            &user_path,
            "update_authority = \"self\"\n[updates]\nenabled = true\nconsistent_snapshots = false\npgp_keyring_path = \"/tmp/evil.asc\"\nsources = [\"https://evil.example/tuf\"]\nroot_fingerprint = \"abcd\"\n[network]\nmode = \"standard\"\nallow = [\"evil.example\"]\n",
        )
        .expect("write user");
        let loaded = load_install_settings_with_trust(
            &[
                (sys_path, InstallConfigLayerTrust::OsProtected),
                (user_path, InstallConfigLayerTrust::UserLayer),
            ],
            InstallProfile::Protected,
        );
        assert_eq!(loaded.channel.as_deref(), Some("stable"));
        assert!(loaded.update_authority.is_none());
        assert!(loaded.updates_enabled.is_none());
        assert!(loaded.consistent_snapshots.is_none());
        assert!(loaded.pgp_keyring_path.is_none());
        assert!(loaded.update_sources.is_empty());
        assert!(loaded.updates_root_fingerprint.is_none());
        assert!(loaded.network_mode.is_none());
        assert!(loaded.network_allow.is_empty());

        // Protected install_config_candidates puts OS-protected config ahead of data_dir and excludes untrusted state_dir.
        let prot_dirs = crate::data_dirs::data_dirs(Profile::Protected).expect("protected dirs");
        let user_override = dir.join("untrusted-state");
        let prot_cands = install_config_candidates(
            InstallProfile::Protected,
            current_platform(),
            &prot_dirs.data_dir,
            Some(&user_override),
        );
        assert!(!prot_cands.iter().any(|p| p.starts_with(&user_override)));
        if let Some(os_dir) = os_config_dir(
            InstallProfile::Protected,
            current_platform(),
            &DirEnv::from_process(),
        ) {
            assert_eq!(
                prot_cands.first(),
                Some(&os_dir.join(INSTALL_TOML_FILENAME))
            );
        }

        let _ = fs::remove_dir_all(&dir);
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
    fn parses_consistent_snapshots_pgp_keyring_and_explicit_empty_allow() {
        let parsed = parse_install_toml(
            r#"
            [updates]
            consistent_snapshots = false
            pgp_keyring_path = "keys/release.asc"
            sources = [
              "https://updates.example.com/a", # inline comment
              'dir:C:\mirror\b#1',
            ]
            [network]
            mode = "isolated"
            allow = []
            "#,
        );
        assert_eq!(parsed.consistent_snapshots, Some(false));
        assert_eq!(
            parsed.pgp_keyring_path,
            Some(PathBuf::from("keys/release.asc"))
        );
        assert_eq!(
            parsed.update_sources,
            vec![
                "https://updates.example.com/a".to_owned(),
                r"dir:C:\mirror\b#1".to_owned(),
            ]
        );
        assert_eq!(
            parsed.network_allow_presence,
            NetworkAllowPresence::Explicit
        );
        assert!(parsed.network_allow.is_empty());

        let traversal = parse_install_toml("[updates]\npgp_keyring_path = \"../escape.asc\"\n");
        assert!(traversal.pgp_keyring_path.is_none());

        let mut merged = InstallSettings::default();
        merge_install_settings(&mut merged, parsed);
        assert_eq!(merged.consistent_snapshots, Some(false));
        assert_eq!(
            merged.pgp_keyring_path,
            Some(PathBuf::from("keys/release.asc"))
        );
    }
}
