// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Single source of truth for OS install settings (`install.toml`), project/deployment root
//! placement, and effective `UpdateAuthority` resolution (`D-22`, `D-48`, `docs/design/24`).

use std::path::{Path, PathBuf};

use grdr_model::{InstallProfile, UpdateAuthority};
use serde::{Deserialize, Serialize};

use crate::data_dirs::DirEnv;
use crate::endpoint::PlatformKind;
use crate::install_settings_env::is_custom_data_dir;
pub use crate::install_settings_env::{
    default_update_authority, install_config_candidates, install_config_layers, os_config_dir,
    pgp_keyring_candidates, project_root_candidates, resolve_effective_authority,
    resolve_update_environment, resolve_update_environment_with_dist_keyring,
};
pub use crate::install_settings_toml::parse_install_toml;
use crate::install_settings_toml::read_regular_bounded_utf8;

const MAX_INSTALL_CONFIG_BYTES: usize = 65_536;
const CONFIG_DROPIN_DIR: &str = "config.d";
const CONFIG_DROPIN_EXTENSION: &str = "toml";

/// Whether `network.allow` was explicitly configured in `install.toml` (including empty `[]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetworkAllowPresence {
    #[default]
    Omitted,
    Explicit,
}

/// Whether `updates.sources` was explicitly configured in `install.toml` (including empty `[]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UpdateSourcesPresence {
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
    pub update_sources_presence: UpdateSourcesPresence,
    pub update_sources_config_path: Option<PathBuf>,
    pub updates_root_fingerprint: Option<String>,
    pub network_mode: Option<InstallNetworkMode>,
    pub network_allow: Vec<String>,
    pub network_allow_presence: NetworkAllowPresence,
    pub project_root_path: Option<PathBuf>,
    pub pgp_keyring_path: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
}

impl InstallSettings {
    /// `higher` wins field by field: a value it sets replaces this one, an unset one keeps it.
    /// A list replaces the whole list when `higher` explicitly sets it.
    #[must_use]
    pub fn overlaid_with(self, higher: Self) -> Self {
        let higher_has_sources = higher.update_sources_presence == UpdateSourcesPresence::Explicit
            || !higher.update_sources.is_empty();
        let (update_sources, update_sources_presence, update_sources_config_path) =
            if higher_has_sources {
                (
                    higher.update_sources,
                    higher.update_sources_presence,
                    higher.update_sources_config_path,
                )
            } else {
                (
                    self.update_sources,
                    self.update_sources_presence,
                    self.update_sources_config_path,
                )
            };
        let higher_has_allow = higher.network_allow_presence == NetworkAllowPresence::Explicit
            || !higher.network_allow.is_empty();
        let (network_allow, network_allow_presence) = if higher_has_allow {
            (higher.network_allow, higher.network_allow_presence)
        } else {
            (self.network_allow, self.network_allow_presence)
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
            update_sources_presence,
            update_sources_config_path,
            updates_root_fingerprint: higher
                .updates_root_fingerprint
                .or(self.updates_root_fingerprint),
            network_mode: higher.network_mode.or(self.network_mode),
            network_allow,
            network_allow_presence,
            project_root_path: higher.project_root_path.or(self.project_root_path),
            pgp_keyring_path: higher.pgp_keyring_path.or(self.pgp_keyring_path),
            config_path: self.config_path.or(higher.config_path),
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

/// Load and merge `InstallSettings` across `install_config_layers`, enforcing per-layer trust.
#[must_use]
pub fn load_install_settings(
    profile: InstallProfile,
    platform: PlatformKind,
    data_dir: &Path,
    state_dir: Option<&Path>,
) -> InstallSettings {
    let layers = install_config_layers(profile, platform, data_dir, state_dir);
    let mut settings = load_install_settings_with_trust(&layers, profile);
    if !is_custom_data_dir(profile, platform, data_dir)
        && let Some(cfg_dir) = os_config_dir(profile, platform, &DirEnv::from_process())
    {
        settings = merge_config_dropins(settings, &cfg_dir.join(CONFIG_DROPIN_DIR));
    }
    settings
}

/// Overlays the `*.toml` drop-in files of `dir` on `base`, in file-name order, so a later file
/// wins over an earlier one and every drop-in wins over `install.toml`. A missing folder, a
/// symlink, an oversized file or one that is not UTF-8 is skipped.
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
        match read_install_settings_layer(&path) {
            Some(parsed) => settings.overlaid_with(parsed),
            None => settings,
        }
    })
}

/// Load and merge `InstallSettings` across untrusted candidate paths as a `User` profile.
#[must_use]
pub fn load_install_settings_from_paths(candidates: &[PathBuf]) -> InstallSettings {
    let layers: Vec<(PathBuf, InstallConfigLayerTrust)> = candidates
        .iter()
        .cloned()
        .map(|p| (p, InstallConfigLayerTrust::UserLayer))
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
    load_install_settings_layers(layers, profile, false)
}

/// Like [`load_install_settings_with_trust`], but a user-writable layer can never choose the
/// trust anchor (`updates.root_fingerprint`, `updates.project_root`, PGP keyring), whatever the
/// install profile. Used where the settings select what an elevated install will trust.
#[must_use]
pub fn load_install_settings_user_layers_untrusted_for_anchors(
    layers: &[(PathBuf, InstallConfigLayerTrust)],
    profile: InstallProfile,
) -> InstallSettings {
    load_install_settings_layers(layers, profile, true)
}

fn read_install_settings_layer(path: &Path) -> Option<InstallSettings> {
    let raw = read_regular_bounded_utf8(path, MAX_INSTALL_CONFIG_BYTES)?;
    let mut parsed = parse_install_toml(&raw);
    if !parsed.update_sources.is_empty() {
        parsed.update_sources_config_path = Some(path.to_path_buf());
    }
    if let Some(ref mut proj_root) = parsed.project_root_path
        && proj_root.is_relative()
        && let Some(parent) = path.parent()
    {
        *proj_root = parent.join(&*proj_root);
    }
    Some(parsed)
}

fn load_install_settings_layers(
    layers: &[(PathBuf, InstallConfigLayerTrust)],
    profile: InstallProfile,
    strip_user_trust_anchors: bool,
) -> InstallSettings {
    let mut merged = InstallSettings::default();
    for (path, trust) in layers {
        if let Some(mut parsed) = read_install_settings_layer(path) {
            if profile == InstallProfile::Protected && *trust == InstallConfigLayerTrust::UserLayer
            {
                strip_security_tagged_keys(&mut parsed);
            } else if strip_user_trust_anchors && *trust == InstallConfigLayerTrust::UserLayer {
                parsed.updates_root_fingerprint = None;
                parsed.project_root_path = None;
                parsed.pgp_keyring_path = None;
            }
            if parsed == InstallSettings::default() {
                continue;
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
    settings.update_sources_presence = UpdateSourcesPresence::Omitted;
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
    let primary_has_sources = primary.update_sources_presence == UpdateSourcesPresence::Explicit
        || !primary.update_sources.is_empty();
    let fallback_has_sources = fallback.update_sources_presence == UpdateSourcesPresence::Explicit
        || !fallback.update_sources.is_empty();
    if !primary_has_sources && fallback_has_sources {
        primary.update_sources = fallback.update_sources;
        primary.update_sources_presence = fallback.update_sources_presence;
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
            if primary.network_allow.is_empty() {
                primary.network_allow.clear();
                primary.network_allow_presence = NetworkAllowPresence::Explicit;
            } else if fallback_has_allow {
                primary.network_allow =
                    intersect_network_allow(&primary.network_allow, &fallback_allow);
                primary.network_allow_presence = NetworkAllowPresence::Explicit;
            } else {
                primary.network_allow_presence = NetworkAllowPresence::Explicit;
            }
        }
        (Some(InstallNetworkMode::Isolated), _) => {
            if primary.network_allow.is_empty() {
                primary.network_allow.clear();
                primary.network_allow_presence = NetworkAllowPresence::Explicit;
            } else if fallback_has_allow {
                primary.network_allow =
                    intersect_network_allow(&primary.network_allow, &fallback_allow);
                primary.network_allow_presence = NetworkAllowPresence::Explicit;
            }
        }
        (_, Some(InstallNetworkMode::Isolated)) => {
            primary.network_mode = Some(InstallNetworkMode::Isolated);
            if !primary_has_allow {
                primary.network_allow = fallback_allow;
                primary.network_allow_presence = fallback_allow_presence;
            } else if fallback_has_allow {
                primary.network_allow =
                    intersect_network_allow(&primary.network_allow, &fallback_allow);
                primary.network_allow_presence = NetworkAllowPresence::Explicit;
            } else {
                primary.network_allow_presence = NetworkAllowPresence::Explicit;
            }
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

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::data_dirs::{DirEnv, current_platform};
    use crate::endpoint::PlatformKind;
    use crate::install_settings_env::{INSTALL_TOML_FILENAME, RELEASE_SIGNING_KEYRING_FILENAME};
    use crate::peer_auth::Profile;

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

        let missing = merge_config_dropins(InstallSettings::default(), &dir.join("absent"));
        assert_eq!(missing, InstallSettings::default());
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
    fn user_layer_cannot_choose_trust_anchor_when_anchors_are_untrusted() {
        let dir = std::env::temp_dir().join(format!("grdr-anchor-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create dir");
        let user = dir.join("user.toml");
        let os = dir.join("os.toml");
        fs::write(
            &user,
            "[updates]\nenabled = false\nroot_fingerprint = \"aabb\"\nproject_root = \"root.json\"\n",
        )
        .expect("write user");
        fs::write(&os, "[updates]\nroot_fingerprint = \"ccdd\"\n").expect("write os");
        let layers = [
            (user, InstallConfigLayerTrust::UserLayer),
            (os, InstallConfigLayerTrust::OsProtected),
        ];
        let loaded =
            load_install_settings_user_layers_untrusted_for_anchors(&layers, InstallProfile::User);
        assert_eq!(loaded.updates_root_fingerprint.as_deref(), Some("ccdd"));
        assert!(loaded.project_root_path.is_none());
        assert_eq!(loaded.updates_enabled, Some(false));
        let plain = load_install_settings_with_trust(&layers, InstallProfile::User);
        assert_eq!(plain.updates_root_fingerprint.as_deref(), Some("aabb"));
        let _ = fs::remove_dir_all(&dir);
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
        assert!(standard_primary.network_allow.is_empty());

        let mut shared_standard_primary = parse_install_toml(
            "[network]\nmode = \"standard\"\nallow = [\"updates.attacker.example\", \"updates.corp.internal\"]\n",
        );
        merge_install_settings(&mut shared_standard_primary, sys_isolated.clone());
        assert_eq!(
            shared_standard_primary.network_allow,
            vec!["updates.corp.internal".to_owned()]
        );

        let mut omitted_mode_primary =
            parse_install_toml("[network]\nallow = [\"updates.attacker.example\"]\n");
        merge_install_settings(&mut omitted_mode_primary, sys_isolated.clone());
        assert_eq!(
            omitted_mode_primary.network_mode,
            Some(InstallNetworkMode::Isolated)
        );
        assert!(omitted_mode_primary.network_allow.is_empty());

        // Order-independent intersection when primary is Isolated and fallback has allow.
        let mut isolated_first = sys_isolated.clone();
        let fallback_allow_only = parse_install_toml(
            "[network]\nallow = [\"updates.corp.internal\", \"evil.example\"]\n",
        );
        merge_install_settings(&mut isolated_first, fallback_allow_only.clone());
        let mut allow_first = fallback_allow_only;
        merge_install_settings(&mut allow_first, sys_isolated.clone());
        assert_eq!(
            isolated_first.network_allow,
            vec!["updates.corp.internal".to_owned()]
        );
        assert_eq!(
            allow_first.network_allow,
            vec!["updates.corp.internal".to_owned()]
        );

        // Isolated primary omitting allow (deny-all) is never widened by fallback allowlist.
        let mut implicit_deny_all = parse_install_toml("[network]\nmode = \"isolated\"\n");
        merge_install_settings(&mut implicit_deny_all, sys_isolated.clone());
        assert_eq!(
            implicit_deny_all.network_mode,
            Some(InstallNetworkMode::Isolated)
        );
        assert!(implicit_deny_all.network_allow.is_empty());

        // Fallback setting isolated without allow does not wipe out primary's allowlist.
        let mut allow_preserved = parse_install_toml(
            "[network]\nmode = \"isolated\"\nallow = [\"updates.corp.internal\"]\n",
        );
        let fallback_omitted_allow = parse_install_toml("[network]\nmode = \"isolated\"\n");
        merge_install_settings(&mut allow_preserved, fallback_omitted_allow);
        assert_eq!(
            allow_preserved.network_allow,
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

        // UserLayer containing only security-tagged keys in Protected mode must not set config_path.
        let stripped_only_path = dir.join("user-only-security.toml");
        fs::write(
            &stripped_only_path,
            "update_authority = \"self\"\n[updates]\nproject_root = \"custom-root.json\"\nsources = [\"https://evil.example/tuf\"]\n",
        )
        .expect("write user security-only");
        let stripped_loaded = load_install_settings_with_trust(
            &[(stripped_only_path, InstallConfigLayerTrust::UserLayer)],
            InstallProfile::Protected,
        );
        assert!(stripped_loaded.config_path.is_none());
        assert_eq!(stripped_loaded, InstallSettings::default());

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
        assert_eq!(
            loaded.update_sources_presence,
            UpdateSourcesPresence::Omitted
        );
        assert!(loaded.updates_root_fingerprint.is_none());
        assert!(loaded.network_mode.is_none());
        assert!(loaded.network_allow.is_empty());

        // Traversal and control characters in project_root / project_root_path are rejected.
        let unsafe_root = parse_install_toml(
            "[updates]\nproject_root = \"../escape.json\"\nproject_root_path = \"bad\\\\..\\\\root.json\"\n",
        );
        assert!(unsafe_root.project_root_path.is_none());
        let control_root =
            parse_install_toml("[updates]\nproject_root_path = \"bad\\nroot.json\"\n");
        assert!(control_root.project_root_path.is_none());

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
        // Custom state_dir is treated as UserLayer under Protected mode and cannot set pgp_keyring_path.
        fs::write(state_dir.join(INSTALL_TOML_FILENAME), &install_toml)
            .expect("write untrusted state_dir install.toml");
        let stripped_env = resolve_update_environment_with_dist_keyring(
            InstallProfile::Protected,
            &data_dir,
            Some(&state_dir),
            None,
            None,
            None,
        );
        assert_eq!(stripped_env.pgp_keyring_path, Some(default_keyring.clone()));

        // Custom data_dir and data_dir/state are treated as UserLayer under Protected mode.
        let custom_layers = install_config_layers(
            InstallProfile::Protected,
            current_platform(),
            &data_dir,
            Some(&state_dir),
        );
        assert!(
            custom_layers
                .iter()
                .all(|(_, trust)| *trust == InstallConfigLayerTrust::UserLayer),
            "custom Protected data_dir layers must all be UserLayer: {custom_layers:?}"
        );
        fs::write(data_dir.join(INSTALL_TOML_FILENAME), install_toml).expect("write install.toml");

        let custom_data_env = resolve_update_environment_with_dist_keyring(
            InstallProfile::Protected,
            &data_dir,
            Some(&state_dir),
            None,
            None,
            None,
        );
        assert_eq!(
            custom_data_env.pgp_keyring_path,
            Some(default_keyring.clone()),
            "custom data_dir must not override pgp_keyring_path in Protected mode"
        );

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
            data_dir.join(INSTALL_TOML_FILENAME),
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

        let empty_sources = parse_install_toml("[updates]\nsources = []\n");
        assert_eq!(
            empty_sources.update_sources_presence,
            UpdateSourcesPresence::Explicit
        );
        assert!(empty_sources.update_sources.is_empty());
        let mut with_empty_override = empty_sources;
        let fallback_sources =
            parse_install_toml("[updates]\nsources = [\"https://fallback.example\"]\n");
        merge_install_settings(&mut with_empty_override, fallback_sources);
        assert_eq!(
            with_empty_override.update_sources_presence,
            UpdateSourcesPresence::Explicit
        );
        assert!(with_empty_override.update_sources.is_empty());
    }
}
