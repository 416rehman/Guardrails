// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Read-only inspection of `install.toml`, updater slot journals, and release manifests
//! across protected, user, and Homebrew/package prefix paths.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grdr_model::InstallProfile;
use serde::Deserialize;

use crate::brand::brand_paths;
use crate::egress::NetworkMode;
use crate::fs_safe::read_bounded_utf8;
use crate::version::{
    LocalInstallConfig, PackDigestSummary, ReleaseManifestSummary, SlotJournalSummary,
    UpdateAuthorityKind,
};

const MAX_JOURNAL_META_BYTES: u64 = 512 * 1024;
const MAX_RELEASE_MANIFEST_BYTES: u64 = 512 * 1024;

#[derive(Debug, Deserialize)]
struct SignedSlotJournalDoc {
    journal: SlotJournalDoc,
}

#[derive(Debug, Deserialize)]
struct SlotJournalDoc {
    authority: UpdateAuthorityKind,
    security_floor: u64,
    active: SlotSnapshotDoc,
    #[serde(default)]
    pack_channels: BTreeMap<String, PackChannelDoc>,
}

#[derive(Debug, Deserialize)]
struct SlotSnapshotDoc {
    slot: String,
    version: String,
}

#[derive(Debug, Deserialize)]
struct PackChannelDoc {
    channel: String,
    active_version: String,
    active_generation: u64,
    active_sha256: String,
    lkg_version: Option<String>,
    lkg_sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ReleaseManifestDoc {
    bundle_version: String,
    #[serde(default)]
    components: BTreeMap<String, ReleaseComponentDoc>,
}

#[derive(Debug, Deserialize)]
struct ReleaseComponentDoc {
    version: String,
}

#[must_use]
pub fn load_local_install_config(
    profile: InstallProfile,
    state_dir: Option<&Path>,
) -> LocalInstallConfig {
    let layers = install_config_layers(profile, state_dir);
    let settings = grdr_wire::install_settings::load_install_settings_with_trust(&layers, profile);
    from_wire_install_settings(settings)
}

/// Install config for `grdr protect`: user-writable layers cannot pick the trust anchor.
#[must_use]
pub fn load_local_install_config_for_protect(
    profile: InstallProfile,
    state_dir: Option<&Path>,
) -> LocalInstallConfig {
    let layers = install_config_layers(profile, state_dir);
    let settings =
        grdr_wire::install_settings::load_install_settings_user_layers_untrusted_for_anchors(
            &layers, profile,
        );
    from_wire_install_settings(settings)
}

#[must_use]
pub fn load_slot_journal_summary(
    profile: InstallProfile,
    state_dir: Option<&Path>,
) -> Option<SlotJournalSummary> {
    for dir in candidate_state_dirs(profile, state_dir) {
        for path in [
            dir.join("slots.journal.json"),
            dir.join("updater-slots").join("slots.journal.json"),
        ] {
            let Ok(raw) = read_bounded_utf8(&path, MAX_JOURNAL_META_BYTES) else {
                continue;
            };
            if let Ok(signed) = serde_json::from_str::<SignedSlotJournalDoc>(&raw) {
                return Some(slot_doc_to_summary(signed.journal));
            }
            if let Ok(plain) = serde_json::from_str::<SlotJournalDoc>(&raw) {
                return Some(slot_doc_to_summary(plain));
            }
        }
    }
    None
}

#[must_use]
pub(crate) fn canonical_exe_bin_dir(exe: &Path) -> Option<PathBuf> {
    let resolved = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    resolved.parent().map(Path::to_path_buf)
}

#[must_use]
pub fn load_release_manifest_summary(
    profile: InstallProfile,
    state_dir: Option<&Path>,
) -> Option<ReleaseManifestSummary> {
    let mut candidates = candidate_state_dirs(profile, state_dir);
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = canonical_exe_bin_dir(&exe)
    {
        candidates.push(parent);
    }
    for dir in candidates {
        let path = dir.join("release-manifest.json");
        let Ok(raw) = read_bounded_utf8(&path, MAX_RELEASE_MANIFEST_BYTES) else {
            continue;
        };
        if let Ok(doc) = serde_json::from_str::<ReleaseManifestDoc>(&raw) {
            let component_versions = doc
                .components
                .into_iter()
                .map(|(k, v)| (k, v.version))
                .collect();
            return Some(ReleaseManifestSummary {
                bundle_version: doc.bundle_version,
                component_versions,
            });
        }
    }
    None
}

#[cfg(test)]
#[must_use]
pub fn parse_install_toml_minimal(raw: &str) -> LocalInstallConfig {
    from_wire_install_settings(grdr_wire::install_settings::parse_install_toml(raw))
}

fn from_wire_install_settings(
    settings: grdr_wire::install_settings::InstallSettings,
) -> LocalInstallConfig {
    use grdr_wire::install_settings::InstallNetworkMode;

    let update_authority = settings.update_authority.map(|auth| match auth {
        grdr_model::UpdateAuthority::SelfManaged => UpdateAuthorityKind::SelfManaged,
        grdr_model::UpdateAuthority::Managed => UpdateAuthorityKind::Managed,
        grdr_model::UpdateAuthority::Image => UpdateAuthorityKind::Image,
    });
    let network_mode = settings.network_mode.map(|mode| match mode {
        InstallNetworkMode::Isolated => NetworkMode::Isolated,
        InstallNetworkMode::Standard => NetworkMode::Standard,
    });
    LocalInstallConfig {
        profile: settings.profile,
        update_authority,
        network_mode,
        network_allow: settings.network_allow,
        updates_enabled: settings.updates_enabled,
        consistent_snapshots: settings.consistent_snapshots,
        update_sources: settings.update_sources,
        update_sources_presence: settings.update_sources_presence,
        update_sources_config_path: settings
            .update_sources_config_path
            .map(|p| p.display().to_string()),
        updates_root_fingerprint: settings.updates_root_fingerprint,
        project_root_path: settings.project_root_path,
        config_path: settings.config_path.map(|p| p.display().to_string()),
    }
}

fn slot_doc_to_summary(doc: SlotJournalDoc) -> SlotJournalSummary {
    let pack_channels = doc
        .pack_channels
        .into_values()
        .map(|p| PackDigestSummary {
            channel: p.channel,
            active_version: p.active_version,
            active_generation: p.active_generation,
            active_sha256: p.active_sha256,
            lkg_version: p.lkg_version,
            lkg_sha256: p.lkg_sha256,
        })
        .collect();
    SlotJournalSummary {
        authority: doc.authority,
        active_slot: doc.active.slot,
        active_version: doc.active.version,
        security_floor: doc.security_floor,
        pack_channels,
    }
}

fn install_config_layers(
    profile: InstallProfile,
    state_dir: Option<&Path>,
) -> Vec<(
    PathBuf,
    grdr_wire::install_settings::InstallConfigLayerTrust,
)> {
    use grdr_wire::install_settings::InstallConfigLayerTrust;

    let wire_profile = match profile {
        InstallProfile::Protected => grdr_wire::peer_auth::Profile::Protected,
        InstallProfile::User => grdr_wire::peer_auth::Profile::User,
    };
    let mut out = Vec::new();
    let push_unique_layer = |dst: &mut Vec<(PathBuf, InstallConfigLayerTrust)>,
                             path: PathBuf,
                             trust: InstallConfigLayerTrust| {
        if !dst.iter().any(|(existing, _)| existing == &path) {
            dst.push((path, trust));
        }
    };
    if let Some(dirs) = grdr_wire::data_dirs::data_dirs(wire_profile) {
        for layer in grdr_wire::install_settings::install_config_layers(
            profile,
            grdr_wire::data_dirs::current_platform(),
            &dirs.data_dir,
            state_dir,
        ) {
            push_unique_layer(&mut out, layer.0, layer.1);
        }
    }
    if profile == InstallProfile::Protected {
        for dir in candidate_state_dirs(profile, None) {
            push_unique_layer(
                &mut out,
                dir.join("install.toml"),
                InstallConfigLayerTrust::OsProtected,
            );
        }
        return out;
    }
    for dir in candidate_state_dirs(profile, state_dir) {
        push_unique_layer(
            &mut out,
            dir.join("install.toml"),
            InstallConfigLayerTrust::UserLayer,
        );
    }
    let ns = brand_paths().map_or("grdr", |p| p.namespace);
    if let Ok(exe) = std::env::current_exe() {
        for cfg in grdr_wire::install_layout::prefix_install_config_paths(&exe, ns) {
            push_unique_layer(&mut out, cfg, InstallConfigLayerTrust::UserLayer);
        }
    }
    out
}

#[cfg(test)]
fn install_config_candidates(profile: InstallProfile, state_dir: Option<&Path>) -> Vec<PathBuf> {
    install_config_layers(profile, state_dir)
        .into_iter()
        .map(|(path, _)| path)
        .collect()
}

fn candidate_state_dirs(profile: InstallProfile, state_dir: Option<&Path>) -> Vec<PathBuf> {
    if let Some(dir) = state_dir {
        return vec![dir.to_path_buf()];
    }
    let mut dirs = Vec::new();
    let ns = brand_paths().map_or("grdr", |p| p.namespace);
    let wire_profile = match profile {
        InstallProfile::Protected => grdr_wire::peer_auth::Profile::Protected,
        InstallProfile::User => grdr_wire::peer_auth::Profile::User,
    };
    if let Some(data_dirs) = grdr_wire::data_dirs::data_dirs(wire_profile) {
        dirs.push(data_dirs.state_dir);
    }
    if profile == InstallProfile::Protected {
        #[cfg(windows)]
        {
            let data_dir = brand_paths().map_or("grdr", |p| p.windows_data_dir);
            let prog_data = PathBuf::from(r"C:\ProgramData").join(data_dir);
            if !dirs.contains(&prog_data) {
                dirs.push(prog_data.clone());
            }
            let prog_state = prog_data.join("state");
            if !dirs.contains(&prog_state) {
                dirs.push(prog_state);
            }
        }
        #[cfg(target_os = "macos")]
        {
            let mac_state = PathBuf::from("/Library/Application Support")
                .join(ns)
                .join("state");
            if !dirs.contains(&mac_state) {
                dirs.push(mac_state);
            }
        }
        #[cfg(target_os = "linux")]
        {
            let linux_state = PathBuf::from("/var/lib").join(ns).join("state");
            if !dirs.contains(&linux_state) {
                dirs.push(linux_state);
            }
        }
        return dirs;
    }
    if let Some(home) = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
    {
        for legacy in [
            home.join(".local").join("share").join(ns).join("state"),
            home.join(".local").join("state").join(ns),
        ] {
            if !dirs.contains(&legacy) {
                dirs.push(legacy);
            }
        }
    }
    dirs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_install_config_candidates_omit_user_state_and_home_paths() {
        let untrusted = std::env::temp_dir().join("untrusted-state-dir");
        let cands = install_config_candidates(InstallProfile::Protected, Some(&untrusted));
        assert!(
            !cands.iter().any(|p| p.starts_with(&untrusted)),
            "Protected config candidates must not include unprivileged --state-dir: {cands:?}"
        );
        let state_cands = candidate_state_dirs(InstallProfile::Protected, None);
        assert!(
            !state_cands
                .iter()
                .any(|p| p.to_string_lossy().replace('\\', "/").contains("/.local/")),
            "Protected state candidates must omit $HOME/.local/... paths: {state_cands:?}"
        );
        if let Some(os_dir) = grdr_wire::install_settings::os_config_dir(
            InstallProfile::Protected,
            grdr_wire::data_dirs::current_platform(),
            &grdr_wire::data_dirs::DirEnv::from_process(),
        ) {
            assert_eq!(cands.first(), Some(&os_dir.join("install.toml")));
        }
    }
}
