// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Serde/TOML parser and path-safety helpers for endpoint `install.toml` settings.

use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use grdr_model::{InstallProfile, UpdateAuthority};
use serde::Deserialize;

use crate::install_settings::{
    InstallEndpoints, InstallNetworkMode, InstallSettings, MAX_INSTALL_CONFIG_BYTES,
    NetworkAllowPresence, UpdateSourcesPresence,
};
use crate::install_settings_env::PROJECT_ROOT_FILENAME;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInstallDoc {
    #[serde(default)]
    #[allow(dead_code)]
    schema: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    update_authority: Option<String>,
    #[serde(default)]
    pgp_keyring: Option<String>,
    #[serde(default)]
    pgp_keyring_path: Option<String>,
    #[serde(default)]
    install: Option<RawInstallSection>,
    #[serde(default)]
    #[allow(dead_code)]
    enrolment: Option<RawEnrolmentSection>,
    #[serde(default)]
    updates: Option<RawUpdatesSection>,
    #[serde(default)]
    network: Option<RawNetworkSection>,
    #[serde(default)]
    endpoints: Option<RawEndpointsSection>,
    #[serde(default)]
    trust: Option<RawTrustSection>,
    #[serde(default)]
    discovery: Option<RawDiscoverySection>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInstallSection {
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    first_run: Option<String>,
    #[serde(default)]
    update_authority: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    start: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct RawEnrolmentSection {
    #[serde(default)]
    server_origin: Option<String>,
    #[serde(default)]
    enrol_file: Option<String>,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default)]
    server_fingerprint: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpdatesSection {
    #[serde(default)]
    authority: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    pin: Option<String>,
    #[serde(default)]
    pin_version: Option<String>,
    #[serde(default)]
    paused: Option<bool>,
    #[serde(default)]
    consistent_snapshots: Option<bool>,
    #[serde(default)]
    sources: Option<Vec<String>>,
    #[serde(default)]
    root_fingerprint: Option<String>,
    #[serde(default)]
    project_root: Option<String>,
    #[serde(default)]
    project_root_path: Option<String>,
    #[serde(default)]
    pgp_keyring: Option<String>,
    #[serde(default)]
    pgp_keyring_path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetworkSection {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    allow: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEndpointsSection {
    #[serde(default)]
    docs_origin: Option<String>,
    #[serde(default)]
    status_origin: Option<String>,
    #[serde(default)]
    enrol_origin: Option<String>,
    #[serde(default)]
    telemetry_origin: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTrustSection {
    #[serde(default)]
    initial_root_path: Option<String>,
    #[serde(default)]
    trusted_root_path: Option<String>,
    #[serde(default)]
    linux_pgp_keyring_path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDiscoverySection {
    #[serde(default)]
    scan_interval_s: Option<u64>,
}

/// Parses `install.toml` strictly via the shared `toml` crate, failing closed to
/// `InstallNetworkMode::Isolated` with `parse_error` set on malformed or oversized input.
#[must_use]
pub fn parse_install_toml(raw: &str) -> InstallSettings {
    parse_install_toml_strict(raw).unwrap_or_else(|detail| InstallSettings {
        network_mode: Some(InstallNetworkMode::Isolated),
        parse_error: Some(detail),
        ..InstallSettings::default()
    })
}

/// Parses and validates `install.toml` strictly via the shared `toml` crate.
pub fn parse_install_toml_strict(raw: &str) -> Result<InstallSettings, String> {
    if raw.len() > MAX_INSTALL_CONFIG_BYTES {
        return Err(format!(
            "install.toml exceeds {MAX_INSTALL_CONFIG_BYTES} bytes"
        ));
    }
    let doc: RawInstallDoc = toml::from_str(raw).map_err(|err| format_toml_err(raw, &err))?;
    let mut cfg = InstallSettings::default();

    let raw_profile = doc
        .install
        .as_ref()
        .and_then(|s| s.profile.as_deref())
        .or(doc.profile.as_deref());
    if let Some(p) = raw_profile {
        cfg.profile = Some(
            p.trim()
                .to_ascii_lowercase()
                .parse::<InstallProfile>()
                .map_err(|_| format!("invalid install profile `{p}`"))?,
        );
    }

    let raw_authority = doc
        .updates
        .as_ref()
        .and_then(|s| s.authority.as_deref())
        .or_else(|| {
            doc.install
                .as_ref()
                .and_then(|s| s.update_authority.as_deref())
        })
        .or(doc.update_authority.as_deref());
    if let Some(a) = raw_authority {
        cfg.update_authority = Some(
            a.trim()
                .parse::<UpdateAuthority>()
                .map_err(|_| format!("invalid update authority `{a}`"))?,
        );
    }

    if let Some(updates) = doc.updates {
        cfg.updates_enabled = updates.enabled;
        cfg.channel = clean_non_empty(updates.channel);
        cfg.pin_version = clean_non_empty(updates.pin.or(updates.pin_version));
        cfg.paused = updates.paused;
        cfg.consistent_snapshots = updates.consistent_snapshots;
        if let Some(sources) = updates.sources {
            cfg.update_sources = validate_string_list("updates.sources", sources)?;
            cfg.update_sources_presence = UpdateSourcesPresence::Explicit;
        }
        cfg.updates_root_fingerprint =
            clean_non_empty(updates.root_fingerprint).map(|fp| fp.to_ascii_lowercase());
        if let Some(root) = clean_non_empty(updates.project_root.or(updates.project_root_path)) {
            cfg.project_root_path = Some(parse_safe_path("updates.project_root", &root)?);
        }
        if let Some(keyring) = clean_non_empty(updates.pgp_keyring.or(updates.pgp_keyring_path)) {
            cfg.pgp_keyring_path = Some(parse_safe_path("updates.pgp_keyring", &keyring)?);
        }
    }

    if cfg.pgp_keyring_path.is_none()
        && let Some(keyring) = clean_non_empty(doc.pgp_keyring.or(doc.pgp_keyring_path))
    {
        cfg.pgp_keyring_path = Some(parse_safe_path("pgp_keyring", &keyring)?);
    }

    if let Some(trust) = doc.trust {
        if cfg.project_root_path.is_none()
            && let Some(root) = clean_non_empty(trust.initial_root_path)
        {
            cfg.project_root_path = Some(parse_safe_path("trust.initial_root_path", &root)?);
        }
        if let Some(trusted) = clean_non_empty(trust.trusted_root_path) {
            cfg.trusted_root_path = Some(parse_safe_path("trust.trusted_root_path", &trusted)?);
        }
        if cfg.pgp_keyring_path.is_none()
            && let Some(keyring) = clean_non_empty(trust.linux_pgp_keyring_path)
        {
            cfg.pgp_keyring_path = Some(parse_safe_path("trust.linux_pgp_keyring_path", &keyring)?);
        }
    }

    if let Some(endpoints) = doc.endpoints {
        cfg.endpoints = InstallEndpoints {
            docs_origin: clean_non_empty(endpoints.docs_origin),
            status_origin: clean_non_empty(endpoints.status_origin),
            enrol_origin: clean_non_empty(endpoints.enrol_origin),
            telemetry_origin: clean_non_empty(endpoints.telemetry_origin),
        };
    }

    if let Some(network) = doc.network {
        if let Some(mode) = network.mode {
            cfg.network_mode = Some(match mode.trim().to_ascii_lowercase().as_str() {
                "isolated" => InstallNetworkMode::Isolated,
                "standard" => InstallNetworkMode::Standard,
                other => return Err(format!("invalid network.mode `{other}`")),
            });
        }
        if let Some(allow) = network.allow {
            cfg.network_allow = validate_string_list("network.allow", allow)?;
            cfg.network_allow_presence = NetworkAllowPresence::Explicit;
        }
    }

    if let Some(discovery) = doc.discovery {
        cfg.discovery_scan_interval_s = discovery.scan_interval_s;
    }

    Ok(cfg)
}

pub(crate) fn is_safe_path_str(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return false;
    }
    if trimmed
        .split(['/', '\\'])
        .any(|seg| seg == ".." || seg == ".")
    {
        return false;
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return !trimmed.contains('\\')
            && path.components().all(|c| matches!(c, Component::Normal(_)));
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        let mut saw_disk = false;
        let mut saw_root = false;
        for comp in path.components() {
            match comp {
                Component::Prefix(prefix) if matches!(prefix.kind(), Prefix::Disk(_)) => {
                    saw_disk = true;
                }
                Component::RootDir => saw_root = true,
                Component::Normal(_) => {}
                _ => return false,
            }
        }
        saw_disk && saw_root
    }
    #[cfg(not(windows))]
    {
        !trimmed.contains('\\')
            && path
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
    }
}

pub(crate) fn is_existing_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| is_regular_non_symlink_meta(&meta))
}

pub(crate) fn is_existing_bounded_regular_file(path: &Path, max_bytes: u64) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    is_regular_non_symlink_meta(&meta) && meta.len() > 0 && meta.len() <= max_bytes
}

pub(crate) enum ReadDropin {
    Missing,
    Ok(String),
    Invalid(&'static str),
}

pub(crate) fn read_dropin_bounded_utf8(path: &Path, max_bytes: usize) -> ReadDropin {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return ReadDropin::Missing;
    };
    if !is_regular_non_symlink_meta(&meta) {
        return ReadDropin::Missing;
    }
    let Ok(file) = fs::File::open(path) else {
        return ReadDropin::Invalid("unreadable config file");
    };
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    if file
        .take(u64::try_from(cap).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)
        .is_err()
    {
        return ReadDropin::Invalid("unreadable config file");
    }
    if buf.len() > max_bytes {
        return ReadDropin::Invalid("config file exceeds maximum size");
    }
    match String::from_utf8(buf) {
        Ok(text) => ReadDropin::Ok(text),
        Err(_) => ReadDropin::Invalid("config file is not valid UTF-8"),
    }
}

fn is_regular_non_symlink_meta(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    true
}

fn clean_non_empty(value: Option<String>) -> Option<String> {
    value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn validate_string_list(field: &str, items: Vec<String>) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            return Err(format!("`{field}` must not contain empty entries"));
        }
        out.push(trimmed.to_owned());
    }
    Ok(out)
}

fn parse_safe_path(field: &str, raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if !is_safe_path_str(trimmed) {
        return Err(format!("unsafe path in `{field}`"));
    }
    Ok(PathBuf::from(trimmed))
}

fn format_toml_err(raw: &str, err: &toml::de::Error) -> String {
    let line = err.span().map_or(0, |span| {
        raw.get(..span.start)
            .map_or(0, |head| head.matches('\n').count().saturating_add(1))
    });
    if line == 0 {
        format!("install.toml: {}", err.message())
    } else {
        format!("install.toml line {line}: {}", err.message())
    }
}

pub(crate) fn project_root_candidates_with_cfg_dir(
    profile: InstallProfile,
    data_dir: &Path,
    cfg_dir: Option<&Path>,
    custom_dir: bool,
    settings: &InstallSettings,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(dir) = cfg_dir {
        push_unique_path(&mut out, dir.join(PROJECT_ROOT_FILENAME));
    }
    if let Some(explicit) = settings.project_root_path.as_ref() {
        push_anchored_candidate(&mut out, explicit, cfg_dir, data_dir, custom_dir, profile);
    }
    push_unique_path(&mut out, data_dir.join(PROJECT_ROOT_FILENAME));
    out
}

pub(crate) fn push_anchored_candidate(
    out: &mut Vec<PathBuf>,
    candidate: &Path,
    cfg_dir: Option<&Path>,
    data_dir: &Path,
    custom_dir: bool,
    profile: InstallProfile,
) {
    let Some(raw) = candidate.to_str().map(str::trim) else {
        return;
    };
    if !is_safe_path_str(raw) {
        return;
    }
    let pb = PathBuf::from(raw);
    if pb.is_absolute() {
        if !custom_dir || profile == InstallProfile::User || pb.starts_with(data_dir) {
            push_unique_path(out, pb);
        }
    } else {
        if let Some(dir) = cfg_dir {
            push_unique_path(out, dir.join(&pb));
        }
        push_unique_path(out, data_dir.join(pb));
    }
}

/// Tracks which `[endpoints]` fields were set by operator `config.d/*.toml` drop-ins.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OperatorEndpoints {
    pub docs: bool,
    pub status: bool,
    pub enrol: bool,
    pub telemetry: bool,
}

impl OperatorEndpoints {
    #[must_use]
    pub fn from_endpoints(ep: &InstallEndpoints) -> Self {
        Self {
            docs: ep.docs_origin.is_some(),
            status: ep.status_origin.is_some(),
            enrol: ep.enrol_origin.is_some(),
            telemetry: ep.telemetry_origin.is_some(),
        }
    }

    #[must_use]
    pub fn merged(self, other: Self) -> Self {
        Self {
            docs: self.docs || other.docs,
            status: self.status || other.status,
            enrol: self.enrol || other.enrol,
            telemetry: self.telemetry || other.telemetry,
        }
    }

    #[must_use]
    pub fn filter_endpoints(self, ep: &InstallEndpoints) -> InstallEndpoints {
        InstallEndpoints {
            docs_origin: self.docs.then(|| ep.docs_origin.clone()).flatten(),
            status_origin: self.status.then(|| ep.status_origin.clone()).flatten(),
            enrol_origin: self.enrol.then(|| ep.enrol_origin.clone()).flatten(),
            telemetry_origin: self
                .telemetry
                .then(|| ep.telemetry_origin.clone())
                .flatten(),
        }
    }
}

pub(crate) fn push_unique_path(out: &mut Vec<PathBuf>, candidate: PathBuf) {
    if !out.contains(&candidate) {
        out.push(candidate);
    }
}
