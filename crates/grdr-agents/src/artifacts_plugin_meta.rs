// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Plugin manifest, install index, enabled-state settings, and root-contained path helpers.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde_json::Value;

use grdr_model::{ArtifactEntry, MAX_ARTIFACT_TOKEN_CHARS, sanitize_artifact_token};
use grdr_ports::{LocalFsPort, is_local_non_network_path, validate_safe_rel_path};

use crate::artifact_identity::kind_tag;
use crate::artifacts_scan::{
    ArtifactRouteSpec, ArtifactScanLimits, EntryMetadata, build_artifact_entry, canonical_dir_via,
    collect_files_bounded, scrubbed_warning_path,
};
use crate::catalogue::PluginLayoutSpec;
use crate::resolved_set::ResolvedSet;

#[derive(Debug, Clone)]
pub(crate) struct DiscoveredPlugin {
    pub(crate) display_path: PathBuf,
    pub(crate) scan_path: PathBuf,
    pub(crate) link_target: Option<PathBuf>,
    pub(crate) name: String,
    pub(crate) version: Option<String>,
    pub(crate) source_marketplace: Option<String>,
    pub(crate) enabled: Option<bool>,
    pub(crate) item_key: String,
}

#[derive(Debug, Default)]
pub(crate) struct PluginMetaOverride {
    pub(crate) name: Option<String>,
    pub(crate) version: Option<String>,
    pub(crate) marketplace: Option<String>,
    pub(crate) enabled: Option<bool>,
}

#[derive(Debug)]
pub(crate) struct IndexedPlugin {
    pub(crate) install_path: PathBuf,
    pub(crate) meta: PluginMetaOverride,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_plugin_record(
    display_path: &Path,
    scan_path: &Path,
    link_target: Option<PathBuf>,
    manifest_rel: &str,
    overrides: PluginMetaOverride,
    enabled_map: &BTreeMap<String, bool>,
    plugins_root: &Path,
    max_manifest_bytes: u64,
    fs: &dyn LocalFsPort,
) -> DiscoveredPlugin {
    let manifest_meta =
        read_manifest_metadata(&scan_path.join(manifest_rel), max_manifest_bytes, fs);
    let fallback_name = display_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("plugin")
        .to_owned();
    let name = manifest_meta
        .name
        .or(overrides.name)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_name);
    let version = overrides
        .version
        .or(manifest_meta.version)
        .and_then(|v| sanitize_artifact_token(&v, MAX_ARTIFACT_TOKEN_CHARS));
    let source_marketplace = overrides
        .marketplace
        .or(manifest_meta.marketplace)
        .and_then(|m| sanitize_artifact_token(&m, MAX_ARTIFACT_TOKEN_CHARS));
    let enabled = overrides.enabled.or_else(|| {
        let qualified = source_marketplace.as_deref().map(|m| format!("{name}@{m}"));
        qualified
            .as_deref()
            .and_then(|k| enabled_map.get(k).copied())
            .or_else(|| enabled_map.get(&name).copied())
    });
    let item_key = display_path
        .strip_prefix(plugins_root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| match &source_marketplace {
            Some(mkt) => format!("{mkt}/{name}"),
            None => name.clone(),
        });
    DiscoveredPlugin {
        display_path: display_path.to_path_buf(),
        scan_path: scan_path.to_path_buf(),
        link_target,
        name,
        version,
        source_marketplace,
        enabled,
        item_key,
    }
}

pub(crate) fn load_enabled_map(
    layout: &PluginLayoutSpec,
    home_root: Option<&Path>,
    max_bytes: u64,
    fs: &dyn LocalFsPort,
) -> BTreeMap<String, bool> {
    let (Some(home), Some(rel), Some(key)) = (
        home_root,
        layout.enabled_settings_path.as_deref(),
        layout.enabled_settings_key.as_deref(),
    ) else {
        return BTreeMap::new();
    };
    if !is_local_non_network_path(home) || validate_safe_rel_path(rel, false, false, false).is_err()
    {
        return BTreeMap::new();
    }
    let path = home.join(rel);
    let Ok(raw) = fs.read_bounded_regular_string(&path, max_bytes) else {
        return BTreeMap::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return BTreeMap::new();
    };
    let Some(map) = val.get(key).and_then(Value::as_object) else {
        return BTreeMap::new();
    };
    map.iter()
        .filter_map(|(k, v)| v.as_bool().map(|b| (k.clone(), b)))
        .collect()
}

pub(crate) fn load_install_index(
    index_path: &Path,
    max_bytes: u64,
    max_entries: usize,
    fs: &dyn LocalFsPort,
) -> (Vec<IndexedPlugin>, bool) {
    if !is_local_non_network_path(index_path) {
        return (Vec::new(), false);
    }
    let Ok(raw) = fs.read_bounded_regular_string(index_path, max_bytes) else {
        return (Vec::new(), false);
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return (Vec::new(), false);
    };
    let Some(map) = val
        .get("plugins")
        .and_then(Value::as_object)
        .or_else(|| val.as_object())
    else {
        return (Vec::new(), false);
    };
    let mut out = Vec::new();
    let mut truncated = false;
    'outer: for (key, node) in map {
        let items: Vec<&Value> = match node {
            Value::Array(arr) => arr.iter().collect(),
            Value::Object(_) => vec![node],
            _ => continue,
        };
        let (key_name, key_mkt) = split_plugin_key(key);
        for item in items {
            if out.len() >= max_entries {
                truncated = true;
                break 'outer;
            }
            let Some(raw_path) = item
                .get("installPath")
                .or_else(|| item.get("install_path"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let meta = PluginMetaOverride {
                name: key_name.clone(),
                version: item
                    .get("version")
                    .and_then(Value::as_str)
                    .and_then(|v| sanitize_artifact_token(v, MAX_ARTIFACT_TOKEN_CHARS)),
                marketplace: item
                    .get("marketplace")
                    .or_else(|| item.get("sourceMarketplace"))
                    .and_then(Value::as_str)
                    .and_then(|m| sanitize_artifact_token(m, MAX_ARTIFACT_TOKEN_CHARS))
                    .or_else(|| key_mkt.clone()),
                enabled: item.get("enabled").and_then(Value::as_bool),
            };
            out.push(IndexedPlugin {
                install_path: PathBuf::from(raw_path),
                meta,
            });
        }
    }
    (out, truncated)
}

/// Resolves an indexed `installPath` strictly beneath `plugins_root_canon` (`DI-31`).
pub(crate) fn resolve_indexed_plugin_dir(
    path: &Path,
    plugins_root_canon: &Path,
    fs: &dyn LocalFsPort,
) -> Option<(PathBuf, Option<PathBuf>)> {
    if !is_local_non_network_path(path) || !path.is_absolute() {
        return None;
    }
    let (canon, link_target) = if fs.is_symlink_nofollow(path).ok().unwrap_or(false) {
        let target = fs.resolve_symlink_target(path).ok()?;
        if !is_local_non_network_path(&target) || !fs.is_regular_dir_nofollow(&target) {
            return None;
        }
        (target.clone(), Some(target))
    } else if fs.is_regular_dir_nofollow(path) {
        (canonical_dir_via(fs, path)?, None)
    } else {
        return None;
    };
    (canon != plugins_root_canon && canon.starts_with(plugins_root_canon))
        .then_some((canon, link_target))
}

/// Resolves a plugin candidate strictly beneath `plugins_root_canon` (`DI-31`).
pub(crate) fn resolve_plugin_dir(
    path: &Path,
    plugins_root_canon: &Path,
    fs: &dyn LocalFsPort,
    warnings: &mut Vec<String>,
) -> Option<(PathBuf, Option<PathBuf>)> {
    if !is_local_non_network_path(path) {
        warnings.push(format!(
            "Refused non-local plugin path `{}`.",
            scrubbed_warning_path(path)
        ));
        return None;
    }
    let (canon, link_target) = if fs.is_symlink_nofollow(path).ok().unwrap_or(false) {
        match fs.resolve_symlink_target(path) {
            Ok(target)
                if is_local_non_network_path(&target) && fs.is_regular_dir_nofollow(&target) =>
            {
                (target.clone(), Some(target))
            }
            Ok(_) => return None,
            Err(err) => {
                warnings.push(format!(
                    "Refused unsafe plugin symlink `{}`: {err}",
                    scrubbed_warning_path(path)
                ));
                return None;
            }
        }
    } else if fs.is_regular_dir_nofollow(path) {
        (
            canonical_dir_via(fs, path).unwrap_or_else(|| path.to_path_buf()),
            None,
        )
    } else {
        return None;
    };
    if canon == plugins_root_canon || !canon.starts_with(plugins_root_canon) {
        warnings.push(format!(
            "Refused plugin path outside declared plugin root: `{}`.",
            scrubbed_warning_path(path)
        ));
        return None;
    }
    Some((canon, link_target))
}

pub(crate) fn has_manifest(plugin_dir: &Path, manifest_rel: &str, fs: &dyn LocalFsPort) -> bool {
    fs.is_regular_file_nofollow(&plugin_dir.join(manifest_rel))
}

fn read_manifest_metadata(
    manifest_path: &Path,
    max_bytes: u64,
    fs: &dyn LocalFsPort,
) -> PluginMetaOverride {
    let Ok(raw) = fs.read_bounded_regular_string(manifest_path, max_bytes) else {
        return PluginMetaOverride::default();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return PluginMetaOverride::default();
    };
    let opt_str = |k: &str| {
        val.get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    PluginMetaOverride {
        name: opt_str("name"),
        version: opt_str("version")
            .and_then(|v| sanitize_artifact_token(&v, MAX_ARTIFACT_TOKEN_CHARS)),
        marketplace: opt_str("marketplace")
            .or_else(|| opt_str("sourceMarketplace"))
            .and_then(|m| sanitize_artifact_token(&m, MAX_ARTIFACT_TOKEN_CHARS)),
        enabled: val.get("enabled").and_then(Value::as_bool),
    }
}

fn split_plugin_key(key: &str) -> (Option<String>, Option<String>) {
    match key.split_once('@') {
        Some((name, mkt)) => (
            (!name.is_empty()).then(|| name.to_owned()),
            sanitize_artifact_token(mkt, MAX_ARTIFACT_TOKEN_CHARS),
        ),
        None => ((!key.is_empty()).then(|| key.to_owned()), None),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_unstructured_plugin_dirs(
    spec: &ArtifactRouteSpec,
    target: &Path,
    device_name: &str,
    now: Timestamp,
    limits: ArtifactScanLimits,
    fs: &dyn LocalFsPort,
    warnings: &mut Vec<String>,
    out: &mut ResolvedSet<ArtifactEntry>,
) {
    let Ok(children) = fs.read_dir_entries(target) else {
        return;
    };
    for child in children.into_iter().take(limits.max_dir_entries) {
        if !fs.is_regular_dir_nofollow(&child) {
            continue;
        }
        let collected = collect_files_bounded(&child, limits.max_files, limits.max_dir_entries, fs);
        if collected.files.is_empty() {
            continue;
        }
        let dir_name = child
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("plugin")
            .to_owned();
        if let Some(entry) = build_artifact_entry(
            spec,
            &dir_name,
            &child,
            &child,
            &collected,
            EntryMetadata::default(),
            device_name,
            now,
            limits,
            fs,
            warnings,
        ) {
            out.absorb(
                canonical_dir_via(fs, &child).unwrap_or(child),
                kind_tag(spec.kind),
                entry,
            );
        }
    }
}
