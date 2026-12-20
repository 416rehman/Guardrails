// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Data-driven plugin and nested child artifact discovery driven by `PluginLayoutSpec`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use jiff::Timestamp;

use grdr_model::ArtifactEntry;
use grdr_model::ArtifactKind;
use grdr_ports::{LocalFsPort, is_local_non_network_path};

use crate::artifact_identity::kind_tag;
use crate::artifacts_plugin_meta::{
    DiscoveredPlugin, PluginMetaOverride, build_plugin_record, has_manifest, load_enabled_map,
    load_install_index, resolve_indexed_plugin_dir, resolve_plugin_dir,
    scan_unstructured_plugin_dirs,
};
use crate::artifacts_scan::{
    ArtifactRouteSpec, ArtifactScanLimits, EntryMetadata, PluginLayoutEntry, RouteScanMode,
    build_artifact_entry, canonical_dir_via, collect_files_bounded, scan_markdown_children,
    scan_single_file, scan_skill_dirs, scrubbed_warning_path,
};
use crate::catalogue::PluginLayoutSpec;
use crate::resolved_set::{ResolvedSet, resolved_path_via};

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_plugin_route(
    spec: &ArtifactRouteSpec,
    plugins_root: &Path,
    home_root: Option<&Path>,
    device_name: &str,
    now: Timestamp,
    limits: ArtifactScanLimits,
    fs: &dyn LocalFsPort,
    warnings: &mut Vec<String>,
    out: &mut ResolvedSet<ArtifactEntry>,
) {
    if !is_local_non_network_path(plugins_root) || !fs.is_regular_dir_nofollow(plugins_root) {
        return;
    }
    if spec.plugin_layouts.is_empty() {
        scan_unstructured_plugin_dirs(
            spec,
            plugins_root,
            device_name,
            now,
            limits,
            fs,
            warnings,
            out,
        );
        return;
    }
    for entry in &spec.plugin_layouts {
        scan_with_layout(
            spec,
            entry,
            plugins_root,
            home_root,
            device_name,
            now,
            limits,
            fs,
            warnings,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_with_layout(
    spec: &ArtifactRouteSpec,
    layout_entry: &PluginLayoutEntry,
    plugins_root: &Path,
    home_root: Option<&Path>,
    device_name: &str,
    now: Timestamp,
    limits: ArtifactScanLimits,
    fs: &dyn LocalFsPort,
    warnings: &mut Vec<String>,
    out: &mut ResolvedSet<ArtifactEntry>,
) {
    let layout = &layout_entry.layout;
    let enabled_map = load_enabled_map(layout, home_root, limits.manifest_max_bytes, fs);
    let mut plugins: BTreeMap<PathBuf, DiscoveredPlugin> = BTreeMap::new();
    let root_canonical =
        canonical_dir_via(fs, plugins_root).unwrap_or_else(|| plugins_root.to_path_buf());

    if let Some(index_rel) = layout.install_index.as_deref() {
        let index_path = plugins_root.join(index_rel);
        let (indexed_list, index_truncated) = load_install_index(
            &index_path,
            limits.manifest_max_bytes,
            limits.max_dir_entries,
            fs,
        );
        if index_truncated {
            warnings.push(format!(
                "Plugin install index `{}` exceeded entry limit ({}).",
                scrubbed_warning_path(&index_path),
                limits.max_dir_entries
            ));
        }
        for indexed in indexed_list {
            let Some((canon, link_target)) =
                resolve_indexed_plugin_dir(&indexed.install_path, &root_canonical, fs)
            else {
                warnings.push(format!(
                    "Skipped plugin install path outside declared plugin root: `{}`.",
                    scrubbed_warning_path(&indexed.install_path)
                ));
                continue;
            };
            if !has_manifest(&canon, &layout.manifest_file, fs) {
                continue;
            }
            let plugin = build_plugin_record(
                &indexed.install_path,
                &canon,
                link_target,
                &layout.manifest_file,
                indexed.meta,
                &enabled_map,
                plugins_root,
                limits.manifest_max_bytes,
                fs,
            );
            plugins.insert(canon, plugin);
        }
    }

    for mkt_dir_rel in &layout.marketplace_dirs {
        let mkt_root = plugins_root.join(mkt_dir_rel);
        discover_marketplace_plugins(
            &mkt_root,
            plugins_root,
            &root_canonical,
            layout,
            &enabled_map,
            limits,
            fs,
            warnings,
            &mut plugins,
        );
    }

    let skip_names: BTreeSet<String> = layout
        .container_dirs
        .iter()
        .chain(layout.marketplace_dirs.iter())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if let Ok(children) = fs.read_dir_entries(plugins_root) {
        for child in children.into_iter().take(limits.max_dir_entries) {
            let Some(name) = child.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if skip_names.contains(&name.to_ascii_lowercase()) {
                continue;
            }
            let Some((scan_path, link_target)) =
                resolve_plugin_dir(&child, &root_canonical, fs, warnings)
            else {
                continue;
            };
            if !has_manifest(&scan_path, &layout.manifest_file, fs)
                || plugins.contains_key(&scan_path)
            {
                continue;
            }
            let plugin = build_plugin_record(
                &child,
                &scan_path,
                link_target,
                &layout.manifest_file,
                PluginMetaOverride::default(),
                &enabled_map,
                plugins_root,
                limits.manifest_max_bytes,
                fs,
            );
            plugins.insert(scan_path, plugin);
        }
    }

    let mut plugin_spec_agents = BTreeSet::new();
    plugin_spec_agents.insert(layout_entry.agent_name.clone());
    for agent in &spec.source_agents {
        plugin_spec_agents.insert(agent.clone());
    }
    let parent_spec = ArtifactRouteSpec {
        relative_path: spec.relative_path.clone(),
        kind: ArtifactKind::Plugin,
        scope: spec.scope,
        source_agents: plugin_spec_agents.clone(),
        mode: RouteScanMode::PluginDirs,
        plugin_layouts: Vec::new(),
    };

    for plugin in plugins.into_values() {
        let collected = collect_files_bounded(
            &plugin.scan_path,
            limits.max_files,
            limits.max_dir_entries,
            fs,
        );
        if collected.files.is_empty() {
            continue;
        }
        let meta = EntryMetadata {
            item_key: Some(plugin.item_key.clone()),
            version: plugin.version.clone(),
            source_marketplace: plugin.source_marketplace.clone(),
            enabled: plugin.enabled,
            link_target: plugin.link_target.as_deref().map(scrubbed_warning_path),
            ..EntryMetadata::default()
        };
        let Some(parent_entry) = build_artifact_entry(
            &parent_spec,
            &plugin.name,
            &plugin.display_path,
            &plugin.scan_path,
            &collected,
            meta,
            device_name,
            now,
            limits,
            fs,
            warnings,
        ) else {
            continue;
        };
        let parent_id = parent_entry.id.clone();
        out.absorb(
            plugin.scan_path.clone(),
            kind_tag(ArtifactKind::Plugin),
            parent_entry,
        );
        scan_plugin_children(
            spec,
            layout,
            &plugin,
            &parent_id,
            &plugin_spec_agents,
            home_root,
            device_name,
            now,
            limits,
            fs,
            warnings,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_plugin_children(
    spec: &ArtifactRouteSpec,
    layout: &PluginLayoutSpec,
    plugin: &DiscoveredPlugin,
    parent_id: &str,
    source_agents: &BTreeSet<String>,
    home_root: Option<&Path>,
    device_name: &str,
    now: Timestamp,
    limits: ArtifactScanLimits,
    fs: &dyn LocalFsPort,
    warnings: &mut Vec<String>,
    out: &mut ResolvedSet<ArtifactEntry>,
) {
    let mut children_set = ResolvedSet::default();
    if let Some(skills_rel) = layout.skills_dir.as_deref() {
        let child_spec = child_route_spec(
            spec,
            format!("{}/{}/{skills_rel}", spec.relative_path, plugin.item_key),
            ArtifactKind::Skill,
            RouteScanMode::SkillDirs,
            source_agents,
        );
        scan_skill_dirs(
            &child_spec,
            &plugin.scan_path.join(skills_rel),
            home_root,
            device_name,
            now,
            limits,
            fs,
            warnings,
            &mut children_set,
        );
    }
    if let Some(commands_rel) = layout.commands_dir.as_deref() {
        let child_spec = child_route_spec(
            spec,
            format!("{}/{}/{commands_rel}", spec.relative_path, plugin.item_key),
            ArtifactKind::Command,
            RouteScanMode::MarkdownFiles,
            source_agents,
        );
        scan_markdown_children(
            &child_spec,
            &plugin.scan_path.join(commands_rel),
            device_name,
            now,
            limits,
            fs,
            warnings,
            &mut children_set,
        );
    }
    if let Some(agents_rel) = layout.agents_dir.as_deref() {
        let child_spec = child_route_spec(
            spec,
            format!("{}/{}/{agents_rel}", spec.relative_path, plugin.item_key),
            ArtifactKind::Subagent,
            RouteScanMode::MarkdownFiles,
            source_agents,
        );
        scan_markdown_children(
            &child_spec,
            &plugin.scan_path.join(agents_rel),
            device_name,
            now,
            limits,
            fs,
            warnings,
            &mut children_set,
        );
    }
    for (rel_opt, label) in [
        (layout.hooks_file.as_deref(), "hooks"),
        (layout.mcp_config_file.as_deref(), "mcp-config"),
    ] {
        let Some(rel) = rel_opt else {
            continue;
        };
        let target = plugin.scan_path.join(rel);
        let child_spec = child_route_spec(
            spec,
            format!("{}/{}/{rel}", spec.relative_path, plugin.item_key),
            ArtifactKind::Other,
            RouteScanMode::SingleFile,
            source_agents,
        );
        let mut single_set = ResolvedSet::default();
        scan_single_file(
            &child_spec,
            &target,
            device_name,
            now,
            limits,
            fs,
            warnings,
            &mut single_set,
        );
        for mut entry in single_set.into_entries() {
            entry.kind_other = Some(label.to_owned());
            attach_parent(&mut entry, parent_id, plugin);
            out.absorb(target.clone(), kind_tag(entry.kind), entry);
        }
    }
    for mut entry in children_set.into_entries() {
        let resolved = resolved_path_via(fs, Path::new(&entry.path));
        attach_parent(&mut entry, parent_id, plugin);
        out.absorb(resolved, kind_tag(entry.kind), entry);
    }
}

fn attach_parent(entry: &mut ArtifactEntry, parent_id: &str, plugin: &DiscoveredPlugin) {
    entry.parent_id = Some(parent_id.to_owned());
    if entry.version.is_none() {
        entry.version.clone_from(&plugin.version);
    }
    if entry.source_marketplace.is_none() {
        entry
            .source_marketplace
            .clone_from(&plugin.source_marketplace);
    }
    if entry.enabled.is_none() {
        entry.enabled = plugin.enabled;
    }
}

fn child_route_spec(
    parent: &ArtifactRouteSpec,
    relative_path: String,
    kind: ArtifactKind,
    mode: RouteScanMode,
    source_agents: &BTreeSet<String>,
) -> ArtifactRouteSpec {
    ArtifactRouteSpec {
        relative_path,
        kind,
        scope: parent.scope,
        source_agents: source_agents.clone(),
        mode,
        plugin_layouts: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn discover_marketplace_plugins(
    mkt_root: &Path,
    plugins_root: &Path,
    root_canonical: &Path,
    layout: &PluginLayoutSpec,
    enabled_map: &BTreeMap<String, bool>,
    limits: ArtifactScanLimits,
    fs: &dyn LocalFsPort,
    warnings: &mut Vec<String>,
    plugins: &mut BTreeMap<PathBuf, DiscoveredPlugin>,
) {
    if !fs.is_regular_dir_nofollow(mkt_root) {
        return;
    }
    let Ok(markets) = fs.read_dir_entries(mkt_root) else {
        return;
    };
    let mut seen = 0usize;
    for market_dir in markets {
        if seen >= limits.max_dir_entries {
            break;
        }
        seen = seen.saturating_add(1);
        if !fs.is_regular_dir_nofollow(&market_dir) {
            continue;
        }
        let mkt_name = market_dir
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_owned);
        let search_dirs: Vec<PathBuf> = if layout.marketplace_subdirs.is_empty() {
            vec![market_dir.clone()]
        } else {
            layout
                .marketplace_subdirs
                .iter()
                .map(|sub| market_dir.join(sub))
                .collect()
        };
        for container in search_dirs {
            if !fs.is_regular_dir_nofollow(&container) {
                continue;
            }
            let Ok(candidates) = fs.read_dir_entries(&container) else {
                continue;
            };
            for candidate in candidates {
                if seen >= limits.max_dir_entries {
                    break;
                }
                seen = seen.saturating_add(1);
                let Some((scan_path, link_target)) =
                    resolve_plugin_dir(&candidate, root_canonical, fs, warnings)
                else {
                    continue;
                };
                if !has_manifest(&scan_path, &layout.manifest_file, fs)
                    || plugins.contains_key(&scan_path)
                {
                    continue;
                }
                let plugin = build_plugin_record(
                    &candidate,
                    &scan_path,
                    link_target,
                    &layout.manifest_file,
                    PluginMetaOverride {
                        marketplace: mkt_name.clone(),
                        ..PluginMetaOverride::default()
                    },
                    enabled_map,
                    plugins_root,
                    limits.manifest_max_bytes,
                    fs,
                );
                plugins.insert(scan_path, plugin);
            }
        }
    }
}
