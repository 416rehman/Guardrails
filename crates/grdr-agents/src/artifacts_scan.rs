// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Symlink-safe filesystem walker for agent artifact discovery routes.

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use jiff::Timestamp;

use grdr_model::{ArtifactEntry, ArtifactKind, ArtifactScope};
use grdr_ports::{LocalFsPort, validate_safe_rel_path};

use crate::artifact_identity::kind_tag;
pub(crate) use crate::artifacts_hash::{
    CollectedFiles, build_artifact_entry, collect_files_bounded, collect_skill_files,
};
use crate::artifacts_refs::find_skill_manifest;
use crate::catalogue::PluginLayoutSpec;
use crate::parse::display_path;
use crate::resolved_set::{ResolvedSet, resolved_path};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactScanLimits {
    pub max_bytes: u64,
    pub max_files: usize,
    pub read_chunk_bytes: usize,
    pub max_skill_depth: usize,
    pub max_dir_entries: usize,
    pub manifest_max_bytes: u64,
    pub max_referenced_files: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RouteScanMode {
    SkillDirs,
    MarkdownFiles,
    CursorRuleFiles,
    SingleFile,
    PluginDirs,
}

pub(crate) struct ArtifactRouteSpec {
    pub(crate) relative_path: String,
    pub(crate) kind: ArtifactKind,
    pub(crate) scope: ArtifactScope,
    pub(crate) source_agents: BTreeSet<String>,
    pub(crate) mode: RouteScanMode,
    pub(crate) plugin_layouts: Vec<PluginLayoutEntry>,
}

#[derive(Debug, Clone)]
pub(crate) struct PluginLayoutEntry {
    pub(crate) agent_name: String,
    pub(crate) layout: PluginLayoutSpec,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct EntryMetadata {
    pub(crate) item_key: Option<String>,
    pub(crate) kind_other: Option<String>,
    pub(crate) parent_id: Option<String>,
    pub(crate) version: Option<String>,
    pub(crate) source_marketplace: Option<String>,
    pub(crate) enabled: Option<bool>,
    pub(crate) link_target: Option<String>,
}

impl ArtifactScanLimits {
    /// Loads discovery bounds from `contracts/limits.toml` (`[endpoint.discovery]`).
    pub fn from_embedded_limits() -> Result<Self, String> {
        let cfg = grdr_schema::limits::embedded_limits().map_err(|e| e.to_string())?;
        let d = &cfg.endpoint.discovery;
        Ok(Self {
            max_bytes: d.artifact_max_bytes,
            max_files: d.artifact_max_files,
            read_chunk_bytes: d.artifact_read_chunk_bytes,
            max_skill_depth: d.artifact_max_skill_depth,
            max_dir_entries: d.artifact_max_dir_entries,
            manifest_max_bytes: d.artifact_manifest_max_bytes,
            max_referenced_files: d.artifact_max_referenced_files,
        })
    }
}

pub(crate) fn clean_display_path(path: &Path) -> String {
    let raw = display_path(path);
    raw.strip_prefix("//?/").unwrap_or(&raw).to_owned()
}

pub(crate) fn canonical_dir_opt(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_route_set(
    base_root: &Path,
    home_root: Option<&Path>,
    routes: &[ArtifactRouteSpec],
    device_name: &str,
    now: Timestamp,
    limits: ArtifactScanLimits,
    fs: &dyn LocalFsPort,
    scanned_paths: &mut Vec<String>,
    warnings: &mut Vec<String>,
    out: &mut ResolvedSet<ArtifactEntry>,
) {
    for spec in routes {
        if validate_safe_rel_path(&spec.relative_path, false, false, false).is_err() {
            warnings.push(format!(
                "Skipped unsafe artifact route `{}`.",
                spec.relative_path
            ));
            continue;
        }
        let target = base_root.join(&spec.relative_path);
        scanned_paths.push(clean_display_path(&target));
        match spec.mode {
            RouteScanMode::SingleFile => {
                scan_single_file(spec, &target, device_name, now, limits, fs, warnings, out);
            }
            RouteScanMode::SkillDirs => {
                scan_skill_dirs(spec, &target, device_name, now, limits, fs, warnings, out);
            }
            RouteScanMode::PluginDirs => {
                crate::artifacts_plugins::scan_plugin_route(
                    spec,
                    &target,
                    home_root,
                    device_name,
                    now,
                    limits,
                    fs,
                    warnings,
                    out,
                );
            }
            RouteScanMode::MarkdownFiles | RouteScanMode::CursorRuleFiles => {
                scan_markdown_children(spec, &target, device_name, now, limits, fs, warnings, out);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_single_file(
    spec: &ArtifactRouteSpec,
    target: &Path,
    device_name: &str,
    now: Timestamp,
    limits: ArtifactScanLimits,
    fs: &dyn LocalFsPort,
    warnings: &mut Vec<String>,
    out: &mut ResolvedSet<ArtifactEntry>,
) {
    if !fs.is_regular_file_nofollow(target) {
        return;
    }
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("rule")
        .to_string();
    let collected = CollectedFiles {
        files: vec![target.to_path_buf()],
        mandatory: BTreeSet::new(),
        truncated: false,
    };
    if let Some(entry) = build_artifact_entry(
        spec,
        &name,
        target,
        target,
        &collected,
        EntryMetadata::default(),
        device_name,
        now,
        limits,
        fs,
        warnings,
    ) {
        out.absorb(resolved_path(target), kind_tag(spec.kind), entry);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_skill_dirs(
    spec: &ArtifactRouteSpec,
    route_root: &Path,
    device_name: &str,
    now: Timestamp,
    limits: ArtifactScanLimits,
    fs: &dyn LocalFsPort,
    warnings: &mut Vec<String>,
    out: &mut ResolvedSet<ArtifactEntry>,
) {
    if !fs.is_regular_dir_nofollow(route_root) {
        return;
    }
    let route_canonical = canonical_dir_opt(route_root).unwrap_or_else(|| route_root.to_path_buf());
    let mut seen_dirs = BTreeSet::new();
    seen_dirs.insert(route_canonical.clone());
    let mut queue = VecDeque::new();
    queue.push_back((
        route_root.to_path_buf(),
        route_canonical.clone(),
        vec![route_canonical],
        0usize,
        false,
    ));
    let mut inspected_entries = 0usize;

    while let Some((display_dir, scan_dir, ancestors, depth, inside_link)) = queue.pop_front() {
        let Ok(children) = fs.read_dir_entries(&scan_dir) else {
            continue;
        };
        for child_scan in children {
            if inspected_entries >= limits.max_dir_entries {
                warnings.push(format!(
                    "Skill route `{}` exceeded directory entry limit ({}).",
                    spec.relative_path, limits.max_dir_entries
                ));
                return;
            }
            inspected_entries = inspected_entries.saturating_add(1);
            let Some(leaf) = child_scan.file_name() else {
                continue;
            };
            let child_display = display_dir.join(leaf);
            let (resolved_target, link_target) =
                match resolve_skill_child(&child_scan, &ancestors, fs, warnings) {
                    Some(pair) => pair,
                    None => continue,
                };
            if let Some(manifest) = find_skill_manifest(&resolved_target, fs) {
                let dir_name = leaf.to_str().unwrap_or("artifact").to_string();
                let item_key = relative_item_key(route_root, &child_display)
                    .unwrap_or_else(|| dir_name.clone());
                let collected = collect_skill_files(&resolved_target, &manifest, limits, fs);
                let meta = EntryMetadata {
                    item_key: Some(item_key),
                    link_target: link_target.as_deref().map(clean_display_path),
                    ..EntryMetadata::default()
                };
                if let Some(entry) = build_artifact_entry(
                    spec,
                    &dir_name,
                    &child_display,
                    &resolved_target,
                    &collected,
                    meta,
                    device_name,
                    now,
                    limits,
                    fs,
                    warnings,
                ) {
                    out.absorb(resolved_target, kind_tag(spec.kind), entry);
                }
                continue;
            }
            let next_depth = depth.saturating_add(1);
            if next_depth >= limits.max_skill_depth {
                continue;
            }
            if !(inside_link && link_target.is_some()) {
                if !seen_dirs.insert(resolved_target.clone()) {
                    warnings.push(format!(
                        "Refused repeated or cyclic directory at `{}`.",
                        clean_display_path(&child_display)
                    ));
                    continue;
                }
                let mut next_ancestors = ancestors.clone();
                next_ancestors.push(resolved_target.clone());
                queue.push_back((
                    child_display,
                    resolved_target,
                    next_ancestors,
                    next_depth,
                    inside_link || link_target.is_some(),
                ));
            }
        }
    }
}

fn resolve_skill_child(
    child: &Path,
    ancestors: &[PathBuf],
    fs: &dyn LocalFsPort,
    warnings: &mut Vec<String>,
) -> Option<(PathBuf, Option<PathBuf>)> {
    if fs.is_symlink_nofollow(child).ok().unwrap_or(false) {
        let target = match fs.resolve_symlink_target(child) {
            Ok(path) => path,
            Err(err) => {
                warnings.push(format!(
                    "Refused unsafe symlink `{}`: {err}",
                    clean_display_path(child)
                ));
                return None;
            }
        };
        if ancestors
            .iter()
            .any(|anc| anc == &target || anc.starts_with(&target))
        {
            warnings.push(format!(
                "Refused symlink loop at `{}`.",
                clean_display_path(child)
            ));
            return None;
        }
        if !fs.is_regular_dir_nofollow(&target) {
            return None;
        }
        return Some((target.clone(), Some(target)));
    }
    if !fs.is_regular_dir_nofollow(child) {
        return None;
    }
    let canon = canonical_dir_opt(child).unwrap_or_else(|| child.to_path_buf());
    Some((canon, None))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_markdown_children(
    spec: &ArtifactRouteSpec,
    target: &Path,
    device_name: &str,
    now: Timestamp,
    limits: ArtifactScanLimits,
    fs: &dyn LocalFsPort,
    warnings: &mut Vec<String>,
    out: &mut ResolvedSet<ArtifactEntry>,
) {
    if !fs.is_regular_dir_nofollow(target) {
        return;
    }
    let Ok(children) = fs.read_dir_entries(target) else {
        return;
    };
    let expected_ext = if spec.mode == RouteScanMode::CursorRuleFiles {
        "mdc"
    } else {
        "md"
    };
    for child_path in children.into_iter().take(limits.max_dir_entries) {
        if !fs.is_regular_file_nofollow(&child_path) {
            continue;
        }
        let matches_ext = child_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case(expected_ext));
        if !matches_ext {
            continue;
        }
        let name = child_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("rule")
            .to_string();
        let collected = CollectedFiles {
            files: vec![child_path.clone()],
            mandatory: BTreeSet::new(),
            truncated: false,
        };
        if let Some(entry) = build_artifact_entry(
            spec,
            &name,
            &child_path,
            &child_path,
            &collected,
            EntryMetadata::default(),
            device_name,
            now,
            limits,
            fs,
            warnings,
        ) {
            out.absorb(resolved_path(&child_path), kind_tag(spec.kind), entry);
        }
    }
}

fn relative_item_key(root: &Path, child: &Path) -> Option<String> {
    let rel = child.strip_prefix(root).ok()?;
    let text = rel.to_string_lossy().replace('\\', "/");
    (!text.is_empty()).then_some(text)
}
