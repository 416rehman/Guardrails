// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Symlink-safe walk of the artifact routes a catalogue declares. How each route is read comes
//! from its declared mode; what is risky comes from the inspection pack.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use jiff::Timestamp;

use grdr_model::{ArtifactEntry, ArtifactKind, ArtifactScope, LocationRoots};
use grdr_ports::{LocalFsPort, RegularEntryKind, validate_safe_rel_path};

use crate::artifact_tables::kind_row;
use crate::artifacts_entry::build_artifact_entry;
use crate::catalogue::ArtifactRouteMode;
use crate::inspection_pack::InspectionPack;
use crate::parse::display_path;
use crate::resolved_set::{ResolvedSet, resolved_path};

const SKILL_MANIFEST: &str = "SKILL.md";
const MAX_ARTIFACT_WALK_DEPTH: usize = 32;

pub(crate) struct ArtifactRouteSpec {
    pub(crate) relative_path: String,
    pub(crate) kind: ArtifactKind,
    pub(crate) scope: ArtifactScope,
    pub(crate) source_agents: BTreeSet<String>,
    pub(crate) mode: ArtifactRouteMode,
}

pub(crate) struct ScanContext<'a> {
    pub(crate) inspection: &'a InspectionPack,
    pub(crate) device_name: &'a str,
    pub(crate) now: Timestamp,
    pub(crate) fs: &'a dyn LocalFsPort,
    pub(crate) roots: &'a LocationRoots<'a>,
}

pub(crate) fn scan_route_set(
    base_root: &Path,
    routes: &[ArtifactRouteSpec],
    ctx: &ScanContext<'_>,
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
        scanned_paths.push(display_path(&target));
        match &spec.mode {
            ArtifactRouteMode::File => scan_single_file(spec, &target, ctx, warnings, out),
            ArtifactRouteMode::SkillDirs | ArtifactRouteMode::PluginDirs => {
                scan_dir_children(spec, &target, ctx, warnings, out);
            }
            ArtifactRouteMode::Files { extension } => {
                scan_file_children(spec, &target, extension, ctx, warnings, out);
            }
        }
    }
}

fn scan_single_file(
    spec: &ArtifactRouteSpec,
    target: &Path,
    ctx: &ScanContext<'_>,
    warnings: &mut Vec<String>,
    out: &mut ResolvedSet<ArtifactEntry>,
) {
    if !ctx.fs.is_regular_file_nofollow(target) {
        return;
    }
    let name = file_name(target, "rule");
    if let Some(entry) = build_artifact_entry(
        ctx,
        spec,
        &name,
        target,
        std::slice::from_ref(&target.to_path_buf()),
        warnings,
    ) {
        out.absorb(resolved_path(ctx.fs, target), kind_tag(spec.kind), entry);
    }
}

fn scan_dir_children(
    spec: &ArtifactRouteSpec,
    target: &Path,
    ctx: &ScanContext<'_>,
    warnings: &mut Vec<String>,
    out: &mut ResolvedSet<ArtifactEntry>,
) {
    let fs = ctx.fs;
    if !fs.is_regular_dir_nofollow(target) {
        return;
    }
    let Ok(children) = fs.read_dir_entries(target) else {
        return;
    };
    for child_path in children {
        if !fs.is_regular_dir_nofollow(&child_path) {
            continue;
        }
        if spec.mode == ArtifactRouteMode::SkillDirs
            && !fs.is_regular_file_nofollow(&child_path.join(SKILL_MANIFEST))
        {
            continue;
        }
        let mut files = Vec::new();
        collect_files_sorted(
            &child_path,
            fs,
            ctx.inspection.bounds.max_artifact_files,
            warnings,
            &mut files,
        );
        if files.is_empty() {
            continue;
        }
        let name = file_name(&child_path, "artifact");
        if let Some(entry) = build_artifact_entry(ctx, spec, &name, &child_path, &files, warnings) {
            out.absorb(
                resolved_path(ctx.fs, &child_path),
                kind_tag(spec.kind),
                entry,
            );
        }
    }
}

fn scan_file_children(
    spec: &ArtifactRouteSpec,
    target: &Path,
    extension: &str,
    ctx: &ScanContext<'_>,
    warnings: &mut Vec<String>,
    out: &mut ResolvedSet<ArtifactEntry>,
) {
    if !ctx.fs.is_regular_dir_nofollow(target) {
        return;
    }
    let Ok(children) = ctx.fs.read_dir_entries(target) else {
        return;
    };
    for child_path in children {
        let matches_ext = child_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case(extension));
        if !matches_ext || !ctx.fs.is_regular_file_nofollow(&child_path) {
            continue;
        }
        let name = child_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("rule")
            .to_string();
        if let Some(entry) = build_artifact_entry(
            ctx,
            spec,
            &name,
            &child_path,
            std::slice::from_ref(&child_path),
            warnings,
        ) {
            out.absorb(
                resolved_path(ctx.fs, &child_path),
                kind_tag(spec.kind),
                entry,
            );
        }
    }
}

fn kind_tag(kind: ArtifactKind) -> &'static str {
    kind_row(kind).map_or("oth", |(_, tag)| tag)
}

fn file_name(path: &Path, fallback: &str) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(fallback)
        .to_string()
}

fn collect_files_sorted(
    root: &Path,
    fs: &dyn LocalFsPort,
    max_files: usize,
    warnings: &mut Vec<String>,
    out: &mut Vec<PathBuf>,
) {
    if !fs.is_regular_dir_nofollow(root) {
        return;
    }
    let mut stack = vec![(root.to_path_buf(), 0_usize)];
    let mut depth_warned = false;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs.read_dir_entries(&dir) else {
            continue;
        };
        for path in entries {
            if out.len() >= max_files {
                out.sort();
                return;
            }
            match fs.inspect_nofollow(&path) {
                Ok(RegularEntryKind::Dir) => {
                    if depth >= MAX_ARTIFACT_WALK_DEPTH {
                        if !depth_warned {
                            warnings.push(format!(
                                "Artifact directory `{}` exceeded max walk depth ({MAX_ARTIFACT_WALK_DEPTH}); digest partial.",
                                display_path(root)
                            ));
                            depth_warned = true;
                        }
                        continue;
                    }
                    stack.push((path, depth.saturating_add(1)));
                }
                Ok(RegularEntryKind::File) => out.push(path),
                _ => {}
            }
        }
    }
    out.sort();
}
