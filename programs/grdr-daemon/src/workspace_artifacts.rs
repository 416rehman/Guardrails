// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Session-start workspace artifact inventory (`docs/design/05` section 6, `DI-31`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use grdr_model::ArtifactEntry;
use grdr_peer_os::OsLocalFs;
use grdr_ports::LocalFsPort;
use grdr_wire::limits::embedded_limits;
use jiff::Timestamp;

use crate::state::DaemonState;
use crate::workspace_hash::{CollectedWsFiles, build_entry, collect_skill_files};
use crate::workspace_routes::{
    WorkspaceRouteSet, WsRoute, WsScanMode, clean_path, find_skill_manifest,
    load_workspace_route_set,
};

static WORKSPACE_ROUTE_SET: OnceLock<WorkspaceRouteSet> = OnceLock::new();

#[derive(Debug, Clone, Copy)]
pub(crate) struct WsScanLimits {
    pub(crate) max_bytes: u64,
    pub(crate) max_files: usize,
    pub(crate) read_chunk_bytes: usize,
    pub(crate) max_skill_depth: usize,
    pub(crate) max_dir_entries: usize,
    pub(crate) manifest_max_bytes: u64,
    pub(crate) max_referenced_files: usize,
    pub(crate) max_cache_entries: usize,
}

#[derive(Debug, Default)]
pub(crate) struct WorkspaceArtifactCache {
    entries: BTreeMap<(PathBuf, String), Vec<ArtifactEntry>>,
    order: VecDeque<(PathBuf, String)>,
    #[cfg(test)]
    pub(crate) scan_count: usize,
}

impl WsScanLimits {
    fn from_embedded() -> Option<Self> {
        let lim = embedded_limits().ok()?;
        Some(Self {
            max_bytes: lim.discovery_artifact_max_bytes,
            max_files: lim.discovery_artifact_max_files,
            read_chunk_bytes: lim.discovery_artifact_read_chunk_bytes,
            max_skill_depth: lim.discovery_artifact_max_skill_depth,
            max_dir_entries: lim.discovery_artifact_max_dir_entries,
            manifest_max_bytes: lim.discovery_artifact_manifest_max_bytes,
            max_referenced_files: lim.discovery_artifact_max_referenced_files,
            max_cache_entries: lim.discovery_artifact_max_workspace_cache_entries,
        })
    }
}

impl WorkspaceArtifactCache {
    pub(crate) fn contains(&self, key: &(PathBuf, String)) -> bool {
        self.entries.contains_key(key)
    }

    pub(crate) fn insert(
        &mut self,
        key: (PathBuf, String),
        items: Vec<ArtifactEntry>,
        max_entries: usize,
    ) {
        if !self.entries.contains_key(&key) {
            while self.order.len() >= max_entries.max(1) {
                if let Some(evicted) = self.order.pop_front() {
                    self.entries.remove(&evicted);
                }
            }
            self.order.push_back(key.clone());
        }
        self.entries.insert(key, items);
        #[cfg(test)]
        {
            self.scan_count = self.scan_count.saturating_add(1);
        }
    }

    pub(crate) fn merge_into(&self, target: &mut Vec<ArtifactEntry>) {
        let mut seen: BTreeSet<String> = target.iter().map(|a| a.id.clone()).collect();
        for items in self.entries.values() {
            for item in items {
                if seen.insert(item.id.clone()) {
                    target.push(item.clone());
                }
            }
        }
    }
}

/// Scans declared `$WORKSPACE/` artifact routes for `cwd` once per `(canonical_cwd, route_digest)`.
pub(crate) fn record_session_workspace(state: &DaemonState, cwd: &str, now: Timestamp) {
    let trimmed = cwd.trim();
    if trimmed.is_empty() {
        return;
    }
    let raw_path = Path::new(trimmed);
    if !raw_path.is_absolute() || raw_path.parent().is_none() {
        return;
    }
    let Ok(canonical_ws) = std::fs::canonicalize(raw_path) else {
        return;
    };
    if !canonical_ws.is_dir() {
        return;
    }
    let Some(limits) = WsScanLimits::from_embedded() else {
        return;
    };
    let route_set = WORKSPACE_ROUTE_SET.get_or_init(load_workspace_route_set);
    if route_set.routes.is_empty() {
        return;
    }
    let cache_key = (canonical_ws.clone(), route_set.digest_hex.clone());
    let (already_scanned, device_name) = {
        let Ok(guard) = state.inner.lock() else {
            return;
        };
        (
            guard.workspace_artifacts.contains(&cache_key),
            guard.hostname.clone(),
        )
    };
    if already_scanned {
        return;
    }
    let found = scan_workspace_routes(
        &canonical_ws,
        &route_set.routes,
        &device_name,
        now,
        limits,
        &OsLocalFs,
    );
    if let Ok(mut guard) = state.inner.lock() {
        if guard.workspace_artifacts.contains(&cache_key) {
            return;
        }
        let data = &mut *guard;
        data.workspace_artifacts
            .insert(cache_key, found, limits.max_cache_entries);
        data.workspace_artifacts
            .merge_into(&mut data.discovery.artifacts);
    }
}

fn scan_workspace_routes(
    workspace: &Path,
    routes: &[WsRoute],
    device_name: &str,
    now: Timestamp,
    limits: WsScanLimits,
    fs: &dyn LocalFsPort,
) -> Vec<ArtifactEntry> {
    let mut out = BTreeMap::new();
    for route in routes {
        let target = workspace.join(&route.rel_path);
        match route.mode {
            WsScanMode::SingleFile => {
                if fs.is_regular_file_nofollow(&target) {
                    let name = target
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("rule")
                        .to_owned();
                    let collected = CollectedWsFiles {
                        files: vec![target.clone()],
                        mandatory: BTreeSet::new(),
                        truncated: false,
                    };
                    if let Some(entry) = build_entry(
                        route,
                        &name,
                        &target,
                        &target,
                        &collected,
                        None,
                        None,
                        device_name,
                        now,
                        limits,
                        fs,
                    ) {
                        out.entry(entry.id.clone()).or_insert(entry);
                    }
                }
            }
            WsScanMode::SkillDirs => {
                scan_skill_dir(route, &target, device_name, now, limits, fs, &mut out);
            }
            WsScanMode::MarkdownFiles | WsScanMode::CursorRuleFiles => {
                scan_markdown_dir(route, &target, device_name, now, limits, fs, &mut out);
            }
        }
    }
    out.into_values().collect()
}

fn scan_skill_dir(
    route: &WsRoute,
    route_root: &Path,
    device_name: &str,
    now: Timestamp,
    limits: WsScanLimits,
    fs: &dyn LocalFsPort,
    out: &mut BTreeMap<String, ArtifactEntry>,
) {
    if !fs.is_regular_dir_nofollow(route_root) {
        return;
    }
    let root_canon = std::fs::canonicalize(route_root).unwrap_or_else(|_| route_root.to_path_buf());
    let mut seen_dirs = BTreeSet::new();
    seen_dirs.insert(root_canon.clone());
    let mut queue = VecDeque::new();
    queue.push_back((
        route_root.to_path_buf(),
        root_canon.clone(),
        vec![root_canon],
        0usize,
    ));
    let mut inspected = 0usize;

    while let Some((disp_dir, scan_dir, ancestors, depth)) = queue.pop_front() {
        let Ok(children) = fs.read_dir_entries(&scan_dir) else {
            continue;
        };
        for child in children {
            if inspected >= limits.max_dir_entries {
                return;
            }
            inspected = inspected.saturating_add(1);
            let Some(leaf) = child.file_name() else {
                continue;
            };
            let child_disp = disp_dir.join(leaf);
            let (resolved, link_target) = if fs.is_symlink_nofollow(&child).ok().unwrap_or(false) {
                let Ok(target) = fs.resolve_symlink_target(&child) else {
                    continue;
                };
                if ancestors
                    .iter()
                    .any(|a| a == &target || a.starts_with(&target))
                    || !fs.is_regular_dir_nofollow(&target)
                {
                    continue;
                }
                (target.clone(), Some(clean_path(&target)))
            } else if fs.is_regular_dir_nofollow(&child) {
                let canon = std::fs::canonicalize(&child).unwrap_or_else(|_| child.clone());
                (canon, None)
            } else {
                continue;
            };
            if let Some(manifest) = find_skill_manifest(&resolved, fs) {
                let collected = collect_skill_files(&resolved, &manifest, limits, fs);
                if collected.files.is_empty() {
                    continue;
                }
                let name = leaf.to_str().unwrap_or("skill").to_owned();
                let item_key = child_disp
                    .strip_prefix(route_root)
                    .ok()
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .filter(|s| !s.is_empty());
                if let Some(entry) = build_entry(
                    route,
                    &name,
                    &child_disp,
                    &resolved,
                    &collected,
                    item_key,
                    link_target,
                    device_name,
                    now,
                    limits,
                    fs,
                ) {
                    out.entry(entry.id.clone()).or_insert(entry);
                }
                continue;
            }
            let next_depth = depth.saturating_add(1);
            if next_depth < limits.max_skill_depth && seen_dirs.insert(resolved.clone()) {
                let mut next_anc = ancestors.clone();
                next_anc.push(resolved.clone());
                queue.push_back((child_disp, resolved, next_anc, next_depth));
            }
        }
    }
}

fn scan_markdown_dir(
    route: &WsRoute,
    target: &Path,
    device_name: &str,
    now: Timestamp,
    limits: WsScanLimits,
    fs: &dyn LocalFsPort,
    out: &mut BTreeMap<String, ArtifactEntry>,
) {
    if !fs.is_regular_dir_nofollow(target) {
        return;
    }
    let Ok(children) = fs.read_dir_entries(target) else {
        return;
    };
    let ext = if route.mode == WsScanMode::CursorRuleFiles {
        "mdc"
    } else {
        "md"
    };
    for child in children.into_iter().take(limits.max_dir_entries) {
        if !fs.is_regular_file_nofollow(&child) {
            continue;
        }
        let matches = child
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case(ext));
        if !matches {
            continue;
        }
        let name = child
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("rule")
            .to_owned();
        let collected = CollectedWsFiles {
            files: vec![child.clone()],
            mandatory: BTreeSet::new(),
            truncated: false,
        };
        if let Some(entry) = build_entry(
            route,
            &name,
            &child,
            &child,
            &collected,
            None,
            None,
            device_name,
            now,
            limits,
            fs,
        ) {
            out.entry(entry.id.clone()).or_insert(entry);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dir_guard::private_ephemeral_base_dir;
    use grdr_model::{ArtifactKind, ArtifactScope, InstallProfile};
    use grdr_wire::messages::{DecideRequestFrame, WireActionClass, WireControlPoint};

    #[test]
    fn session_start_scans_workspace_once_per_route_digest() {
        let base = private_ephemeral_base_dir()
            .join(format!(".grdr-ws-art-{}", uuid::Uuid::now_v7().simple()));
        let ws = base.join("repo");
        let skill_dir = ws.join(".claude/skills/repo-lint");
        std::fs::create_dir_all(&skill_dir).expect("create skill dir");
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: repo-lint\n---\nLint.\n",
        )
        .expect("write skill");

        let state =
            DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
                .expect("init state");
        let req1 = DecideRequestFrame {
            request_id: "r1".into(),
            session_id: "sess-1".into(),
            agent: "claude-code".into(),
            action_class: WireActionClass::Exec as i32,
            control_point: WireControlPoint::Hook as i32,
            target: "echo ok".into(),
            cwd: ws.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let _ = state.decide_request(&req1, None);
        {
            let guard = state.inner.lock().expect("lock");
            assert_eq!(guard.workspace_artifacts.scan_count, 1);
            assert!(guard.discovery.artifacts.iter().any(|a| {
                a.kind == ArtifactKind::Skill
                    && a.scope == ArtifactScope::Workspace
                    && a.name == "repo-lint"
            }));
        }
        let req2 = DecideRequestFrame {
            request_id: "r2".into(),
            session_id: "sess-2".into(),
            ..req1
        };
        let _ = state.decide_request(&req2, None);
        {
            let guard = state.inner.lock().expect("lock");
            assert_eq!(
                guard.workspace_artifacts.scan_count, 1,
                "second session in unchanged workspace must not rescan"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
