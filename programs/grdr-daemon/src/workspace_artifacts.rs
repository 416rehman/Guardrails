// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Async session-start workspace artifact inventory (`docs/design/05` section 6, `DI-31`).
//! Enqueues scans off `decide_request`, deduplicates in-flight/cached `(canonical_cwd, digest)`,
//! enforces local/non-root path validation before OS calls, and evicts via LRU.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::mpsc::{SyncSender, sync_channel};

use grdr_model::ArtifactEntry;
use grdr_peer_os::OsLocalFs;
use grdr_ports::LocalFsPort;
use grdr_ports::artifact_scan::{
    CollectedFiles, clean_display_path, find_skill_manifest, is_local_non_network_path,
    is_root_adjacent_dir,
};
use grdr_wire::limits::embedded_limits;
use jiff::Timestamp;

use crate::state::DaemonState;
use crate::workspace_hash::{build_entry, collect_ws_skill_files};
use crate::workspace_routes::{WorkspaceRouteSet, WsRoute, WsScanMode, load_workspace_route_set};

static WORKSPACE_ROUTE_SET: OnceLock<WorkspaceRouteSet> = OnceLock::new();
static WORKSPACE_WORKER: OnceLock<Option<SyncSender<WsScanJob>>> = OnceLock::new();

struct WsScanJob {
    state: DaemonState,
    raw_path: PathBuf,
    tentative_key: (PathBuf, String),
    digest: String,
    device_name: String,
    now: Timestamp,
    limits: WsScanLimits,
}

struct InFlightGuard<'a> {
    state: &'a DaemonState,
    keys: Vec<(PathBuf, String)>,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.keys.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.state.inner.lock() {
            for key in self.keys.drain(..) {
                guard.workspace_artifacts.abandon(&key);
            }
        }
    }
}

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
    lru_order: VecDeque<(PathBuf, String)>,
    in_flight: BTreeSet<(PathBuf, String)>,
    #[cfg(test)]
    pub(crate) scan_count: usize,
}

struct WsSkillFrame {
    disp_dir: PathBuf,
    scan_dir: PathBuf,
    ancestors: Vec<PathBuf>,
    depth: usize,
    inherited_link: Option<PathBuf>,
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
    /// Marks `key` most-recently used when cached; returns `true` if cached.
    pub(crate) fn touch(&mut self, key: &(PathBuf, String)) -> bool {
        if !self.entries.contains_key(key) {
            return false;
        }
        self.lru_order.retain(|existing| existing != key);
        self.lru_order.push_back(key.clone());
        true
    }

    pub(crate) fn try_begin(&mut self, key: &(PathBuf, String), max_in_flight: usize) -> bool {
        if self.touch(key)
            || self.in_flight.contains(key)
            || self.in_flight.len() >= max_in_flight.max(1)
        {
            return false;
        }
        self.in_flight.insert(key.clone());
        true
    }

    pub(crate) fn finish(
        &mut self,
        key: (PathBuf, String),
        items: Vec<ArtifactEntry>,
        max_entries: usize,
    ) {
        self.in_flight.remove(&key);
        self.lru_order.retain(|existing| existing != &key);
        while self.entries.len() >= max_entries.max(1) {
            if let Some(evicted) = self.lru_order.pop_front() {
                self.entries.remove(&evicted);
            } else {
                break;
            }
        }
        self.lru_order.push_back(key.clone());
        self.entries.insert(key, items);
        #[cfg(test)]
        {
            self.scan_count = self.scan_count.saturating_add(1);
        }
    }

    pub(crate) fn abandon(&mut self, key: &(PathBuf, String)) {
        self.in_flight.remove(key);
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

/// Validates `cwd` and dispatches a bounded background scan off `decide_request`.
pub(crate) fn enqueue_session_workspace(state: &DaemonState, cwd: &str, now: Timestamp) {
    let Some(raw_path) = accept_workspace_cwd(cwd) else {
        return;
    };
    let Some(limits) = WsScanLimits::from_embedded() else {
        return;
    };
    let route_set = WORKSPACE_ROUTE_SET.get_or_init(load_workspace_route_set);
    if route_set.routes.is_empty() {
        return;
    }
    let tentative_key = (raw_path.clone(), route_set.digest_hex.clone());
    let device_name = {
        let Ok(mut guard) = state.inner.lock() else {
            return;
        };
        if !guard
            .workspace_artifacts
            .try_begin(&tentative_key, limits.max_cache_entries)
        {
            return;
        }
        guard.hostname.clone()
    };
    let job = WsScanJob {
        state: state.clone(),
        raw_path,
        tentative_key: tentative_key.clone(),
        digest: route_set.digest_hex.clone(),
        device_name,
        now,
        limits,
    };
    let tx = WORKSPACE_WORKER.get_or_init(|| spawn_worker(limits.max_cache_entries.max(1)));
    let queued = tx
        .as_ref()
        .is_some_and(|sender| sender.try_send(job).is_ok());
    if !queued && let Ok(mut guard) = state.inner.lock() {
        guard.workspace_artifacts.abandon(&tentative_key);
    }
}

fn spawn_worker(queue_cap: usize) -> Option<SyncSender<WsScanJob>> {
    let (tx, rx) = sync_channel::<WsScanJob>(queue_cap);
    std::thread::Builder::new()
        .name("grdr-ws-scan".into())
        .spawn(move || {
            for job in rx {
                run_workspace_scan(job);
            }
        })
        .ok()
        .map(|_| tx)
}

/// Pure pre-OS gate rejecting UNC/device/network paths, relative paths, and root-adjacent dirs.
pub(crate) fn accept_workspace_cwd(cwd: &str) -> Option<PathBuf> {
    let trimmed = cwd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let raw_path = Path::new(trimmed);
    if !is_local_non_network_path(raw_path) || is_root_adjacent_dir(raw_path) {
        return None;
    }
    Some(raw_path.to_path_buf())
}

fn run_workspace_scan(job: WsScanJob) {
    let mut inflight = InFlightGuard {
        state: &job.state,
        keys: vec![job.tentative_key],
    };
    let Ok(canonical_ws) = OsLocalFs.canonicalize_dir(&job.raw_path) else {
        return;
    };
    if !is_local_non_network_path(&canonical_ws)
        || is_root_adjacent_dir(&canonical_ws)
        || !OsLocalFs.is_regular_dir_nofollow(&canonical_ws)
    {
        return;
    }
    let route_set = WORKSPACE_ROUTE_SET.get_or_init(load_workspace_route_set);
    let canon_key = (canonical_ws.clone(), job.digest);
    if inflight.keys.first() != Some(&canon_key) {
        let claimed = job.state.inner.lock().is_ok_and(|mut guard| {
            guard
                .workspace_artifacts
                .try_begin(&canon_key, job.limits.max_cache_entries)
        });
        if !claimed {
            return;
        }
        inflight.keys.push(canon_key.clone());
    }
    let found = scan_workspace_routes(
        &canonical_ws,
        &route_set.routes,
        &job.device_name,
        job.now,
        job.limits,
        &OsLocalFs,
    );
    if let Ok(mut guard) = job.state.inner.lock() {
        let data = &mut *guard;
        data.workspace_artifacts
            .finish(canon_key, found, job.limits.max_cache_entries);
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
                    let collected = CollectedFiles {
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
                        false,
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
                scan_skill_dir(
                    route,
                    workspace,
                    &target,
                    device_name,
                    now,
                    limits,
                    fs,
                    &mut out,
                );
            }
            WsScanMode::MarkdownFiles | WsScanMode::CursorRuleFiles => {
                scan_markdown_dir(route, &target, device_name, now, limits, fs, &mut out);
            }
        }
    }
    out.into_values().collect()
}

#[allow(clippy::too_many_arguments)]
fn scan_skill_dir(
    route: &WsRoute,
    workspace_canon: &Path,
    route_root: &Path,
    device_name: &str,
    now: Timestamp,
    limits: WsScanLimits,
    fs: &dyn LocalFsPort,
    out: &mut BTreeMap<String, ArtifactEntry>,
) {
    if !is_local_non_network_path(route_root) || !fs.is_regular_dir_nofollow(route_root) {
        return;
    }
    let root_canon = fs
        .canonicalize_dir(route_root)
        .unwrap_or_else(|_| route_root.to_path_buf());
    let mut seen_dirs = BTreeSet::new();
    seen_dirs.insert(root_canon.clone());
    let mut queue = VecDeque::new();
    queue.push_back(WsSkillFrame {
        disp_dir: route_root.to_path_buf(),
        scan_dir: root_canon.clone(),
        ancestors: vec![root_canon],
        depth: 0,
        inherited_link: None,
    });
    let mut inspected = 0usize;

    while let Some(frame) = queue.pop_front() {
        let Ok(children) = fs.read_dir_entries(&frame.scan_dir) else {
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
            let child_disp = frame.disp_dir.join(leaf);
            let (resolved, direct_link) = if fs.is_symlink_nofollow(&child).ok().unwrap_or(false) {
                let Ok(target) = fs.resolve_symlink_target(&child) else {
                    continue;
                };
                if !is_local_non_network_path(&target)
                    || !target.starts_with(workspace_canon)
                    || frame
                        .ancestors
                        .iter()
                        .any(|a| a == &target || a.starts_with(&target))
                    || !fs.is_regular_dir_nofollow(&target)
                {
                    continue;
                }
                (target.clone(), Some(target))
            } else if fs.is_regular_dir_nofollow(&child) {
                let canon = fs
                    .canonicalize_dir(&child)
                    .unwrap_or_else(|_| child.clone());
                (canon, None)
            } else {
                continue;
            };
            let effective_link = direct_link.clone().or_else(|| frame.inherited_link.clone());
            if let Some(manifest) = find_skill_manifest(&resolved, fs) {
                let collected = collect_ws_skill_files(&resolved, &manifest, limits, fs);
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
                    effective_link.as_deref().map(clean_display_path),
                    true,
                    device_name,
                    now,
                    limits,
                    fs,
                ) {
                    out.entry(entry.id.clone()).or_insert(entry);
                }
                continue;
            }
            if frame.inherited_link.is_some() && direct_link.is_some() {
                continue;
            }
            let next_depth = frame.depth.saturating_add(1);
            if next_depth < limits.max_skill_depth && seen_dirs.insert(resolved.clone()) {
                let mut next_anc = frame.ancestors.clone();
                next_anc.push(resolved.clone());
                queue.push_back(WsSkillFrame {
                    disp_dir: child_disp,
                    scan_dir: resolved,
                    ancestors: next_anc,
                    depth: next_depth,
                    inherited_link: effective_link,
                });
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
    if !is_local_non_network_path(target) || !fs.is_regular_dir_nofollow(target) {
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
        let collected = CollectedFiles {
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
            false,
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
    use std::time::{Duration, Instant};

    fn wait_for_idle(state: &DaemonState) {
        let Some(deadline) = Instant::now().checked_add(Duration::from_secs(5)) else {
            return;
        };
        while Instant::now() < deadline {
            if state
                .inner
                .lock()
                .is_ok_and(|g| g.workspace_artifacts.in_flight.is_empty())
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn rejects_unc_device_and_root_adjacent_cwd_before_os_call() {
        assert!(accept_workspace_cwd(r"\\evil-server\share\repo").is_none());
        assert!(accept_workspace_cwd("//evil-server/share/repo").is_none());
        assert!(accept_workspace_cwd(r"\\.\pipe\something").is_none());
        assert!(accept_workspace_cwd(r"\\?\UNC\server\share\repo").is_none());
        assert!(accept_workspace_cwd("/").is_none());
        assert!(accept_workspace_cwd("/etc").is_none());
        assert!(accept_workspace_cwd("/home").is_none());
        assert!(accept_workspace_cwd("/Users").is_none());
        assert!(accept_workspace_cwd("/tmp").is_none());
        assert!(accept_workspace_cwd(r"C:\").is_none());
        assert!(accept_workspace_cwd(r"C:\Users").is_none());
        assert!(accept_workspace_cwd(r"C:\Windows\System32").is_none());
    }

    #[test]
    fn lru_eviction_keeps_recently_touched_workspace() {
        let mut cache = WorkspaceArtifactCache::default();
        let a = (PathBuf::from("/ws/a"), "d".into());
        let b = (PathBuf::from("/ws/b"), "d".into());
        let c = (PathBuf::from("/ws/c"), "d".into());
        cache.finish(a.clone(), Vec::new(), 2);
        cache.finish(b.clone(), Vec::new(), 2);
        assert!(cache.touch(&a));
        cache.finish(c.clone(), Vec::new(), 2);
        assert!(cache.entries.contains_key(&a));
        assert!(!cache.entries.contains_key(&b));
        assert!(cache.entries.contains_key(&c));
    }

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
        wait_for_idle(&state);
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
        wait_for_idle(&state);
        {
            let guard = state.inner.lock().expect("lock");
            assert_eq!(
                guard.workspace_artifacts.scan_count, 1,
                "second session in unchanged workspace must not rescan"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn oversized_request_skips_workspace_enqueue() {
        let base = private_ephemeral_base_dir()
            .join(format!(".grdr-ws-ovr-{}", uuid::Uuid::now_v7().simple()));
        let ws = base.join("repo");
        let skill_dir = ws.join(".claude/skills/oversized-skip");
        std::fs::create_dir_all(&skill_dir).expect("create skill dir");
        std::fs::write(skill_dir.join("SKILL.md"), "skip me\n").expect("write skill");
        let state =
            DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
                .expect("init state");
        let req = DecideRequestFrame {
            request_id: "ovr".into(),
            session_id: "sess-ovr".into(),
            agent: "claude-code".into(),
            action_class: WireActionClass::Exec as i32,
            control_point: WireControlPoint::Hook as i32,
            target: "a".repeat(2 * 1024 * 1024),
            cwd: ws.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let _ = state.decide_request(&req, None);
        wait_for_idle(&state);
        let guard = state.inner.lock().expect("lock");
        assert_eq!(guard.workspace_artifacts.scan_count, 0);
        let _ = std::fs::remove_dir_all(&base);
    }

    struct EscapingWsFs {
        inner: OsLocalFs,
        link: String,
        target: PathBuf,
    }

    impl LocalFsPort for EscapingWsFs {
        fn check_no_ancestor_symlinks(&self, p: &Path) -> Result<(), String> {
            self.inner.check_no_ancestor_symlinks(p)
        }
        fn inspect_nofollow(&self, p: &Path) -> Result<grdr_ports::RegularEntryKind, String> {
            if clean_display_path(p) == self.link {
                return Ok(grdr_ports::RegularEntryKind::UnsafeOrOther);
            }
            self.inner.inspect_nofollow(p)
        }
        fn is_regular_dir_nofollow(&self, p: &Path) -> bool {
            clean_display_path(p) != self.link && self.inner.is_regular_dir_nofollow(p)
        }
        fn is_symlink_nofollow(&self, p: &Path) -> Result<bool, String> {
            Ok(clean_display_path(p) == self.link)
        }
        fn resolve_symlink_target(&self, p: &Path) -> Result<PathBuf, String> {
            if clean_display_path(p) == self.link {
                Ok(self.target.clone())
            } else {
                self.inner.resolve_symlink_target(p)
            }
        }
        fn canonicalize_dir(&self, p: &Path) -> Result<PathBuf, String> {
            self.inner.canonicalize_dir(p)
        }
        fn read_bounded_regular_bytes(&self, p: &Path, m: u64) -> Result<Vec<u8>, String> {
            self.inner.read_bounded_regular_bytes(p, m)
        }
        fn read_bounded_regular_string(&self, p: &Path, m: u64) -> Result<String, String> {
            self.inner.read_bounded_regular_string(p, m)
        }
        fn read_dir_entries(&self, d: &Path) -> Result<Vec<PathBuf>, String> {
            self.inner.read_dir_entries(d)
        }
        fn ensure_dir_nofollow(&self, d: &Path, priv_d: bool) -> Result<(), String> {
            self.inner.ensure_dir_nofollow(d, priv_d)
        }
        fn atomic_write_nofollow(&self, p: &Path, b: &[u8], priv_f: bool) -> Result<(), String> {
            self.inner.atomic_write_nofollow(p, b, priv_f)
        }
        fn remove_regular_file_nofollow(&self, p: &Path) -> Result<(), String> {
            self.inner.remove_regular_file_nofollow(p)
        }
    }

    #[test]
    fn workspace_symlink_escape_is_refused() {
        let base = private_ephemeral_base_dir()
            .join(format!(".grdr-ws-esc-{}", uuid::Uuid::now_v7().simple()));
        let ws = base.join("repo");
        let outside = base.join("outside-skill");
        let link = ws.join(".claude/skills/escape-link");
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        std::fs::write(outside.join("SKILL.md"), "secret\n").expect("write outside");
        std::fs::create_dir_all(&link).expect("mkdir link");
        let ws_canon = std::fs::canonicalize(&ws).expect("canon ws");
        let outside_canon = std::fs::canonicalize(&outside).expect("canon outside");
        let fs = EscapingWsFs {
            inner: OsLocalFs,
            link: clean_display_path(&link),
            target: outside_canon,
        };
        let route = WsRoute {
            rel_path: ".claude/skills".into(),
            kind: ArtifactKind::Skill,
            mode: WsScanMode::SkillDirs,
            source_agents: BTreeSet::from(["Claude Code".to_owned()]),
        };
        let limits = WsScanLimits::from_embedded().expect("limits");
        let mut out = BTreeMap::new();
        scan_skill_dir(
            &route,
            &ws_canon,
            &ws_canon.join(".claude/skills"),
            "dev",
            Timestamp::UNIX_EPOCH,
            limits,
            &fs,
            &mut out,
        );
        assert!(out.is_empty(), "escaping workspace symlink must be refused");
        let _ = std::fs::remove_dir_all(&base);
    }
}
