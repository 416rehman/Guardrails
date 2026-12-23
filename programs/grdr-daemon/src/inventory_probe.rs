// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Reads the files the catalogue points at, for the engine to parse. The daemon opens, sizes and
//! copies bytes and interprets none of them; it also fingerprints the same paths so a change in
//! an agent's configuration or skills starts a scan.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use grdr_crypto::sha256_hex;
use grdr_model::discovery_probe::{
    CatalogueRoutePlan, DiscoveryProbeFile, DiscoveryProbeSnapshot, ProbeEntry, ProbeKind,
    ProbeRoot, RouteProbe,
};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
};
use grdr_ports::validate_safe_rel_path;
use grdr_schema::limits::EndpointDiscoveryLimits;
use grdr_store_local::fs_hardening::is_symlink_or_reparse;

/// The roots probe paths hang from on this machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProbeRoots {
    pub(crate) home: Option<PathBuf>,
    pub(crate) appdata: Option<PathBuf>,
}

pub(crate) struct Capture {
    pub(crate) snapshot: DiscoveryProbeSnapshot,
    /// A bound stopped the capture early; the inventory may be missing items.
    pub(crate) truncated: bool,
}

struct Budget {
    entries_left: usize,
    bytes_left: usize,
    max_depth: usize,
    max_rel_path_len: usize,
    max_dir_entries_per_walk: usize,
    truncated: bool,
}

/// One opened, validated path: its location under the root, handle, and metadata from that handle.
struct Visit<'a> {
    root: ProbeRoot,
    rel_path: &'a str,
    is_dir: bool,
    file: Option<fs::File>,
    meta: &'a fs::Metadata,
}

impl ProbeRoots {
    /// The home and application-data directories of the account the daemon runs as, keeping only
    /// absolute, traversal-free, non-symlink directories.
    pub(crate) fn from_environment() -> Self {
        let env_dir = |key: &str| {
            std::env::var_os(key)
                .map(PathBuf::from)
                .filter(|path| !path.as_os_str().is_empty())
                .and_then(validate_probe_root)
        };
        Self {
            home: env_dir("HOME").or_else(|| env_dir("USERPROFILE")),
            appdata: env_dir("APPDATA"),
        }
    }

    fn dir(&self, root: ProbeRoot) -> Option<&Path> {
        match root {
            ProbeRoot::Home => self.home.as_deref(),
            ProbeRoot::AppData => self.appdata.as_deref(),
        }
    }
}

fn validate_probe_root(path: PathBuf) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    check_no_ancestor_symlinks(&path).ok()?;
    let handle = open_nofollow_dir(&path).ok()?;
    let meta = handle.metadata().ok()?;
    (!is_symlink_or_reparse(&meta) && meta.is_dir()).then_some(path)
}

/// Copies what the plan names into a snapshot, within the discovery limits.
pub(crate) fn capture(
    plan: &CatalogueRoutePlan,
    roots: &ProbeRoots,
    limits: &EndpointDiscoveryLimits,
) -> Capture {
    let mut snapshot = DiscoveryProbeSnapshot {
        has_home: roots.home.is_some(),
        has_appdata: roots.appdata.is_some(),
        ..DiscoveryProbeSnapshot::default()
    };
    let mut budget = Budget::new(limits);
    walk_plan(plan, roots, limits, &mut budget, |visit, budget| {
        if visit.is_dir {
            snapshot.dirs.push(ProbeEntry {
                root: visit.root,
                rel_path: visit.rel_path.to_owned(),
            });
            return true;
        }
        let Some(file) = visit.file.take() else {
            return false;
        };
        let Some(bytes) = read_within(file, visit.meta.len(), budget) else {
            return false;
        };
        snapshot.files.push(DiscoveryProbeFile {
            root: visit.root,
            rel_path: visit.rel_path.to_owned(),
            bytes,
        });
        true
    });
    Capture {
        snapshot,
        truncated: budget.truncated,
    }
}

/// A digest of the paths the plan names: names, sizes and modification times, never content.
/// It changes when an agent's configuration or a skill is added, edited or removed.
pub(crate) fn fingerprint(
    plan: &CatalogueRoutePlan,
    roots: &ProbeRoots,
    limits: &EndpointDiscoveryLimits,
) -> String {
    let mut rows = Vec::new();
    let mut budget = Budget::new(limits);
    walk_plan(plan, roots, limits, &mut budget, |visit, _| {
        let modified_ns = visit
            .meta
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |elapsed| elapsed.as_nanos());
        rows.push(format!(
            "{:?}\0{}\0{}\0{modified_ns}",
            visit.root,
            visit.rel_path,
            visit.meta.len()
        ));
        true
    });
    rows.sort();
    sha256_hex(rows.join("\n").as_bytes())
}

impl Budget {
    fn new(limits: &EndpointDiscoveryLimits) -> Self {
        Self {
            entries_left: limits.max_probe_files,
            bytes_left: limits.max_probe_total_bytes,
            max_depth: limits.max_probe_depth,
            max_rel_path_len: limits.max_rel_path_len,
            max_dir_entries_per_walk: limits.max_dir_entries_per_walk,
            truncated: false,
        }
    }

    fn take_entry(&mut self) -> bool {
        match self.entries_left.checked_sub(1) {
            Some(left) => {
                self.entries_left = left;
                true
            }
            None => {
                self.truncated = true;
                false
            }
        }
    }
}

fn walk_plan(
    plan: &CatalogueRoutePlan,
    roots: &ProbeRoots,
    limits: &EndpointDiscoveryLimits,
    budget: &mut Budget,
    mut visit: impl FnMut(&mut Visit<'_>, &mut Budget) -> bool,
) {
    for probe in plan.probes.iter().take(limits.max_watched_routes) {
        let Some(root_dir) = roots.dir(probe.root) else {
            continue;
        };
        if validate_probe_root(root_dir.to_path_buf()).is_none() {
            continue;
        }
        if probe.rel_path.len() > budget.max_rel_path_len
            || validate_safe_rel_path(&probe.rel_path, false, false, false).is_err()
        {
            continue;
        }
        walk_probe(root_dir, probe, budget, &mut visit);
    }
}

fn walk_probe(
    root_dir: &Path,
    probe: &RouteProbe,
    budget: &mut Budget,
    visit: &mut impl FnMut(&mut Visit<'_>, &mut Budget) -> bool,
) {
    let abs_path = root_dir.join(&probe.rel_path);
    if check_no_ancestor_symlinks(&abs_path).is_err() {
        return;
    }
    let Ok(pre) = fs::symlink_metadata(&abs_path) else {
        return;
    };
    if is_symlink_or_reparse(&pre) {
        return;
    }
    match (probe.kind, pre.is_dir(), pre.is_file()) {
        (ProbeKind::File | ProbeKind::Tree, _, true) => {
            visit_file_nofollow(probe.root, &probe.rel_path, &abs_path, budget, visit);
        }
        (ProbeKind::Dir, true, _) => {
            visit_dir_nofollow(probe.root, &probe.rel_path, &abs_path, budget, visit);
        }
        (ProbeKind::Tree, true, _)
            if visit_dir_nofollow(probe.root, &probe.rel_path, &abs_path, budget, visit) =>
        {
            walk_tree(probe.root, &probe.rel_path, &abs_path, 1, budget, visit);
        }
        _ => {}
    }
}

fn walk_tree(
    root: ProbeRoot,
    rel_dir: &str,
    abs_dir: &Path,
    depth: usize,
    budget: &mut Budget,
    visit: &mut impl FnMut(&mut Visit<'_>, &mut Budget) -> bool,
) {
    if depth > budget.max_depth {
        budget.truncated = true;
        return;
    }
    if check_no_ancestor_symlinks(abs_dir).is_err() {
        return;
    }
    let Ok(_dir_handle) = open_nofollow_dir(abs_dir) else {
        return;
    };
    let Ok(listing) = fs::read_dir(abs_dir) else {
        return;
    };
    let mut names = Vec::new();
    for (idx, item) in listing.enumerate() {
        if idx >= budget.max_dir_entries_per_walk {
            budget.truncated = true;
            break;
        }
        let Ok(entry) = item else {
            continue;
        };
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        names.push((name, entry.path()));
    }
    names.sort();
    for (name, abs_path) in names {
        let rel_path = format!("{rel_dir}/{name}");
        if rel_path.len() > budget.max_rel_path_len
            || validate_safe_rel_path(&rel_path, false, false, false).is_err()
        {
            budget.truncated = true;
            continue;
        }
        if check_no_ancestor_symlinks(&abs_path).is_err() {
            continue;
        }
        let Ok(pre) = fs::symlink_metadata(&abs_path) else {
            continue;
        };
        if is_symlink_or_reparse(&pre) {
            continue;
        }
        if pre.is_dir() {
            if visit_dir_nofollow(root, &rel_path, &abs_path, budget, visit) {
                walk_tree(
                    root,
                    &rel_path,
                    &abs_path,
                    depth.saturating_add(1),
                    budget,
                    visit,
                );
            }
        } else if pre.is_file() {
            visit_file_nofollow(root, &rel_path, &abs_path, budget, visit);
        }
    }
}

fn visit_dir_nofollow(
    root: ProbeRoot,
    rel_path: &str,
    abs_path: &Path,
    budget: &mut Budget,
    visit: &mut impl FnMut(&mut Visit<'_>, &mut Budget) -> bool,
) -> bool {
    let Ok(handle) = open_nofollow_dir(abs_path) else {
        return false;
    };
    let Ok(meta) = handle.metadata() else {
        return false;
    };
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return false;
    }
    visit_entry(root, rel_path, None, &meta, true, budget, visit)
}

fn visit_file_nofollow(
    root: ProbeRoot,
    rel_path: &str,
    abs_path: &Path,
    budget: &mut Budget,
    visit: &mut impl FnMut(&mut Visit<'_>, &mut Budget) -> bool,
) -> bool {
    let Ok(handle) = open_nofollow_file(abs_path, OpenNofollowAccess::ReadOnly, 0o600) else {
        return false;
    };
    let Ok(meta) = handle.metadata() else {
        return false;
    };
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return false;
    }
    visit_entry(root, rel_path, Some(handle), &meta, false, budget, visit)
}

fn visit_entry(
    root: ProbeRoot,
    rel_path: &str,
    file: Option<fs::File>,
    meta: &fs::Metadata,
    is_dir: bool,
    budget: &mut Budget,
    visit: &mut impl FnMut(&mut Visit<'_>, &mut Budget) -> bool,
) -> bool {
    if !budget.take_entry() {
        return false;
    }
    let kept = visit(
        &mut Visit {
            root,
            rel_path,
            is_dir,
            file,
            meta,
        },
        budget,
    );
    if !kept {
        budget.truncated = true;
    }
    kept
}

/// Reads from the already-opened file handle when it fits the remaining content budget and keeps
/// the size read from `fstat`.
fn read_within(file: fs::File, listed_len: u64, budget: &mut Budget) -> Option<Vec<u8>> {
    let meta = file.metadata().ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() != listed_len {
        return None;
    }
    let len = usize::try_from(listed_len).ok()?;
    if len > budget.bytes_left {
        return None;
    }
    let mut bytes = Vec::with_capacity(len);
    file.take(listed_len.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() != len {
        return None;
    }
    budget.bytes_left = budget.bytes_left.saturating_sub(len);
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use grdr_model::discovery_probe::ProbeRoot;

    use super::*;

    fn limits() -> EndpointDiscoveryLimits {
        EndpointDiscoveryLimits {
            scan_interval_min_s: 15,
            scan_interval_default_s: 300,
            scan_interval_max_s: 21_600,
            watch_debounce_s: 2,
            full_resync_interval_s: 86_400,
            max_watched_routes: 16,
            max_probe_files: 8,
            max_probe_total_bytes: 64,
            max_probe_depth: 3,
            max_rel_path_len: 256,
            max_dir_entries_per_walk: 64,
            max_declaration_bytes: 1_024,
            max_declaration_total_bytes: 2_048,
            max_cmdline_bytes: 512,
            max_process_rows: 64,
            max_host_len: 253,
            behavior_window_s: 600,
            behavior_max_processes: 16,
            behavior_max_events_per_process: 16,
            artifact_max_bytes: 10_485_760,
            artifact_max_files: 2_000,
            artifact_read_chunk_bytes: 65_536,
            artifact_max_skill_depth: 4,
            artifact_max_dir_entries: 4_096,
            artifact_manifest_max_bytes: 1_048_576,
            artifact_max_referenced_files: 256,
            artifact_max_workspace_cache_entries: 128,
        }
    }

    fn plan(probes: Vec<RouteProbe>) -> CatalogueRoutePlan {
        CatalogueRoutePlan {
            probes,
            llm_hosts: Vec::new(),
            cmdline_markers: Vec::new(),
        }
    }

    fn probe(rel: &str, kind: ProbeKind) -> RouteProbe {
        RouteProbe {
            root: ProbeRoot::Home,
            rel_path: rel.to_owned(),
            kind,
        }
    }

    fn home_with(files: &[(&str, &str)]) -> (tempfile_dir::Dir, ProbeRoots) {
        let dir = tempfile_dir::Dir::new();
        for (rel, body) in files {
            let path = dir.path().join(rel);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, body).expect("write");
        }
        let roots = ProbeRoots {
            home: Some(dir.path().to_path_buf()),
            appdata: None,
        };
        (dir, roots)
    }

    mod tempfile_dir {
        use std::path::{Path, PathBuf};

        pub(super) struct Dir(PathBuf);

        impl Dir {
            pub(super) fn new() -> Self {
                let path = std::env::temp_dir()
                    .join(format!("grdr-probe-{}", uuid::Uuid::now_v7().simple()));
                std::fs::create_dir_all(&path).expect("create temp dir");
                Self(path)
            }

            pub(super) fn path(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn captures_files_dirs_and_trees_the_plan_names() {
        let (_dir, roots) = home_with(&[
            (".claude/settings.json", "{}"),
            (".claude/skills/review/SKILL.md", "# review"),
            (".claude/skills/review/run.sh", "echo"),
        ]);
        let found = capture(
            &plan(vec![
                probe(".claude", ProbeKind::Dir),
                probe(".claude/settings.json", ProbeKind::File),
                probe(".claude/skills", ProbeKind::Tree),
                probe(".missing", ProbeKind::Dir),
            ]),
            &roots,
            &limits(),
        );
        assert!(!found.truncated);
        let files: Vec<&str> = found
            .snapshot
            .files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect();
        assert_eq!(
            files,
            [
                ".claude/settings.json",
                ".claude/skills/review/SKILL.md",
                ".claude/skills/review/run.sh"
            ]
        );
        assert!(found.snapshot.has_home && !found.snapshot.has_appdata);
        assert!(found.snapshot.dirs.iter().any(|d| d.rel_path == ".claude"));
    }

    #[test]
    fn the_content_bound_truncates_and_says_so() {
        let big = "x".repeat(40);
        let (_dir, roots) = home_with(&[("a/one.md", &big), ("a/two.md", &big)]);
        let found = capture(&plan(vec![probe("a", ProbeKind::Tree)]), &roots, &limits());
        assert!(found.truncated);
        assert_eq!(found.snapshot.files.len(), 1);
    }

    #[test]
    fn unsafe_templates_and_symlinks_are_not_followed() {
        let (dir, roots) = home_with(&[("real/secret.txt", "s")]);
        let found = capture(
            &plan(vec![
                probe("../outside", ProbeKind::Tree),
                probe("/etc", ProbeKind::Tree),
            ]),
            &roots,
            &limits(),
        );
        assert!(found.snapshot.files.is_empty() && found.snapshot.dirs.is_empty());
        assert!(validate_probe_root(PathBuf::from("relative/home")).is_none());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link"))
                .expect("symlink");
            let linked = capture(
                &plan(vec![probe("link", ProbeKind::Tree)]),
                &roots,
                &limits(),
            );
            assert!(linked.snapshot.files.is_empty());
            assert!(validate_probe_root(dir.path().join("link")).is_none());
        }
        #[cfg(windows)]
        {
            let link = dir.path().join("link");
            let target = dir.path().join("real");
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&link)
                .arg(&target)
                .status()
                .expect("mklink junction");
            assert!(status.success());
            let linked = capture(
                &plan(vec![probe("link", ProbeKind::Tree)]),
                &roots,
                &limits(),
            );
            assert!(linked.snapshot.files.is_empty());
            assert!(validate_probe_root(link).is_none());
        }
        let _ = dir;
    }

    #[test]
    fn fingerprint_changes_with_a_new_skill_and_not_otherwise() {
        let (dir, roots) = home_with(&[(".claude/skills/a/SKILL.md", "# a")]);
        let route = plan(vec![probe(".claude/skills", ProbeKind::Tree)]);
        let before = fingerprint(&route, &roots, &limits());
        assert_eq!(before, fingerprint(&route, &roots, &limits()));
        fs::create_dir_all(dir.path().join(".claude/skills/b")).expect("mkdir");
        fs::write(dir.path().join(".claude/skills/b/SKILL.md"), "# b").expect("write");
        assert_ne!(before, fingerprint(&route, &roots, &limits()));
    }
}
