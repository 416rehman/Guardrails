// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Directory watch wrapper backed by CoreServices FSEvents on macOS and a
//! bounded resumable stat walk fallback elsewhere.

use std::collections::BTreeMap;
#[cfg(target_os = "macos")]
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::time::SystemTime;

use crate::MacOsSensorError;
use crate::brand::MacOsLimitsSnapshot;
#[cfg(target_os = "macos")]
use crate::fsevents_queue::push_unique;
use crate::fsevents_walk::{Resume, ScanStatus, scan_tree};
#[cfg(target_os = "macos")]
use crate::macos_fsevents::DarwinFseventsStream;
use crate::macos_probes::FseventsBackendKind;

/// A root is walked once to report what is already there; a large one takes several polls.
/// A walk that saw its tree change finishes, and then one fresh walk follows.
#[cfg(target_os = "macos")]
#[derive(Debug)]
enum SeedState {
    Scanning { frontier: Vec<Resume>, dirty: bool },
    Done,
}

#[derive(Debug)]
pub struct FseventsDirectoryWatch {
    roots: Vec<PathBuf>,
    limits: Result<MacOsLimitsSnapshot, MacOsSensorError>,
    last_mtimes: BTreeMap<PathBuf, SystemTime>,
    stat_walks: BTreeMap<PathBuf, Vec<Resume>>,
    #[cfg(target_os = "macos")]
    darwin_stream: Option<DarwinFseventsStream>,
    #[cfg(target_os = "macos")]
    seeding: BTreeMap<PathBuf, SeedState>,
    lost_events: u64,
}

impl FseventsDirectoryWatch {
    pub fn new(roots: Vec<PathBuf>) -> Self {
        let limits = MacOsLimitsSnapshot::try_embedded();
        #[cfg(target_os = "macos")]
        let darwin_stream = limits
            .as_ref()
            .ok()
            .and_then(|limits| DarwinFseventsStream::start(&roots, *limits));
        Self {
            roots,
            limits,
            last_mtimes: BTreeMap::new(),
            stat_walks: BTreeMap::new(),
            #[cfg(target_os = "macos")]
            darwin_stream,
            #[cfg(target_os = "macos")]
            seeding: BTreeMap::new(),
            lost_events: 0,
        }
    }

    pub(crate) fn limits(&self) -> Result<MacOsLimitsSnapshot, MacOsSensorError> {
        self.limits.clone()
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Replaces the watched roots, draining and stopping any existing macOS FSEvents
    /// stream before starting the replacement and clearing seed state so retained roots
    /// are rescanned across the restart window.
    pub fn set_roots(&mut self, roots: Vec<PathBuf>) {
        if self.roots == roots {
            return;
        }
        self.last_mtimes
            .retain(|path, _| roots.iter().any(|root| path.starts_with(root)));
        self.stat_walks.retain(|root, _| roots.contains(root));
        #[cfg(target_os = "macos")]
        {
            if let Some(old_stream) = self.darwin_stream.take() {
                if let Ok(limits) = &self.limits {
                    let drained =
                        old_stream.drain(limits.max_queued_events, limits.max_queued_events);
                    let unbuffered = u64::try_from(drained.paths.len()).unwrap_or(u64::MAX);
                    self.lost_events = self
                        .lost_events
                        .saturating_add(drained.lost_events)
                        .saturating_add(unbuffered);
                } else {
                    self.lost_events = self.lost_events.saturating_add(1);
                }
                drop(old_stream);
            }
            // Clear seeding for retained roots too so changes during stream swap are seen.
            self.seeding.clear();
            self.darwin_stream = self
                .limits
                .as_ref()
                .ok()
                .and_then(|limits| DarwinFseventsStream::start(&roots, *limits));
        }
        self.roots = roots;
    }

    /// Events the watch could not deliver since the last call; the affected roots were rescanned.
    pub fn take_lost_events(&mut self) -> u64 {
        std::mem::take(&mut self.lost_events)
    }

    pub fn backend_kind(&self) -> FseventsBackendKind {
        #[cfg(target_os = "macos")]
        if self.darwin_stream.is_some() {
            return FseventsBackendKind::CoreServicesStream;
        }
        FseventsBackendKind::StatFallback
    }

    /// Returns at most `room` paths. Whatever does not fit stays queued for a later poll, so a
    /// caller that cannot take more passes the room it has left and nothing is dropped.
    pub fn poll_changed_paths(&mut self, room: usize) -> Result<Vec<PathBuf>, MacOsSensorError> {
        let max_queued_events = self.limits()?.max_queued_events;
        let budget = room.min(max_queued_events);
        if budget == 0 {
            return Ok(Vec::new());
        }
        #[cfg(target_os = "macos")]
        if let Some(stream) = &self.darwin_stream {
            let mut changed = Vec::new();
            let mut seen = BTreeSet::new();
            for root in &self.roots {
                if !root.exists() {
                    continue;
                }
                let (start, earlier_dirty) = match self.seeding.get(root) {
                    Some(SeedState::Done) => continue,
                    Some(SeedState::Scanning { frontier, dirty }) => (frontier.clone(), *dirty),
                    None => (vec![Resume::start(root)], false),
                };
                let remaining = budget.saturating_sub(changed.len());
                if remaining == 0 {
                    break;
                }
                let scan = scan_tree(root, start, remaining, max_queued_events);
                if scan.status == ScanStatus::Incomplete {
                    self.lost_events = self.lost_events.saturating_add(1);
                }
                for existing in scan.files {
                    push_unique(&mut changed, &mut seen, existing);
                }
                let dirty = earlier_dirty || scan.dirty;
                if !scan.resume.is_empty() {
                    let frontier = scan.resume;
                    self.seeding
                        .insert(root.clone(), SeedState::Scanning { frontier, dirty });
                } else if dirty {
                    self.seeding.remove(root);
                } else {
                    self.seeding.insert(root.clone(), SeedState::Done);
                }
            }
            let drained = stream.drain(budget.saturating_sub(changed.len()), max_queued_events);
            self.lost_events = self.lost_events.saturating_add(drained.lost_events);
            for live_path in drained.paths {
                push_unique(&mut changed, &mut seen, live_path);
            }
            return Ok(changed);
        }

        self.poll_stat_changes(budget, max_queued_events)
    }

    /// Reads at most `budget` entries per poll and keeps the walk's place between polls, so
    /// files touched early in the tree cannot hide later changes. A finished walk starts afresh.
    fn poll_stat_changes(
        &mut self,
        budget: usize,
        max_queued_events: usize,
    ) -> Result<Vec<PathBuf>, MacOsSensorError> {
        let mut changed = Vec::new();
        let mut scanned = 0_usize;
        for root in &self.roots {
            let remaining = budget.saturating_sub(scanned);
            if remaining == 0 {
                break;
            }
            if !root.exists() {
                continue;
            }
            let start = match self.stat_walks.remove(root) {
                Some(frontier) if !frontier.is_empty() => frontier,
                _ => vec![Resume::start(root)],
            };
            let scan = scan_tree(root, start, remaining, max_queued_events);
            scanned = scanned.saturating_add(scan.used);
            if scan.status == ScanStatus::Incomplete {
                self.lost_events = self.lost_events.saturating_add(1);
            }
            if !scan.resume.is_empty() {
                self.stat_walks.insert(root.clone(), scan.resume);
            }
            for file in scan.files {
                let Ok(mtime) = fs::metadata(&file).and_then(|meta| meta.modified()) else {
                    continue;
                };
                if self.last_mtimes.insert(file.clone(), mtime) != Some(mtime) {
                    changed.push(file);
                }
            }
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watches_existing_and_later_created_directories() {
        let dir = std::env::temp_dir().join(format!("grdr-fsevents-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let delayed = dir.join(".claude");
        let mut watch = FseventsDirectoryWatch::new(vec![delayed.clone()]);
        let max_queued_events = watch.limits().expect("schema limits").max_queued_events;
        assert!(
            watch
                .poll_changed_paths(max_queued_events)
                .expect("before create")
                .is_empty()
        );

        std::fs::create_dir_all(&delayed).expect("create delayed watch dir");
        let file = delayed.join("settings.json");
        std::fs::write(&file, b"{}\n").expect("write file");
        let initial = watch
            .poll_changed_paths(max_queued_events)
            .expect("after create poll");
        assert_eq!(initial, vec![file]);

        let second = watch
            .poll_changed_paths(max_queued_events)
            .expect("second poll unchanged");
        assert!(second.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_stat_fallback_reaches_later_files_while_early_ones_keep_changing() {
        let dir = std::env::temp_dir().join(format!("grdr-stat-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = dir.join(".claude");
        std::fs::create_dir_all(&root).expect("create watched root");
        for n in 0..30 {
            std::fs::write(root.join(format!("f{n:02}.json")), b"{}").expect("write file");
        }
        let payload = root.join("zz-payload.md");
        std::fs::write(&payload, b"x").expect("write payload");

        let mut watch = FseventsDirectoryWatch::new(vec![root.clone()]);
        let max_queued_events = watch.limits().expect("schema limits").max_queued_events;
        let mut reported = std::collections::BTreeSet::new();
        for round in 0..20 {
            for early in ["f00.json", "f01.json"] {
                std::fs::write(root.join(early), format!("{round}")).expect("touch early file");
            }
            reported.extend(watch.poll_stat_changes(5, max_queued_events).expect("poll"));
        }
        assert!(reported.contains(&payload));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_roots_prunes_removed_root_state_and_preserves_retained_roots() {
        let base = std::env::temp_dir().join(format!("grdr-set-roots-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root_a = base.join("alice").join(".claude");
        let root_b = base.join("bob").join(".cursor");
        std::fs::create_dir_all(&root_a).expect("root a");
        std::fs::create_dir_all(&root_b).expect("root b");
        let file_a = root_a.join("settings.json");
        let file_b = root_b.join("hooks.json");
        std::fs::write(&file_a, b"{}").expect("write a");
        std::fs::write(&file_b, b"{}").expect("write b");

        let mut watch = FseventsDirectoryWatch::new(vec![root_a.clone(), root_b.clone()]);
        let limit = watch.limits().expect("limits").max_queued_events;
        let initial = watch.poll_changed_paths(limit).expect("initial poll");
        assert_eq!(initial.len(), 2);

        // No-op when roots are unchanged preserves cached mtimes.
        watch.set_roots(vec![root_a.clone(), root_b.clone()]);
        assert!(
            watch
                .poll_changed_paths(limit)
                .expect("noop poll")
                .is_empty()
        );

        // Removing root_a clears its mtime cache. The stat fallback keeps root_b's cache,
        // while macOS CoreServicesStream clears seeding so retained roots are rescanned across
        // the stream swap window.
        watch.set_roots(vec![root_b.clone()]);
        assert!(!watch.last_mtimes.contains_key(&file_a));
        let retained = watch.poll_changed_paths(limit).expect("retained poll");
        match watch.backend_kind() {
            FseventsBackendKind::StatFallback => {
                assert!(watch.last_mtimes.contains_key(&file_b));
                assert!(retained.is_empty());
            }
            FseventsBackendKind::CoreServicesStream => {
                assert!(
                    retained.contains(&file_b) && !retained.contains(&file_a),
                    "expected retained root rescan only, got {retained:?}"
                );
            }
        }

        // Re-adding root_a reports file_a again (and rescans root_b on CoreServicesStream).
        watch.set_roots(vec![root_a.clone(), root_b.clone()]);
        let readded = watch.poll_changed_paths(limit).expect("readded poll");
        match watch.backend_kind() {
            FseventsBackendKind::StatFallback => assert_eq!(readded, vec![file_a]),
            FseventsBackendKind::CoreServicesStream => {
                assert!(
                    readded.contains(&file_a) && readded.contains(&file_b),
                    "expected both roots rescanned, got {readded:?}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
