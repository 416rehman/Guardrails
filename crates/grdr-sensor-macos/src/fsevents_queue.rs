// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use crate::fsevents_walk::{Resume, ScanStatus, scan_tree};

const FLAG_MUST_SCAN_SUB_DIRS: u32 = 0x0000_0001;
const FLAG_USER_DROPPED: u32 = 0x0000_0002;
const FLAG_KERNEL_DROPPED: u32 = 0x0000_0004;
const FLAG_MOUNT: u32 = 0x0000_0040;
const FLAG_UNMOUNT: u32 = 0x0000_0080;
const FLAG_ITEM_CREATED: u32 = 0x0000_0100;
const FLAG_ITEM_REMOVED: u32 = 0x0000_0200;
const FLAG_ITEM_INODE_META_MOD: u32 = 0x0000_0400;
const FLAG_ITEM_RENAMED: u32 = 0x0000_0800;
const FLAG_ITEM_CHANGE_OWNER: u32 = 0x0000_4000;
const FLAG_ITEM_IS_DIR: u32 = 0x0002_0000;
const EVENTS_LOST_FLAGS: u32 = FLAG_MUST_SCAN_SUB_DIRS | FLAG_USER_DROPPED | FLAG_KERNEL_DROPPED;
const VOLUME_CHANGE_FLAGS: u32 = FLAG_MOUNT | FLAG_UNMOUNT;
const DIRECTORY_CHANGE_FLAGS: u32 = FLAG_ITEM_CREATED
    | FLAG_ITEM_REMOVED
    | FLAG_ITEM_INODE_META_MOD
    | FLAG_ITEM_RENAMED
    | FLAG_ITEM_CHANGE_OWNER;

/// FSEvents reports real paths (`/private/var/...`), while callers watch the path they configured.
#[derive(Debug)]
pub(crate) struct WatchTarget {
    pub(crate) configured: PathBuf,
    pub(crate) canonical: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventKind {
    EventsLost,
    DirectoryChanged,
    DirectoryNoise,
    Item,
}

/// A vanished directory is a finding only when an event said it changed; a resync of a root that was never there is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RescanReason {
    Resync,
    DirectoryChanged,
}

/// A queued rescan. `resume` is empty for a fresh walk and holds the frontier of one that ran
/// out of room. `dirty` says the tree changed under a walk in progress: it finishes from its
/// cursor, then one fresh walk follows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RescanState {
    reason: RescanReason,
    resume: Vec<Resume>,
    dirty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Work {
    Path(PathBuf),
    Rescan(PathBuf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Position {
    Front,
    Back,
}

/// A FIFO of work. `queued_paths` and `rescans` index what is queued, so a repeat event
/// neither duplicates an item nor moves it, and `rescans` holds each rescan's state.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PendingChanges {
    work: VecDeque<Work>,
    queued_paths: BTreeSet<PathBuf>,
    rescans: BTreeMap<PathBuf, RescanState>,
    lost_events: u64,
}

#[derive(Debug)]
pub(crate) struct FseventsQueue {
    targets: Vec<WatchTarget>,
    max_queued_events: usize,
    pending: PendingChanges,
}

/// `deferred` is the work this poll had no budget for, to go back in front in its original order.
/// `continued` holds the scans that ran out of room, to go to the back so every directory gets a turn.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DrainedChanges {
    pub(crate) paths: Vec<PathBuf>,
    pub(crate) lost_events: u64,
    pub(crate) deferred: PendingChanges,
    pub(crate) continued: PendingChanges,
}

impl PendingChanges {
    fn is_empty(&self) -> bool {
        self.work.is_empty()
    }

    fn add_path(&mut self, path: PathBuf, at: Position) {
        let item = Work::Path(path.clone());
        if !self.queued_paths.insert(path) {
            self.hold_place(item, at);
            return;
        }
        self.place(item, at);
    }

    /// A rescan that is already queued keeps its place. When it is fresh and the incoming one is a
    /// walk in progress, it takes over the cursor and is marked dirty: the event that queued the
    /// fresh one landed while the walk was out of the queue, so one fresh walk must follow it.
    fn add_rescan(&mut self, dir: PathBuf, state: RescanState, at: Position) {
        let item = Work::Rescan(dir.clone());
        if let Some(queued) = self.rescans.get_mut(&dir) {
            queued.reason = queued.reason.max(state.reason);
            if queued.resume.is_empty() && !state.resume.is_empty() {
                queued.resume = state.resume;
                queued.dirty = true;
            }
            self.hold_place(item, at);
            return;
        }
        self.rescans.insert(dir, state);
        self.place(item, at);
    }

    /// A directory changed under or above a walk's root, so that walk is marked dirty.
    fn mark_scans_dirty_touching(&mut self, dir: &Path) {
        for (root, state) in &mut self.rescans {
            if !state.resume.is_empty() && (dir.starts_with(root) || root.starts_with(dir)) {
                state.dirty = true;
            }
        }
    }

    fn mark_all_scans_dirty(&mut self) {
        for state in self.rescans.values_mut() {
            state.dirty = state.dirty || !state.resume.is_empty();
        }
    }

    /// Marks the walks that `newer` events, queued since these were taken, may have made stale.
    fn mark_dirty_after(&mut self, newer: &PendingChanges) {
        if newer.lost_events > 0 {
            self.mark_all_scans_dirty();
            return;
        }
        for (dir, state) in &newer.rescans {
            if state.reason == RescanReason::DirectoryChanged {
                self.mark_scans_dirty_touching(dir);
            }
        }
    }

    /// Moves `other`'s work in, keeping its order whichever end it goes to.
    fn absorb(&mut self, other: PendingChanges, at: Position) {
        let PendingChanges {
            work, mut rescans, ..
        } = other;
        let mut items: Vec<Work> = work.into();
        if at == Position::Front {
            items.reverse();
        }
        for item in items {
            match item {
                Work::Path(path) => self.add_path(path, at),
                Work::Rescan(dir) => {
                    let state = rescans
                        .remove(&dir)
                        .unwrap_or_else(|| RescanState::new(RescanReason::Resync));
                    self.add_rescan(dir, state, at);
                }
            }
        }
    }

    fn place(&mut self, item: Work, at: Position) {
        match at {
            Position::Front => self.work.push_front(item),
            Position::Back => self.work.push_back(item),
        }
    }

    /// An item that is already queued keeps its place, unless it is being put back at the front.
    fn hold_place(&mut self, item: Work, at: Position) {
        if at == Position::Front {
            self.work.retain(|queued| queued != &item);
            self.work.push_front(item);
        }
    }

    /// Works the queue in order on the polling thread, never the FSEvents thread.
    /// `room` is how many paths this poll may still return; work that does not fit is deferred.
    /// A scan that runs out of room reports what it read and goes to the back with a cursor,
    /// so a large directory is walked to its end over several polls and no later one starves.
    /// A walk that finished dirty is followed by exactly one fresh walk.
    pub(crate) fn expand(mut self, room: usize, max_queued_events: usize) -> DrainedChanges {
        let mut lost_events = self.lost_events;
        let mut seen = BTreeSet::new();
        let mut paths = Vec::new();
        let mut deferred = PendingChanges::default();
        let mut continued = PendingChanges::default();
        while let Some(item) = self.work.pop_front() {
            let remaining = room.saturating_sub(paths.len());
            let dir = match item {
                Work::Path(path) if remaining == 0 => {
                    deferred.add_path(path, Position::Back);
                    continue;
                }
                Work::Path(path) => {
                    push_unique(&mut paths, &mut seen, path);
                    continue;
                }
                Work::Rescan(dir) => dir,
            };
            let state = self
                .rescans
                .remove(&dir)
                .unwrap_or_else(|| RescanState::new(RescanReason::Resync));
            if remaining == 0 {
                deferred.add_rescan(dir, state, Position::Back);
                continue;
            }
            let reason = state.reason;
            let scan = scan_tree(&dir, state.start(&dir), remaining, max_queued_events);
            match (scan.status, reason) {
                (ScanStatus::Incomplete, _) => lost_events = lost_events.saturating_add(1),
                (ScanStatus::Missing, RescanReason::DirectoryChanged) => {
                    push_unique(&mut paths, &mut seen, dir.clone());
                }
                _ => {}
            }
            for file in scan.files {
                push_unique(&mut paths, &mut seen, file);
            }
            let dirty = state.dirty || scan.dirty;
            if scan.resume.is_empty() {
                if dirty {
                    continued.add_rescan(dir, RescanState::new(reason), Position::Back);
                }
                continue;
            }
            let state = RescanState {
                reason,
                resume: scan.resume,
                dirty,
            };
            continued.add_rescan(dir, state, Position::Back);
        }
        if !deferred.is_empty() {
            lost_events = lost_events.saturating_add(1);
        }
        DrainedChanges {
            paths,
            lost_events,
            deferred,
            continued,
        }
    }
}

impl RescanState {
    fn new(reason: RescanReason) -> Self {
        Self {
            reason,
            resume: Vec::new(),
            dirty: false,
        }
    }

    fn start(&self, dir: &Path) -> Vec<Resume> {
        if self.resume.is_empty() {
            vec![Resume::start(dir)]
        } else {
            self.resume.clone()
        }
    }
}

impl WatchTarget {
    fn locate(&self, event_path: &Path) -> Option<PathBuf> {
        let inside = event_path.strip_prefix(&self.canonical).ok()?;
        if inside.as_os_str().is_empty() {
            return Some(self.configured.clone());
        }
        Some(self.configured.join(inside))
    }
}

impl EventKind {
    fn from_flags(flags: u32) -> Self {
        if flags & EVENTS_LOST_FLAGS != 0 {
            return Self::EventsLost;
        }
        if flags & VOLUME_CHANGE_FLAGS != 0 {
            return Self::DirectoryChanged;
        }
        if flags & FLAG_ITEM_IS_DIR == 0 {
            return Self::Item;
        }
        if flags & DIRECTORY_CHANGE_FLAGS != 0 {
            return Self::DirectoryChanged;
        }
        Self::DirectoryNoise
    }
}

impl FseventsQueue {
    pub(crate) fn new(targets: Vec<WatchTarget>, max_queued_events: usize) -> Self {
        Self {
            targets,
            max_queued_events,
            pending: PendingChanges::default(),
        }
    }

    /// Cheap and I/O free: runs on the FSEvents thread.
    pub(crate) fn record(&mut self, event_path: &Path, flags: u32) {
        match EventKind::from_flags(flags) {
            EventKind::EventsLost => self.lose_events(1),
            EventKind::DirectoryNoise => {}
            EventKind::DirectoryChanged => {
                if let Some(dir) = self.locate(event_path) {
                    self.queue_rescan(dir, RescanReason::DirectoryChanged);
                }
            }
            EventKind::Item => {
                if let Some(path) = self.locate(event_path) {
                    self.queue_path(path);
                }
            }
        }
    }

    /// Events the kernel or the callback dropped are unknown, so every watched root is rescanned
    /// and every walk in progress is marked dirty.
    pub(crate) fn lose_events(&mut self, count: u64) {
        self.pending.lost_events = self.pending.lost_events.saturating_add(count);
        self.pending.mark_all_scans_dirty();
        for target in &self.targets {
            self.pending.add_rescan(
                target.configured.clone(),
                RescanState::new(RescanReason::Resync),
                Position::Back,
            );
        }
    }

    pub(crate) fn take_pending(&mut self) -> PendingChanges {
        std::mem::take(&mut self.pending)
    }

    fn locate(&self, event_path: &Path) -> Option<PathBuf> {
        self.targets.iter().find_map(|t| t.locate(event_path))
    }

    /// A new event is refused when the queue is full, so older work keeps its turn; the loss is counted.
    fn queue_path(&mut self, path: PathBuf) {
        let is_new = !self.pending.queued_paths.contains(&path);
        if is_new && self.pending.work.len() >= self.max_queued_events {
            self.lose_events(1);
            return;
        }
        self.pending.add_path(path, Position::Back);
    }

    fn queue_rescan(&mut self, dir: PathBuf, reason: RescanReason) {
        let is_new = !self.pending.rescans.contains_key(&dir);
        if is_new && self.pending.work.len() >= self.max_queued_events {
            self.lose_events(1);
            return;
        }
        if reason == RescanReason::DirectoryChanged {
            self.pending.mark_scans_dirty_touching(&dir);
        }
        self.pending
            .add_rescan(dir, RescanState::new(reason), Position::Back);
    }

    /// Deferred work goes back in front of anything queued since, and continued scans
    /// go behind it, each in its original order. A scan whose tree changed in the
    /// meantime is marked dirty.
    pub(crate) fn requeue(&mut self, mut deferred: PendingChanges, mut continued: PendingChanges) {
        deferred.mark_dirty_after(&self.pending);
        continued.mark_dirty_after(&self.pending);
        self.pending.absorb(deferred, Position::Front);
        self.pending.absorb(continued, Position::Back);
    }
}

pub(crate) fn push_unique(paths: &mut Vec<PathBuf>, seen: &mut BTreeSet<PathBuf>, path: PathBuf) {
    if seen.insert(path.clone()) {
        paths.push(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    use crate::brand::MacOsLimitsSnapshot;

    const DIR_RENAMED: u32 = FLAG_ITEM_IS_DIR | FLAG_ITEM_RENAMED;
    const DIR_MODIFIED: u32 = FLAG_ITEM_IS_DIR | 0x0000_1000;
    const FILE_CREATED: u32 = FLAG_ITEM_CREATED | 0x0001_0000;
    const ROOM: usize = 20;

    struct Tree {
        base: PathBuf,
        root: PathBuf,
    }

    impl Tree {
        fn new(name: &str) -> Self {
            let base = std::env::temp_dir()
                .join(format!("grdr-fsevents-queue-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let root = base.join(".claude");
            fs::create_dir_all(&root).expect("create watched root");
            Self { base, root }
        }

        fn queue(&self) -> FseventsQueue {
            FseventsQueue::new(
                vec![WatchTarget {
                    configured: self.root.clone(),
                    canonical: self.root.clone(),
                }],
                max_queued_events(),
            )
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn max_queued_events() -> usize {
        MacOsLimitsSnapshot::try_embedded()
            .expect("schema limits")
            .max_queued_events
    }

    fn take_and_expand(queue: &mut FseventsQueue, room: usize) -> DrainedChanges {
        queue.take_pending().expand(room, queue.max_queued_events)
    }

    fn moved_in_payload(tree: &Tree) -> PathBuf {
        let commands = tree.root.join("commands");
        fs::create_dir_all(&commands).expect("create moved-in directory");
        let payload = commands.join("payload.md");
        fs::write(&payload, b"x").expect("write payload");
        payload
    }

    fn large_folder(tree: &Tree, name: &str, files: usize) -> (PathBuf, BTreeSet<PathBuf>) {
        let dir = tree.root.join(name);
        fs::create_dir(&dir).expect("create large folder");
        let written = (0..files)
            .map(|n| {
                let path = dir.join(format!("f{n:03}.md"));
                fs::write(&path, b"x").expect("write file");
                path
            })
            .collect();
        (dir, written)
    }

    fn settle() {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    /// Polls until nothing is left to continue or defer, collecting what is reported.
    fn drain_all(queue: &mut FseventsQueue, room: usize, polls: usize) -> BTreeSet<PathBuf> {
        let mut reported = BTreeSet::new();
        for _ in 0..polls {
            let drained = take_and_expand(queue, room);
            reported.extend(drained.paths);
            queue.requeue(drained.deferred, drained.continued);
        }
        reported
    }

    #[test]
    fn locate_rebases_real_paths_onto_the_configured_root() {
        let target = WatchTarget {
            configured: PathBuf::from("/var/work/.claude"),
            canonical: PathBuf::from("/private/var/work/.claude"),
        };
        let inside = target.locate(Path::new("/private/var/work/.claude/settings.json"));
        assert_eq!(
            inside,
            Some(PathBuf::from("/var/work/.claude/settings.json"))
        );
        let root = target.locate(Path::new("/private/var/work/.claude"));
        assert_eq!(root, Some(PathBuf::from("/var/work/.claude")));
        for outside in [
            "/private/var/work",
            "/private/var/work/.claude-other/settings.json",
        ] {
            assert_eq!(target.locate(Path::new(outside)), None, "{outside}");
        }
    }

    #[test]
    fn a_directory_renamed_into_the_root_reports_the_files_it_carries() {
        let tree = Tree::new("renamed-dir");
        let payload = moved_in_payload(&tree);
        let mut queue = tree.queue();
        queue.record(&tree.root.join("commands"), DIR_RENAMED);
        let drained = take_and_expand(&mut queue, max_queued_events());
        assert_eq!(drained.paths, vec![payload]);
        assert_eq!(drained.lost_events, 0);
    }

    #[test]
    fn a_swapped_root_directory_reports_the_files_it_carries() {
        let tree = Tree::new("swapped-root");
        let payload = moved_in_payload(&tree);
        let mut queue = tree.queue();
        queue.record(&tree.root, DIR_RENAMED);
        assert_eq!(
            take_and_expand(&mut queue, max_queued_events()).paths,
            vec![payload]
        );
    }

    #[test]
    fn a_plain_directory_modification_queues_nothing() {
        let tree = Tree::new("dir-modified");
        moved_in_payload(&tree);
        let mut queue = tree.queue();
        queue.record(&tree.root, DIR_MODIFIED);
        queue.record(&tree.root.join("commands"), DIR_MODIFIED);
        assert_eq!(
            take_and_expand(&mut queue, max_queued_events()),
            DrainedChanges::default()
        );
    }

    #[test]
    fn an_item_event_and_a_rescan_of_the_same_file_report_it_once() {
        let tree = Tree::new("dedupe");
        let payload = moved_in_payload(&tree);
        let mut queue = tree.queue();
        queue.record(&payload, FILE_CREATED);
        queue.record(&tree.root.join("commands"), DIR_RENAMED);
        assert_eq!(
            take_and_expand(&mut queue, max_queued_events()).paths,
            vec![payload]
        );
    }

    #[test]
    fn events_outside_every_root_are_ignored() {
        let tree = Tree::new("outside");
        let mut queue = tree.queue();
        queue.record(&tree.base, DIR_RENAMED);
        queue.record(&tree.base.join("other.txt"), FILE_CREATED);
        assert_eq!(
            take_and_expand(&mut queue, max_queued_events()),
            DrainedChanges::default()
        );
    }

    #[test]
    fn dropped_event_flags_count_as_lost_and_rescan_every_root() {
        let tree = Tree::new("dropped");
        let payload = moved_in_payload(&tree);
        for flag in [
            FLAG_MUST_SCAN_SUB_DIRS,
            FLAG_USER_DROPPED,
            FLAG_KERNEL_DROPPED,
        ] {
            let mut queue = tree.queue();
            queue.record(&tree.base, flag | FLAG_ITEM_IS_DIR);
            let drained = take_and_expand(&mut queue, max_queued_events());
            assert_eq!(drained.lost_events, 1, "flag {flag:#x}");
            assert_eq!(drained.paths, vec![payload.clone()], "flag {flag:#x}");
        }
    }

    #[test]
    fn events_truncated_by_the_callback_count_as_lost() {
        let tree = Tree::new("truncated");
        let mut queue = tree.queue();
        queue.lose_events(7);
        assert_eq!(
            take_and_expand(&mut queue, max_queued_events()).lost_events,
            7
        );
    }

    #[test]
    fn a_full_queue_refuses_the_newest_event_and_counts_it_as_lost() {
        let tree = Tree::new("overflow");
        let mut queue = tree.queue();
        for n in 0..=max_queued_events() {
            queue.record(&tree.root.join(format!("f{n}")), FILE_CREATED);
        }
        let pending = queue.take_pending();
        let newest = tree.root.join(format!("f{}", max_queued_events()));
        assert_eq!(pending.queued_paths.len(), max_queued_events());
        assert!(!pending.queued_paths.contains(&newest));
        assert_eq!(pending.lost_events, 1);
    }

    #[test]
    fn directory_metadata_and_owner_changes_rescan_the_directory() {
        let tree = Tree::new("dir-meta");
        let payload = moved_in_payload(&tree);
        for flag in [FLAG_ITEM_INODE_META_MOD, FLAG_ITEM_CHANGE_OWNER] {
            let mut queue = tree.queue();
            queue.record(&tree.root.join("commands"), FLAG_ITEM_IS_DIR | flag);
            let drained = take_and_expand(&mut queue, max_queued_events());
            assert_eq!(drained.paths, vec![payload.clone()], "flag {flag:#x}");
        }
    }

    #[test]
    fn mount_and_unmount_rescan_the_mount_point_without_a_directory_flag() {
        let tree = Tree::new("mount");
        let payload = moved_in_payload(&tree);
        for flag in [FLAG_MOUNT, FLAG_UNMOUNT] {
            assert_eq!(flag & FLAG_ITEM_IS_DIR, 0);
            let mut queue = tree.queue();
            queue.record(&tree.root.join("commands"), flag);
            let drained = take_and_expand(&mut queue, max_queued_events());
            assert_eq!(drained.paths, vec![payload.clone()], "flag {flag:#x}");
        }
    }

    #[test]
    fn a_wide_tree_of_empty_folders_is_walked_over_two_polls_without_loss() {
        let tree = Tree::new("wide");
        for n in 0..=max_queued_events() {
            fs::create_dir(tree.root.join(format!("d{n}"))).expect("create folder");
        }
        let mut queue = tree.queue();
        queue.record(&tree.root, DIR_RENAMED);

        let first = take_and_expand(&mut queue, max_queued_events());
        assert!(first.paths.is_empty());
        assert!(!first.continued.is_empty());
        assert_eq!(first.lost_events, 0);

        queue.requeue(first.deferred, first.continued);
        let second = take_and_expand(&mut queue, max_queued_events());
        assert!(second.continued.is_empty());
        assert_eq!(second.lost_events, 0);
    }

    #[test]
    fn a_folder_larger_than_the_bound_is_walked_to_its_end_over_several_polls() {
        const POLLS: usize = 4;
        let tree = Tree::new("cursor");
        let big = tree.root.join("commands");
        fs::create_dir(&big).expect("create large folder");
        let mut every_file = BTreeSet::new();
        for n in 0..max_queued_events().saturating_add(200) {
            let path = big.join(format!("f{n}.md"));
            fs::write(&path, b"x").expect("write file");
            every_file.insert(path);
        }
        let payload = big.join("payload.md");
        fs::write(&payload, b"x").expect("write payload");
        every_file.insert(payload.clone());

        let mut queue = tree.queue();
        queue.record(&big, DIR_RENAMED);
        let mut reported = BTreeSet::new();
        for _ in 0..POLLS {
            let drained = take_and_expand(&mut queue, max_queued_events());
            assert!(drained.paths.len() <= max_queued_events());
            assert_eq!(drained.lost_events, 0);
            reported.extend(drained.paths);
            queue.requeue(drained.deferred, drained.continued);
        }
        assert!(reported.contains(&payload));
        assert_eq!(reported, every_file);
    }

    #[test]
    fn many_large_folders_renamed_in_during_one_poll_stay_within_the_budget() {
        const FOLDERS: usize = 10;
        const FILES_PER_FOLDER: usize = 20;
        const POLL_ROOM: usize = 50;
        let tree = Tree::new("budget");
        let mut every_file = BTreeSet::new();
        let mut queue = tree.queue();
        for folder in 0..FOLDERS {
            let (dir, files) = large_folder(&tree, &format!("moved{folder}"), FILES_PER_FOLDER);
            every_file.extend(files);
            queue.record(&dir, DIR_RENAMED);
        }

        let first = take_and_expand(&mut queue, POLL_ROOM);
        assert!(first.paths.len() <= POLL_ROOM);
        assert!(first.lost_events > 0);
        assert!(!first.deferred.is_empty());
        let mut reported: BTreeSet<PathBuf> = first.paths.into_iter().collect();

        queue.requeue(first.deferred, first.continued);
        for _ in 0..FOLDERS {
            let next = take_and_expand(&mut queue, POLL_ROOM);
            assert!(next.paths.len() <= POLL_ROOM);
            reported.extend(next.paths);
            queue.requeue(next.deferred, next.continued);
        }
        assert_eq!(reported, every_file);
    }

    #[test]
    fn paths_over_the_budget_wait_for_the_next_poll() {
        let tree = Tree::new("budget-paths");
        let mut queue = tree.queue();
        for n in 0..5 {
            queue.record(&tree.root.join(format!("f{n}")), FILE_CREATED);
        }
        let named =
            |names: &[&str]| -> Vec<PathBuf> { names.iter().map(|n| tree.root.join(n)).collect() };
        let first = take_and_expand(&mut queue, 2);
        assert_eq!(first.paths, named(&["f0", "f1"]));
        queue.requeue(first.deferred, first.continued);
        queue.record(&tree.root.join("f9"), FILE_CREATED);
        let second = take_and_expand(&mut queue, 10);
        assert_eq!(second.paths, named(&["f2", "f3", "f4", "f9"]));
        assert!(second.deferred.is_empty());
    }

    #[test]
    fn a_repeated_event_keeps_its_place_in_line() {
        let tree = Tree::new("repeat");
        let mut queue = tree.queue();
        let (first, second) = (tree.root.join("first"), tree.root.join("second"));
        queue.record(&first, FILE_CREATED);
        queue.record(&second, FILE_CREATED);
        queue.record(&first, FILE_CREATED);
        let drained = take_and_expand(&mut queue, max_queued_events());
        assert_eq!(drained.paths, vec![first, second]);
    }

    #[test]
    fn a_directory_retriggered_every_poll_cannot_starve_a_later_one() {
        let tree = Tree::new("starve-dir");
        let (big, _) = large_folder(&tree, "a", ROOM + 10);
        let payload = moved_in_payload(&tree);
        let mut queue = tree.queue();
        queue.record(&big, DIR_RENAMED);
        queue.record(&tree.root.join("commands"), DIR_RENAMED);

        let mut reported = BTreeSet::new();
        for _ in 0..3 {
            let drained = take_and_expand(&mut queue, ROOM);
            reported.extend(drained.paths);
            queue.requeue(drained.deferred, drained.continued);
            queue.record(&big, DIR_RENAMED);
        }
        assert!(reported.contains(&payload));
    }

    #[test]
    fn a_large_directory_with_an_item_event_each_poll_is_still_reported_in_full() {
        let tree = Tree::new("starve-item");
        let (big, big_files) = large_folder(&tree, "big", ROOM + 10);
        let mut queue = tree.queue();
        queue.record(&tree.root.join("item0"), FILE_CREATED);
        queue.record(&big, DIR_RENAMED);

        let mut reported = BTreeSet::new();
        for poll in 1..=3 {
            let drained = take_and_expand(&mut queue, ROOM);
            assert_eq!(drained.lost_events, 0);
            reported.extend(drained.paths);
            queue.requeue(drained.deferred, drained.continued);
            queue.record(&tree.root.join(format!("item{poll}")), FILE_CREATED);
        }
        assert!(big_files.is_subset(&reported));
    }

    #[test]
    fn a_folder_swapped_for_another_mid_walk_is_found_by_the_one_fresh_walk() {
        let tree = Tree::new("swap");
        let (big, _) = large_folder(&tree, "commands", 3 * ROOM);
        let mut queue = tree.queue();
        queue.record(&big, DIR_RENAMED);
        let first = take_and_expand(&mut queue, ROOM);
        assert_eq!(first.paths.len(), ROOM);

        settle();
        fs::rename(&big, tree.root.join("commands.off")).expect("rename away");
        fs::create_dir(&big).expect("create replacement");
        let payload = big.join("a-payload.md");
        fs::write(&payload, b"x").expect("write payload");

        queue.requeue(first.deferred, first.continued);
        assert!(drain_all(&mut queue, ROOM, 8).contains(&payload));
    }

    #[test]
    fn a_swap_announced_by_an_event_marks_the_walk_dirty_instead_of_restarting_it() {
        let tree = Tree::new("swap-event");
        let (big, _) = large_folder(&tree, "commands", 3 * ROOM);
        let mut queue = tree.queue();
        queue.record(&big, DIR_RENAMED);
        let first = take_and_expand(&mut queue, ROOM);

        fs::rename(&big, tree.root.join("commands.off")).expect("rename away");
        fs::create_dir(&big).expect("create replacement");
        let payload = big.join("a-payload.md");
        fs::write(&payload, b"x").expect("write payload");
        queue.record(&big, DIR_RENAMED);

        queue.requeue(first.deferred, first.continued);
        let queued = &queue.pending.rescans[&big];
        assert!(queued.dirty);
        assert!(!queued.resume.is_empty());

        let second = take_and_expand(&mut queue, ROOM);
        assert!(second.paths.is_empty());
        queue.requeue(second.deferred, second.continued);
        assert_eq!(take_and_expand(&mut queue, ROOM).paths, vec![payload]);
    }

    #[test]
    fn events_landing_while_a_poll_expands_cannot_hide_a_payload_past_the_first_slice() {
        let tree = Tree::new("race");
        let (big, _) = large_folder(&tree, "commands", 5 * ROOM);
        let payload = big.join("zz-payload.md");
        fs::write(&payload, b"x").expect("write payload");
        let mut queue = tree.queue();
        queue.record(&big, DIR_RENAMED);

        let mut reported = BTreeSet::new();
        for _ in 0..30 {
            let drained = take_and_expand(&mut queue, ROOM);
            reported.extend(drained.paths);
            queue.record(&big, DIR_RENAMED);
            queue.requeue(drained.deferred, drained.continued);
        }
        assert!(reported.contains(&payload));
    }

    #[test]
    fn only_a_directory_change_in_or_above_a_walk_marks_it_dirty() {
        let tree = Tree::new("dirty-scope");
        let (big, _) = large_folder(&tree, "commands", 3 * ROOM);
        let mut queue = tree.queue();
        queue.record(&big, DIR_RENAMED);
        let first = take_and_expand(&mut queue, ROOM);
        queue.requeue(first.deferred, first.continued);
        let cursor_len = queue.pending.rescans[&big].resume.len();
        assert!(cursor_len > 0);

        queue.record(&tree.root.join("other"), DIR_RENAMED);
        queue.record(&big.join("file.md"), FILE_CREATED);
        assert!(!queue.pending.rescans[&big].dirty);

        queue.record(&tree.root, DIR_RENAMED);
        let state = &queue.pending.rescans[&big];
        assert!(state.dirty);
        assert_eq!(state.resume.len(), cursor_len);
    }

    #[test]
    fn a_dirty_walk_finishes_and_is_followed_by_exactly_one_fresh_walk() {
        let tree = Tree::new("one-fresh");
        let (big, _) = large_folder(&tree, "commands", 3 * ROOM);
        let mut queue = tree.queue();
        queue.record(&big, DIR_RENAMED);
        let first = take_and_expand(&mut queue, ROOM);
        let mut reported = first.paths.len();
        queue.requeue(first.deferred, first.continued);

        settle();
        fs::write(big.join("zz-new.md"), b"x").expect("add an entry mid-walk");
        for _ in 0..20 {
            let drained = take_and_expand(&mut queue, ROOM);
            reported += drained.paths.len();
            let finished = drained.continued.is_empty() && drained.deferred.is_empty();
            queue.requeue(drained.deferred, drained.continued);
            if finished {
                break;
            }
        }
        let entries_per_walk = 3 * ROOM + 1;
        assert_eq!(reported, 2 * entries_per_walk);
    }

    #[test]
    fn sustained_churn_cannot_keep_a_payload_past_the_first_slice_from_being_reported() {
        let tree = Tree::new("churn");
        let (big, _) = large_folder(&tree, "commands", 5 * ROOM);
        let payload = big.join("zz-payload.md");
        fs::write(&payload, b"x").expect("write payload");
        let mut queue = tree.queue();
        queue.record(&big, DIR_RENAMED);

        let mut reported = BTreeSet::new();
        for round in 0..30 {
            let drained = take_and_expand(&mut queue, ROOM);
            reported.extend(drained.paths);
            queue.requeue(drained.deferred, drained.continued);

            let temp = big.join(format!("tmp{round}"));
            fs::write(&temp, b"x").expect("create temp file");
            fs::remove_file(&temp).expect("delete temp file");
            queue.record(&big, DIR_RENAMED);
            queue.record(&tree.root.join(format!("sibling{round}")), DIR_RENAMED);
            if round % 5 == 0 {
                queue.lose_events(1);
            }
        }
        assert!(reported.contains(&payload));
    }

    #[test]
    fn a_removed_root_reports_the_root_itself() {
        let tree = Tree::new("removed-root");
        fs::remove_dir_all(&tree.root).expect("remove root");
        let mut queue = tree.queue();
        queue.record(&tree.root, FLAG_ITEM_IS_DIR | FLAG_ITEM_REMOVED);
        let drained = take_and_expand(&mut queue, max_queued_events());
        assert_eq!(drained.paths, vec![tree.root.clone()]);
        assert_eq!(drained.lost_events, 0);
    }

    #[test]
    fn a_root_renamed_away_reports_the_root_itself() {
        let tree = Tree::new("renamed-away");
        moved_in_payload(&tree);
        fs::rename(&tree.root, tree.base.join(".claude.off")).expect("rename root away");
        let mut queue = tree.queue();
        queue.record(&tree.root, DIR_RENAMED);
        assert_eq!(
            take_and_expand(&mut queue, max_queued_events()).paths,
            vec![tree.root.clone()]
        );
    }

    #[test]
    fn a_resync_of_a_root_that_never_existed_reports_only_the_loss() {
        let tree = Tree::new("resync-missing");
        fs::remove_dir_all(&tree.root).expect("remove root");
        let mut queue = tree.queue();
        queue.lose_events(1);
        let drained = take_and_expand(&mut queue, max_queued_events());
        assert!(drained.paths.is_empty());
        assert_eq!(drained.lost_events, 1);
    }

    #[test]
    fn a_directory_that_cannot_be_read_is_reported_and_counted_as_lost() {
        let tree = Tree::new("unreadable");
        let blocked = tree.root.join("blocked");
        fs::write(&blocked, b"not a directory").expect("write stand-in");
        let mut queue = tree.queue();
        queue.record(&blocked, DIR_RENAMED);
        let drained = take_and_expand(&mut queue, max_queued_events());
        assert_eq!(drained.paths, vec![blocked]);
        assert_eq!(drained.lost_events, 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_hidden_by_chmod_is_reported_and_then_scanned_once_readable() {
        use std::os::unix::fs::PermissionsExt;

        let tree = Tree::new("chmod");
        let payload = moved_in_payload(&tree);
        let hidden = tree.root.join("commands");
        fs::set_permissions(&hidden, fs::Permissions::from_mode(0o000)).expect("hide folder");
        let hidden_from_this_user = fs::read_dir(&hidden).is_err();

        let mut queue = tree.queue();
        queue.record(&hidden, DIR_RENAMED);
        let hidden_scan = take_and_expand(&mut queue, max_queued_events());

        fs::set_permissions(&hidden, fs::Permissions::from_mode(0o755)).expect("restore folder");
        queue.record(&hidden, FLAG_ITEM_IS_DIR | FLAG_ITEM_INODE_META_MOD);
        let readable_scan = take_and_expand(&mut queue, max_queued_events());

        if hidden_from_this_user {
            assert_eq!(hidden_scan.paths, vec![hidden]);
            assert_eq!(hidden_scan.lost_events, 1);
        }
        assert_eq!(readable_scan.paths, vec![payload]);
    }

    #[test]
    fn taking_pending_changes_empties_the_queue() {
        let tree = Tree::new("taken");
        let mut queue = tree.queue();
        queue.record(&tree.root.join("a"), FILE_CREATED);
        assert_eq!(
            take_and_expand(&mut queue, max_queued_events()).paths.len(),
            1
        );
        assert_eq!(
            take_and_expand(&mut queue, max_queued_events()),
            DrainedChanges::default()
        );
    }
}
