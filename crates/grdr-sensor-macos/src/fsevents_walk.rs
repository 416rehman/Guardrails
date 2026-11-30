// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(not(unix))]
use std::time::{SystemTime, UNIX_EPOCH};

/// `Incomplete` means something could not be read, so its contents are unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanStatus {
    Complete,
    Incomplete,
    Missing,
}

/// What a directory looked like when a walk read it. A change is a hint that the walk has gone
/// stale (a folder swapped in at the same path, entries added or removed), never a way to resume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct DirStamp {
    identity: (u64, u64),
    modified: (i64, i64),
    changed: (i64, i64),
}

/// Where a walk stands in one directory: every name up to and including `after` is done.
/// A name cannot shift when entries are added or removed, so the cursor stays valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Resume {
    pub(crate) dir: PathBuf,
    pub(crate) after: Option<OsString>,
    pub(crate) stamp: DirStamp,
}

/// `resume` is empty when the walk finished. `used` counts the entries read, folders included.
/// `dirty` says a directory the walk had started no longer matched its stamp.
#[derive(Debug)]
pub(crate) struct DirectoryScan {
    pub(crate) files: Vec<PathBuf>,
    pub(crate) status: ScanStatus,
    pub(crate) resume: Vec<Resume>,
    pub(crate) used: usize,
    #[cfg_attr(
        not(any(target_os = "macos", test)),
        allow(
            dead_code,
            reason = "only the macOS queue and seeding act on it; the stat fallback restarts every walk anyway"
        )
    )]
    pub(crate) dirty: bool,
}

/// The next names of one directory, read in a single pass so its handle is closed before any
/// child is opened. `after` is the last name consumed (or the cursor it started from).
#[derive(Debug, Default)]
struct Listing {
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
    after: Option<OsString>,
    consumed: usize,
    stamp: DirStamp,
    dirty: bool,
    unreadable: bool,
    more: bool,
}

/// A candidate entry, ordered by name so a max-heap keeps the smallest names.
struct Candidate {
    name: OsString,
    entry: fs::DirEntry,
}

impl PartialEq for Candidate {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for Candidate {}

impl PartialOrd for Candidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Candidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.name.cmp(&other.name)
    }
}

impl Resume {
    pub(crate) fn start(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            after: None,
            stamp: DirStamp::default(),
        }
    }
}

impl DirStamp {
    #[cfg(unix)]
    fn of(meta: &fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            identity: (meta.dev(), meta.ino()),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }

    /// Without inode numbers, a folder swapped in at the same path shows as a new creation time.
    #[cfg(not(unix))]
    fn of(meta: &fs::Metadata) -> Self {
        Self {
            identity: (0, 0),
            modified: time_pair(meta.modified()),
            changed: time_pair(meta.created()),
        }
    }

    #[cfg(test)]
    pub(crate) fn current(dir: &Path) -> io::Result<Self> {
        fs::metadata(dir).map(|meta| Self::of(&meta))
    }
}

/// Walks `start` (a fresh root, or the `resume` of an earlier scan of `root`), reading at most
/// `room` entries, folders included. Iterative, with one directory handle open at a time.
/// A directory that cannot be read is reported as a path itself.
pub(crate) fn scan_tree(
    root: &Path,
    start: Vec<Resume>,
    room: usize,
    max_queued_events: usize,
) -> DirectoryScan {
    let mut files = Vec::new();
    let mut frontier = start;
    let mut used = 0_usize;
    let mut status = ScanStatus::Complete;
    let mut dirty = false;
    let mut root_vanished = false;
    while let Some(resume) = frontier.pop() {
        let remaining = room.saturating_sub(used);
        if remaining == 0 {
            frontier.push(resume);
            break;
        }
        let child_room = max_queued_events.saturating_sub(frontier.len()).max(1);
        match list_directory(&resume, remaining, child_room) {
            Ok(listing) => {
                used = used.saturating_add(listing.consumed);
                dirty |= listing.dirty;
                files.extend(listing.files);
                if listing.unreadable {
                    status = ScanStatus::Incomplete;
                }
                if listing.more {
                    frontier.push(Resume {
                        dir: resume.dir,
                        after: listing.after,
                        stamp: listing.stamp,
                    });
                }
                frontier.extend(listing.dirs.iter().map(|child| Resume::start(child)));
            }
            Err(err) if is_vanished(&err) => root_vanished |= resume.dir == root,
            Err(_) => {
                files.push(resume.dir);
                status = ScanStatus::Incomplete;
            }
        }
    }
    if root_vanished {
        status = ScanStatus::Missing;
    }
    DirectoryScan {
        files,
        status,
        resume: frontier,
        used,
        dirty,
    }
}

/// One pass over the directory keeps the smallest `room` names after the cursor in a bounded
/// max-heap. It stops early at `child_room` folders, so the frontier stays bounded too.
fn list_directory(resume: &Resume, room: usize, child_room: usize) -> io::Result<Listing> {
    let stamp = DirStamp::of(&fs::metadata(&resume.dir)?);
    let mut listing = Listing {
        after: resume.after.clone(),
        stamp,
        dirty: resume.after.is_some() && resume.stamp != stamp,
        ..Listing::default()
    };
    let mut kept = BinaryHeap::new();
    let mut left_out = false;
    for entry in fs::read_dir(&resume.dir)? {
        let Ok(entry) = entry else {
            listing.unreadable = true;
            continue;
        };
        let name = entry.file_name();
        if resume.after.as_ref().is_some_and(|after| name <= *after) {
            continue;
        }
        if kept.len() < room {
            kept.push(Candidate { name, entry });
            continue;
        }
        left_out = true;
        if kept.peek().is_some_and(|largest| name < largest.name) {
            kept.pop();
            kept.push(Candidate { name, entry });
        }
    }
    listing.more = left_out;
    for Candidate { name, entry } in kept.into_sorted_vec() {
        let metadata = entry.metadata();
        let is_dir = metadata.as_ref().is_ok_and(fs::Metadata::is_dir);
        if is_dir && listing.dirs.len() >= child_room {
            listing.more = true;
            break;
        }
        listing.consumed = listing.consumed.saturating_add(1);
        listing.after = Some(name);
        match metadata {
            Ok(_) if is_dir => listing.dirs.push(entry.path()),
            Ok(_) => listing.files.push(entry.path()),
            Err(err) if is_vanished(&err) => {}
            Err(_) => listing.unreadable = true,
        }
    }
    Ok(listing)
}

#[cfg(not(unix))]
fn time_pair(time: io::Result<SystemTime>) -> (i64, i64) {
    let Some(duration) = time.ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()) else {
        return (0, 0);
    };
    let seconds = i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);
    (seconds, i64::from(duration.subsec_nanos()))
}

fn is_vanished(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::brand::MacOsLimitsSnapshot;
    use std::collections::BTreeSet;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("grdr-fsevents-walk-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create scratch dir");
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn max_queued_events() -> usize {
        MacOsLimitsSnapshot::try_embedded()
            .expect("schema limits")
            .max_queued_events
    }

    fn scan(root: &Path, room: usize) -> DirectoryScan {
        scan_tree(root, vec![Resume::start(root)], room, max_queued_events())
    }

    fn write_files(dir: &Path, count: usize) -> BTreeSet<PathBuf> {
        (0..count)
            .map(|n| {
                let path = dir.join(format!("f{n:03}.md"));
                fs::write(&path, b"x").expect("write file");
                path
            })
            .collect()
    }

    #[test]
    fn a_nested_chain_of_folders_does_not_hold_a_handle_per_level() {
        let scratch = Scratch::new("deep");
        let mut deepest = scratch.0.clone();
        for _ in 0..300 {
            deepest = deepest.join("d");
        }
        fs::create_dir_all(&deepest).expect("create chain");
        let leaf = deepest.join("leaf.md");
        fs::write(&leaf, b"x").expect("write leaf");

        let walked = scan(&scratch.0, max_queued_events());
        assert_eq!(walked.status, ScanStatus::Complete);
        assert_eq!(walked.files, vec![leaf]);
        assert!(walked.resume.is_empty());
    }

    #[test]
    fn the_cursor_names_the_last_entry_read_so_deletes_cannot_shift_it() {
        let scratch = Scratch::new("names");
        let every = write_files(&scratch.0, 30);
        let first = scan(&scratch.0, 10);
        assert_eq!(first.used, 10);
        assert!(!first.resume.is_empty());

        let mut remaining = every.clone();
        for read in &first.files {
            fs::remove_file(read).expect("delete an entry already read");
            remaining.remove(read);
        }
        let mut reported: BTreeSet<PathBuf> = BTreeSet::new();
        let mut next = scan_tree(&scratch.0, first.resume, 10, max_queued_events());
        loop {
            reported.extend(next.files);
            if next.resume.is_empty() {
                break;
            }
            next = scan_tree(&scratch.0, next.resume, 10, max_queued_events());
        }
        assert_eq!(reported, remaining);
    }

    #[test]
    fn deletes_within_the_same_timestamp_second_cannot_skip_unread_entries() {
        let scratch = Scratch::new("same-stamp");
        let every = write_files(&scratch.0, 30);
        let first = scan(&scratch.0, 10);
        for read in &first.files {
            fs::remove_file(read).expect("delete an entry already read");
        }
        let mut resume = first.resume;
        for cursor in &mut resume {
            cursor.stamp = DirStamp::current(&cursor.dir).expect("stat directory");
        }
        let next = scan_tree(&scratch.0, resume, 100, max_queued_events());
        assert!(!next.dirty);
        let unread: BTreeSet<PathBuf> = every
            .difference(&first.files.iter().cloned().collect())
            .cloned()
            .collect();
        assert_eq!(next.files.into_iter().collect::<BTreeSet<_>>(), unread);
    }

    #[test]
    fn a_changed_stamp_marks_the_walk_dirty_without_restarting_it() {
        let scratch = Scratch::new("dirty");
        write_files(&scratch.0, 30);
        let first = scan(&scratch.0, 10);
        std::thread::sleep(std::time::Duration::from_millis(50));
        fs::write(scratch.0.join("zz-new.md"), b"x").expect("add an entry");

        let next = scan_tree(&scratch.0, first.resume, 10, max_queued_events());
        assert!(next.dirty);
        assert!(!next.files.is_empty());
    }

    #[test]
    fn a_tree_within_the_bound_is_complete() {
        let scratch = Scratch::new("within");
        let every = write_files(&scratch.0, 5);
        let walked = scan(&scratch.0, max_queued_events());
        assert_eq!(walked.status, ScanStatus::Complete);
        assert_eq!(walked.files.into_iter().collect::<BTreeSet<_>>(), every);
    }
}
