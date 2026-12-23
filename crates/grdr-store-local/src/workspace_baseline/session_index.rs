// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The snapshots still recording, by session, with how much each has captured.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::blobs::io_error;
use super::error::BaselineError;
use super::records::{Lifecycle, PruneReport};
use super::store::{BLOBS_DIR, CAPTURES_DIR, SNAPSHOT_ID_PREFIX, WorkspaceBaselineStore};
use crate::fs_hardening::is_symlink_or_reparse;

pub(super) const MAX_SNAPSHOT_DIRS_SCAN: usize = 1_024;

pub(crate) struct RecordingSnapshot {
    pub snapshot_id: String,
    pub root: PathBuf,
    pub captured_files: u32,
    pub captured_bytes: u64,
}

#[derive(Default)]
pub(crate) struct SessionIndex {
    recording: BTreeMap<String, RecordingSnapshot>,
    last_prune_report: Option<PruneReport>,
    last_prune_error: Option<String>,
}

impl SessionIndex {
    pub(crate) fn insert(&mut self, session_id: &str, snapshot: RecordingSnapshot) {
        self.recording.insert(session_id.to_owned(), snapshot);
    }

    pub(crate) fn remove(&mut self, session_id: &str) {
        self.recording.remove(session_id);
    }

    pub(crate) fn get_mut(&mut self, session_id: &str) -> Option<&mut RecordingSnapshot> {
        self.recording.get_mut(session_id)
    }

    pub(crate) fn contains(&self, session_id: &str) -> bool {
        self.recording.contains_key(session_id)
    }

    pub(crate) fn recording_id(&self, session_id: &str) -> Option<&str> {
        self.recording
            .get(session_id)
            .map(|snapshot| snapshot.snapshot_id.as_str())
    }

    pub(crate) fn record_prune(&mut self, report: PruneReport) {
        self.last_prune_report = Some(report);
        self.last_prune_error = None;
    }

    pub(crate) fn record_prune_error(&mut self, error: String) {
        self.last_prune_error = Some(error);
    }

    pub(crate) fn last_prune_report(&self) -> Option<PruneReport> {
        self.last_prune_report.clone()
    }

    pub(crate) fn last_prune_error(&self) -> Option<String> {
        self.last_prune_error.clone()
    }
}

impl WorkspaceBaselineStore {
    /// Rejects creating another snapshot when the store already holds `MAX_SNAPSHOT_DIRS_SCAN`
    /// `wb_*` entries, so `adopt_recording` never silently outgrows its scan ceiling.
    pub(super) fn ensure_snapshot_dir_capacity(&self) -> Result<(), BaselineError> {
        let entries = fs::read_dir(&self.dir).map_err(|err| io_error("list", &self.dir, &err))?;
        let mut count: usize = 0;
        for entry in entries {
            let entry = entry.map_err(|err| io_error("list", &self.dir, &err))?;
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(SNAPSHOT_ID_PREFIX)
            {
                count = count.saturating_add(1);
                if count >= MAX_SNAPSHOT_DIRS_SCAN {
                    return Err(BaselineError::Record(format!(
                        "store exceeds {MAX_SNAPSHOT_DIRS_SCAN} snapshot directories"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Scans published `wb_*` snapshot directories into the index on cache miss, bounded by
    /// `MAX_SNAPSHOT_DIRS_SCAN`. Does not skip scans based on coarse directory mtime ticks.
    pub(super) fn adopt_recording(
        &self,
        index: &mut SessionIndex,
        session_id: &str,
    ) -> Result<(), BaselineError> {
        if index.contains(session_id) {
            return Ok(());
        }
        let entries = fs::read_dir(&self.dir).map_err(|err| io_error("list", &self.dir, &err))?;
        let mut scanned: usize = 0;
        for entry in entries {
            let entry = entry.map_err(|err| io_error("list", &self.dir, &err))?;
            let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !id.starts_with(SNAPSHOT_ID_PREFIX) {
                continue;
            }
            scanned = scanned.saturating_add(1);
            if scanned > MAX_SNAPSHOT_DIRS_SCAN {
                return Err(BaselineError::Record(format!(
                    "store exceeds {MAX_SNAPSHOT_DIRS_SCAN} snapshot directories"
                )));
            }
            let dir = match self.snapshot_dir(&id) {
                Ok(dir) => dir,
                Err(BaselineError::Record(_)) => continue,
                Err(err) => return Err(err),
            };
            let lifecycle = match self.read_lifecycle(&dir) {
                Ok(lifecycle) => lifecycle,
                Err(BaselineError::Record(_)) => continue,
                Err(err) => return Err(err),
            };
            if lifecycle != Lifecycle::Recording {
                continue;
            }
            let header = match self.read_header(&dir) {
                Ok(header) => header,
                Err(BaselineError::Record(_)) => continue,
                Err(err) => return Err(err),
            };
            if !index.contains(&header.session_id) {
                let (captured_files, captured_bytes) = self.captured_tally(&dir)?;
                index.insert(
                    &header.session_id,
                    RecordingSnapshot {
                        snapshot_id: header.snapshot_id,
                        root: PathBuf::from(header.root),
                        captured_files,
                        captured_bytes,
                    },
                );
            }
        }
        Ok(())
    }

    pub(super) fn captured_tally(&self, dir: &Path) -> Result<(u32, u64), BaselineError> {
        let captures_dir = dir.join(CAPTURES_DIR);
        let mut count: u32 = 0;
        for entry in
            fs::read_dir(&captures_dir).map_err(|err| io_error("list", &captures_dir, &err))?
        {
            let entry = entry.map_err(|err| io_error("list", &captures_dir, &err))?;
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "json") {
                count = count.saturating_add(1);
            }
        }
        let bytes = self.blob_bytes_tally(dir)?;
        Ok((count, bytes))
    }

    pub(super) fn blob_bytes_tally(&self, dir: &Path) -> Result<u64, BaselineError> {
        let blobs_dir = dir.join(BLOBS_DIR);
        let mut total: u64 = 0;
        for entry in fs::read_dir(&blobs_dir).map_err(|err| io_error("list", &blobs_dir, &err))? {
            let entry = entry.map_err(|err| io_error("list", &blobs_dir, &err))?;
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(io_error("inspect", &path, &err)),
            };
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err(BaselineError::UnsafePath(
                    "blob entry is not a regular file".to_owned(),
                ));
            }
            total = total.saturating_add(meta.len());
        }
        Ok(total)
    }
}
