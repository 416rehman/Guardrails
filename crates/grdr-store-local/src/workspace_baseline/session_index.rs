// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The snapshots still recording, by session, with how much each has captured.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::blobs::io_error;
use super::error::BaselineError;
use super::records::Lifecycle;
use super::store::{BLOBS_DIR, CAPTURES_DIR, WorkspaceBaselineStore};
use crate::fs_hardening::is_symlink_or_reparse;

const MAX_SNAPSHOT_DIRS_SCAN: usize = 1_024;

pub(crate) struct RecordingSnapshot {
    pub snapshot_id: String,
    pub root: PathBuf,
    pub captured_files: u32,
    pub captured_bytes: u64,
}

#[derive(Default)]
pub(crate) struct SessionIndex {
    recording: BTreeMap<String, RecordingSnapshot>,
    last_scan_mtime: Option<SystemTime>,
    scanned_once: bool,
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
}

impl WorkspaceBaselineStore {
    /// Loads recording snapshots from disk into the index when the store directory changed since
    /// the last scan (or was not scanned yet), avoiding repeated O(N) scans for unknown sessions.
    pub(super) fn adopt_recording(
        &self,
        index: &mut SessionIndex,
        session_id: &str,
    ) -> Result<(), BaselineError> {
        if index.contains(session_id) {
            return Ok(());
        }
        let dir_mtime = fs::symlink_metadata(&self.dir)
            .map_err(|err| io_error("inspect", &self.dir, &err))?
            .modified()
            .ok();
        if index.scanned_once && dir_mtime.is_some() && dir_mtime == index.last_scan_mtime {
            return Ok(());
        }
        let entries = fs::read_dir(&self.dir).map_err(|err| io_error("list", &self.dir, &err))?;
        let mut scanned: usize = 0;
        for entry in entries {
            let entry = entry.map_err(|err| io_error("list", &self.dir, &err))?;
            let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !id.starts_with("wb_") {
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
            let lifecycle = self.read_lifecycle(&dir)?;
            if lifecycle != Lifecycle::Recording {
                continue;
            }
            let header = self.read_header(&dir)?;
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
        index.scanned_once = true;
        index.last_scan_mtime = dir_mtime;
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
                return Err(BaselineError::Record(
                    "blob entry is not a regular file".to_owned(),
                ));
            }
            total = total.saturating_add(meta.len());
        }
        Ok(total)
    }
}
