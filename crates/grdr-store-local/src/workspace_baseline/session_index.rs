// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The snapshots still recording, by session, with how much each has captured.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use super::error::BaselineError;
use super::records::{Header, Lifecycle};
use super::store::{BLOBS_DIR, CAPTURES_DIR, HEADER_FILE, WorkspaceBaselineStore};

pub(crate) struct RecordingSnapshot {
    pub snapshot_id: String,
    pub root: PathBuf,
    pub captured_files: u32,
    pub captured_bytes: u64,
}

#[derive(Default)]
pub(crate) struct SessionIndex {
    recording: BTreeMap<String, RecordingSnapshot>,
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
    /// Loads a session's recording snapshot from disk into the index when this process has not
    /// seen it yet, as after a restart.
    pub(super) fn adopt_recording(
        &self,
        index: &mut SessionIndex,
        session_id: &str,
    ) -> Result<(), BaselineError> {
        if index.contains(session_id) {
            return Ok(());
        }
        let entries = fs::read_dir(&self.dir)
            .map_err(|err| super::blobs::io_error("list", &self.dir, &err))?;
        for entry in entries.flatten() {
            let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(dir) = self.snapshot_dir(&id) else {
                continue;
            };
            let (Ok(header), Ok(Lifecycle::Recording)) = (
                self.read_json::<Header>(&dir.join(HEADER_FILE)),
                self.read_lifecycle(&dir),
            ) else {
                continue;
            };
            if header.session_id == session_id {
                let (captured_files, captured_bytes) = self.captured_tally(&dir)?;
                index.insert(
                    session_id,
                    RecordingSnapshot {
                        snapshot_id: header.snapshot_id,
                        root: PathBuf::from(header.root),
                        captured_files,
                        captured_bytes,
                    },
                );
                return Ok(());
            }
        }
        Ok(())
    }

    fn captured_tally(&self, dir: &std::path::Path) -> Result<(u32, u64), BaselineError> {
        let count = fs::read_dir(dir.join(CAPTURES_DIR))
            .map_err(|err| super::blobs::io_error("list", dir, &err))?
            .count();
        let bytes = fs::read_dir(dir.join(BLOBS_DIR))
            .map_err(|err| super::blobs::io_error("list", dir, &err))?
            .flatten()
            .filter_map(|entry| entry.metadata().ok())
            .fold(0u64, |acc, meta| acc.saturating_add(meta.len()));
        Ok((u32::try_from(count).unwrap_or(u32::MAX), bytes))
    }
}
