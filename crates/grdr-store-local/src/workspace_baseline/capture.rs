// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Copy-on-first-write: keeps a file's prior content before a session changes it.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use grdr_crypto::sha256_hex;

use super::blobs::io_error;
use super::error::BaselineError;
use super::paths::{absolute_of, resolve_target};
use super::records::{CaptureRecord, Prior};
use super::scan::mode_of;
use super::session_index::RecordingSnapshot;
use super::store::{CAPTURES_DIR, WorkspaceBaselineStore};
use crate::fs_hardening::{ensure_ancestors_safe, is_symlink_or_reparse, redact_path_label};

impl WorkspaceBaselineStore {
    /// Copies each of `targets` into the session's recording snapshot unless it already is
    /// there. A target outside the workspace, a symlink or a file over the size cap is an error,
    /// so the write it guards is not allowed.
    pub fn capture(&self, session_id: &str, targets: &[String]) -> Result<(), BaselineError> {
        let mut index = self.lock_index()?;
        self.adopt_recording(&mut index, session_id)?;
        let recording = index
            .get_mut(session_id)
            .ok_or(BaselineError::NoRecordingSnapshot)?;
        let snapshot_dir = self.snapshot_dir(&recording.snapshot_id)?;
        for target in targets {
            self.capture_one(recording, &snapshot_dir, target)?;
        }
        Ok(())
    }

    fn capture_one(
        &self,
        recording: &mut RecordingSnapshot,
        snapshot_dir: &Path,
        target: &str,
    ) -> Result<(), BaselineError> {
        let Some(rel) = resolve_target(&recording.root, &self.excluded, target)? else {
            return Ok(());
        };
        let record_path = snapshot_dir
            .join(CAPTURES_DIR)
            .join(format!("{}.json", sha256_hex(rel.as_bytes())));
        if record_path.exists() {
            return Ok(());
        }
        if recording.captured_files >= self.limits.files_max {
            return Err(BaselineError::TooManyFiles {
                max: self.limits.files_max,
            });
        }
        let abs = absolute_of(&recording.root, &rel);
        ensure_ancestors_safe(&abs).map_err(|_| BaselineError::BadPath(redact_path_label(&abs)))?;
        let prior = match fs::symlink_metadata(&abs) {
            Ok(meta) if is_symlink_or_reparse(&meta) || !meta.is_file() => {
                return Err(BaselineError::NotRegular(redact_path_label(&abs)));
            }
            Ok(meta) => {
                if meta.len() > self.limits.file_max_bytes {
                    return Err(BaselineError::FileTooLarge {
                        path: redact_path_label(&abs),
                        max: self.limits.file_max_bytes,
                    });
                }
                if recording.captured_bytes.saturating_add(meta.len())
                    > self.limits.snapshot_max_bytes
                {
                    return Err(BaselineError::SnapshotFull {
                        max: self.limits.snapshot_max_bytes,
                    });
                }
                let blob = self
                    .blobs(snapshot_dir)
                    .put_file(&abs, self.limits.file_max_bytes)?;
                recording.captured_bytes = recording.captured_bytes.saturating_add(blob.size);
                Prior::Content {
                    sha256: blob.sha256,
                    size: blob.size,
                    mode: mode_of(&meta),
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Prior::Absent,
            Err(err) => return Err(io_error("inspect", &abs, &err)),
        };
        self.write_json(&record_path, &CaptureRecord { path: rel, prior })?;
        recording.captured_files = recording.captured_files.saturating_add(1);
        Ok(())
    }

    pub(super) fn load_captures(
        &self,
        snapshot_dir: &Path,
    ) -> Result<BTreeMap<String, Prior>, BaselineError> {
        let dir = snapshot_dir.join(CAPTURES_DIR);
        let mut captures = BTreeMap::new();
        for entry in fs::read_dir(&dir).map_err(|err| io_error("list", &dir, &err))? {
            let entry = entry.map_err(|err| io_error("list", &dir, &err))?;
            if entry.path().extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let record = self.read_json::<CaptureRecord>(&entry.path())?;
            captures.insert(record.path, record.prior);
        }
        Ok(captures)
    }
}
