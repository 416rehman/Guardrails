// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Copy-on-first-write: keeps a file's prior content before a session changes it.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use grdr_crypto::sha256_hex;

use super::blobs::{BlobDir, PutOutcome, hash_file, io_error};
use super::error::{BaselineError, redact_id};
use super::fs_safety::verify_under_root_nofollow;
use super::paths::{absolute_of, resolve_target};
use super::records::{CaptureRecord, FileRecord, Lifecycle, Manifest, Prior};
use super::scan::mode_of;
use super::session_index::RecordingSnapshot;
use super::store::{CAPTURES_DIR, WorkspaceBaselineStore, validate_session_id};
use crate::fs_hardening::{is_symlink_or_reparse, redact_path_label};

impl WorkspaceBaselineStore {
    /// Copies each of `targets` into the session's recording snapshot unless it already is
    /// there. A target outside the workspace, a symlink or a file over the size cap is an error,
    /// so the write it guards is not allowed. If a file already diverged from the baseline
    /// manifest before capture, records `Prior::Diverged` so restore reports `NoPriorContent`.
    pub fn capture(&self, session_id: &str, targets: &[String]) -> Result<(), BaselineError> {
        validate_session_id(session_id)?;
        let mut guard = self.lock_store()?;
        self.adopt_recording(&mut guard.index, session_id)?;
        let snapshot_id = guard
            .index
            .get_mut(session_id)
            .map(|rec| rec.snapshot_id.clone())
            .ok_or(BaselineError::NoRecordingSnapshot)?;
        let snapshot_dir = self.snapshot_dir(&snapshot_id)?;
        if self.read_lifecycle(&snapshot_dir)? != Lifecycle::Recording {
            guard.index.remove(session_id);
            return Err(BaselineError::NoRecordingSnapshot);
        }
        let manifest = if targets.is_empty() {
            None
        } else {
            Some(self.read_manifest(&snapshot_dir)?)
        };
        let recording = guard
            .index
            .get_mut(session_id)
            .ok_or(BaselineError::NoRecordingSnapshot)?;
        for target in targets {
            if let Some(manifest) = &manifest {
                self.capture_one(recording, &snapshot_dir, manifest, target)?;
            }
        }
        Ok(())
    }

    fn capture_one(
        &self,
        recording: &mut RecordingSnapshot,
        snapshot_dir: &Path,
        manifest: &Manifest,
        target: &str,
    ) -> Result<(), BaselineError> {
        let Some(rel) = resolve_target(&recording.root, &self.excluded_keys, target)? else {
            return Ok(());
        };
        let record_path = snapshot_dir
            .join(CAPTURES_DIR)
            .join(format!("{}.json", sha256_hex(rel.as_bytes())));
        match fs::symlink_metadata(&record_path) {
            Ok(meta) if !is_symlink_or_reparse(&meta) && meta.is_file() => return Ok(()),
            Ok(_) => {
                return Err(BaselineError::UnsafePath(format!(
                    "capture record is not a regular file: {}",
                    redact_path_label(&record_path)
                )));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(io_error("inspect", &record_path, &err)),
        }
        if recording.captured_files >= self.limits.files_max {
            return Err(BaselineError::TooManyFiles {
                max: self.limits.files_max,
            });
        }
        let abs = absolute_of(&recording.root, &rel);
        verify_under_root_nofollow(&recording.root, &abs)?;
        let baseline_entry = manifest.files.get(&rel);
        let prior = match fs::symlink_metadata(&abs) {
            Ok(meta) if is_symlink_or_reparse(&meta) || !meta.is_file() => {
                return Err(BaselineError::NotRegular(redact_path_label(&abs)));
            }
            Ok(meta) => {
                if let Some(expected) = baseline_entry
                    && expected.baseline_copy.is_some()
                    && meta.len() != expected.size
                {
                    let blobs = self.blobs(snapshot_dir);
                    verify_baseline_blob(&blobs, expected, self.limits.file_max_bytes)?;
                    return Ok(());
                }
                if meta.len() > self.limits.file_max_bytes {
                    return Err(BaselineError::FileTooLarge {
                        path: redact_path_label(&abs),
                        max: self.limits.file_max_bytes,
                    });
                }
                let Some(expected) = baseline_entry else {
                    return self.record_diverged(recording, &record_path, rel);
                };
                if meta.len() != expected.size {
                    return self.record_diverged(recording, &record_path, rel);
                }
                let (current_sha, _, _) = hash_file(&abs, self.limits.file_max_bytes)?;
                if current_sha != expected.sha256 {
                    if expected.baseline_copy.is_some() {
                        let blobs = self.blobs(snapshot_dir);
                        verify_baseline_blob(&blobs, expected, self.limits.file_max_bytes)?;
                        return Ok(());
                    }
                    return self.record_diverged(recording, &record_path, rel);
                }
                let blobs = self.blobs(snapshot_dir);
                let already_stored =
                    blobs.has_verified_blob(&expected.sha256, self.limits.file_max_bytes)?;
                if already_stored {
                    Prior::Content {
                        sha256: current_sha,
                        size: expected.size,
                        mode: mode_of(&meta),
                    }
                } else {
                    let remaining = self
                        .limits
                        .snapshot_max_bytes
                        .saturating_sub(recording.captured_bytes);
                    let max_copy = self.limits.file_max_bytes.min(remaining);
                    if meta.len() > remaining {
                        return Err(BaselineError::SnapshotFull {
                            max: self.limits.snapshot_max_bytes,
                        });
                    }
                    let blob = match blobs.put_file(&abs, max_copy, Some(&expected.sha256)) {
                        Ok(PutOutcome::Stored(blob)) => blob,
                        Ok(PutOutcome::DigestMismatch) => {
                            if expected.baseline_copy.is_some() {
                                verify_baseline_blob(&blobs, expected, self.limits.file_max_bytes)?;
                                return Ok(());
                            }
                            return self.record_diverged(recording, &record_path, rel);
                        }
                        Err(BaselineError::FileTooLarge { .. })
                            if max_copy < self.limits.file_max_bytes =>
                        {
                            return Err(BaselineError::SnapshotFull {
                                max: self.limits.snapshot_max_bytes,
                            });
                        }
                        Err(err) => return Err(err),
                    };
                    if !blob.already_existed {
                        recording.captured_bytes =
                            recording.captured_bytes.saturating_add(blob.size);
                    }
                    Prior::Content {
                        sha256: blob.sha256,
                        size: blob.size,
                        mode: mode_of(&meta),
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Some(expected) = baseline_entry {
                    if expected.baseline_copy.is_some() {
                        let blobs = self.blobs(snapshot_dir);
                        verify_baseline_blob(&blobs, expected, self.limits.file_max_bytes)?;
                        return Ok(());
                    }
                    return self.record_diverged(recording, &record_path, rel);
                }
                Prior::Absent
            }
            Err(err) => return Err(io_error("inspect", &abs, &err)),
        };
        self.write_json_create_new(
            &record_path,
            &CaptureRecord { path: rel, prior },
            self.small_record_max(),
        )?;
        recording.captured_files = recording.captured_files.saturating_add(1);
        Ok(())
    }

    fn record_diverged(
        &self,
        recording: &mut RecordingSnapshot,
        record_path: &Path,
        rel: String,
    ) -> Result<(), BaselineError> {
        self.write_json_create_new(
            record_path,
            &CaptureRecord {
                path: rel,
                prior: Prior::Diverged,
            },
            self.small_record_max(),
        )?;
        recording.captured_files = recording.captured_files.saturating_add(1);
        Ok(())
    }

    pub(super) fn load_captures(
        &self,
        snapshot_dir: &Path,
    ) -> Result<BTreeMap<String, Prior>, BaselineError> {
        let dir = snapshot_dir.join(CAPTURES_DIR);
        let mut captures = BTreeMap::new();
        let mut total_bytes: u64 = 0;
        let per_file_cap = self.small_record_max();
        for entry in fs::read_dir(&dir).map_err(|err| io_error("list", &dir, &err))? {
            let entry = entry.map_err(|err| io_error("list", &dir, &err))?;
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let meta =
                fs::symlink_metadata(&path).map_err(|err| io_error("inspect", &path, &err))?;
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err(BaselineError::UnsafePath(format!(
                    "capture record is not a regular file: {}",
                    redact_path_label(&path)
                )));
            }
            total_bytes = total_bytes.saturating_add(meta.len());
            if total_bytes > self.limits.manifest_max_bytes {
                return Err(BaselineError::Record(format!(
                    "capture records exceed {} byte cap",
                    self.limits.manifest_max_bytes
                )));
            }
            let record = self.read_json::<CaptureRecord>(&path, per_file_cap)?;
            captures.insert(record.path, record.prior);
        }
        Ok(captures)
    }
}

fn verify_baseline_blob(
    blobs: &BlobDir,
    expected: &FileRecord,
    max_bytes: u64,
) -> Result<(), BaselineError> {
    if !blobs.has_verified_blob(&expected.sha256, max_bytes)? {
        return Err(BaselineError::Record(format!(
            "baseline blob {} is missing or corrupt",
            redact_id(&expected.sha256)
        )));
    }
    Ok(())
}
