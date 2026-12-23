// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Restoring one file.

use std::fs;
use std::path::Path;

use super::blobs::{BlobDir, PutOutcome, WriteBlobRequest, io_error, verify_expected_destination};
use super::error::BaselineError;
use super::fs_safety::verify_under_root_nofollow;
use super::records::{NotRestorable, NotRestorableReason, Prior, RestoreAction, RestoredPath};
use super::store::WorkspaceBaselineStore;
use super::target::{WantedState, current_state};
use crate::fs_hardening::sync_parent_dir;

pub(super) struct RestorePathInput<'a> {
    pub root: &'a Path,
    pub path: &'a str,
    pub abs: &'a Path,
    pub frozen: &'a Option<String>,
    pub wanted: &'a WantedState<'a>,
}

pub(super) enum PathOutcome {
    Unchanged,
    Restored(RestoredPath),
    ChangedAfterFreeze,
    NotRestorable(NotRestorable),
}

impl WorkspaceBaselineStore {
    pub(super) fn restore_path(
        &self,
        blobs: &BlobDir,
        input: RestorePathInput<'_>,
        used_bytes: &mut u64,
    ) -> Result<PathOutcome, BaselineError> {
        let RestorePathInput {
            root,
            path,
            abs,
            frozen,
            wanted,
        } = input;
        if verify_under_root_nofollow(root, abs).is_err() {
            return Ok(PathOutcome::ChangedAfterFreeze);
        }
        let not_restorable = |reason| {
            Ok(PathOutcome::NotRestorable(NotRestorable {
                path: path.to_owned(),
                reason,
            }))
        };
        let current = match current_state(abs, self.limits.file_max_bytes) {
            Ok(state) => state,
            Err(BaselineError::NotRegular(_)) => return Ok(PathOutcome::ChangedAfterFreeze),
            Err(BaselineError::FileTooLarge { .. }) => {
                return not_restorable(NotRestorableReason::TooLargeToKeep);
            }
            Err(err) => return Err(err),
        };
        let current_sha = current.as_ref().map(|(sha, _)| sha.clone());
        if !wanted.is_diverged() && current_sha.as_deref() == wanted.digest() {
            return Ok(PathOutcome::Unchanged);
        }
        if &current_sha != frozen {
            return Ok(PathOutcome::ChangedAfterFreeze);
        }
        if matches!(wanted, WantedState::BaselineOnly(_)) || wanted.is_diverged() {
            return not_restorable(NotRestorableReason::NoPriorContent);
        }
        let remaining = self.limits.snapshot_max_bytes.saturating_sub(*used_bytes);
        let max_keep = self.limits.file_max_bytes.min(remaining);
        let replaced_sha256 = match &current {
            Some((digest, _)) => {
                if blobs.has_verified_blob(digest, self.limits.file_max_bytes)? {
                    Some(digest.clone())
                } else {
                    match blobs.put_file(abs, max_keep, Some(digest)) {
                        Ok(PutOutcome::Stored(kept)) => {
                            if !kept.already_existed {
                                *used_bytes = used_bytes.saturating_add(kept.size);
                            }
                            Some(kept.sha256)
                        }
                        Ok(PutOutcome::DigestMismatch) => {
                            return Ok(PathOutcome::ChangedAfterFreeze);
                        }
                        Err(BaselineError::FileTooLarge { .. }) => {
                            return not_restorable(NotRestorableReason::TooLargeToKeep);
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            None => None,
        };
        let expected_current = current.as_ref().map(|(sha, id)| (sha.as_str(), *id));
        let action = match wanted {
            WantedState::Captured(Prior::Content { sha256, size, mode }) => {
                let replaced = blobs.write_to(&WriteBlobRequest {
                    root,
                    sha256,
                    dest: abs,
                    expected_size: *size,
                    file_max_bytes: self.limits.file_max_bytes,
                    mode: *mode,
                    expected_current,
                })?;
                if !replaced {
                    return Ok(PathOutcome::ChangedAfterFreeze);
                }
                RestoreAction::Rewritten
            }
            WantedState::BaselineCopied(record) => {
                let replaced = blobs.write_to(&WriteBlobRequest {
                    root,
                    sha256: &record.sha256,
                    dest: abs,
                    expected_size: record.size,
                    file_max_bytes: self.limits.file_max_bytes,
                    mode: record.mode,
                    expected_current,
                })?;
                if !replaced {
                    return Ok(PathOutcome::ChangedAfterFreeze);
                }
                RestoreAction::Rewritten
            }
            WantedState::Captured(Prior::Absent) | WantedState::NeverExisted => {
                let still_matches = verify_expected_destination(
                    root,
                    abs,
                    expected_current,
                    self.limits.file_max_bytes,
                )?;
                if !still_matches {
                    return Ok(PathOutcome::ChangedAfterFreeze);
                }
                fs::remove_file(abs).map_err(|err| io_error("remove", abs, &err))?;
                sync_parent_dir(abs).map_err(BaselineError::Io)?;
                RestoreAction::Removed
            }
            WantedState::Captured(Prior::Diverged)
            | WantedState::Diverged
            | WantedState::BaselineOnly(_) => {
                return not_restorable(NotRestorableReason::NoPriorContent);
            }
        };
        Ok(PathOutcome::Restored(RestoredPath {
            path: path.to_owned(),
            action,
            replaced_sha256,
        }))
    }
}
