// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Restoring one file.

use std::fs;
use std::path::Path;

use super::blobs::{BlobDir, io_error};
use super::error::BaselineError;
use super::records::{NotRestorable, NotRestorableReason, Prior, RestoreAction, RestoredPath};
use super::store::WorkspaceBaselineStore;
use super::target::{WantedState, current_digest};
use crate::fs_hardening::ensure_ancestors_safe;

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
        path: &str,
        abs: &Path,
        frozen: &Option<String>,
        wanted: &WantedState<'_>,
    ) -> Result<PathOutcome, BaselineError> {
        if ensure_ancestors_safe(abs).is_err() {
            return Ok(PathOutcome::ChangedAfterFreeze);
        }
        let current = match current_digest(abs) {
            Ok(digest) => digest,
            Err(BaselineError::NotRegular(_)) => return Ok(PathOutcome::ChangedAfterFreeze),
            Err(err) => return Err(err),
        };
        if current.as_deref() == wanted.digest() {
            return Ok(PathOutcome::Unchanged);
        }
        if &current != frozen {
            return Ok(PathOutcome::ChangedAfterFreeze);
        }
        let not_restorable = |reason| {
            Ok(PathOutcome::NotRestorable(NotRestorable {
                path: path.to_owned(),
                reason,
            }))
        };
        if matches!(wanted, WantedState::BaselineOnly(_)) {
            return not_restorable(NotRestorableReason::NoPriorContent);
        }
        let replaced_sha256 = match &current {
            Some(digest) => match blobs.put_file(abs, self.limits.file_max_bytes) {
                Ok(kept) if &kept.sha256 == digest => Some(kept.sha256),
                Ok(_) => return Ok(PathOutcome::ChangedAfterFreeze),
                Err(BaselineError::FileTooLarge { .. }) => {
                    return not_restorable(NotRestorableReason::TooLargeToKeep);
                }
                Err(err) => return Err(err),
            },
            None => None,
        };
        let action = match wanted {
            WantedState::Captured(Prior::Content { sha256, mode, .. }) => {
                blobs.write_to(sha256, abs, *mode)?;
                RestoreAction::Rewritten
            }
            WantedState::Captured(Prior::Absent) | WantedState::NeverExisted => {
                fs::remove_file(abs).map_err(|err| io_error("remove", abs, &err))?;
                RestoreAction::Removed
            }
            WantedState::BaselineOnly(_) => {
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
