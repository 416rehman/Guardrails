// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The state a file should be restored to, and the state it is in.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::blobs::{hash_file, io_error};
use super::error::BaselineError;
use super::fs_safety::FileIdentity;
use super::records::{FileRecord, Manifest, Prior};
use crate::fs_hardening::{is_symlink_or_reparse, redact_path_label};

/// Where a file's restore state comes from.
pub(crate) enum WantedState<'a> {
    /// Copied before the session's first announced write.
    Captured(&'a Prior),
    /// Cloned or eagerly copied into the blob store when the session started.
    BaselineCopied(&'a FileRecord),
    /// Unchanged since the snapshot started, or changed without being captured: only its
    /// digest is known.
    BaselineOnly(&'a str),
    /// Already diverged from the baseline manifest before capture ran.
    Diverged,
    NeverExisted,
}

impl WantedState<'_> {
    pub(crate) fn digest(&self) -> Option<&str> {
        match self {
            Self::Captured(Prior::Content { sha256, .. }) => Some(sha256),
            Self::BaselineCopied(record) => Some(&record.sha256),
            Self::BaselineOnly(sha256) => Some(sha256),
            Self::Captured(Prior::Absent) | Self::NeverExisted => None,
            Self::Captured(Prior::Diverged) | Self::Diverged => None,
        }
    }

    pub(crate) fn is_diverged(&self) -> bool {
        matches!(self, Self::Captured(Prior::Diverged) | Self::Diverged)
    }
}

pub(crate) fn wanted_state<'a>(
    path: &str,
    manifest: &'a Manifest,
    captures: &'a BTreeMap<String, Prior>,
) -> WantedState<'a> {
    if let Some(prior) = captures.get(path) {
        return match prior {
            Prior::Diverged => WantedState::Diverged,
            other => WantedState::Captured(other),
        };
    }
    match manifest.files.get(path) {
        Some(record) if record.baseline_copy.is_some() => WantedState::BaselineCopied(record),
        Some(record) => WantedState::BaselineOnly(&record.sha256),
        None => WantedState::NeverExisted,
    }
}

/// Digest and identity of the regular non-symlink file at `abs`, or `None` if absent.
pub(crate) fn current_state(
    abs: &Path,
    max_bytes: u64,
) -> Result<Option<(String, FileIdentity)>, BaselineError> {
    match fs::symlink_metadata(abs) {
        Ok(meta) if is_symlink_or_reparse(&meta) || !meta.is_file() => {
            Err(BaselineError::NotRegular(redact_path_label(abs)))
        }
        Ok(_) => hash_file(abs, max_bytes).map(|(sha256, _, id)| Some((sha256, id))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(io_error("inspect", abs, &err)),
    }
}
