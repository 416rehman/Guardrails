// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The state a file should be restored to, and the state it is in.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::blobs::{hash_file, io_error};
use super::error::BaselineError;
use super::records::{Manifest, Prior};
use crate::fs_hardening::{is_symlink_or_reparse, redact_path_label};

/// Where a file's restore state comes from.
pub(crate) enum WantedState<'a> {
    /// Copied before the session's first announced write.
    Captured(&'a Prior),
    /// Unchanged since the snapshot started, or changed without being captured: only its
    /// digest is known.
    BaselineOnly(&'a str),
    NeverExisted,
}

impl WantedState<'_> {
    pub(crate) fn digest(&self) -> Option<&str> {
        match self {
            Self::Captured(Prior::Content { sha256, .. }) => Some(sha256),
            Self::BaselineOnly(sha256) => Some(sha256),
            Self::Captured(Prior::Absent) | Self::NeverExisted => None,
        }
    }
}

pub(crate) fn wanted_state<'a>(
    path: &str,
    manifest: &'a Manifest,
    captures: &'a BTreeMap<String, Prior>,
) -> WantedState<'a> {
    if let Some(prior) = captures.get(path) {
        return WantedState::Captured(prior);
    }
    match manifest.files.get(path) {
        Some(record) => WantedState::BaselineOnly(&record.sha256),
        None => WantedState::NeverExisted,
    }
}

/// Digest of the regular file at `abs`, or `None` if nothing is there.
pub(crate) fn current_digest(abs: &Path) -> Result<Option<String>, BaselineError> {
    match fs::symlink_metadata(abs) {
        Ok(meta) if is_symlink_or_reparse(&meta) || !meta.is_file() => {
            Err(BaselineError::NotRegular(redact_path_label(abs)))
        }
        Ok(_) => hash_file(abs).map(|(sha256, _)| Some(sha256)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(io_error("inspect", abs, &err)),
    }
}
