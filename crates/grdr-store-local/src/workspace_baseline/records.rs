// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_ports::{BaselineLifecycle, WorkspaceSnapshotRef};
use serde::{Deserialize, Serialize};

/// How session-start prior content was captured for a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineCopyStrategy {
    Clone,
    Eager,
    EagerGitUnrecoverable,
    #[default]
    None,
}

impl BaselineCopyStrategy {
    /// Returns whether session-start copying attempted to include clean tracked files.
    #[must_use]
    pub const fn copies_clean_files(self) -> bool {
        matches!(self, Self::Clone | Self::Eager)
    }
}

/// Whether a manifest file has a session-start copy in the snapshot blob store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BaselineCopy {
    Cloned,
    Eager,
}

/// What the workspace looked like when the snapshot started, one record per file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileRecord {
    pub size: u64,
    pub sha256: String,
    pub mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_copy: Option<BaselineCopy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Header {
    pub snapshot_id: String,
    pub session_id: String,
    pub root: String,
    pub created_at_ms: i64,
    pub file_count: u32,
    pub root_digest_sha256: String,
    #[serde(default)]
    pub copy_strategy: BaselineCopyStrategy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Manifest {
    pub files: BTreeMap<String, FileRecord>,
}

/// A file's state just before the session's first write to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Prior {
    Content {
        sha256: String,
        size: u64,
        mode: Option<u32>,
    },
    Absent,
    /// On-disk state already diverged from the baseline manifest before capture was called, so
    /// the original baseline bytes are unknown and restore must report `NoPriorContent`.
    Diverged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CaptureRecord {
    pub path: String,
    pub prior: Prior,
}

/// Frozen state of each path the session changed: its digest then, or `None` if it was removed.
pub(crate) type FrozenChanges = BTreeMap<String, Option<String>>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum Lifecycle {
    Recording,
    Frozen {
        frozen_at_ms: i64,
        changes: FrozenChanges,
    },
    PartiallyRestored {
        frozen_at_ms: i64,
        changes: FrozenChanges,
    },
    Restored {
        frozen_at_ms: i64,
        changes: FrozenChanges,
    },
}

impl Lifecycle {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Recording => "recording",
            Self::Frozen { .. } => "frozen",
            Self::PartiallyRestored { .. } => "partially_restored",
            Self::Restored { .. } => "restored",
        }
    }

    pub(crate) fn port_state(&self) -> BaselineLifecycle {
        match self {
            Self::Recording => BaselineLifecycle::Active,
            Self::Frozen { .. } | Self::PartiallyRestored { .. } => {
                BaselineLifecycle::CircuitBreakerTripped
            }
            Self::Restored { .. } => BaselineLifecycle::Restored,
        }
    }
}

impl Header {
    pub(crate) fn snapshot_ref(&self, lifecycle: &Lifecycle) -> WorkspaceSnapshotRef {
        WorkspaceSnapshotRef {
            snapshot_id: self.snapshot_id.clone(),
            session_id: self.session_id.clone(),
            root_path: self.root.clone(),
            created_at_ms: self.created_at_ms,
            file_count: self.file_count,
            root_digest_sha256: self.root_digest_sha256.clone(),
            lifecycle: lifecycle.port_state(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreAction {
    Rewritten,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoredPath {
    pub path: String,
    pub action: RestoreAction,
    /// Digest of the content this restore replaced, kept in the store; `None` if the file was
    /// already gone.
    pub replaced_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotRestorableReason {
    /// The file changed before the session announced its first write, so its prior content was
    /// never copied.
    NoPriorContent,
    /// The content to replace is over the size cap, so it cannot be kept before being replaced.
    TooLargeToKeep,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotRestorable {
    pub path: String,
    pub reason: NotRestorableReason,
}

/// Summary returned by [`crate::workspace_baseline::WorkspaceBaselineStore::prune`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneReport {
    pub evicted_snapshots: Vec<String>,
    pub removed_staging: u32,
    pub reclaimed_bytes: u64,
    #[serde(default)]
    pub skipped_errors: u32,
}

/// The record of one restore: written to the store whether or not every file was put back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReceipt {
    pub receipt_id: String,
    pub snapshot_id: String,
    pub session_id: String,
    pub restored_at_ms: i64,
    pub restored: Vec<RestoredPath>,
    /// Files already in their snapshot state.
    pub unchanged: u32,
    /// Files changed after the freeze, left exactly as they are.
    pub changed_after_freeze: Vec<String>,
    pub not_restorable: Vec<NotRestorable>,
    pub verified_digest_sha256: String,
}

impl RestoreReceipt {
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.changed_after_freeze.is_empty() && self.not_restorable.is_empty()
    }

    pub(crate) fn left_in_place(&self) -> usize {
        self.changed_after_freeze
            .len()
            .saturating_add(self.not_restorable.len())
    }
}
