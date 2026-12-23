// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Workspace snapshots with copy-on-first-write, session-start clone/eager copy, retention,
//! freeze and restore (docs/design/16 section 9).
//!
//! A snapshot records every file of a workspace by digest when it starts. Where the filesystem
//! clones cheaply (`FICLONE` on Linux btrfs/XFS, `fclonefileat` on macOS APFS), eligible files
//! are cloned at start; elsewhere, eager copies cover what git cannot restore (modified, staged,
//! and untracked non-ignored files). Before a session's first write to a file,
//! [`WorkspaceBaselineStore::capture`] copies the file's prior content into a content-addressed
//! store. Freezing notes what the session changed; restoring puts back only files still in the
//! frozen state, so a change made by a person afterwards is never overwritten.

mod blobs;
mod bounded_cmd;
mod capture;
mod clone;
#[cfg(any(
    all(
        target_os = "linux",
        not(any(target_arch = "sparc", target_arch = "sparc64"))
    ),
    target_os = "macos"
))]
mod clone_unix;
mod error;
mod freeze;
mod fs_safety;
mod git_dirty;
mod git_safety;
mod paths;
mod port;
mod records;
mod restore;
mod restore_apply;
mod retention;
mod scan;
mod session_index;
mod store;
mod target;

pub use error::BaselineError;
pub use records::{
    BaselineCopyStrategy, NotRestorable, NotRestorableReason, PruneReport, RestoreAction,
    RestoreReceipt, RestoredPath,
};
pub use store::WorkspaceBaselineStore;
