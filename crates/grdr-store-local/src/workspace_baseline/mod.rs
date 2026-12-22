// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Workspace snapshots with copy-on-first-write, freeze and restore (docs/design/16 section 9).
//!
//! A snapshot records every file of a workspace by digest when it starts. Before a session's
//! first write to a file, [`WorkspaceBaselineStore::capture`] copies the file's prior content
//! into a content-addressed store. Freezing notes what the session changed; restoring puts back
//! only files still in the frozen state, so a change made by a person afterwards is never
//! overwritten.

mod blobs;
mod capture;
mod error;
mod freeze;
mod fs_safety;
mod paths;
mod port;
mod records;
mod restore;
mod restore_apply;
mod scan;
mod session_index;
mod store;
mod target;

pub use error::BaselineError;
pub use records::{
    NotRestorable, NotRestorableReason, RestoreAction, RestoreReceipt, RestoredPath,
};
pub use store::WorkspaceBaselineStore;
