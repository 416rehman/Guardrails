// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The adapter of the workspace baseline and capture ports over the local store.

use std::path::Path;

use grdr_model::CodedError;
use grdr_ports::{
    RestoreOutcome, SingleCtx, WorkspaceBaselinePort, WorkspaceCapturePort, WorkspaceSnapshotRef,
};

use super::error::BaselineError;
use super::store::WorkspaceBaselineStore;

impl WorkspaceBaselinePort for WorkspaceBaselineStore {
    fn create_snapshot(
        &self,
        _ctx: &SingleCtx,
        session_id: &str,
        root_path: &str,
        now_ms: i64,
    ) -> Result<WorkspaceSnapshotRef, CodedError> {
        Ok(self.create(session_id, Path::new(root_path), now_ms)?)
    }

    /// A restore that leaves any file in place is an error that names its receipt, never a
    /// success.
    fn restore_snapshot(
        &self,
        _ctx: &SingleCtx,
        snapshot: &WorkspaceSnapshotRef,
        target_paths: &[String],
    ) -> Result<RestoreOutcome, CodedError> {
        let receipt = self.restore(&snapshot.snapshot_id, target_paths)?;
        if !receipt.is_complete() {
            return Err(BaselineError::RestoreIncomplete {
                restored: u32::try_from(receipt.restored.len()).unwrap_or(u32::MAX),
                left: u32::try_from(receipt.left_in_place()).unwrap_or(u32::MAX),
                receipt_id: receipt.receipt_id,
            }
            .into());
        }
        Ok(RestoreOutcome {
            snapshot_id: receipt.snapshot_id,
            restored_files: u32::try_from(receipt.restored.len()).unwrap_or(u32::MAX),
            pre_restore_backup_id: receipt.receipt_id,
            verified_digest_sha256: receipt.verified_digest_sha256,
        })
    }
}

impl WorkspaceCapturePort for WorkspaceBaselineStore {
    fn capture_before_write(&self, session_id: &str, targets: &[String]) -> Result<(), CodedError> {
        Ok(self.capture(session_id, targets)?)
    }
}
