// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Where sealing of the pending batch stands. The Spine records are the truth; this file only
//! says which batch is open and from which Spine sequence a resuming pass has to look.

use std::io::Read as _;
use std::path::Path;

use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
use grdr_store_local::fs_hardening::atomic_write_private_in_verified_dir;
use serde::{Deserialize, Serialize};

use super::owner;

const PROGRESS_FILE: &str = "hook-offline-ingest.progress";
const MAX_PROGRESS_BYTES: u64 = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IngestProgress {
    /// Digest of the pending batch bytes.
    pub(super) batch_sha: String,
    /// Verified OS owner key of the batch; empty on the User profile.
    pub(super) account: String,
    /// Spine sequence of the batch's opening record; every record of the batch names it.
    pub(super) batch: u64,
    /// Every record of the batch up to this Spine sequence is accounted for below.
    pub(super) scan_after: u64,
    /// The last shim line sealed up to `scan_after`.
    pub(super) last_line: usize,
    /// Whether the closing record was sealed up to `scan_after`.
    pub(super) closed: bool,
}

/// The saved progress, or `None` when there is none or it cannot be trusted; a pass then opens
/// the batch again, which never repeats a sealed decision record.
pub(super) fn load(state_dir: &Path, protected: bool) -> Option<IngestProgress> {
    let file = open_nofollow_file(
        &state_dir.join(PROGRESS_FILE),
        OpenNofollowAccess::ReadOnly,
        0o600,
    )
    .ok()?;
    // Daemon-owned state file: check owner is the daemon itself or root/SYSTEM/Administrators.
    verify_open_file_trust(&file, false).ok()?;
    let mut raw = Vec::new();
    file.take(MAX_PROGRESS_BYTES).read_to_end(&mut raw).ok()?;
    let progress: IngestProgress = serde_json::from_slice(&raw).ok()?;
    if protected && !owner::is_valid_canonical_owner(&progress.account) {
        return None;
    }
    if !protected
        && !progress.account.is_empty()
        && !owner::is_valid_canonical_owner(&progress.account)
    {
        return None;
    }
    Some(progress)
}

pub(super) fn save(state_dir: &Path, progress: &IngestProgress) -> Result<(), String> {
    let raw = serde_json::to_vec(progress)
        .map_err(|e| format!("GRDR-DAEM-0002: encode offline hook progress: {e}"))?;
    atomic_write_private_in_verified_dir(&state_dir.join(PROGRESS_FILE), &raw)
        .map_err(|e| format!("GRDR-DAEM-0002: save offline hook progress: {e}"))
}

pub(super) fn clear(state_dir: &Path) -> Result<(), String> {
    match std::fs::remove_file(state_dir.join(PROGRESS_FILE)) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "GRDR-DAEM-0002: clear offline hook progress: {err}"
        )),
    }
}
