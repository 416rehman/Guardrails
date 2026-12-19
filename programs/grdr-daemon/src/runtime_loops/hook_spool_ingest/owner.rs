// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The account a claimed batch belongs to. The claim moves a spool into one daemon-owned pending
//! file, so the verified owner of the bucket it came from is saved beside it, before the claim,
//! and a pass that resumes after a crash still attributes the batch to the account that wrote it.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
use grdr_store_local::fs_hardening::atomic_write_private_in_verified_dir;

const OWNER_FILE: &str = "hook-offline-owner.ingest";
const MAX_OWNER_BYTES: u64 = 256;

fn path(state_dir: &Path) -> PathBuf {
    state_dir.join(OWNER_FILE)
}

/// The saved account, empty when none is saved or the file is not owned by the daemon's account.
pub(super) fn read(state_dir: &Path) -> String {
    let Ok(file) = open_nofollow_file(&path(state_dir), OpenNofollowAccess::ReadOnly, 0o600) else {
        return String::new();
    };
    if verify_open_file_trust(&file, false).is_err() {
        return String::new();
    }
    let mut raw = Vec::new();
    if file.take(MAX_OWNER_BYTES).read_to_end(&mut raw).is_err() {
        return String::new();
    }
    String::from_utf8(raw).unwrap_or_default()
}

pub(super) fn save(state_dir: &Path, account: &str) -> Result<(), String> {
    if read(state_dir) == account {
        return Ok(());
    }
    atomic_write_private_in_verified_dir(&path(state_dir), account.as_bytes())
        .map_err(|e| format!("GRDR-DAEM-0002: save offline hook account: {e}"))
}

pub(super) fn clear(state_dir: &Path) -> Result<(), String> {
    match std::fs::remove_file(path(state_dir)) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("GRDR-DAEM-0002: clear offline hook account: {err}")),
    }
}
