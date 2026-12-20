// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The account a claimed batch belongs to. On Protected installs, the verified OS owner is saved
//! beside the pending batch only after a claim succeeds, and also stored inside `IngestProgress`
//! and the batch's opening Spine record so a resumed pass stays attributed even if this file is
//! lost or tampered with.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use grdr_peer_os::PeerError;
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
use grdr_store_local::fs_hardening::atomic_write_private_in_verified_dir;
use grdr_wire::hook_spool::parse_protected_bucket_name;

const OWNER_FILE: &str = "hook-offline-owner.ingest";
const MAX_OWNER_BYTES: u64 = 256;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum OwnerRead {
    Missing,
    Present(String),
}

fn path(state_dir: &Path) -> PathBuf {
    state_dir.join(OWNER_FILE)
}

pub(super) fn is_valid_canonical_owner(raw: &str) -> bool {
    let max_len = usize::try_from(MAX_OWNER_BYTES).unwrap_or(usize::MAX);
    raw.len() <= max_len && parse_protected_bucket_name(raw).is_some_and(|p| !p.is_fallback)
}

/// Reads and validates the saved account file, distinguishing absence from trust or format errors.
pub(super) fn read(state_dir: &Path, protected: bool) -> Result<OwnerRead, String> {
    let file = match open_nofollow_file(&path(state_dir), OpenNofollowAccess::ReadOnly, 0o600) {
        Ok(file) => file,
        Err(PeerError::PathNotFound(_)) => return Ok(OwnerRead::Missing),
        Err(err) => {
            tracing::warn!(%err, "failed to open offline hook owner file");
            return Err(format!("GRDR-DAEM-0002: open offline hook account: {err}"));
        }
    };
    // Daemon-owned state file: check owner is the daemon itself or root/SYSTEM/Administrators.
    if let Err(err) = verify_open_file_trust(&file, false) {
        tracing::warn!(%err, "untrusted offline hook owner file");
        return Err(format!(
            "GRDR-DAEM-0002: untrusted offline hook account: {err}"
        ));
    }
    let mut raw = Vec::new();
    if let Err(err) = file
        .take(MAX_OWNER_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
    {
        tracing::warn!(%err, "failed to read offline hook owner file");
        return Err(format!("GRDR-DAEM-0002: read offline hook account: {err}"));
    }
    let max_len = usize::try_from(MAX_OWNER_BYTES).unwrap_or(usize::MAX);
    if raw.len() > max_len {
        tracing::warn!(bytes = raw.len(), "offline hook owner file exceeds limit");
        return Err("GRDR-DAEM-0002: offline hook account exceeds size limit".to_owned());
    }
    let account = String::from_utf8(raw).map_err(|err| {
        tracing::warn!(%err, "offline hook owner file is not valid utf-8");
        format!("GRDR-DAEM-0002: decode offline hook account: {err}")
    })?;
    if (!protected && account.is_empty()) || is_valid_canonical_owner(&account) {
        Ok(OwnerRead::Present(account))
    } else {
        tracing::warn!("offline hook owner file has invalid canonical format");
        Err("GRDR-DAEM-0002: invalid offline hook account format".to_owned())
    }
}

pub(super) fn save(state_dir: &Path, protected: bool, account: &str) -> Result<(), String> {
    if !((!protected && account.is_empty()) || is_valid_canonical_owner(account)) {
        return Err("GRDR-DAEM-0002: refusing invalid offline hook account".to_owned());
    }
    if matches!(read(state_dir, protected), Ok(OwnerRead::Present(ref cur)) if cur == account) {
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

pub(super) fn resolve_first_pass_account(
    batch: &super::claim::PendingBatch,
    protected: bool,
) -> Result<String, &'static str> {
    if let Some(ref err) = batch.owner_error {
        tracing::warn!(%err, "quarantining batch with untrusted offline hook owner file");
        return Err("untrusted owner file");
    }
    match batch.account.as_deref() {
        Some(acct) if !protected || !acct.is_empty() => Ok(acct.to_owned()),
        None if !protected => Ok(String::new()),
        None => {
            #[cfg(unix)]
            if let Some(uid) = batch.spool_uid {
                return Ok(format!("u-{uid}"));
            }
            tracing::warn!("quarantining protected batch missing offline hook owner file");
            Err("missing owner file")
        }
        _ => {
            tracing::warn!("quarantining protected batch with empty offline hook owner file");
            Err("empty owner file")
        }
    }
}

pub(super) fn unix_spool_uid_matches(_batch: &super::claim::PendingBatch, _account: &str) -> bool {
    #[cfg(unix)]
    {
        _batch
            .spool_uid
            .is_none_or(|uid| format!("u-{uid}") == _account)
    }
    #[cfg(not(unix))]
    {
        true
    }
}
