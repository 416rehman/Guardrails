// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Taking the shim's offline spool as one pending batch, reading it as an untrusted claim, and
//! clearing or quarantining it afterwards.

use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(windows)]
use grdr_peer_os::fs_open::verify_open_file_trust;
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_file, sync_parent_dir,
};
use grdr_peer_os::hook_spool_fs::{
    ClaimOwnerExpectation, claim_spool_dir_entries_verified, verify_open_dropbox_claim_file_trust,
};
use grdr_store_local::fs_hardening::is_symlink_or_reparse;
use grdr_wire::hook_spool::{
    HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_DROPS_MAX_BYTES, HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES,
    HOOK_OFFLINE_SPOOL_FILE, offline_spool_root,
};
use grdr_wire::peer_auth::Profile;

use super::IngestBudget;
use super::owner::{self, OwnerRead};
use super::progress;
use super::protected_buckets::{
    BucketCandidate, BucketKind, DropboxScanCursor, plan_protected_candidates,
};

const PENDING_SUFFIX: &str = "ingest";
const REJECTED_SUFFIX: &str = "rejected";
/// Non-blocking try-lock wait; locked buckets are deferred to the next pass without stalling.
pub(super) const LOCK_WAIT: Duration = Duration::ZERO;

/// The pending batch as read, capped at the spool cap plus the rotate overhead.
pub(super) struct PendingBatch {
    /// Verified owner read from `hook-offline-owner.ingest`; `None` when the file is absent.
    pub(super) account: Option<String>,
    /// Populated when an existing owner file failed trust, size, or format checks.
    pub(super) owner_error: Option<String>,
    pub(super) bytes: Vec<u8>,
    pub(super) truncated: bool,
    pub(super) dropped_by_shim: u64,
    #[cfg(unix)]
    pub(super) spool_uid: Option<u32>,
}

/// Why a pending batch was set aside instead of sealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rejection {
    /// A symlink, directory or other non-regular file.
    NotRegularFile,
    /// Owned by another account or writable by others.
    Untrusted,
}

pub(super) enum Taken {
    #[cfg(test)]
    Nothing,
    Batch(PendingBatch),
    Rejected {
        rejection: Rejection,
        account: String,
    },
}

enum ReadFailure {
    Rejected(Rejection),
    Retry(String),
}

impl Rejection {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NotRegularFile => "not-a-regular-file",
            Self::Untrusted => "untrusted-owner-or-mode",
        }
    }
}

pub(super) fn should_abort_claim_error(protected: bool, state_dir: &Path) -> bool {
    !protected || has_pending_batch(state_dir)
}

pub(super) fn has_pending_batch(state_dir: &Path) -> bool {
    entry_exists(&pending_path(state_dir, HOOK_OFFLINE_SPOOL_FILE))
}

pub(super) fn read_and_validate_pending(
    state_dir: &Path,
    protected: bool,
    cap: u64,
) -> Result<Taken, String> {
    match read_pending(state_dir, protected, cap) {
        Ok(batch) => Ok(Taken::Batch(batch)),
        Err(ReadFailure::Retry(error)) => Err(error),
        Err(ReadFailure::Rejected(rejection)) => {
            let account = match owner::read(state_dir, protected) {
                Ok(OwnerRead::Present(account)) => account,
                _ => String::new(),
            };
            quarantine(state_dir)?;
            Ok(Taken::Rejected { rejection, account })
        }
    }
}

/// The batch a pass works on: one already pending from an earlier pass, or the live spool claimed
/// now. A batch that cannot be trusted is quarantined so it never blocks the spool.
#[cfg(test)]
pub(super) fn take_batch_with_budget(
    state_dir: &Path,
    protected: bool,
    budget: IngestBudget,
    pass_offset: usize,
) -> Result<Taken, String> {
    if !has_pending_batch(state_dir) {
        owner::clear(state_dir)?;
        if !claim_spool(state_dir, protected, budget, pass_offset)? {
            return Ok(Taken::Nothing);
        }
    }
    read_and_validate_pending(state_dir, protected, budget.cap_bytes)
}

#[cfg(test)]
pub(super) fn take_batch(state_dir: &Path, protected: bool, cap: u64) -> Result<Taken, String> {
    let mut budget = super::default_test_budget();
    budget.cap_bytes = cap;
    take_batch_with_budget(state_dir, protected, budget, 0)
}

/// Removes a fully sealed batch.
pub(super) fn clear_batch(state_dir: &Path) -> Result<(), String> {
    for name in [HOOK_OFFLINE_SPOOL_FILE, HOOK_OFFLINE_DROPS_FILE] {
        match std::fs::remove_file(pending_path(state_dir, name)) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("GRDR-DAEM-0002: clear offline hook batch: {err}")),
        }
    }
    owner::clear(state_dir)?;
    sync_parent_dir(state_dir).map_err(|e| format!("GRDR-DAEM-0002: {e}"))
}

pub(super) fn pending_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join(format!("{name}.{PENDING_SUFFIX}"))
}

pub(super) fn plan_candidates(
    state_dir: &Path,
    protected: bool,
    budget: IngestBudget,
    cursor: &mut DropboxScanCursor,
    deadline: Instant,
) -> Result<Vec<BucketCandidate>, String> {
    if !protected {
        return Ok(vec![BucketCandidate {
            path: offline_spool_root(Profile::User, state_dir),
            owner_key: String::new(),
            expected_owner: None,
            kind: BucketKind::DropboxRoot,
        }]);
    }
    let root = offline_spool_root(Profile::Protected, state_dir);
    plan_protected_candidates(&root, budget, cursor, deadline)
}

pub(super) fn claim_from_candidate(
    candidate: &BucketCandidate,
    state_dir: &Path,
    protected: bool,
) -> Result<Option<String>, String> {
    let expectation = if !protected {
        ClaimOwnerExpectation::Any
    } else if candidate.kind == BucketKind::DropboxRoot {
        ClaimOwnerExpectation::ClaimFileOwner
    } else if let Some(ref expected) = candidate.expected_owner {
        ClaimOwnerExpectation::Bucket(expected)
    } else {
        return Err("GRDR-DAEM-0002: protected bucket missing expected owner".to_owned());
    };
    let Some(verified_owner) = claim_spool_dir_entries_verified(
        &candidate.path,
        state_dir,
        LOCK_WAIT,
        &format!("{HOOK_OFFLINE_SPOOL_FILE}.{PENDING_SUFFIX}"),
        &format!("{HOOK_OFFLINE_DROPS_FILE}.{PENDING_SUFFIX}"),
        protected,
        candidate.kind == BucketKind::Fallback,
        &expectation,
    )
    .map_err(|e| format!("GRDR-DAEM-0002: {e}"))?
    else {
        return Ok(None);
    };
    if protected {
        owner::save(state_dir, true, &verified_owner)?;
    }
    Ok(Some(verified_owner))
}

fn entry_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

#[cfg(test)]
fn claim_spool(
    state_dir: &Path,
    protected: bool,
    budget: IngestBudget,
    pass_offset: usize,
) -> Result<bool, String> {
    let started = Instant::now();
    let pass_budget = Duration::from_millis(budget.pass_budget_ms);
    let deadline = started.checked_add(pass_budget).unwrap_or(started);
    let mut cursor = DropboxScanCursor::AtStart { cycle: pass_offset };
    let candidates = plan_candidates(state_dir, protected, budget, &mut cursor, deadline)?;
    let mut deferred_error: Option<String> = None;
    for candidate in &candidates {
        if Instant::now() >= deadline {
            break;
        }
        match claim_from_candidate(candidate, state_dir, protected) {
            Ok(Some(_)) => return Ok(true),
            Ok(None) => {}
            Err(err) => {
                if should_abort_claim_error(protected, state_dir) {
                    return Err(err);
                }
                tracing::warn!(%err, "skipping protected hook spool bucket during claim scan");
                if deferred_error.is_none() {
                    deferred_error = Some(err);
                }
            }
        }
    }
    match deferred_error {
        Some(err) => Err(err),
        None => Ok(false),
    }
}

fn read_pending(state_dir: &Path, protected: bool, cap: u64) -> Result<PendingBatch, ReadFailure> {
    let spool_cap = cap.saturating_add(HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES);
    let (bytes, truncated, _spool_uid) = read_trusted(
        &pending_path(state_dir, HOOK_OFFLINE_SPOOL_FILE),
        spool_cap,
        protected,
    )?;
    let drops_path = pending_path(state_dir, HOOK_OFFLINE_DROPS_FILE);
    let dropped_by_shim = if entry_exists(&drops_path) {
        let (raw, _, _) = read_trusted(&drops_path, HOOK_OFFLINE_DROPS_MAX_BYTES, protected)?;
        String::from_utf8_lossy(&raw)
            .trim()
            .parse::<u64>()
            .unwrap_or(0)
    } else {
        0
    };
    let (account, owner_error) = match owner::read(state_dir, protected) {
        Ok(OwnerRead::Present(acct)) => (Some(acct), None),
        Ok(OwnerRead::Missing) => (None, None),
        Err(err) => (None, Some(err)),
    };
    Ok(PendingBatch {
        account,
        owner_error,
        bytes,
        truncated,
        dropped_by_shim,
        #[cfg(unix)]
        spool_uid: _spool_uid,
    })
}

fn read_trusted(
    path: &Path,
    cap: u64,
    protected: bool,
) -> Result<(Vec<u8>, bool, Option<u32>), ReadFailure> {
    let regular = |p: &Path| {
        std::fs::symlink_metadata(p)
            .is_ok_and(|m| !is_symlink_or_reparse(&m) && m.file_type().is_file())
    };
    if check_no_ancestor_symlinks(path).is_err() || !regular(path) {
        return Err(ReadFailure::Rejected(Rejection::NotRegularFile));
    }
    let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600).map_err(|e| {
        if regular(path) {
            ReadFailure::Retry(format!("GRDR-DAEM-0002: open offline hook batch: {e}"))
        } else {
            ReadFailure::Rejected(Rejection::NotRegularFile)
        }
    })?;
    let owner_uid = check_open_file(&file, protected)?;
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| ReadFailure::Retry(format!("GRDR-DAEM-0002: read offline hook batch: {e}")))?;
    let limit = usize::try_from(cap).unwrap_or(usize::MAX);
    let truncated = bytes.len() > limit;
    bytes.truncate(limit);
    Ok((bytes, truncated, owner_uid))
}

fn check_open_file(file: &File, protected: bool) -> Result<Option<u32>, ReadFailure> {
    let meta = file
        .metadata()
        .map_err(|_| ReadFailure::Rejected(Rejection::NotRegularFile))?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(ReadFailure::Rejected(Rejection::NotRegularFile));
    }
    verify_open_dropbox_claim_file_trust(file, protected)
        .map_err(|_| ReadFailure::Rejected(Rejection::Untrusted))?;
    #[cfg(windows)]
    if protected {
        verify_open_file_trust(file, false)
            .map_err(|_| ReadFailure::Rejected(Rejection::Untrusted))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Ok(Some(meta.uid()))
    }
    #[cfg(not(unix))]
    {
        Ok(None)
    }
}

/// Renames the pending batch to a unique quarantine name and clears ambient owner/progress state.
pub(super) fn quarantine(state_dir: &Path) -> Result<(), String> {
    let stamp = uuid::Uuid::now_v7().simple().to_string();
    for name in [HOOK_OFFLINE_SPOOL_FILE, HOOK_OFFLINE_DROPS_FILE] {
        let pending = pending_path(state_dir, name);
        if !entry_exists(&pending) {
            continue;
        }
        let target = state_dir.join(format!("{name}.{REJECTED_SUFFIX}-{stamp}"));
        std::fs::rename(&pending, &target)
            .map_err(|e| format!("GRDR-DAEM-0002: quarantine offline hook batch: {e}"))?;
    }
    owner::clear(state_dir)?;
    progress::clear(state_dir)?;
    sync_parent_dir(state_dir).map_err(|e| format!("GRDR-DAEM-0002: {e}"))
}
