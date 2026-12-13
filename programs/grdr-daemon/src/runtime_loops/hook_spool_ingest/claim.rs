// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Taking the shim's offline spool as one pending batch, reading it as an untrusted claim, and
//! clearing or quarantining it afterwards.

use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(windows)]
use grdr_peer_os::fs_open::verify_open_file_trust;
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_file, sync_parent_dir,
};
use grdr_peer_os::hook_spool_fs::{claim_spool_dir_entries, verify_open_dropbox_claim_file_trust};
use grdr_store_local::fs_hardening::is_symlink_or_reparse;
use grdr_wire::hook_spool::{
    HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_DROPS_MAX_BYTES, HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES,
    HOOK_OFFLINE_SPOOL_FILE, offline_spool_root,
};
use grdr_wire::peer_auth::Profile;

const PENDING_SUFFIX: &str = "ingest";
const REJECTED_SUFFIX: &str = "rejected";
/// How long a pass waits for a shim that is appending; a busy spool is left for the next pass.
pub(super) const LOCK_WAIT: Duration = Duration::from_millis(250);

/// The pending batch as read, capped at the spool cap plus the rotate overhead.
pub(super) struct PendingBatch {
    pub(super) bytes: Vec<u8>,
    pub(super) truncated: bool,
    pub(super) dropped_by_shim: u64,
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
    Nothing,
    Batch(PendingBatch),
    Rejected(Rejection),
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

/// The batch a pass works on: one already pending from an earlier pass, or the live spool claimed
/// now. A batch that cannot be trusted is quarantined so it never blocks the spool.
pub(super) fn take_batch(state_dir: &Path, protected: bool, cap: u64) -> Result<Taken, String> {
    let pending_spool = pending_path(state_dir, HOOK_OFFLINE_SPOOL_FILE);
    if !entry_exists(&pending_spool) && !claim_spool(state_dir, protected)? {
        return Ok(Taken::Nothing);
    }
    match read_pending(state_dir, protected, cap) {
        Ok(batch) => Ok(Taken::Batch(batch)),
        Err(ReadFailure::Retry(error)) => Err(error),
        Err(ReadFailure::Rejected(rejection)) => {
            quarantine(state_dir)?;
            Ok(Taken::Rejected(rejection))
        }
    }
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
    sync_parent_dir(state_dir).map_err(|e| format!("GRDR-DAEM-0002: {e}"))
}

pub(super) fn pending_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join(format!("{name}.{PENDING_SUFFIX}"))
}

fn entry_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Moves the live spool and its drop counter aside under the shim's lock, so a shim that runs
/// meanwhile starts a fresh file.
fn claim_candidates(state_dir: &Path, protected: bool) -> Result<Vec<PathBuf>, String> {
    if !protected {
        return Ok(vec![offline_spool_root(Profile::User, state_dir)]);
    }
    let root = offline_spool_root(Profile::Protected, state_dir);
    let meta = match std::fs::symlink_metadata(&root) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(format!(
                "GRDR-DAEM-0002: stat protected hook spool dropbox: {err}"
            ));
        }
    };
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
        return Err(
            "GRDR-DAEM-0002: protected hook spool dropbox is not a regular directory".into(),
        );
    }
    let mut subdirs = Vec::new();
    let entries = std::fs::read_dir(&root)
        .map_err(|e| format!("GRDR-DAEM-0002: scan protected hook spool dropbox: {e}"))?;
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        let Ok(entry_meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse(&entry_meta) || !entry_meta.file_type().is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.is_empty()
            || name_str.starts_with('.')
            || name_str.contains('/')
            || name_str.contains('\\')
        {
            continue;
        }
        subdirs.push(path);
    }
    subdirs.sort();
    subdirs.push(root);
    Ok(subdirs)
}

fn claim_from_dir(source_dir: &Path, state_dir: &Path, protected: bool) -> Result<bool, String> {
    claim_spool_dir_entries(
        source_dir,
        state_dir,
        LOCK_WAIT,
        &format!("{HOOK_OFFLINE_SPOOL_FILE}.{PENDING_SUFFIX}"),
        &format!("{HOOK_OFFLINE_DROPS_FILE}.{PENDING_SUFFIX}"),
        protected,
    )
    .map_err(|e| format!("GRDR-DAEM-0002: {e}"))
}

fn claim_spool(state_dir: &Path, protected: bool) -> Result<bool, String> {
    let candidates = claim_candidates(state_dir, protected)?;
    let mut deferred_error: Option<String> = None;
    for source_dir in candidates {
        match claim_from_dir(&source_dir, state_dir, protected) {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(err) => {
                if !protected {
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
    let (bytes, truncated) = read_trusted(
        &pending_path(state_dir, HOOK_OFFLINE_SPOOL_FILE),
        spool_cap,
        protected,
    )?;
    let drops_path = pending_path(state_dir, HOOK_OFFLINE_DROPS_FILE);
    let dropped_by_shim = if entry_exists(&drops_path) {
        let (raw, _) = read_trusted(&drops_path, HOOK_OFFLINE_DROPS_MAX_BYTES, protected)?;
        String::from_utf8_lossy(&raw)
            .trim()
            .parse::<u64>()
            .unwrap_or(0)
    } else {
        0
    };
    Ok(PendingBatch {
        bytes,
        truncated,
        dropped_by_shim,
    })
}

fn read_trusted(path: &Path, cap: u64, protected: bool) -> Result<(Vec<u8>, bool), ReadFailure> {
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
    check_open_file(&file, protected)?;
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| ReadFailure::Retry(format!("GRDR-DAEM-0002: read offline hook batch: {e}")))?;
    let limit = usize::try_from(cap).unwrap_or(usize::MAX);
    let truncated = bytes.len() > limit;
    bytes.truncate(limit);
    Ok((bytes, truncated))
}

fn check_open_file(file: &File, protected: bool) -> Result<(), ReadFailure> {
    let is_file = file
        .metadata()
        .is_ok_and(|m| !is_symlink_or_reparse(&m) && m.is_file());
    if !is_file {
        return Err(ReadFailure::Rejected(Rejection::NotRegularFile));
    }
    verify_open_dropbox_claim_file_trust(file, protected)
        .map_err(|_| ReadFailure::Rejected(Rejection::Untrusted))?;
    #[cfg(windows)]
    if protected {
        verify_open_file_trust(file, false)
            .map_err(|_| ReadFailure::Rejected(Rejection::Untrusted))?;
    }
    Ok(())
}

/// Renames the pending batch to a unique quarantine name, never following a link.
fn quarantine(state_dir: &Path) -> Result<(), String> {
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
    sync_parent_dir(state_dir).map_err(|e| format!("GRDR-DAEM-0002: {e}"))
}
