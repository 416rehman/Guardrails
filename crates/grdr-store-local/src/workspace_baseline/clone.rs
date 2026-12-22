// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Session-start baseline copy: cheap filesystem clones where safely supported (Linux `FICLONE`
//! and macOS APFS `fclonefileat` through `rustix` in `clone_unix`), falling back elsewhere to
//! eager copies of only what git cannot restore (or all eligible files within headroom in non-git
//! workspaces).
//!
//! Windows note (docs/design/16 Risks): NTFS has no copy-on-write clone, VSS requires elevation,
//! and ReFS Dev Drive `FSCTL_DUPLICATE_EXTENTS_TO_FILE` requires an isolated `unsafe`
//! `DeviceIoControl` wrapper outside `grdr-store-local` (which inherits `unsafe_code = "forbid"`).
//! Until an isolated OS adapter provides that wrapper, Windows uses the eager fallback directly.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use grdr_schema::limits::WorkspaceBaselineLimits;

use super::blobs::{BlobDir, PutOutcome};
use super::error::BaselineError;
use super::fs_safety::{FileIdentity, verify_under_root_nofollow};
use super::git_dirty::GitStatusOutcome;
use super::paths::{absolute_of, path_key};
use super::records::{BaselineCopy, BaselineCopyStrategy, FileRecord};

/// Reserves half of `snapshot_max_bytes` for copy-on-first-write captures and pre-restore backups.
const BASELINE_HEADROOM_DIVISOR: u64 = 2;

pub(crate) fn populate_session_start_blobs(
    root: &Path,
    blobs: &BlobDir,
    limits: &WorkspaceBaselineLimits,
    files: &mut BTreeMap<String, FileRecord>,
    identities: &BTreeMap<String, FileIdentity>,
    git_outcome: &GitStatusOutcome,
) -> Result<BaselineCopyStrategy, BaselineError> {
    let baseline_budget = limits.snapshot_max_bytes / BASELINE_HEADROOM_DIVISOR;
    let mut used_bytes: u64 = 0;
    let mut written_digests = BTreeSet::new();
    let dirty_keys = match git_outcome {
        GitStatusOutcome::GitWorkTree(keys) => Some(keys),
        GitStatusOutcome::NotAGitRepo | GitStatusOutcome::UnavailableOrUnsafe => None,
    };

    if try_clone_workspace(
        root,
        blobs,
        limits,
        baseline_budget,
        files,
        identities,
        dirty_keys,
        &mut written_digests,
        &mut used_bytes,
    )? {
        return Ok(BaselineCopyStrategy::Clone);
    }

    match git_outcome {
        GitStatusOutcome::GitWorkTree(keys) => {
            eager_copy_matching(
                root,
                blobs,
                limits,
                baseline_budget,
                files,
                Some(keys),
                &mut written_digests,
                &mut used_bytes,
            )?;
            Ok(BaselineCopyStrategy::EagerGitUnrecoverable)
        }
        GitStatusOutcome::NotAGitRepo => {
            eager_copy_matching(
                root,
                blobs,
                limits,
                baseline_budget,
                files,
                None,
                &mut written_digests,
                &mut used_bytes,
            )?;
            Ok(BaselineCopyStrategy::Eager)
        }
        GitStatusOutcome::UnavailableOrUnsafe => Ok(BaselineCopyStrategy::None),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper carries snapshot staging state"
)]
fn eager_copy_matching(
    root: &Path,
    blobs: &BlobDir,
    limits: &WorkspaceBaselineLimits,
    baseline_budget: u64,
    files: &mut BTreeMap<String, FileRecord>,
    only_keys: Option<&BTreeSet<String>>,
    written_digests: &mut BTreeSet<String>,
    used_bytes: &mut u64,
) -> Result<(), BaselineError> {
    for (rel, record) in files.iter_mut() {
        if record.baseline_copy.is_some() || record.size > limits.file_max_bytes {
            continue;
        }
        if let Some(keys) = only_keys
            && !keys.contains(&path_key(rel))
        {
            continue;
        }
        copy_one_eager(
            root,
            blobs,
            limits.file_max_bytes,
            baseline_budget,
            rel,
            record,
            written_digests,
            used_bytes,
        )?;
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper carries snapshot staging state"
)]
pub(super) fn copy_one_eager(
    root: &Path,
    blobs: &BlobDir,
    file_max_bytes: u64,
    baseline_budget: u64,
    rel: &str,
    record: &mut FileRecord,
    written_digests: &mut BTreeSet<String>,
    used_bytes: &mut u64,
) -> Result<(), BaselineError> {
    let abs = absolute_of(root, rel);
    verify_under_root_nofollow(root, &abs)?;
    if written_digests.contains(&record.sha256) {
        record.baseline_copy = Some(BaselineCopy::Eager);
        return Ok(());
    }
    if blobs.has_verified_blob(&record.sha256, file_max_bytes)? {
        written_digests.insert(record.sha256.clone());
        record.baseline_copy = Some(BaselineCopy::Eager);
        return Ok(());
    }
    let remaining = baseline_budget.saturating_sub(*used_bytes);
    if record.size > remaining {
        return Ok(());
    }
    let max_copy = file_max_bytes.min(remaining);
    match blobs.put_file(&abs, max_copy, Some(&record.sha256)) {
        Ok(PutOutcome::Stored(stored)) => {
            if !stored.already_existed {
                *used_bytes = used_bytes.saturating_add(stored.size);
            }
            written_digests.insert(stored.sha256);
            record.baseline_copy = Some(BaselineCopy::Eager);
        }
        Ok(PutOutcome::DigestMismatch) | Err(BaselineError::FileTooLarge { .. }) => {}
        Err(err) => return Err(err),
    }
    Ok(())
}

#[cfg(any(
    all(
        target_os = "linux",
        not(any(target_arch = "sparc", target_arch = "sparc64"))
    ),
    target_os = "macos"
))]
use super::clone_unix::try_clone_workspace;

#[cfg(not(any(
    all(
        target_os = "linux",
        not(any(target_arch = "sparc", target_arch = "sparc64"))
    ),
    target_os = "macos"
)))]
#[expect(
    clippy::too_many_arguments,
    reason = "matches platform clone helper signature"
)]
fn try_clone_workspace(
    _root: &Path,
    _blobs: &BlobDir,
    _limits: &WorkspaceBaselineLimits,
    _baseline_budget: u64,
    _files: &mut BTreeMap<String, FileRecord>,
    _identities: &BTreeMap<String, FileIdentity>,
    _dirty_keys: Option<&BTreeSet<String>>,
    _written_digests: &mut BTreeSet<String>,
    _used_bytes: &mut u64,
) -> Result<bool, BaselineError> {
    Ok(false)
}
