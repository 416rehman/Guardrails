// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Session-start baseline copy: cheap filesystem clones where safely supported (Linux `FICLONE`
//! and macOS APFS `fclonefileat` through `rustix`), falling back elsewhere to eager copies of
//! only what git cannot restore.
//!
//! Windows note (docs/design/16 Risks): NTFS has no copy-on-write clone, VSS requires elevation,
//! and ReFS Dev Drive `FSCTL_DUPLICATE_EXTENTS_TO_FILE` requires an isolated `unsafe`
//! `DeviceIoControl` wrapper outside `grdr-store-local` (which inherits `unsafe_code = "forbid"`).
//! Until an isolated OS adapter provides that wrapper, Windows uses the git-unrecoverable eager
//! fallback directly.

use std::collections::BTreeMap;
use std::path::Path;

use grdr_schema::limits::WorkspaceBaselineLimits;

use super::blobs::{BlobDir, PutOutcome};
use super::error::BaselineError;
use super::fs_safety::{FileIdentity, verify_under_root_nofollow};
use super::git_dirty::git_unrecoverable_keys;
use super::paths::{absolute_of, path_key};
use super::records::{BaselineCopy, BaselineCopyStrategy, FileRecord};

#[cfg(any(
    all(
        target_os = "linux",
        not(any(target_arch = "sparc", target_arch = "sparc64"))
    ),
    target_os = "macos"
))]
use {
    super::blobs::{BLOB_TEMP_PREFIX, io_error, temp_name},
    super::fs_safety::file_identity,
    crate::fs_hardening::{open_nofollow_read, sync_parent_dir},
    std::fs,
    std::io,
};

#[cfg(any(
    all(
        target_os = "linux",
        not(any(target_arch = "sparc", target_arch = "sparc64"))
    ),
    target_os = "macos"
))]
enum CloneAttempt {
    Cloned,
    Unsupported,
    SourceChanged,
}

pub(crate) fn populate_session_start_blobs(
    root: &Path,
    blobs: &BlobDir,
    limits: &WorkspaceBaselineLimits,
    files: &mut BTreeMap<String, FileRecord>,
    identities: &BTreeMap<String, FileIdentity>,
) -> Result<BaselineCopyStrategy, BaselineError> {
    let mut used_bytes: u64 = 0;

    if try_clone_workspace(root, blobs, limits, files, identities, &mut used_bytes)? {
        return Ok(BaselineCopyStrategy::Clone);
    }

    let Some(dirty_keys) = git_unrecoverable_keys(root, limits.manifest_max_bytes) else {
        return Ok(BaselineCopyStrategy::None);
    };
    for (rel, record) in files.iter_mut() {
        if !dirty_keys.contains(&path_key(rel)) {
            continue;
        }
        if record.size > limits.file_max_bytes {
            continue;
        }
        let abs = absolute_of(root, rel);
        verify_under_root_nofollow(root, &abs)?;
        if blobs.has_verified_blob(&record.sha256, limits.file_max_bytes)? {
            record.baseline_copy = Some(BaselineCopy::Eager);
            continue;
        }
        let remaining = limits.snapshot_max_bytes.saturating_sub(used_bytes);
        if record.size > remaining {
            continue;
        }
        let max_copy = limits.file_max_bytes.min(remaining);
        match blobs.put_file(&abs, max_copy, Some(&record.sha256)) {
            Ok(PutOutcome::Stored(stored)) => {
                if !stored.already_existed {
                    used_bytes = used_bytes.saturating_add(stored.size);
                }
                record.baseline_copy = Some(BaselineCopy::Eager);
            }
            Ok(PutOutcome::DigestMismatch) | Err(BaselineError::FileTooLarge { .. }) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(BaselineCopyStrategy::EagerGitUnrecoverable)
}

#[cfg(any(
    all(
        target_os = "linux",
        not(any(target_arch = "sparc", target_arch = "sparc64"))
    ),
    target_os = "macos"
))]
fn try_clone_workspace(
    root: &Path,
    blobs: &BlobDir,
    limits: &WorkspaceBaselineLimits,
    files: &mut BTreeMap<String, FileRecord>,
    identities: &BTreeMap<String, FileIdentity>,
    used_bytes: &mut u64,
) -> Result<bool, BaselineError> {
    // Prefer a non-empty file for the clone probe so a leading 0-byte file does not trigger a
    // false fallback on filesystems that reject zero-length reflink requests.
    let probe_key = files
        .iter()
        .find(|(_, rec)| {
            rec.size > 0
                && rec.size <= limits.file_max_bytes
                && rec.size <= limits.snapshot_max_bytes
        })
        .or_else(|| {
            files.iter().find(|(_, rec)| {
                rec.size <= limits.file_max_bytes && rec.size <= limits.snapshot_max_bytes
            })
        })
        .map(|(rel, _)| rel.clone());
    let Some(probe_rel) = probe_key else {
        return Ok(false);
    };
    let probe_abs = absolute_of(root, &probe_rel);
    verify_under_root_nofollow(root, &probe_abs)?;
    let (probe_sha, probe_size) = match files.get(&probe_rel) {
        Some(rec) => (rec.sha256.clone(), rec.size),
        None => return Ok(false),
    };
    let Some(&probe_id) = identities.get(&probe_rel) else {
        return Ok(false);
    };
    match try_clone_into_blobs(
        blobs,
        &probe_abs,
        &probe_sha,
        probe_size,
        probe_id,
        limits.file_max_bytes,
    )? {
        CloneAttempt::Cloned => {
            *used_bytes = blobs_size_after_insert(blobs, &probe_sha, probe_size, *used_bytes);
            if let Some(rec) = files.get_mut(&probe_rel) {
                rec.baseline_copy = Some(BaselineCopy::Cloned);
            }
        }
        CloneAttempt::Unsupported => return Ok(false),
        CloneAttempt::SourceChanged => return Ok(false),
    }

    for (rel, record) in files.iter_mut() {
        if record.baseline_copy.is_some() || record.size > limits.file_max_bytes {
            continue;
        }
        let abs = absolute_of(root, rel);
        verify_under_root_nofollow(root, &abs)?;
        if blobs.has_verified_blob(&record.sha256, limits.file_max_bytes)? {
            record.baseline_copy = Some(BaselineCopy::Cloned);
            continue;
        }
        let remaining = limits.snapshot_max_bytes.saturating_sub(*used_bytes);
        if record.size > remaining {
            continue;
        }
        let Some(&expected_id) = identities.get(rel) else {
            continue;
        };
        match try_clone_into_blobs(
            blobs,
            &abs,
            &record.sha256,
            record.size,
            expected_id,
            limits.file_max_bytes,
        )? {
            CloneAttempt::Cloned => {
                *used_bytes = used_bytes.saturating_add(record.size);
                record.baseline_copy = Some(BaselineCopy::Cloned);
            }
            CloneAttempt::Unsupported | CloneAttempt::SourceChanged => {}
        }
    }
    Ok(true)
}

#[cfg(not(any(
    all(
        target_os = "linux",
        not(any(target_arch = "sparc", target_arch = "sparc64"))
    ),
    target_os = "macos"
)))]
fn try_clone_workspace(
    _root: &Path,
    _blobs: &BlobDir,
    _limits: &WorkspaceBaselineLimits,
    _files: &mut BTreeMap<String, FileRecord>,
    _identities: &BTreeMap<String, FileIdentity>,
    _used_bytes: &mut u64,
) -> Result<bool, BaselineError> {
    Ok(false)
}

#[cfg(any(
    all(
        target_os = "linux",
        not(any(target_arch = "sparc", target_arch = "sparc64"))
    ),
    target_os = "macos"
))]
fn blobs_size_after_insert(blobs: &BlobDir, _sha256: &str, size: u64, used_bytes: u64) -> u64 {
    let _ = blobs;
    used_bytes.saturating_add(size)
}

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "sparc", target_arch = "sparc64"))
))]
fn try_clone_into_blobs(
    blobs: &BlobDir,
    src_path: &Path,
    sha256: &str,
    expected_size: u64,
    expected_id: FileIdentity,
    max_bytes: u64,
) -> Result<CloneAttempt, BaselineError> {
    let src = open_nofollow_read(src_path).map_err(|err| io_error("open", src_path, &err))?;
    let pre_meta = src
        .metadata()
        .map_err(|err| io_error("stat", src_path, &err))?;
    if file_identity(&pre_meta) != expected_id || pre_meta.len() != expected_size {
        return Ok(CloneAttempt::SourceChanged);
    }
    let tmp_path = blobs.dir().join(temp_name(BLOB_TEMP_PREFIX)?);
    let tmp = super::blobs::create_new_private(&tmp_path)
        .map_err(|err| io_error("create", &tmp_path, &err))?;
    if rustix::fs::ioctl_ficlone(&tmp, &src).is_err() {
        drop(tmp);
        let _ = fs::remove_file(&tmp_path);
        return Ok(CloneAttempt::Unsupported);
    }
    let post_src = src
        .metadata()
        .map_err(|err| io_error("stat", src_path, &err))?;
    let tmp_meta = tmp
        .metadata()
        .map_err(|err| io_error("stat", &tmp_path, &err))?;
    if file_identity(&post_src) != expected_id || tmp_meta.len() != expected_size {
        drop(tmp);
        let _ = fs::remove_file(&tmp_path);
        return Ok(CloneAttempt::SourceChanged);
    }
    tmp.sync_all()
        .map_err(|err| io_error("sync", &tmp_path, &err))?;
    drop(tmp);
    publish_cloned_blob(blobs, &tmp_path, sha256, max_bytes)
}

#[cfg(target_os = "macos")]
fn try_clone_into_blobs(
    blobs: &BlobDir,
    src_path: &Path,
    sha256: &str,
    expected_size: u64,
    expected_id: FileIdentity,
    max_bytes: u64,
) -> Result<CloneAttempt, BaselineError> {
    use crate::fs_hardening::is_symlink_or_reparse;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let src = open_nofollow_read(src_path).map_err(|err| io_error("open", src_path, &err))?;
    let pre_meta = src
        .metadata()
        .map_err(|err| io_error("stat", src_path, &err))?;
    if file_identity(&pre_meta) != expected_id || pre_meta.len() != expected_size {
        return Ok(CloneAttempt::SourceChanged);
    }
    let dst_dir = fs::File::open(blobs.dir()).map_err(|err| io_error("open", blobs.dir(), &err))?;
    let tmp_leaf = temp_name(BLOB_TEMP_PREFIX)?;
    let tmp_path = blobs.dir().join(&tmp_leaf);
    let flags = rustix::fs::CloneFlags::NOFOLLOW | rustix::fs::CloneFlags::NOOWNERCOPY;
    if rustix::fs::fclonefileat(&src, &dst_dir, tmp_leaf.as_str(), flags).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Ok(CloneAttempt::Unsupported);
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true).custom_flags(libc::O_NOFOLLOW);
    let tmp = opts
        .open(&tmp_path)
        .map_err(|err| io_error("open clone", &tmp_path, &err))?;
    let post_src = src
        .metadata()
        .map_err(|err| io_error("stat", src_path, &err))?;
    let tmp_meta = tmp
        .metadata()
        .map_err(|err| io_error("stat", &tmp_path, &err))?;
    if is_symlink_or_reparse(&tmp_meta)
        || !tmp_meta.is_file()
        || file_identity(&post_src) != expected_id
        || tmp_meta.len() != expected_size
    {
        drop(tmp);
        let _ = fs::remove_file(&tmp_path);
        return Ok(CloneAttempt::SourceChanged);
    }
    tmp.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|err| io_error("chmod", &tmp_path, &err))?;
    tmp.sync_all()
        .map_err(|err| io_error("sync", &tmp_path, &err))?;
    drop(tmp);
    publish_cloned_blob(blobs, &tmp_path, sha256, max_bytes)
}

#[cfg(any(
    all(
        target_os = "linux",
        not(any(target_arch = "sparc", target_arch = "sparc64"))
    ),
    target_os = "macos"
))]
fn publish_cloned_blob(
    blobs: &BlobDir,
    tmp_path: &Path,
    sha256: &str,
    max_bytes: u64,
) -> Result<CloneAttempt, BaselineError> {
    let target = blobs.path_of(sha256)?;
    match fs::symlink_metadata(&target) {
        Ok(_) => {
            let _ = fs::remove_file(tmp_path);
            let _ = blobs.has_verified_blob(sha256, max_bytes)?;
            Ok(CloneAttempt::Cloned)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Err(err) = fs::rename(tmp_path, &target) {
                let _ = fs::remove_file(tmp_path);
                return Err(io_error("store clone", &target, &err));
            }
            sync_parent_dir(&target).map_err(BaselineError::Io)?;
            Ok(CloneAttempt::Cloned)
        }
        Err(err) => {
            let _ = fs::remove_file(tmp_path);
            Err(io_error("inspect", &target, &err))
        }
    }
}
