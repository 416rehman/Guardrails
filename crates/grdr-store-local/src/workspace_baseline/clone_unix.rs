// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Linux (`FICLONE`) and macOS APFS (`fclonefileat`) session-start file cloning through safe
//! `rustix` wrappers, with identity/ctime and SHA-256 verification before publishing into blobs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use grdr_crypto::Sha256Hasher;
use grdr_schema::limits::WorkspaceBaselineLimits;

use super::blobs::{BLOB_TEMP_PREFIX, BlobDir, io_error, temp_name};
use super::clone::copy_one_eager;
use super::error::BaselineError;
use super::fs_safety::{FileIdentity, file_identity, verify_under_root_nofollow};
use super::paths::{absolute_of, path_key};
use super::records::{BaselineCopy, FileRecord};
use crate::fs_hardening::{open_nofollow_read, sync_parent_dir};

enum CloneAttempt {
    Cloned,
    Unsupported,
    SourceChanged,
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper carries snapshot state without extra wrapper allocation"
)]
pub(super) fn try_clone_workspace(
    root: &Path,
    blobs: &BlobDir,
    limits: &WorkspaceBaselineLimits,
    baseline_budget: u64,
    files: &mut BTreeMap<String, FileRecord>,
    identities: &BTreeMap<String, FileIdentity>,
    dirty_keys: Option<&BTreeSet<String>>,
    used_bytes: &mut u64,
) -> Result<bool, BaselineError> {
    // Prioritize dirty/untracked files over clean tracked files and prefer non-empty files for
    // the clone probe so a leading 0-byte file does not trigger a false fallback.
    let mut order: Vec<String> = files.keys().cloned().collect();
    order.sort_by_key(|rel| {
        let is_dirty = dirty_keys.is_some_and(|keys| keys.contains(&path_key(rel)));
        let is_empty = files.get(rel).is_none_or(|rec| rec.size == 0);
        (!is_dirty, is_empty, rel.clone())
    });

    let mut probed = false;
    for probe_rel in &order {
        let Some((probe_sha, probe_size)) = files
            .get(probe_rel)
            .filter(|rec| rec.size <= limits.file_max_bytes && rec.size <= baseline_budget)
            .map(|rec| (rec.sha256.clone(), rec.size))
        else {
            continue;
        };
        let Some(&probe_id) = identities.get(probe_rel) else {
            continue;
        };
        let probe_abs = absolute_of(root, probe_rel);
        verify_under_root_nofollow(root, &probe_abs)?;
        match try_clone_into_blobs(
            blobs,
            &probe_abs,
            &probe_sha,
            probe_size,
            probe_id,
            limits.file_max_bytes,
        )? {
            CloneAttempt::Cloned => {
                *used_bytes = used_bytes.saturating_add(probe_size);
                if let Some(rec) = files.get_mut(probe_rel) {
                    rec.baseline_copy = Some(BaselineCopy::Cloned);
                }
                probed = true;
                break;
            }
            CloneAttempt::Unsupported => return Ok(false),
            CloneAttempt::SourceChanged => continue,
        }
    }
    if !probed {
        return Ok(false);
    }

    for rel in order {
        let Some(record) = files.get_mut(&rel) else {
            continue;
        };
        if record.baseline_copy.is_some() || record.size > limits.file_max_bytes {
            continue;
        }
        let abs = absolute_of(root, &rel);
        verify_under_root_nofollow(root, &abs)?;
        if blobs.has_verified_blob(&record.sha256, limits.file_max_bytes)? {
            record.baseline_copy = Some(BaselineCopy::Cloned);
            continue;
        }
        let remaining = baseline_budget.saturating_sub(*used_bytes);
        if record.size > remaining {
            continue;
        }
        let Some(&expected_id) = identities.get(&rel) else {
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
            CloneAttempt::Unsupported => {
                copy_one_eager(
                    root,
                    blobs,
                    limits.file_max_bytes,
                    baseline_budget,
                    &rel,
                    record,
                    used_bytes,
                )?;
            }
            CloneAttempt::SourceChanged => {}
        }
    }
    Ok(true)
}

fn verify_cloned_digest(
    file: &mut fs::File,
    path: &Path,
    expected_sha256: &str,
    expected_size: u64,
) -> Result<bool, BaselineError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|err| io_error("seek clone", path, &err))?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0u8; 8_192];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| io_error("read clone", path, &err))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > expected_size {
            return Ok(false);
        }
        if let Some(slice) = buf.get(..n) {
            hasher.update(slice);
        }
    }
    Ok(total == expected_size && hasher.finalize_hex() == expected_sha256)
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
    let mut tmp = super::blobs::create_new_private_rw(&tmp_path)
        .map_err(|err| io_error("create", &tmp_path, &err))?;
    let mut guard = TempFileGuard::new(tmp_path.clone());
    if rustix::fs::ioctl_ficlone(&tmp, &src).is_err() {
        return Ok(CloneAttempt::Unsupported);
    }
    let post_src = src
        .metadata()
        .map_err(|err| io_error("stat", src_path, &err))?;
    let tmp_meta = tmp
        .metadata()
        .map_err(|err| io_error("stat", &tmp_path, &err))?;
    if file_identity(&post_src) != expected_id || tmp_meta.len() != expected_size {
        return Ok(CloneAttempt::SourceChanged);
    }
    if !verify_cloned_digest(&mut tmp, &tmp_path, sha256, expected_size)? {
        return Ok(CloneAttempt::SourceChanged);
    }
    tmp.sync_all()
        .map_err(|err| io_error("sync", &tmp_path, &err))?;
    drop(tmp);
    publish_cloned_blob(blobs, &mut guard, sha256, max_bytes)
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
    let mut dir_opts = fs::OpenOptions::new();
    dir_opts
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
    let dst_dir = dir_opts
        .open(blobs.dir())
        .map_err(|err| io_error("open", blobs.dir(), &err))?;
    let tmp_leaf = temp_name(BLOB_TEMP_PREFIX)?;
    let tmp_path = blobs.dir().join(&tmp_leaf);
    let mut guard = TempFileGuard::new(tmp_path.clone());
    let flags = rustix::fs::CloneFlags::NOFOLLOW | rustix::fs::CloneFlags::NOOWNERCOPY;
    if rustix::fs::fclonefileat(&src, &dst_dir, tmp_leaf.as_str(), flags).is_err() {
        return Ok(CloneAttempt::Unsupported);
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true).custom_flags(libc::O_NOFOLLOW);
    let mut tmp = opts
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
        return Ok(CloneAttempt::SourceChanged);
    }
    if !verify_cloned_digest(&mut tmp, &tmp_path, sha256, expected_size)? {
        return Ok(CloneAttempt::SourceChanged);
    }
    if tmp
        .set_permissions(fs::Permissions::from_mode(0o600))
        .is_err()
    {
        return Ok(CloneAttempt::Unsupported);
    }
    tmp.sync_all()
        .map_err(|err| io_error("sync", &tmp_path, &err))?;
    drop(tmp);
    publish_cloned_blob(blobs, &mut guard, sha256, max_bytes)
}

fn publish_cloned_blob(
    blobs: &BlobDir,
    guard: &mut TempFileGuard,
    sha256: &str,
    max_bytes: u64,
) -> Result<CloneAttempt, BaselineError> {
    let target = blobs.path_of(sha256)?;
    match fs::symlink_metadata(&target) {
        Ok(_) => {
            if !blobs.has_verified_blob(sha256, max_bytes)? {
                return Ok(CloneAttempt::SourceChanged);
            }
            Ok(CloneAttempt::Cloned)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::rename(&guard.path, &target)
                .map_err(|err| io_error("store clone", &target, &err))?;
            guard.disarm();
            sync_parent_dir(&target).map_err(BaselineError::Io)?;
            Ok(CloneAttempt::Cloned)
        }
        Err(err) => Err(io_error("inspect", &target, &err)),
    }
}
