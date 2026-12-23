// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Content-addressed prior content of one snapshot.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use grdr_crypto::{Sha256Hasher, fill_random};
use grdr_ports::is_valid_sha256_lower_hex;

use super::error::{BaselineError, redact_id};
use super::fs_safety::{
    FileIdentity, ensure_parent_under_root_nofollow, file_identity, verify_under_root_nofollow,
};
use crate::fs_hardening::{
    OpenReadError, is_symlink_or_reparse, open_nofollow_read_checked, redact_path_label,
    sync_parent_dir,
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const RESTORE_TEMP_PREFIX: &str = ".grdr-restore-";
pub(super) const BLOB_TEMP_PREFIX: &str = ".blob-";
#[cfg(unix)]
const RESTORE_MODE_MASK: u32 = 0o0777;

pub(crate) struct StoredBlob {
    pub sha256: String,
    pub size: u64,
    pub already_existed: bool,
}

pub(crate) enum PutOutcome {
    Stored(StoredBlob),
    DigestMismatch,
}

pub(crate) struct WriteBlobRequest<'a> {
    pub root: &'a Path,
    pub sha256: &'a str,
    pub dest: &'a Path,
    pub expected_size: u64,
    pub file_max_bytes: u64,
    pub mode: Option<u32>,
    pub expected_current: Option<(&'a str, FileIdentity)>,
}

pub(crate) struct BlobDir {
    dir: PathBuf,
}

pub(crate) fn io_error(context: &str, path: &Path, err: &io::Error) -> BaselineError {
    BaselineError::Io(format!("{context} {}: {err}", redact_path_label(path)))
}

pub(super) fn temp_name(prefix: &str) -> Result<String, BaselineError> {
    let mut nonce = [0u8; 8];
    fill_random(&mut nonce).map_err(|err| BaselineError::Io(format!("entropy failed: {err}")))?;
    Ok(format!("{prefix}{:016x}.tmp", u64::from_le_bytes(nonce)))
}

pub(super) fn create_new_private(path: &Path) -> io::Result<File> {
    create_new_private_with_read(path, false)
}

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "sparc", target_arch = "sparc64"))
))]
pub(super) fn create_new_private_rw(path: &Path) -> io::Result<File> {
    create_new_private_with_read(path, true)
}

fn create_new_private_with_read(path: &Path, read: bool) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).read(read).write(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    opts.open(path)
}

#[cfg(unix)]
fn apply_mode_fd(file: &File, mode: Option<u32>) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    match mode {
        // Strip setuid, setgid, and sticky bits (0o7000) so restore never resurrects privileged modes.
        Some(bits) => file.set_permissions(fs::Permissions::from_mode(bits & RESTORE_MODE_MASK)),
        None => Ok(()),
    }
}

#[cfg(not(unix))]
fn apply_mode_fd(_file: &File, _mode: Option<u32>) -> io::Result<()> {
    Ok(())
}

impl BlobDir {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    #[cfg(any(
        all(
            target_os = "linux",
            not(any(target_arch = "sparc", target_arch = "sparc64"))
        ),
        target_os = "macos"
    ))]
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn path_of(&self, sha256: &str) -> Result<PathBuf, BaselineError> {
        if !is_valid_sha256_lower_hex(sha256) {
            return Err(BaselineError::Record(format!(
                "bad content digest {}",
                redact_id(sha256)
            )));
        }
        Ok(self.dir.join(sha256))
    }

    /// Checks whether blob `sha256` already exists as a regular non-symlink file with matching
    /// content digest.
    pub(crate) fn has_verified_blob(
        &self,
        sha256: &str,
        max_bytes: u64,
    ) -> Result<bool, BaselineError> {
        let target = self.path_of(sha256)?;
        match fs::symlink_metadata(&target) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.is_file() {
                    return Err(BaselineError::UnsafePath(format!(
                        "blob entry {} is not a regular file",
                        redact_id(sha256)
                    )));
                }
                let (existing_sha, _, _) = hash_file(&target, max_bytes)?;
                if existing_sha != sha256 {
                    return Err(BaselineError::Record(format!(
                        "prior content {} is corrupt",
                        redact_id(sha256)
                    )));
                }
                Ok(true)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(io_error("inspect", &target, &err)),
        }
    }

    /// Copies `src` into the store, refusing a file over `max_bytes`. When `expected_sha256` is
    /// given and the copied bytes do not match, deletes the temp file before renaming so no orphan
    /// blob enters the store. Reuses an existing blob only after verifying it is a regular
    /// non-symlink file whose digest matches its name.
    pub(crate) fn put_file(
        &self,
        src: &Path,
        max_bytes: u64,
        expected_sha256: Option<&str>,
    ) -> Result<PutOutcome, BaselineError> {
        let mut input = open_nofollow_read_checked(src).map_err(|err| match err {
            OpenReadError::UnsafePath(detail) => BaselineError::UnsafePath(detail),
            OpenReadError::Io(err) => io_error("open", src, &err),
        })?;
        let tmp_path = self.dir.join(temp_name(BLOB_TEMP_PREFIX)?);
        let mut tmp =
            create_new_private(&tmp_path).map_err(|err| io_error("create", &tmp_path, &err))?;
        let copied = copy_hashing(&mut input, &mut tmp, max_bytes.saturating_add(1));
        let finished = copied.and_then(|(sha256, size)| {
            if size > max_bytes {
                return Err(BaselineError::FileTooLarge {
                    path: redact_path_label(src),
                    max: max_bytes,
                });
            }
            if expected_sha256.is_some_and(|exp| sha256 != exp) {
                return Ok(None);
            }
            tmp.sync_all()
                .map_err(|err| io_error("sync", &tmp_path, &err))?;
            Ok(Some((sha256, size)))
        });
        drop(tmp);
        let (sha256, size) = match finished {
            Ok(Some(done)) => done,
            Ok(None) => {
                let _ = fs::remove_file(&tmp_path);
                return Ok(PutOutcome::DigestMismatch);
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        };
        let target = self.path_of(&sha256)?;
        match fs::symlink_metadata(&target) {
            Ok(meta) => {
                let _ = fs::remove_file(&tmp_path);
                if is_symlink_or_reparse(&meta) || !meta.is_file() {
                    return Err(BaselineError::UnsafePath(format!(
                        "blob entry {} is not a regular file",
                        redact_id(&sha256)
                    )));
                }
                let (existing_sha, existing_size, _) = hash_file(&target, max_bytes)?;
                if existing_sha != sha256 || existing_size != size {
                    return Err(BaselineError::Record(format!(
                        "prior content {} is corrupt",
                        redact_id(&sha256)
                    )));
                }
                Ok(PutOutcome::Stored(StoredBlob {
                    sha256,
                    size,
                    already_existed: true,
                }))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Err(err) = fs::rename(&tmp_path, &target) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(io_error("store", &target, &err));
                }
                sync_parent_dir(&target).map_err(BaselineError::Io)?;
                Ok(PutOutcome::Stored(StoredBlob {
                    sha256,
                    size,
                    already_existed: false,
                }))
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                Err(io_error("inspect", &target, &err))
            }
        }
    }

    /// Writes blob `req.sha256` to `req.dest`, bounded by `expected_size.min(file_max_bytes)`,
    /// stripping privileged mode bits on the open descriptor, and re-verifying destination identity
    /// and digest right before replacing. Returns `Ok(false)` when the destination changed after
    /// the freeze.
    pub(crate) fn write_to(&self, req: &WriteBlobRequest<'_>) -> Result<bool, BaselineError> {
        if req.expected_size > req.file_max_bytes {
            return Err(BaselineError::FileTooLarge {
                path: redact_path_label(req.dest),
                max: req.file_max_bytes,
            });
        }
        verify_under_root_nofollow(req.root, req.dest)?;
        let blob_path = self.path_of(req.sha256)?;
        let mut input = open_nofollow_read_checked(&blob_path).map_err(|err| match err {
            OpenReadError::UnsafePath(detail) => BaselineError::UnsafePath(detail),
            OpenReadError::Io(err) => {
                BaselineError::Record(format!("prior content {}: {err}", redact_id(req.sha256)))
            }
        })?;
        ensure_parent_under_root_nofollow(req.root, req.dest)?;
        let parent = req
            .dest
            .parent()
            .ok_or_else(|| BaselineError::BadPath(redact_path_label(req.dest)))?;
        let tmp_path = parent.join(temp_name(RESTORE_TEMP_PREFIX)?);
        let mut tmp =
            create_new_private(&tmp_path).map_err(|err| io_error("create", &tmp_path, &err))?;
        let copy_bound = req.expected_size.min(req.file_max_bytes).saturating_add(1);
        let result = copy_hashing(&mut input, &mut tmp, copy_bound)
            .and_then(|(actual, actual_size)| {
                if actual != req.sha256 || actual_size != req.expected_size {
                    return Err(BaselineError::Record(format!(
                        "prior content {} is corrupt",
                        redact_id(req.sha256)
                    )));
                }
                Ok(())
            })
            .and_then(|()| {
                apply_mode_fd(&tmp, req.mode).map_err(|err| io_error("chmod", &tmp_path, &err))
            })
            .and_then(|()| {
                tmp.sync_all()
                    .map_err(|err| io_error("sync", &tmp_path, &err))
            });
        drop(tmp);
        if let Err(err) = result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        let still_matches = verify_expected_destination(
            req.root,
            req.dest,
            req.expected_current,
            req.file_max_bytes,
        )?;
        if !still_matches {
            let _ = fs::remove_file(&tmp_path);
            return Ok(false);
        }
        if let Err(err) = fs::rename(&tmp_path, req.dest) {
            let _ = fs::remove_file(&tmp_path);
            return Err(io_error("replace", req.dest, &err));
        }
        sync_parent_dir(req.dest).map_err(BaselineError::Io)?;
        Ok(true)
    }
}

pub(crate) fn verify_expected_destination(
    root: &Path,
    dest: &Path,
    expected: Option<(&str, FileIdentity)>,
    max_bytes: u64,
) -> Result<bool, BaselineError> {
    if verify_under_root_nofollow(root, dest).is_err() {
        return Ok(false);
    }
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Ok(false);
            }
            let Some((expected_sha, expected_id)) = expected else {
                return Ok(false);
            };
            if file_identity(&meta) != expected_id {
                return Ok(false);
            }
            match hash_file(dest, max_bytes) {
                Ok((actual_sha, _, post_id)) => {
                    Ok(actual_sha == expected_sha && post_id == expected_id)
                }
                Err(
                    BaselineError::NotRegular(_)
                    | BaselineError::UnsafePath(_)
                    | BaselineError::FileTooLarge { .. },
                ) => Ok(false),
                Err(err) => Err(err),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(expected.is_none()),
        Err(err) => Err(io_error("inspect", dest, &err)),
    }
}

/// Passes bytes to `inner` and keeps their digest and count.
struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256Hasher,
    total: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        if let Some(accepted) = buf.get(..written) {
            self.hasher.update(accepted);
        }
        self.total = self
            .total
            .saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Copies at most `max_bytes` from `input` to `output` and returns what was copied as a digest
/// and a byte count.
fn copy_hashing(
    input: &mut impl Read,
    output: &mut impl Write,
    max_bytes: u64,
) -> Result<(String, u64), BaselineError> {
    let mut writer = HashingWriter {
        inner: output,
        hasher: Sha256Hasher::new(),
        total: 0,
    };
    io::copy(&mut input.take(max_bytes), &mut writer)
        .map_err(|err| BaselineError::Io(format!("copy failed: {err}")))?;
    Ok((writer.hasher.finalize_hex(), writer.total))
}

/// Digest, size, and identity of the regular non-symlink file at `path`, bounded by `max_bytes`.
pub(crate) fn hash_file(
    path: &Path,
    max_bytes: u64,
) -> Result<(String, u64, FileIdentity), BaselineError> {
    let mut input = open_nofollow_read_checked(path).map_err(|err| match err {
        OpenReadError::UnsafePath(detail) => BaselineError::UnsafePath(detail),
        OpenReadError::Io(err) => io_error("open", path, &err),
    })?;
    let pre_meta = input
        .metadata()
        .map_err(|err| io_error("stat", path, &err))?;
    let pre_id = file_identity(&pre_meta);
    let (sha256, size) = copy_hashing(&mut input, &mut io::sink(), max_bytes.saturating_add(1))?;
    if size > max_bytes {
        return Err(BaselineError::FileTooLarge {
            path: redact_path_label(path),
            max: max_bytes,
        });
    }
    let post_meta = input
        .metadata()
        .map_err(|err| io_error("stat", path, &err))?;
    let post_id = file_identity(&post_meta);
    if post_id != pre_id {
        return Err(BaselineError::Io(format!(
            "file changed while hashing {}",
            redact_path_label(path)
        )));
    }
    Ok((sha256, size, post_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mismatched_expected_sha256_leaves_no_orphan_blob_or_temp_file() {
        let base = std::env::temp_dir().join(format!("grdr-wb-blob-{}", std::process::id()));
        let blobs_dir = base.join("blobs");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&blobs_dir).expect("create blobs dir");
        let src = base.join("input.txt");
        fs::write(&src, b"hello").expect("write input");

        let dir = BlobDir::new(blobs_dir.clone());
        let wrong = "0".repeat(64);
        let outcome = dir.put_file(&src, 64, Some(&wrong)).expect("put_file");
        assert!(matches!(outcome, PutOutcome::DigestMismatch));
        let remaining = fs::read_dir(&blobs_dir).expect("list blobs").count();
        assert_eq!(remaining, 0);
        let _ = fs::remove_dir_all(&base);
    }
}
