// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Content-addressed prior content of one snapshot.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use grdr_crypto::{Sha256Hasher, fill_random};
use grdr_ports::is_valid_sha256_lower_hex;

use super::error::BaselineError;
use crate::fs_hardening::{open_nofollow_read, redact_path_label};

pub(crate) struct StoredBlob {
    pub sha256: String,
    pub size: u64,
}

pub(crate) struct BlobDir {
    dir: PathBuf,
}

pub(crate) fn io_error(context: &str, path: &Path, err: &std::io::Error) -> BaselineError {
    BaselineError::Io(format!("{context} {}: {err}", redact_path_label(path)))
}

fn temp_name(prefix: &str) -> Result<String, BaselineError> {
    let mut nonce = [0u8; 8];
    fill_random(&mut nonce).map_err(|err| BaselineError::Io(format!("entropy failed: {err}")))?;
    Ok(format!("{prefix}{:016x}.tmp", u64::from_le_bytes(nonce)))
}

fn create_new_private(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

#[cfg(unix)]
fn apply_mode(path: &Path, mode: Option<u32>) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    match mode {
        Some(bits) => fs::set_permissions(path, fs::Permissions::from_mode(bits & 0o7777)),
        None => Ok(()),
    }
}

#[cfg(not(unix))]
fn apply_mode(_path: &Path, _mode: Option<u32>) -> std::io::Result<()> {
    Ok(())
}

impl BlobDir {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub(crate) fn path_of(&self, sha256: &str) -> Result<PathBuf, BaselineError> {
        if !is_valid_sha256_lower_hex(sha256) {
            return Err(BaselineError::Record(format!(
                "bad content digest {sha256}"
            )));
        }
        Ok(self.dir.join(sha256))
    }

    /// Copies `src` into the store, refusing a file over `max_bytes`.
    pub(crate) fn put_file(&self, src: &Path, max_bytes: u64) -> Result<StoredBlob, BaselineError> {
        let mut input = open_nofollow_read(src).map_err(|err| io_error("open", src, &err))?;
        let tmp_path = self.dir.join(temp_name(".blob-")?);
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
            tmp.sync_all()
                .map_err(|err| io_error("sync", &tmp_path, &err))?;
            Ok(StoredBlob { sha256, size })
        });
        drop(tmp);
        let blob = match finished {
            Ok(blob) => blob,
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        };
        let target = self.path_of(&blob.sha256)?;
        if target.is_file() {
            let _ = fs::remove_file(&tmp_path);
        } else {
            fs::rename(&tmp_path, &target).map_err(|err| io_error("store", &target, &err))?;
        }
        Ok(blob)
    }

    /// Writes blob `sha256` to `dest` with `mode`, replacing `dest` atomically.
    pub(crate) fn write_to(
        &self,
        sha256: &str,
        dest: &Path,
        mode: Option<u32>,
    ) -> Result<(), BaselineError> {
        let mut input = File::open(self.path_of(sha256)?)
            .map_err(|err| BaselineError::Record(format!("prior content {sha256}: {err}")))?;
        let parent = dest
            .parent()
            .ok_or_else(|| BaselineError::BadPath(redact_path_label(dest)))?;
        fs::create_dir_all(parent).map_err(|err| io_error("create", parent, &err))?;
        let leaf = dest.file_name().and_then(|n| n.to_str()).unwrap_or("file");
        let tmp_path = parent.join(temp_name(&format!(".{leaf}.restore-"))?);
        let mut tmp =
            create_new_private(&tmp_path).map_err(|err| io_error("create", &tmp_path, &err))?;
        let result = copy_hashing(&mut input, &mut tmp, u64::MAX)
            .and_then(|(actual, _)| {
                if actual == sha256 {
                    Ok(())
                } else {
                    Err(BaselineError::Record(format!(
                        "prior content {sha256} is corrupt"
                    )))
                }
            })
            .and_then(|()| {
                tmp.sync_all()
                    .map_err(|err| io_error("sync", &tmp_path, &err))
            })
            .and_then(|()| {
                apply_mode(&tmp_path, mode).map_err(|err| io_error("chmod", &tmp_path, &err))
            })
            .and_then(|()| {
                fs::rename(&tmp_path, dest).map_err(|err| io_error("replace", dest, &err))
            });
        drop(tmp);
        if result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        result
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

/// Digest and size of the regular file at `path`, read without keeping its content.
pub(crate) fn hash_file(path: &Path) -> Result<(String, u64), BaselineError> {
    let mut input = File::open(path).map_err(|err| io_error("open", path, &err))?;
    copy_hashing(&mut input, &mut io::sink(), u64::MAX)
}
