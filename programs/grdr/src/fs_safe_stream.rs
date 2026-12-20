// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Streamed file creation: bytes land in a sibling temporary file with a short random name and
//! appear at the destination only when the caller commits.

use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
#[cfg(not(unix))]
use std::path::PathBuf;

#[cfg(unix)]
use super::map_unix_fs_err;
#[cfg(not(unix))]
use super::os::is_symlink_or_reparse;
use super::{FsSafeError, io_err};
#[cfg(not(unix))]
use super::{ensure_safe_dir_all, reject_symlinks_on_existing_prefixes};

/// A fully written temporary file waiting to replace `dest`. Uncommitted instances unlink their
/// temporary file on drop.
pub struct StagedFile {
    #[cfg(unix)]
    inner: grdr_peer_os::unix_staged::UnixStagedFile,
    #[cfg(not(unix))]
    tmp: PathBuf,
    #[cfg(not(unix))]
    dest: PathBuf,
    #[cfg(not(unix))]
    armed: bool,
}

#[cfg(not(unix))]
impl Drop for StagedFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.tmp);
        }
    }
}

impl StagedFile {
    pub fn commit(self) -> Result<(), FsSafeError> {
        #[cfg(unix)]
        {
            self.inner.commit().map_err(map_unix_fs_err)
        }
        #[cfg(not(unix))]
        {
            let mut staged = self;
            ensure_dest_safe_not_unix(&staged.dest)?;
            fs::rename(&staged.tmp, &staged.dest)
                .map_err(|e| io_err(&staged.dest, &e.to_string()))?;
            staged.armed = false;
            if let Some(parent) = staged.dest.parent() {
                let _ = grdr_peer_os::fs_open::sync_parent_dir(parent);
            }
            Ok(())
        }
    }

    pub fn discard(self) -> Result<(), FsSafeError> {
        #[cfg(unix)]
        {
            self.inner.discard().map_err(map_unix_fs_err)
        }
        #[cfg(not(unix))]
        {
            let mut staged = self;
            staged.armed = false;
            match fs::remove_file(&staged.tmp) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    Err(io_err(&staged.tmp, &e.to_string()))
                }
                _ => Ok(()),
            }
        }
    }
}

/// Copies `source` into a temporary file beside `dest` through a `chunk_bytes` buffer.
/// On Unix, parent resolution, creation (`0644`, `O_NOFOLLOW | O_EXCL`), and commit use pinned
/// directory descriptors. On non-Unix platforms, reparse points are refused before creation and
/// before rename.
pub fn stage_file_stream(
    dest: &Path,
    source: &mut dyn Read,
    chunk_bytes: usize,
) -> Result<StagedFile, FsSafeError> {
    #[cfg(unix)]
    {
        use grdr_peer_os::unix_local_fs::{FilePrivacy, WriteParentPolicy};
        use grdr_peer_os::unix_staged::UnixStagedFile;
        let (mut file, inner) =
            UnixStagedFile::stage_create(dest, FilePrivacy::Shared, WriteParentPolicy::Harden)
                .map_err(map_unix_fs_err)?;
        let staged = StagedFile { inner };
        match copy_and_sync(&mut file, source, chunk_bytes) {
            Ok(()) => Ok(staged),
            Err(detail) => {
                drop(file);
                let cleanup = staged.discard();
                let tail = cleanup.err().map_or(String::new(), |e| format!("; {e}"));
                Err(io_err(dest, &format!("{detail}{tail}")))
            }
        }
    }
    #[cfg(not(unix))]
    {
        reject_symlinks_on_existing_prefixes(dest)?;
        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_safe_dir_all(parent, false)?;
        ensure_dest_safe_not_unix(dest)?;
        let tmp = super::non_unix::unique_staging_path(dest)?;
        let mut file = grdr_peer_os::fs_open::create_new_nofollow_file(&tmp, false)
            .map_err(|e| io_err(&tmp, &e.to_string()))?;
        let staged = StagedFile {
            tmp,
            dest: dest.to_path_buf(),
            armed: true,
        };
        match copy_and_sync(&mut file, source, chunk_bytes) {
            Ok(()) => Ok(staged),
            Err(detail) => {
                drop(file);
                let cleanup = staged.discard();
                let tail = cleanup.err().map_or(String::new(), |e| format!("; {e}"));
                Err(io_err(dest, &format!("{detail}{tail}")))
            }
        }
    }
}

#[cfg(not(unix))]
fn ensure_dest_safe_not_unix(dest: &Path) -> Result<(), FsSafeError> {
    match fs::symlink_metadata(dest) {
        Ok(meta) if is_symlink_or_reparse(&meta) || !meta.is_file() => {
            Err(FsSafeError::SymlinkForbidden(dest.display().to_string()))
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(io_err(dest, &e.to_string())),
        _ => Ok(()),
    }
}

fn copy_and_sync(
    file: &mut fs::File,
    source: &mut dyn Read,
    chunk_bytes: usize,
) -> Result<(), String> {
    let mut buf = vec![0_u8; chunk_bytes.max(1)];
    loop {
        let n = match source.read(&mut buf) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Ok(n) => n,
            Err(err) => return Err(err.to_string()),
        };
        if n == 0 {
            break;
        }
        file.write_all(buf.get(..n).unwrap_or(&[]))
            .map_err(|e| e.to_string())?;
    }
    file.sync_all().map_err(|e| e.to_string())
}
