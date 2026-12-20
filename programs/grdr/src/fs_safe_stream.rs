// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Streamed file creation: the bytes land in a sibling temporary file and appear at the
//! destination only when the caller commits.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use uuid::Uuid;

use super::{FsSafeError, ensure_safe_dir_all, io_err, reject_symlinks_on_existing_prefixes};

/// A fully written temporary file waiting to replace `dest`.
#[derive(Debug)]
pub struct StagedFile {
    tmp: PathBuf,
    dest: PathBuf,
}

impl StagedFile {
    pub fn commit(self) -> Result<(), FsSafeError> {
        fs::rename(&self.tmp, &self.dest).map_err(|e| io_err(&self.dest, &e.to_string()))
    }

    pub fn discard(self) -> Result<(), FsSafeError> {
        match fs::remove_file(&self.tmp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(io_err(&self.tmp, &e.to_string()))
            }
            _ => Ok(()),
        }
    }
}

/// Copies `source` into a temporary file beside `dest` through a `chunk_bytes` buffer.
pub fn stage_file_stream(
    dest: &Path,
    source: &mut dyn Read,
    chunk_bytes: usize,
) -> Result<StagedFile, FsSafeError> {
    reject_symlinks_on_existing_prefixes(dest)?;
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    ensure_safe_dir_all(parent, false)?;
    match fs::symlink_metadata(dest) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(FsSafeError::SymlinkForbidden(dest.display().to_string()));
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(io_err(dest, &e.to_string()));
        }
        _ => {}
    }
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = parent.join(format!(".{name}.{}.grdr-tmp", Uuid::now_v7().simple()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| io_err(&tmp, &e.to_string()))?;
    let staged = StagedFile {
        tmp,
        dest: dest.to_path_buf(),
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

fn copy_and_sync(
    file: &mut fs::File,
    source: &mut dyn Read,
    chunk_bytes: usize,
) -> Result<(), String> {
    let mut buf = vec![0_u8; chunk_bytes.max(1)];
    loop {
        let n = source.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        file.write_all(buf.get(..n).unwrap_or(&[]))
            .map_err(|e| e.to_string())?;
    }
    file.sync_all().map_err(|e| e.to_string())
}
