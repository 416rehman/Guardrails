// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Symlink target resolution and fixed-chunk streaming reads for `OsLocalFs`.

use std::fs::{self, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

use grdr_ports::StreamReadOutcome;

use crate::local_fs::{check_no_ancestor_symlinks_impl, open_nofollow_read};

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

pub(super) fn is_symlink_or_reparse_any(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

pub(super) fn is_symlink_nofollow_impl(path: &Path) -> Result<bool, String> {
    check_no_ancestor_symlinks_impl(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(is_symlink_or_reparse_any(&meta)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("failed inspecting {}: {err}", path.display())),
    }
}

pub(super) fn resolve_symlink_target_impl(path: &Path) -> Result<PathBuf, String> {
    check_no_ancestor_symlinks_impl(path)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed inspecting symlink {}: {e}", path.display()))?;
    if !is_symlink_or_reparse_any(&meta) {
        return Err(format!("not a symlink: {}", path.display()));
    }
    fs::canonicalize(path).map_err(|e| format!("failed resolving symlink {}: {e}", path.display()))
}

pub(super) fn stream_regular_file_chunks_impl(
    path: &Path,
    max_bytes: u64,
    chunk_size: usize,
    on_chunk: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<StreamReadOutcome, String> {
    let mut file = open_nofollow_read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let buf_len = chunk_size.max(1);
    let mut buf = vec![0u8; buf_len];
    let mut total: u64 = 0;
    loop {
        if total >= max_bytes {
            let mut probe = [0u8; 1];
            return match file.read(&mut probe) {
                Ok(0) => Ok(StreamReadOutcome::Complete(total)),
                Ok(_) => Ok(StreamReadOutcome::Truncated(total)),
                Err(err) => Err(format!("{}: {err}", path.display())),
            };
        }
        let rem = max_bytes.saturating_sub(total);
        let to_read = usize::try_from(rem).unwrap_or(buf_len).min(buf_len);
        let Some(slice) = buf.get_mut(..to_read) else {
            return Err(format!("{}: invalid read buffer slice", path.display()));
        };
        let n = file
            .read(slice)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            return Ok(StreamReadOutcome::Complete(total));
        }
        let Some(chunk) = buf.get(..n) else {
            return Err(format!("{}: invalid chunk slice", path.display()));
        };
        on_chunk(chunk)?;
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
}
