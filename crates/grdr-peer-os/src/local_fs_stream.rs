// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Symlink/reparse-tag inspection, local-only canonicalization, and fixed-chunk streaming reads.

use std::fs::{self, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

use grdr_ports::{StreamReadOutcome, is_local_non_network_path};

use crate::local_fs::{check_no_ancestor_symlinks_impl, open_nofollow_read};

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
#[cfg(windows)]
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

/// Returns true only for POSIX symlinks or Windows symlink/junction reparse points (so cloud
/// placeholder tags such as OneDrive are not misclassified as symlinks).
pub(super) fn is_symlink_or_reparse_path(path: &Path, meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return match query_windows_reparse_tag(path) {
                Some(tag) => tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT,
                None => true,
            };
        }
    }
    let _ = path;
    false
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "Reads FILE_ATTRIBUTE_TAG_INFO on an open non-followed HANDLE to distinguish symlinks/junctions from cloud placeholders"
)]
fn query_windows_reparse_tag(path: &Path) -> Option<u32> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FileAttributeTagInfo, GetFileInformationByHandleEx, OPEN_EXISTING,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is null-terminated UTF-16; handle is opened without following reparse points
    // and closed before returning.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut info = FILE_ATTRIBUTE_TAG_INFO {
        FileAttributes: 0,
        ReparseTag: 0,
    };
    let size = u32::try_from(std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>()).unwrap_or(0);
    // SAFETY: `handle` is valid and `info` is writable for `size` bytes.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast::<c_void>(),
            size,
        )
    };
    // SAFETY: `handle` was opened by `CreateFileW` above and is closed once here.
    unsafe {
        let _ = CloseHandle(handle);
    }
    (ok != 0).then_some(info.ReparseTag)
}

pub(super) fn canonicalize_dir_impl(path: &Path) -> Result<PathBuf, String> {
    if !is_local_non_network_path(path) {
        return Err(format!("non-local path refused: {}", path.display()));
    }
    fs::canonicalize(path).map_err(|e| format!("failed canonicalizing {}: {e}", path.display()))
}

pub(super) fn is_symlink_nofollow_impl(path: &Path) -> Result<bool, String> {
    if !is_local_non_network_path(path) {
        return Err(format!("non-local path refused: {}", path.display()));
    }
    check_no_ancestor_symlinks_impl(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(is_symlink_or_reparse_path(path, &meta)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("failed inspecting {}: {err}", path.display())),
    }
}

pub(super) fn resolve_symlink_target_impl(path: &Path) -> Result<PathBuf, String> {
    if !is_local_non_network_path(path) {
        return Err(format!("non-local path refused: {}", path.display()));
    }
    check_no_ancestor_symlinks_impl(path)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed inspecting symlink {}: {e}", path.display()))?;
    if !is_symlink_or_reparse_path(path, &meta) {
        return Err(format!("not a symlink: {}", path.display()));
    }
    canonicalize_dir_impl(path)
}

pub(super) fn stream_regular_file_chunks_impl(
    path: &Path,
    max_bytes: u64,
    chunk_size: usize,
    on_chunk: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<StreamReadOutcome, String> {
    if !is_local_non_network_path(path) {
        return Err(format!("non-local path refused: {}", path.display()));
    }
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
