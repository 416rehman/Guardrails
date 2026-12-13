// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Isolated Win32 handle identity, relative rename, and disposal helpers for pinned file claims.

use std::fs::{self, File, OpenOptions};
use std::mem::{offset_of, size_of};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::path::Path;

use windows_sys::Win32::Foundation::{GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_RENAME_INFO,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA, FileDispositionInfo, FileRenameInfo,
    READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle, VOLUME_NAME_NT, WRITE_DAC,
};

use crate::PeerError;
use crate::fs_open::is_reparse_or_symlink;
use crate::win_tcb_trust::{
    ByHandleFileInformation, GetFileInformationByHandle, final_path_by_handle,
};

#[derive(Clone, Copy)]
pub(crate) enum ClaimHandleAccess {
    ReadClaim,
    DisposeOnly,
}

#[derive(Clone, Copy)]
pub(crate) enum FileDisposition {
    DeleteOnClose,
    Keep,
}

/// Kernel file attributes, volume/index identity, link count, and final NT path of an open Windows handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WinHandleIdentity {
    pub(crate) attributes: u32,
    pub(crate) volume_serial: u32,
    pub(crate) file_index_high: u32,
    pub(crate) file_index_low: u32,
    pub(crate) n_number_of_links: u32,
    pub(crate) final_nt_path: String,
}

impl WinHandleIdentity {
    pub(crate) const fn is_non_reparse_dir(&self) -> bool {
        (self.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
            && (self.attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0
    }

    pub(crate) const fn is_regular_non_reparse_file(&self) -> bool {
        (self.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0
    }

    pub(crate) fn matches_parent_and_leaf(&self, parent: &Self, leaf: &str) -> bool {
        let Some((actual_parent, actual_leaf)) = self.final_nt_path.rsplit_once('\\') else {
            return false;
        };
        let expected_parent = parent.final_nt_path.trim_end_matches('\\');
        actual_parent.eq_ignore_ascii_case(expected_parent)
            && actual_leaf.eq_ignore_ascii_case(leaf)
    }
}

pub(crate) fn is_valid_single_entry_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', ':', '\0'])
}

pub(crate) fn open_nofollow_claim_file_exclusive(
    path: &Path,
    access: ClaimHandleAccess,
) -> Result<Option<File>, PeerError> {
    let mask = match access {
        ClaimHandleAccess::ReadClaim => {
            DELETE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE
        }
        ClaimHandleAccess::DisposeOnly => DELETE | FILE_READ_ATTRIBUTES,
    };
    let mut opts = OpenOptions::new();
    opts.access_mode(mask);
    opts.share_mode(0);
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    match opts.open(path) {
        Ok(file) => Ok(Some(file)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(PeerError::PathUnsafe(format!(
            "open claim file {} failed: {err}",
            path.display()
        ))),
    }
}

pub(crate) fn open_nofollow_claim_lock(path: &Path) -> Result<File, PeerError> {
    if let Ok(pre) = fs::symlink_metadata(path)
        && (is_reparse_or_symlink(&pre) || !pre.is_file())
    {
        return Err(PeerError::PathUnsafe(format!(
            "refusing symlink, reparse point, or non-regular lock file at {}",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    opts.access_mode(
        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
    );
    opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = opts.open(path).map_err(|e| {
        PeerError::PathUnsafe(format!("open claim lock {} failed: {e}", path.display()))
    })?;
    verify_opened_regular_file(file, path, "claim lock")
}

pub(crate) fn open_nofollow_new_private_tmp(path: &Path) -> Result<File, PeerError> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    opts.access_mode(GENERIC_WRITE | DELETE | READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES);
    opts.share_mode(0);
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = opts.open(path).map_err(|e| {
        PeerError::PathUnsafe(format!(
            "create private ingest temp {} failed: {e}",
            path.display()
        ))
    })?;
    verify_opened_regular_file(file, path, "private ingest temp")
}

fn verify_opened_regular_file(file: File, path: &Path, label: &str) -> Result<File, PeerError> {
    let post = file.metadata().map_err(|e| {
        PeerError::PathUnsafe(format!("metadata {label} {} failed: {e}", path.display()))
    })?;
    if is_reparse_or_symlink(&post) || !post.is_file() {
        return Err(PeerError::PathUnsafe(format!(
            "opened {label} {} is not a regular file",
            path.display()
        )));
    }
    Ok(file)
}

pub(crate) fn windows_final_dos_path(file: &File) -> Result<String, PeerError> {
    let raw = file.as_raw_handle() as HANDLE;
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(PeerError::PathUnsafe(
            "invalid Windows file handle".to_string(),
        ));
    }
    final_path_by_handle(raw, 0).ok_or_else(|| {
        PeerError::PathUnsafe(format!(
            "GetFinalPathNameByHandleW(DOS) failed: {}",
            std::io::Error::last_os_error()
        ))
    })
}

#[allow(
    unsafe_code,
    reason = "Win32 GetFileInformationByHandle and GetFinalPathNameByHandleW verify open handle attributes and kernel path"
)]
pub(crate) fn windows_handle_identity(file: &File) -> Result<WinHandleIdentity, PeerError> {
    let raw = file.as_raw_handle() as HANDLE;
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(PeerError::PathUnsafe(
            "invalid Windows file handle".to_string(),
        ));
    }
    let mut info = ByHandleFileInformation::zeroed();
    // SAFETY: `raw` is a live handle owned by `file` and `info` is stack-allocated POD.
    let ok = unsafe { GetFileInformationByHandle(raw, &mut info) };
    if ok == 0 {
        return Err(PeerError::PathUnsafe(format!(
            "GetFileInformationByHandle failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let final_nt_path = final_path_by_handle(raw, VOLUME_NAME_NT).ok_or_else(|| {
        PeerError::PathUnsafe(format!(
            "GetFinalPathNameByHandleW failed: {}",
            std::io::Error::last_os_error()
        ))
    })?;
    Ok(WinHandleIdentity {
        attributes: info.dw_file_attributes,
        volume_serial: info.dw_volume_serial_number,
        file_index_high: info.n_file_index_high,
        file_index_low: info.n_file_index_low,
        n_number_of_links: info.n_number_of_links,
        final_nt_path,
    })
}

#[allow(
    unsafe_code,
    reason = "Win32 SetFileInformationByHandle(FileRenameInfo) relocates a verified open file handle into pinned dst_dir"
)]
pub(crate) fn windows_rename_handle_into_dir(
    file: &File,
    dst_dir: &File,
    leaf_name: &str,
) -> Result<(), PeerError> {
    if !is_valid_single_entry_name(leaf_name) {
        return Err(PeerError::PathUnsafe(format!(
            "invalid destination spool entry name: {leaf_name}"
        )));
    }
    let raw_file = file.as_raw_handle() as HANDLE;
    if raw_file.is_null() || raw_file == INVALID_HANDLE_VALUE {
        return Err(PeerError::PathUnsafe(
            "invalid Windows handle for file relocation".to_string(),
        ));
    }

    let dst_dos_path = windows_final_dos_path(dst_dir)?;
    let target_path = format!("{}\\{leaf_name}", dst_dos_path.trim_end_matches('\\'));

    let wide: Vec<u16> = target_path.encode_utf16().collect();
    let name_bytes = wide
        .len()
        .checked_mul(size_of::<u16>())
        .ok_or_else(|| PeerError::PathUnsafe("rename filename length overflow".to_string()))?;
    let name_len_u32 = u32::try_from(name_bytes)
        .map_err(|_| PeerError::PathUnsafe("rename filename exceeds u32".to_string()))?;
    let name_offset = offset_of!(FILE_RENAME_INFO, FileName);
    let total_bytes = name_offset
        .checked_add(name_bytes)
        .and_then(|n| n.checked_add(size_of::<u16>()))
        .ok_or_else(|| PeerError::PathUnsafe("rename info buffer overflow".to_string()))?;
    let alloc_bytes = total_bytes.max(size_of::<FILE_RENAME_INFO>());
    let alloc_u32 = u32::try_from(alloc_bytes)
        .map_err(|_| PeerError::PathUnsafe("rename info size exceeds u32".to_string()))?;
    let words = alloc_bytes.div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; words];

    let base_ptr = buf.as_mut_ptr();
    // SAFETY: `buf` is 8-byte aligned (`>= align_of::<FILE_RENAME_INFO>()`) and sized `>= size_of::<FILE_RENAME_INFO>()` and `>= name_offset + name_bytes + 2`.
    let ok = unsafe {
        let info_ptr = base_ptr.cast::<FILE_RENAME_INFO>();
        (*info_ptr).Anonymous.ReplaceIfExists = 1;
        (*info_ptr).RootDirectory = std::ptr::null_mut();
        (*info_ptr).FileNameLength = name_len_u32;
        let dst_chars = base_ptr.cast::<u8>().add(name_offset).cast::<u16>();
        std::ptr::copy_nonoverlapping(wide.as_ptr(), dst_chars, wide.len());
        SetFileInformationByHandle(raw_file, FileRenameInfo, base_ptr.cast(), alloc_u32)
    };
    if ok == 0 {
        return Err(PeerError::PathUnsafe(format!(
            "SetFileInformationByHandle(FileRenameInfo) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[allow(
    unsafe_code,
    reason = "Win32 SetFileInformationByHandle(FileDispositionInfo) toggles deletion on close for a verified open handle"
)]
pub(crate) fn windows_set_dispose_on_close(
    file: &File,
    disposition: FileDisposition,
) -> Result<(), PeerError> {
    let raw = file.as_raw_handle() as HANDLE;
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(PeerError::PathUnsafe(
            "invalid Windows handle for file disposal".to_string(),
        ));
    }
    let delete_flag = match disposition {
        FileDisposition::DeleteOnClose => 1,
        FileDisposition::Keep => 0,
    };
    let disp = FILE_DISPOSITION_INFO {
        DeleteFile: delete_flag,
    };
    let sz = u32::try_from(size_of::<FILE_DISPOSITION_INFO>())
        .map_err(|_| PeerError::PathUnsafe("FILE_DISPOSITION_INFO size overflow".to_string()))?;
    // SAFETY: `raw` is a live open handle and `disp` is stack POD of exact size `sz`.
    let ok = unsafe {
        SetFileInformationByHandle(raw, FileDispositionInfo, (&raw const disp).cast(), sz)
    };
    if ok == 0 {
        return Err(PeerError::PathUnsafe(format!(
            "SetFileInformationByHandle(FileDispositionInfo) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}
