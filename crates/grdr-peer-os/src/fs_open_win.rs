// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Isolated Win32 handle identity, relative rename, and disposal helpers for pinned file claims.

use std::fs::File;
use std::mem::{offset_of, size_of};
use std::os::windows::io::AsRawHandle as _;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
    FILE_RENAME_INFO, FileDispositionInfo, FileRenameInfo, SetFileInformationByHandle,
    VOLUME_NAME_NT,
};

use crate::PeerError;
use crate::win_tcb_trust::{
    ByHandleFileInformation, GetFileInformationByHandle, final_path_by_handle,
};

/// Kernel file attributes, volume/index identity, and final NT path of an open Windows handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WinHandleIdentity {
    pub(crate) attributes: u32,
    pub(crate) volume_serial: u32,
    pub(crate) file_index_high: u32,
    pub(crate) file_index_low: u32,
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
    let raw_dst = dst_dir.as_raw_handle() as HANDLE;
    if raw_file.is_null()
        || raw_file == INVALID_HANDLE_VALUE
        || raw_dst.is_null()
        || raw_dst == INVALID_HANDLE_VALUE
    {
        return Err(PeerError::PathUnsafe(
            "invalid Windows handle for file relocation".to_string(),
        ));
    }

    let dst_dos_path = final_path_by_handle(raw_dst, 0).ok_or_else(|| {
        PeerError::PathUnsafe(format!(
            "GetFinalPathNameByHandleW(DOS) failed: {}",
            std::io::Error::last_os_error()
        ))
    })?;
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
    reason = "Win32 SetFileInformationByHandle(FileDispositionInfo) marks a verified open handle for deletion on close"
)]
pub(crate) fn windows_dispose_handle(file: &File) -> Result<(), PeerError> {
    let raw = file.as_raw_handle() as HANDLE;
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(PeerError::PathUnsafe(
            "invalid Windows handle for file disposal".to_string(),
        ));
    }
    let disp = FILE_DISPOSITION_INFO { DeleteFile: 1 };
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
