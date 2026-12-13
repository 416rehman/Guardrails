// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::fs::{self, File};
use std::path::Path;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX,
    FILE_STANDARD_INFO, FileDispositionInfoEx, FileStandardInfo, GetFileInformationByHandleEx,
    SetFileInformationByHandle,
};

use crate::PeerError;
use crate::fs_open::is_reparse_or_symlink;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const DELETE_AND_QUERY: u32 = 0x0001_0080;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const SHARE_ALL: u32 = 0x0007;

#[allow(
    unsafe_code,
    reason = "Win32 GetFileInformationByHandle/GetFileInformationByHandleEx inspect open lock link count and delete-pending status"
)]
pub(crate) fn windows_lock_file_id_and_pending(
    file: &File,
    path: &Path,
) -> Result<Option<(u32, u32, u32)>, PeerError> {
    use std::os::windows::io::AsRawHandle as _;

    let raw = file.as_raw_handle() as HANDLE;
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(PeerError::PathUnsafe(format!(
            "invalid Windows file handle for {}",
            path.display()
        )));
    }
    let mut info = crate::win_tcb_trust::ByHandleFileInformation::zeroed();
    // SAFETY: `raw` is a live open handle and `info` is stack-allocated POD.
    let ok = unsafe { crate::win_tcb_trust::GetFileInformationByHandle(raw, &mut info) };
    if ok == 0 {
        return Err(crate::fs_open::io_open_error(
            "query lock handle",
            path,
            std::io::Error::last_os_error(),
        ));
    }
    if (info.dw_file_attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 {
        return Err(PeerError::PathUnsafe(format!(
            "spool lock handle {} is directory or reparse point",
            path.display()
        )));
    }
    if info.n_number_of_links == 0 {
        return Ok(None);
    }
    let mut std_info = std::mem::MaybeUninit::<FILE_STANDARD_INFO>::zeroed();
    let std_sz = u32::try_from(std::mem::size_of::<FILE_STANDARD_INFO>()).unwrap_or(0);
    // SAFETY: `raw` is live and `std_info` matches `FILE_STANDARD_INFO` size passed in `std_sz`.
    let std_ok = unsafe {
        GetFileInformationByHandleEx(raw, FileStandardInfo, std_info.as_mut_ptr().cast(), std_sz)
    };
    if std_ok != 0 {
        // SAFETY: `GetFileInformationByHandleEx` returned non-zero and initialized `std_info`.
        let initialized = unsafe { std_info.assume_init() };
        if initialized.DeletePending != 0 || initialized.NumberOfLinks == 0 {
            return Ok(None);
        }
    }
    Ok(Some((
        info.dw_volume_serial_number,
        info.n_file_index_high,
        info.n_file_index_low,
    )))
}

#[allow(
    unsafe_code,
    reason = "Win32 SetFileInformationByHandle(FileDispositionInfoEx) unlinks lock with POSIX semantics before RemoveDirectory"
)]
pub(crate) fn unlink_windows_lock_file_posix(lock_path: &Path, lock: &File) {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsRawHandle as _;

    let Ok(meta) = fs::symlink_metadata(lock_path) else {
        return;
    };
    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return;
    }
    let Ok(Some(lock_id)) = windows_lock_file_id_and_pending(lock, lock_path) else {
        return;
    };
    let Ok(del_handle) = fs::OpenOptions::new()
        .access_mode(DELETE_AND_QUERY)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(lock_path)
    else {
        let _ = fs::remove_file(lock_path);
        return;
    };
    if windows_lock_file_id_and_pending(&del_handle, lock_path)
        .ok()
        .flatten()
        != Some(lock_id)
    {
        return;
    }
    let disp = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    let disp_sz = u32::try_from(std::mem::size_of::<FILE_DISPOSITION_INFO_EX>()).unwrap_or(0);
    // SAFETY: `del_handle` was opened with DELETE access and `disp` has valid size `disp_sz`.
    let ok = unsafe {
        SetFileInformationByHandle(
            del_handle.as_raw_handle() as HANDLE,
            FileDispositionInfoEx,
            (&disp as *const FILE_DISPOSITION_INFO_EX).cast(),
            disp_sz,
        )
    };
    drop(del_handle);
    if ok == 0 {
        let _ = fs::remove_file(lock_path);
    }
}
