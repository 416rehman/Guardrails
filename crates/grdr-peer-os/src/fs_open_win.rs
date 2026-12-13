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
    DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_RENAME_INFO,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FILE_WRITE_DATA, FileDispositionInfo,
    FileDispositionInfoEx, FileRenameInfo, FileStandardInfo, GetFileInformationByHandleEx,
    READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle, VOLUME_NAME_NT, WRITE_DAC,
};

use crate::PeerError;
use crate::fs_open::{io_open_error, is_reparse_or_symlink};
use crate::win_tcb_trust::{
    ByHandleFileInformation, GetFileInformationByHandle, final_path_by_handle,
};

const ERROR_SHARING_VIOLATION: i32 = 32;
const CLAIM_LOCK_BASE_ACCESS: u32 =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

#[derive(Clone, Copy)]
pub(crate) enum ClaimHandleAccess {
    ReadClaim,
    DisposeOnly,
}

#[derive(Clone, Copy)]
pub(crate) enum ClaimLockAccess {
    LockOnly,
    LockAndDelete,
}

#[derive(Clone, Copy)]
pub(crate) enum MissingLockPolicy {
    DoNotCreate,
    CreateShared,
    CreateExclusiveDeletable,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaimLockOrigin {
    Existing,
    Created,
}

pub(crate) struct OpenedClaimLock {
    pub(crate) file: File,
    pub(crate) deletable: bool,
    pub(crate) origin: ClaimLockOrigin,
}

#[derive(Clone, Copy)]
pub(crate) enum FileDisposition {
    DeleteOnClose,
    DeletePosix,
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

#[cfg(test)]
pub(crate) fn open_nofollow_claim_lock(path: &Path) -> Result<File, PeerError> {
    open_nofollow_claim_lock_with_policy(
        path,
        ClaimLockAccess::LockOnly,
        MissingLockPolicy::CreateShared,
    )?
    .map(|opened| opened.file)
    .ok_or_else(|| PeerError::PathNotFound(format!("claim lock {} missing", path.display())))
}

fn open_claim_lock_attempt(
    path: &Path,
    access: ClaimLockAccess,
    create_if_missing: bool,
) -> Result<Option<(File, bool)>, PeerError> {
    let open_mask = |mask: u32| {
        let mut opts = OpenOptions::new();
        opts.create(create_if_missing).read(true).write(true);
        opts.access_mode(mask);
        opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        opts.open(path)
    };
    let map_err = |err: std::io::Error| -> Result<Option<(File, bool)>, PeerError> {
        if !create_if_missing && err.kind() == std::io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(PeerError::PathUnsafe(format!(
                "open claim lock {} failed: {err}",
                path.display()
            )))
        }
    };
    match access {
        ClaimLockAccess::LockOnly => match open_mask(CLAIM_LOCK_BASE_ACCESS) {
            Ok(file) => Ok(Some((file, false))),
            Err(err) => map_err(err),
        },
        ClaimLockAccess::LockAndDelete => match open_mask(DELETE | CLAIM_LOCK_BASE_ACCESS) {
            Ok(file) => Ok(Some((file, true))),
            Err(err) if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
                match open_mask(CLAIM_LOCK_BASE_ACCESS) {
                    Ok(file) => Ok(Some((file, false))),
                    Err(e) => map_err(e),
                }
            }
            Err(err) => map_err(err),
        },
    }
}

pub(crate) fn open_nofollow_claim_lock_with_policy(
    path: &Path,
    existing_access: ClaimLockAccess,
    missing: MissingLockPolicy,
) -> Result<Option<OpenedClaimLock>, PeerError> {
    if let Ok(pre) = fs::symlink_metadata(path)
        && (is_reparse_or_symlink(&pre) || !pre.is_file())
    {
        return Err(PeerError::PathUnsafe(format!(
            "refusing symlink, reparse point, or non-regular lock file at {}",
            path.display()
        )));
    }
    let (file, deletable, origin) = if let Some((file, deletable)) =
        open_claim_lock_attempt(path, existing_access, false)?
    {
        (file, deletable, ClaimLockOrigin::Existing)
    } else {
        match missing {
            MissingLockPolicy::DoNotCreate => return Ok(None),
            MissingLockPolicy::CreateShared => {
                let Some((file, deletable)) = open_claim_lock_attempt(path, existing_access, true)?
                else {
                    return Ok(None);
                };
                (file, deletable, ClaimLockOrigin::Existing)
            }
            MissingLockPolicy::CreateExclusiveDeletable => {
                let mut opts = OpenOptions::new();
                opts.create_new(true).read(true).write(true);
                opts.access_mode(DELETE | CLAIM_LOCK_BASE_ACCESS);
                opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
                opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
                match opts.open(path) {
                    Ok(file) => (file, true, ClaimLockOrigin::Created),
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        let Some((file, deletable)) =
                            open_claim_lock_attempt(path, existing_access, false)?
                        else {
                            return Ok(None);
                        };
                        (file, deletable, ClaimLockOrigin::Existing)
                    }
                    Err(err) => {
                        return Err(PeerError::PathUnsafe(format!(
                            "create claim lock {} failed: {err}",
                            path.display()
                        )));
                    }
                }
            }
        }
    };
    let verified = verify_opened_regular_file(file, path, "claim lock")?;
    Ok(Some(OpenedClaimLock {
        file: verified,
        deletable,
        origin,
    }))
}

#[cfg(test)]
pub(crate) fn open_nofollow_reparse_delete_handle(path: &Path) -> std::io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
    let mut opts = OpenOptions::new();
    opts.access_mode(DELETE | FILE_READ_ATTRIBUTES);
    opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    opts.open(path)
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
    reason = "Win32 GetFileInformationByHandle and GetFileInformationByHandleEx inspect open lock link count and delete-pending status"
)]
pub(crate) fn windows_file_id_if_linked(
    file: &File,
    path: &Path,
) -> Result<Option<(u32, u32, u32)>, PeerError> {
    let raw = file.as_raw_handle() as HANDLE;
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(PeerError::PathUnsafe(format!(
            "invalid Windows file handle for {}",
            path.display()
        )));
    }
    let mut info = ByHandleFileInformation::zeroed();
    // SAFETY: `raw` is a live open handle and `info` is stack-allocated POD.
    let ok = unsafe { GetFileInformationByHandle(raw, &mut info) };
    if ok == 0 {
        return Err(io_open_error(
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
    let std_sz = u32::try_from(size_of::<FILE_STANDARD_INFO>())
        .map_err(|_| PeerError::PathUnsafe("FILE_STANDARD_INFO size overflow".to_string()))?;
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
    reason = "Win32 SetFileInformationByHandle(FileDispositionInfo/Ex) configures file deletion on an open handle"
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
        FileDisposition::DeletePosix => {
            let disp_ex = FILE_DISPOSITION_INFO_EX {
                Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
            };
            let sz_ex = u32::try_from(size_of::<FILE_DISPOSITION_INFO_EX>()).map_err(|_| {
                PeerError::PathUnsafe("FILE_DISPOSITION_INFO_EX size overflow".to_string())
            })?;
            // SAFETY: `raw` is a live open handle and `disp_ex` is stack POD of exact size `sz_ex`.
            let ok = unsafe {
                SetFileInformationByHandle(
                    raw,
                    FileDispositionInfoEx,
                    (&raw const disp_ex).cast(),
                    sz_ex,
                )
            };
            if ok != 0 {
                return Ok(());
            }
            1
        }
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
