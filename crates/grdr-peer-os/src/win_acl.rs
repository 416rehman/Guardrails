// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Win32 file and directory handle security I/O (`GetSecurityInfo` / `SetSecurityInfo`).

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_FILE_OBJECT,
    SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorSacl,
    LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

use crate::PeerError;
use crate::win_acl_sddl::{
    build_restricted_handle_sddl, is_valid_sddl_sid, parse_owner_sddl_token,
    private_file_principal, validate_dacl_sddl, validate_owner_sid, validate_private_file_dacl,
    validate_program_data_root_dacl_sddl,
};
use crate::win_peer::current_process_sid;
use crate::win_token::{LocalAllocGuard, psid_to_string};

const MAX_SDDL_CODE_UNITS: usize = 65_536;
const SDDL_REVISION_1: u32 = 1;

pub(crate) struct HandleSecuritySddl {
    pub(crate) owner_sid: String,
    pub(crate) owner_sddl: String,
    pub(crate) dacl_sddl: String,
}

enum PathTrust {
    UserWrites,
    AdminWrites,
    SharedProgramDataRoot,
    PrivateFile,
    ProtectedPrivateFile,
}

pub fn verify_windows_path_security(
    handle: BorrowedHandle<'_>,
    protected: bool,
) -> Result<(), PeerError> {
    let trust = if protected {
        PathTrust::AdminWrites
    } else {
        PathTrust::UserWrites
    };
    verify_windows_access(handle, trust)
}

pub(crate) fn verify_windows_program_data_ancestor_security(
    handle: BorrowedHandle<'_>,
) -> Result<(), PeerError> {
    verify_windows_access(handle, PathTrust::SharedProgramDataRoot)
}

pub(crate) fn verify_windows_private_file(handle: BorrowedHandle<'_>) -> Result<(), PeerError> {
    verify_windows_access(handle, PathTrust::PrivateFile)
}

pub(crate) fn verify_windows_private_file_with_owner(
    handle: BorrowedHandle<'_>,
    protected: bool,
) -> Result<(), PeerError> {
    let trust = if protected {
        PathTrust::ProtectedPrivateFile
    } else {
        PathTrust::PrivateFile
    };
    verify_windows_access(handle, trust)
}

#[allow(
    unsafe_code,
    reason = "Win32 GetSecurityInfo and ConvertSecurityDescriptorToStringSecurityDescriptorW on open file handle"
)]
pub(crate) fn query_handle_security_sddl(
    handle: BorrowedHandle<'_>,
) -> Result<HandleSecuritySddl, PeerError> {
    let raw = handle.as_raw_handle() as HANDLE;
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(PeerError::PathUnsafe(
            "invalid Windows file handle for ACL inspection".to_string(),
        ));
    }

    let mut owner_psid: PSID = null_mut();
    let mut dacl_ptr: *mut ACL = null_mut();
    let mut sec_desc: PSECURITY_DESCRIPTOR = null_mut();
    let sec_err = {
        // SAFETY: `raw` is a valid open handle from `BorrowedHandle<'_>`; stack pointers receive owner/DACL/SD freed via `LocalAllocGuard`.
        unsafe {
            GetSecurityInfo(
                raw,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner_psid,
                null_mut(),
                &mut dacl_ptr,
                null_mut(),
                &mut sec_desc,
            )
        }
    };
    let _sd_guard = LocalAllocGuard(sec_desc);
    if sec_err != 0 || owner_psid.is_null() {
        return Err(PeerError::Unverifiable(format!(
            "GetSecurityInfo(OWNER|DACL) failed with win32 error {sec_err}"
        )));
    }
    if dacl_ptr.is_null() {
        return Err(PeerError::PathUnsafe(
            "object has a NULL DACL granting universal write access".to_string(),
        ));
    }

    let owner_sid = psid_to_string(owner_psid)?;
    let owner_sddl = dacl_to_sddl(sec_desc, OWNER_SECURITY_INFORMATION)?;
    let dacl_sddl = dacl_to_sddl(sec_desc, DACL_SECURITY_INFORMATION)?;
    Ok(HandleSecuritySddl {
        owner_sid,
        owner_sddl,
        dacl_sddl,
    })
}

pub fn restrict_windows_dir_handle_dacl(handle: BorrowedHandle<'_>) -> Result<(), PeerError> {
    restrict_windows_handle_dacl(handle, "OICI", "directory")
}

pub fn restrict_windows_file_handle_dacl(handle: BorrowedHandle<'_>) -> Result<(), PeerError> {
    restrict_windows_handle_dacl(handle, "", "file")
}

#[allow(
    unsafe_code,
    reason = "Win32 GetSecurityInfo owner verify + ConvertStringSecurityDescriptorToSecurityDescriptorW + SetSecurityInfo protected DACL on open handle"
)]
fn restrict_windows_handle_dacl(
    handle: BorrowedHandle<'_>,
    ace_flags: &str,
    kind_label: &str,
) -> Result<(), PeerError> {
    let raw = handle.as_raw_handle() as HANDLE;
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(PeerError::PathUnsafe(format!(
            "invalid Windows {kind_label} handle for DACL restriction"
        )));
    }
    let mut owner_psid: PSID = null_mut();
    let mut cur_sd: PSECURITY_DESCRIPTOR = null_mut();
    let owner_err = {
        // SAFETY: `raw` is a valid open handle; stack pointers receive owner PSID and SD freed via `LocalAllocGuard`.
        unsafe {
            GetSecurityInfo(
                raw,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_psid,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut cur_sd,
            )
        }
    };
    let _cur_guard = LocalAllocGuard(cur_sd);
    if owner_err != 0 || owner_psid.is_null() {
        return Err(PeerError::Unverifiable(format!(
            "GetSecurityInfo(OWNER) failed with win32 error {owner_err}"
        )));
    }
    let owner_sid = psid_to_string(owner_psid)?;
    let owner_sddl = dacl_to_sddl(cur_sd, OWNER_SECURITY_INFORMATION)?;
    let owner_token = parse_owner_sddl_token(&owner_sddl);
    let caller_sid = current_process_sid()?;
    validate_owner_sid(&owner_sid, owner_token, Some(&caller_sid), false)?;
    let sddl = build_restricted_handle_sddl(ace_flags, &caller_sid)?;
    apply_handle_protected_sddl_dacl(handle, &sddl, kind_label)
}

#[allow(
    unsafe_code,
    reason = "Win32 ConvertStringSecurityDescriptorToSecurityDescriptorW + SetSecurityInfo protected DACL on open handle"
)]
pub(crate) fn apply_handle_protected_sddl_dacl(
    handle: BorrowedHandle<'_>,
    sddl: &str,
    kind_label: &str,
) -> Result<(), PeerError> {
    let raw = handle.as_raw_handle() as HANDLE;
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(PeerError::PathUnsafe(format!(
            "invalid Windows {kind_label} handle for DACL update"
        )));
    }
    let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut new_sd: PSECURITY_DESCRIPTOR = null_mut();
    let conv_ok = {
        // SAFETY: `wide` is NUL-terminated SDDL UTF-16 string and `new_sd` receives LocalAlloc security descriptor.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut new_sd,
                null_mut(),
            )
        }
    };
    let _new_sd_guard = LocalAllocGuard(new_sd);
    if conv_ok == 0 || new_sd.is_null() {
        return Err(PeerError::Unverifiable(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut new_dacl: *mut ACL = null_mut();
    let dacl_ok = {
        // SAFETY: `new_sd` is a valid self-relative security descriptor returned above.
        unsafe {
            GetSecurityDescriptorDacl(
                new_sd,
                &mut dacl_present,
                &mut new_dacl,
                &mut dacl_defaulted,
            )
        }
    };
    if dacl_ok == 0 || dacl_present == 0 || new_dacl.is_null() {
        return Err(PeerError::Unverifiable(
            "constructed security descriptor has no DACL".to_string(),
        ));
    }

    let set_err = {
        // SAFETY: `raw` is open handle owned by caller and `new_dacl` lives inside `_new_sd_guard`.
        unsafe {
            SetSecurityInfo(
                raw,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                new_dacl,
                null_mut(),
            )
        }
    };
    if set_err != 0 {
        return Err(PeerError::PathUnsafe(format!(
            "SetSecurityInfo(PROTECTED_DACL) failed with win32 error {set_err}"
        )));
    }
    Ok(())
}

#[allow(
    unsafe_code,
    reason = "Win32 ConvertSecurityDescriptorToStringSecurityDescriptorW reads validated SD and NUL-scans bounded UTF-16 output"
)]
fn dacl_to_sddl(sec_desc: PSECURITY_DESCRIPTOR, info: u32) -> Result<String, PeerError> {
    let mut sddl_ptr: *mut u16 = null_mut();
    let mut sddl_len: u32 = 0;
    let ok = {
        // SAFETY: `sec_desc` came from `GetSecurityInfo` containing the requested `info` section (`OWNER_SECURITY_INFORMATION` or `DACL_SECURITY_INFORMATION`) and remains alive in caller.
        unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sec_desc,
                SDDL_REVISION_1,
                info,
                &mut sddl_ptr,
                &mut sddl_len,
            )
        }
    };
    let _sddl_guard = LocalAllocGuard(sddl_ptr.cast::<c_void>());
    if ok == 0 || sddl_ptr.is_null() {
        return Err(PeerError::Unverifiable(format!(
            "ConvertSecurityDescriptorToStringSecurityDescriptorW failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut units = Vec::with_capacity(usize::try_from(sddl_len).unwrap_or(64).min(1024));
    let mut terminated = false;
    for offset in 0..MAX_SDDL_CODE_UNITS {
        let off_isize = isize::try_from(offset).unwrap_or(isize::MAX);
        let ch = {
            // SAFETY: `ConvertSecurityDescriptorToStringSecurityDescriptorW` allocates a NUL-terminated UTF-16 string; loop terminates at NUL or `MAX_SDDL_CODE_UNITS`.
            unsafe { *sddl_ptr.offset(off_isize) }
        };
        if ch == 0 {
            terminated = true;
            break;
        }
        units.push(ch);
    }
    if !terminated {
        return Err(PeerError::Unverifiable(
            "SDDL string exceeded bounded UTF-16 limit without NUL".to_string(),
        ));
    }
    String::from_utf16(&units)
        .map_err(|_| PeerError::Unverifiable("invalid UTF-16 SDDL string".to_string()))
}

fn verify_windows_access(handle: BorrowedHandle<'_>, trust: PathTrust) -> Result<(), PeerError> {
    let sec = query_handle_security_sddl(handle)?;
    let owner_token = parse_owner_sddl_token(&sec.owner_sddl);
    let protected = matches!(
        trust,
        PathTrust::AdminWrites | PathTrust::SharedProgramDataRoot | PathTrust::ProtectedPrivateFile
    );
    let caller_sid = if protected {
        None
    } else {
        Some(current_process_sid()?)
    };
    if matches!(
        trust,
        PathTrust::PrivateFile | PathTrust::ProtectedPrivateFile
    ) {
        if !private_file_principal(&sec.owner_sid, caller_sid.as_deref())
            && !owner_token
                .is_some_and(|owner| private_file_principal(owner, caller_sid.as_deref()))
        {
            return Err(PeerError::PathForeign);
        }
        return validate_private_file_dacl(&sec.dacl_sddl, caller_sid.as_deref());
    }
    validate_owner_sid(
        &sec.owner_sid,
        owner_token,
        caller_sid.as_deref(),
        protected,
    )?;
    if matches!(trust, PathTrust::SharedProgramDataRoot) {
        return validate_program_data_root_dacl_sddl(&sec.dacl_sddl, &sec.owner_sid, owner_token);
    }
    validate_dacl_sddl(
        &sec.dacl_sddl,
        &sec.owner_sid,
        owner_token,
        caller_sid.as_deref(),
        protected,
    )
}

#[allow(
    unsafe_code,
    reason = "Opens non-reparse directory handle and applies protected service DACL with Low Mandatory Label"
)]
pub fn apply_service_workdir_acl(
    dir: &Path,
    trustee_sid: &str,
    protected: bool,
) -> Result<(), PeerError> {
    if !is_valid_sddl_sid(trustee_sid)
        || (!trustee_sid.starts_with("S-1-5-80-") && !trustee_sid.starts_with("S-1-15-2-"))
    {
        return Err(PeerError::Unverifiable(format!(
            "invalid Windows worker trustee SID `{trustee_sid}`"
        )));
    }
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| PeerError::PathUnsafe(format!("stat `{}` failed: {e}", dir.display())))?;
    if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(PeerError::PathUnsafe(format!(
            "refusing symlink/reparse directory `{}`",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(PeerError::PathUnsafe(format!(
            "worker directory `{}` is not a directory",
            dir.display()
        )));
    }

    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: `wide` is NUL-terminated UTF-16 and `FILE_FLAG_OPEN_REPARSE_POINT` avoids following reparse targets.
    let raw_handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | WRITE_DAC | WRITE_OWNER,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw_handle.is_null() || raw_handle == INVALID_HANDLE_VALUE {
        return Err(PeerError::PathUnsafe(format!(
            "open directory `{}` for ACL failed: {}",
            dir.display(),
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: validated non-null, non-INVALID_HANDLE_VALUE Win32 handle.
    let dir_handle = unsafe { OwnedHandle::from_raw_handle(raw_handle as RawHandle) };
    let handle_raw = dir_handle.as_raw_handle() as HANDLE;

    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is POD zeroable and `handle_raw` is open.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle_raw` is valid and `info` is initialized stack storage.
    let info_ok = unsafe { GetFileInformationByHandle(handle_raw, &mut info) };
    if info_ok == 0 {
        return Err(PeerError::Unverifiable(format!(
            "GetFileInformationByHandle failed for `{}`: {}",
            dir.display(),
            std::io::Error::last_os_error()
        )));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
    {
        return Err(PeerError::PathUnsafe(format!(
            "directory `{}` resolved to unsafe attributes",
            dir.display()
        )));
    }

    let mut owner_psid: PSID = null_mut();
    let mut cur_sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `handle_raw` is open; `LocalAllocGuard` frees `cur_sd`.
    let owner_err = unsafe {
        GetSecurityInfo(
            handle_raw,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_psid,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut cur_sd,
        )
    };
    let _cur_guard = LocalAllocGuard(cur_sd);
    if owner_err != 0 || owner_psid.is_null() {
        return Err(PeerError::Unverifiable(format!(
            "GetSecurityInfo(OWNER) failed with win32 error {owner_err}"
        )));
    }
    let owner_sid = psid_to_string(owner_psid)?;
    let owner_sddl = dacl_to_sddl(cur_sd, OWNER_SECURITY_INFORMATION)?;
    let owner_token = parse_owner_sddl_token(&owner_sddl);
    let caller_sid = if protected {
        None
    } else {
        Some(current_process_sid()?)
    };
    validate_owner_sid(&owner_sid, owner_token, caller_sid.as_deref(), protected)?;

    let sddl = if protected {
        format!(
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{trustee_sid})S:(ML;OICI;NW;;;LW)"
        )
    } else {
        let admin_holder = caller_sid.as_deref().unwrap_or("SY");
        format!(
            "D:P(A;OICI;FA;;;{admin_holder})(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{trustee_sid})S:(ML;OICI;NW;;;LW)"
        )
    };
    let wide_sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut new_sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `wide_sddl` is NUL-terminated UTF-16 and `new_sd` receives a LocalAlloc SD.
    let conv_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut new_sd,
            null_mut(),
        )
    };
    let _new_sd_guard = LocalAllocGuard(new_sd);
    if conv_ok == 0 || new_sd.is_null() {
        return Err(PeerError::Unverifiable(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut new_dacl: *mut ACL = null_mut();
    // SAFETY: `new_sd` is a valid security descriptor owned by `_new_sd_guard`.
    let dacl_ok = unsafe {
        GetSecurityDescriptorDacl(
            new_sd,
            &mut dacl_present,
            &mut new_dacl,
            &mut dacl_defaulted,
        )
    };
    if dacl_ok == 0 || dacl_present == 0 || new_dacl.is_null() {
        return Err(PeerError::Unverifiable(
            "constructed security descriptor has no DACL".to_string(),
        ));
    }

    let mut sacl_present: i32 = 0;
    let mut sacl_defaulted: i32 = 0;
    let mut new_sacl: *mut ACL = null_mut();
    // SAFETY: `new_sd` is a valid security descriptor owned by `_new_sd_guard`.
    let sacl_ok = unsafe {
        GetSecurityDescriptorSacl(
            new_sd,
            &mut sacl_present,
            &mut new_sacl,
            &mut sacl_defaulted,
        )
    };
    if sacl_ok == 0 || sacl_present == 0 || new_sacl.is_null() {
        return Err(PeerError::Unverifiable(
            "constructed security descriptor has no Low-IL SACL".to_string(),
        ));
    }

    // SAFETY: `handle_raw` is open and `new_dacl`/`new_sacl` reside inside live `_new_sd_guard`.
    let set_err = unsafe {
        SetSecurityInfo(
            handle_raw,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION
                | LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new_dacl,
            new_sacl,
        )
    };
    if set_err != 0 {
        return Err(PeerError::PathUnsafe(format!(
            "SetSecurityInfo(DACL|LABEL) failed with win32 error {set_err}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsHandle;

    use windows_sys::Win32::Security::LABEL_SECURITY_INFORMATION;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

    use super::*;

    #[test]
    fn service_workdir_acl_sets_trustee_write_ace_and_low_integrity_label() {
        let dir = std::env::temp_dir().join(format!(
            "grdr-win-acl-lowil-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let app_sid = "S-1-15-2-111-222-333-444-555-666-777";
        apply_service_workdir_acl(&dir, app_sid, false).expect("apply Low-IL worker ACL");

        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&dir)
            .expect("open temp dir");
        let sec = query_handle_security_sddl(opened.as_handle()).expect("query DACL SDDL");
        assert!(
            sec.dacl_sddl.contains(app_sid),
            "expected worker trustee SID in DACL: {}",
            sec.dacl_sddl
        );

        let mut sec_desc: PSECURITY_DESCRIPTOR = null_mut();
        let mut sacl_ptr: *mut ACL = null_mut();
        #[allow(
            unsafe_code,
            reason = "Queries directory LABEL_SECURITY_INFORMATION for unit test verification"
        )]
        // SAFETY: opened handle is valid; `_guard` frees `sec_desc`.
        let rc = unsafe {
            GetSecurityInfo(
                opened.as_handle().as_raw_handle() as HANDLE,
                SE_FILE_OBJECT,
                LABEL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sacl_ptr,
                &mut sec_desc,
            )
        };
        let _guard = LocalAllocGuard(sec_desc);
        assert_eq!(rc, 0, "GetSecurityInfo(LABEL) failed: {rc}");
        let sacl_sddl = dacl_to_sddl(sec_desc, LABEL_SECURITY_INFORMATION).expect("SACL SDDL");
        assert!(
            sacl_sddl.contains("LW"),
            "expected Low Mandatory Label in SACL: {sacl_sddl}"
        );
        drop(opened);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
