// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The protected directory ACL of a service worker's work folder: modify for its service or
//! AppContainer SID and a Low integrity label.

use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::ptr::null_mut;

use grdr_wire::windows_identity::{WORKER_DIR_LOW_LABEL_SDDL, WORKER_DIR_MODIFY_MASK};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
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
use crate::win_acl::{SDDL_REVISION_1, dacl_to_sddl};
use crate::win_acl_sddl::{is_valid_sddl_sid, parse_owner_sddl_token, validate_owner_sid};
use crate::win_peer::current_process_sid;
use crate::win_token::{LocalAllocGuard, psid_to_string};

fn is_allowed_worker_trustee_sid(sid: &str) -> bool {
    if !is_valid_sddl_sid(sid) {
        return false;
    }
    let numeric_tail = |rest: &str| {
        !rest.is_empty()
            && rest
                .split('-')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    };
    if let Some(rest) = sid.strip_prefix("S-1-5-80-") {
        return numeric_tail(rest);
    }
    if let Some(rest) = sid.strip_prefix("S-1-15-2-") {
        // Reject ALL APPLICATION PACKAGES (S-1-15-2-1) and ALL RESTRICTED APPLICATION PACKAGES
        // (S-1-15-2-2); real package SIDs have > 4 sub-authorities after S-1-15.
        if matches!(sid, "S-1-15-2-1" | "S-1-15-2-2") {
            return false;
        }
        return numeric_tail(rest) && sid.split('-').count().saturating_sub(3) > 4;
    }
    false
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
    if !is_allowed_worker_trustee_sid(trustee_sid) {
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
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;{WORKER_DIR_MODIFY_MASK:#x};;;{trustee_sid}){WORKER_DIR_LOW_LABEL_SDDL}"
        )
    } else {
        let admin_holder = caller_sid.as_deref().unwrap_or("SY");
        format!(
            "D:P(A;OICI;FA;;;{admin_holder})(A;OICI;FA;;;BA)(A;OICI;{WORKER_DIR_MODIFY_MASK:#x};;;{trustee_sid}){WORKER_DIR_LOW_LABEL_SDDL}"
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
    use crate::win_acl::query_handle_security_sddl;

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

    #[test]
    fn service_workdir_acl_rejects_broad_or_short_appcontainer_sids() {
        let dir = std::env::temp_dir().join(format!(
            "grdr-win-acl-reject-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        for rejected in [
            "S-1-15-2-1",
            "S-1-15-2-2",
            "S-1-15-2-1-2-3",
            "S-1-15-2-1-2-3-S",
            "S-1-5-80-",
            "S-1-5-80-123-S",
            "S-1-5-21-100-200-300-1001",
        ] {
            assert!(!is_allowed_worker_trustee_sid(rejected), "{rejected}");
            assert!(
                matches!(
                    apply_service_workdir_acl(&dir, rejected, false),
                    Err(PeerError::Unverifiable(_))
                ),
                "expected refusal for {rejected}"
            );
        }
        assert!(is_allowed_worker_trustee_sid("S-1-5-80-1234-5678"));
        assert!(is_allowed_worker_trustee_sid("S-1-15-2-1-2-3-4"));
        assert!(is_allowed_worker_trustee_sid(
            "S-1-15-2-111-222-333-444-555-666-777"
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
