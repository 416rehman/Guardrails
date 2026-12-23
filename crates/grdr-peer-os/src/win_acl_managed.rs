// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Win32 managed-directory creation and protected file/directory ACL helpers.

use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

use crate::PeerError;
use crate::win_acl::query_handle_security_sddl;
use crate::win_acl_managed_sddl::{dacl_grants_users_read, validate_program_data_dacl};
use crate::win_acl_sddl::{parse_owner_sddl_token, validate_owner_sid};
use crate::win_peer::current_process_sid;
use crate::win_token::LocalAllocGuard;

const SDDL_REVISION_1: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsManagedDirAccess {
    PrivateState,
    SharedReadOnly,
}

pub(crate) fn verify_program_data_security(handle: BorrowedHandle<'_>) -> Result<(), PeerError> {
    let sec = query_handle_security_sddl(handle)?;
    let owner_token = parse_owner_sddl_token(&sec.owner_sddl);
    validate_owner_sid(&sec.owner_sid, owner_token, None, true)?;
    validate_program_data_dacl(&sec.dacl_sddl)
}

pub(crate) fn verify_managed_file_readable_by_users(
    handle: BorrowedHandle<'_>,
) -> Result<bool, PeerError> {
    let sec = query_handle_security_sddl(handle)?;
    Ok(dacl_grants_users_read(&sec.dacl_sddl))
}

#[allow(
    unsafe_code,
    reason = "Win32 CreateDirectoryW with a protected security descriptor"
)]
pub(crate) fn create_managed_directory(
    path: &Path,
    access: WindowsManagedDirAccess,
    protected: bool,
) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;

    let sddl = managed_directory_sddl(access, protected)
        .map_err(|err| std::io::Error::other(err.to_string()))?;
    let descriptor =
        parse_sddl_descriptor(&sddl).map_err(|err| std::io::Error::other(err.to_string()))?;
    if path.as_os_str().encode_wide().any(|unit| unit == 0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "managed directory path contains interior NUL",
        ));
    }
    let wide_path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let n_length =
        u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).map_err(std::io::Error::other)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: n_length,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: `wide_path` is NUL-terminated and `attributes`/`descriptor` remain live for the call.
    if unsafe { CreateDirectoryW(wide_path.as_ptr(), &attributes) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn apply_managed_file_dacl(
    handle: BorrowedHandle<'_>,
    protected: bool,
) -> Result<(), PeerError> {
    let raw = handle.as_raw_handle() as HANDLE;
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(PeerError::PathUnsafe(
            "invalid Windows handle for managed file DACL update".to_string(),
        ));
    }
    let sddl = managed_file_sddl(protected)?;
    apply_sddl_to_file_handle(raw, &sddl, protected)
}

fn validated_current_process_sid() -> Result<String, PeerError> {
    let caller_sid = current_process_sid()?;
    if !caller_sid.starts_with("S-1-")
        || !caller_sid
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'S' | b'-'))
    {
        return Err(PeerError::Unverifiable(
            "unexpected characters in current process SID".to_string(),
        ));
    }
    Ok(caller_sid)
}

fn managed_directory_sddl(
    access: WindowsManagedDirAccess,
    protected: bool,
) -> Result<String, PeerError> {
    if protected {
        return Ok(match access {
            WindowsManagedDirAccess::PrivateState => {
                "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)".to_string()
            }
            WindowsManagedDirAccess::SharedReadOnly => {
                "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)".to_string()
            }
        });
    }
    let caller_sid = validated_current_process_sid()?;
    Ok(match access {
        WindowsManagedDirAccess::PrivateState => {
            format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{caller_sid})")
        }
        WindowsManagedDirAccess::SharedReadOnly => {
            format!(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{caller_sid})(A;OICI;GRGX;;;BU)"
            )
        }
    })
}

fn managed_file_sddl(protected: bool) -> Result<String, PeerError> {
    if protected {
        return Ok("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GR;;;BU)".to_string());
    }
    let caller_sid = validated_current_process_sid()?;
    Ok(format!(
        "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{caller_sid})(A;;GR;;;BU)"
    ))
}

#[allow(
    unsafe_code,
    reason = "Win32 ConvertStringSecurityDescriptorToSecurityDescriptorW converts validated SDDL into LocalAllocGuard"
)]
fn parse_sddl_descriptor(sddl: &str) -> Result<LocalAllocGuard, PeerError> {
    let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut new_sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `wide` is NUL-terminated UTF-16 SDDL and `new_sd` receives a LocalAlloc SD wrapped in `LocalAllocGuard`.
    let conv_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut new_sd,
            null_mut(),
        )
    };
    let guard = LocalAllocGuard(new_sd);
    if conv_ok == 0 || new_sd.is_null() {
        return Err(PeerError::Unverifiable(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(guard)
}

#[allow(
    unsafe_code,
    reason = "Win32 GetSecurityDescriptorDacl/Owner and SetSecurityInfo apply protected ACL on caller-owned handle"
)]
fn apply_sddl_to_file_handle(raw: HANDLE, sddl: &str, set_owner: bool) -> Result<(), PeerError> {
    let sd_guard = parse_sddl_descriptor(sddl)?;
    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut new_dacl: *mut ACL = null_mut();
    // SAFETY: `sd_guard.0` is a valid self-relative security descriptor.
    let dacl_ok = unsafe {
        GetSecurityDescriptorDacl(
            sd_guard.0,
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

    let mut owner_psid: PSID = null_mut();
    let mut info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    if set_owner {
        let mut owner_defaulted: i32 = 0;
        // SAFETY: `sd_guard.0` is a valid security descriptor containing an explicit owner SID.
        let owner_ok = unsafe {
            GetSecurityDescriptorOwner(sd_guard.0, &mut owner_psid, &mut owner_defaulted)
        };
        if owner_ok == 0 || owner_psid.is_null() {
            return Err(PeerError::Unverifiable(
                "constructed security descriptor has no owner SID".to_string(),
            ));
        }
        info |= OWNER_SECURITY_INFORMATION;
    }

    // SAFETY: `raw` is a live caller-owned handle; `owner_psid` and `new_dacl` point inside `sd_guard`.
    let set_err = unsafe {
        SetSecurityInfo(
            raw,
            SE_FILE_OBJECT,
            info,
            owner_psid,
            null_mut(),
            new_dacl,
            null_mut(),
        )
    };
    if set_err != 0 {
        return Err(PeerError::PathUnsafe(format!(
            "SetSecurityInfo(PROTECTED_DACL) failed with win32 error {set_err}"
        )));
    }
    Ok(())
}
