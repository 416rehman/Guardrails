// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Win32 file and directory handle security I/O (`GetSecurityInfo` / `SetSecurityInfo`).

use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_FILE_OBJECT,
    SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};

use crate::PeerError;
use crate::win_acl_sddl::{
    build_restricted_handle_sddl, parse_owner_sddl_token, private_file_principal,
    validate_dacl_sddl, validate_owner_sid, validate_private_file_dacl,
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

/// Creates `dir` safely (no ancestor or leaf reparse points) with a protected
/// DACL granting full access only to `LocalSystem` (`SY`), Administrators (`BA`), and `service_sid`.
pub fn ensure_service_writable_private_dir(
    dir: &std::path::Path,
    service_sid: &str,
) -> Result<(), PeerError> {
    use std::os::windows::io::AsHandle as _;
    if !service_sid.starts_with("S-1-5-80-") {
        return Err(PeerError::Unverifiable(format!(
            "service staging directory requires NT SERVICE SID (`S-1-5-80-*`), got `{service_sid}`"
        )));
    }
    crate::fs_open::check_no_ancestor_symlinks(dir)?;
    std::fs::create_dir_all(dir)
        .map_err(|e| PeerError::PathUnsafe(format!("create {} failed: {e}", dir.display())))?;
    let dac_handle = crate::fs_open::open_nofollow_dir_write_dac(dir)?;
    let sec = query_handle_security_sddl(dac_handle.as_handle())?;
    let owner_token = parse_owner_sddl_token(&sec.owner_sddl);
    let caller_sid = current_process_sid()?;
    validate_owner_sid(&sec.owner_sid, owner_token, Some(&caller_sid), false)?;
    let identities = grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded()
        .map_err(PeerError::Unverifiable)?;
    let sddl =
        crate::win_acl_sddl::build_restricted_handle_sddl_for("OICI", service_sid, identities)?;
    apply_handle_protected_sddl_dacl(dac_handle.as_handle(), &sddl, "service-directory")?;
    let verified_handle = crate::fs_open::open_nofollow_dir(dir)?;
    crate::fs_open::verify_open_dir_trust(&verified_handle, dir, false)
}

/// Applies a protected DACL granting full access to `LocalSystem` (`SY`) and Administrators
/// (`BA`), and read-only access (`FR`) to `service_sid`, on an existing private file.
pub fn ensure_service_readable_private_file(
    path: &std::path::Path,
    service_sid: &str,
) -> Result<(), PeerError> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsHandle as _;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const WRITE_DAC_AND_QUERY: u32 = 0x0016_0081;

    if !service_sid.starts_with("S-1-5-80-") || !crate::win_acl_sddl::is_valid_sddl_sid(service_sid)
    {
        return Err(PeerError::Unverifiable(format!(
            "service file grant requires NT SERVICE SID (`S-1-5-80-*`), got `{service_sid}`"
        )));
    }
    crate::fs_open::check_no_ancestor_symlinks(path)?;
    let pre = std::fs::symlink_metadata(path)
        .map_err(|e| crate::fs_open::io_open_error("stat private file", path, e))?;
    if crate::fs_open::is_reparse_or_symlink(&pre) || !pre.is_file() {
        return Err(PeerError::PathUnsafe(format!(
            "refusing non-regular service file at {}",
            path.display()
        )));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.access_mode(WRITE_DAC_AND_QUERY);
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let dac_file = opts
        .open(path)
        .map_err(|e| crate::fs_open::io_open_error("open private file", path, e))?;
    let identities = grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded()
        .map_err(PeerError::Unverifiable)?;
    let daemon_trustee = identities
        .daemon()
        .map(|d| d.account_sid.as_str())
        .filter(|sid| *sid != grdr_wire::windows_identity::SID_LOCAL_SYSTEM)
        .unwrap_or("SY");
    let sddl = format!("D:P(A;;FA;;;{daemon_trustee})(A;;FA;;;BA)(A;;FR;;;{service_sid})");
    apply_handle_protected_sddl_dacl(dac_file.as_handle(), &sddl, "service-file")?;
    let verified = crate::fs_open::open_nofollow_file(
        path,
        crate::fs_open::OpenNofollowAccess::ReadOnly,
        0o600,
    )?;
    crate::fs_open_trust::verify_open_file_trust(&verified, false)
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
        PathTrust::AdminWrites | PathTrust::ProtectedPrivateFile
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
    validate_dacl_sddl(
        &sec.dacl_sddl,
        &sec.owner_sid,
        owner_token,
        caller_sid.as_deref(),
        protected,
    )
}
