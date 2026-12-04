// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::RawHandle;
use std::path::{Component, Path, PathBuf};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, FALSE, HANDLE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, EqualSid,
    GetAclInformation, GetLengthSid, GetSecurityDescriptorControl, GetTokenInformation,
    INHERITED_ACE, IsValidAcl, IsValidSid, IsWellKnownSid, PSECURITY_DESCRIPTOR, PSID,
    SE_DACL_PRESENT, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR_CONTROL,
    TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, TokenOwner, TokenUser,
    WinAnonymousSid, WinAuthenticatedUserSid, WinBuiltinUsersSid, WinLocalSystemSid, WinWorldSid,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::IdentityError;

const SDDL_REVISION_1: u32 = 1;
const MIN_WIN32_SID_BYTES: usize = 8;
const MAX_WIN32_SUB_AUTHORITIES: usize = 15;

pub(crate) struct LocalFreePtr(pub(crate) *mut core::ffi::c_void);

impl Drop for LocalFreePtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            #[allow(unsafe_code, reason = "Release Win32 LocalAlloc SDDL/SD buffer.")]
            // SAFETY: self.0 was returned by Win32 security conversion API and freed once.
            unsafe {
                let _ = LocalFree(self.0);
            }
            self.0 = null_mut();
        }
    }
}

pub(crate) fn parse_sddl_descriptor(sddl: &str) -> Result<LocalFreePtr, IdentityError> {
    let wide_sddl = encode_utf16_nul(sddl)?;
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    #[allow(
        unsafe_code,
        reason = "Parse owner-only SDDL security descriptor for DPAPI storage."
    )]
    // SAFETY: wide_sddl is NUL-terminated UTF-16 and sd receives LocalAlloc descriptor freed by LocalFreePtr.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(IdentityError::SecretStore(
            "failed creating owner-only DACL for DPAPI storage".to_string(),
        ));
    }
    Ok(LocalFreePtr(sd))
}

pub(crate) fn encode_utf16_nul(value: &str) -> Result<Vec<u16>, IdentityError> {
    if value.chars().any(|c| c == '\0') {
        return Err(IdentityError::SecretStore(
            "DPAPI path/SDDL contains interior NUL byte".to_string(),
        ));
    }
    let mut out: Vec<u16> = value.encode_utf16().collect();
    out.push(0);
    Ok(out)
}

pub(crate) fn encode_os_utf16_nul(value: &OsStr) -> Result<Vec<u16>, IdentityError> {
    let wide: Vec<u16> = value.encode_wide().collect();
    if wide.contains(&0) {
        return Err(IdentityError::SecretStore(
            "DPAPI path contains interior NUL unit".to_string(),
        ));
    }
    let mut out = wide;
    out.push(0);
    Ok(out)
}

pub(crate) fn create_vault_parent_dirs_secure(
    parent: &Path,
    user_sid: &str,
) -> Result<(), IdentityError> {
    let sddl = format!("D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)");
    let sd_guard = parse_sddl_descriptor(&sddl)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
        lpSecurityDescriptor: sd_guard.0,
        bInheritHandle: FALSE,
    };
    let mut prefix = PathBuf::new();
    for component in parent.components() {
        prefix.push(component.as_os_str());
        if matches!(
            component,
            Component::Prefix(_) | Component::RootDir | Component::CurDir | Component::ParentDir
        ) {
            continue;
        }
        if prefix.exists() {
            continue;
        }
        let wide = encode_os_utf16_nul(prefix.as_os_str())?;
        #[allow(
            unsafe_code,
            reason = "Create missing DPAPI parent directory with protected owner-only DACL."
        )]
        // SAFETY: wide is NUL-terminated UTF-16 and sa references live sd_guard descriptor.
        let created = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
        if created == 0 {
            let err = std::io::Error::last_os_error();
            let already = err.raw_os_error().and_then(|c| u32::try_from(c).ok())
                == Some(ERROR_ALREADY_EXISTS);
            if !already {
                return Err(IdentityError::SecretStore(format!(
                    "cannot create DPAPI parent dir: {err}"
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_dpapi_handle_security(
    handle: RawHandle,
    label: &str,
) -> Result<(), IdentityError> {
    let mut owner_sid: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd_ptr: PSECURITY_DESCRIPTOR = null_mut();
    #[allow(
        unsafe_code,
        reason = "Inspect owner SID and DACL on open DPAPI vault handle."
    )]
    // SAFETY: handle is open and out-pointers point to stack slots; sd_ptr freed by LocalFreePtr.
    let sec_err = unsafe {
        GetSecurityInfo(
            handle as HANDLE,
            SE_FILE_OBJECT,
            windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION
                | windows_sys::Win32::Security::DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd_ptr,
        )
    };
    if sec_err != ERROR_SUCCESS || sd_ptr.is_null() {
        return Err(IdentityError::SecretStore(format!(
            "failed reading security descriptor on {label} (Win32 {sec_err})"
        )));
    }
    let _sd_guard = LocalFreePtr(sd_ptr);

    let mut control: SECURITY_DESCRIPTOR_CONTROL = 0;
    let mut rev: u32 = 0;
    #[allow(
        unsafe_code,
        reason = "Inspect DACL presence and protected flag on DPAPI descriptor."
    )]
    // SAFETY: sd_ptr was returned valid by GetSecurityInfo.
    let ctrl_ok = unsafe { GetSecurityDescriptorControl(sd_ptr, &mut control, &mut rev) };
    if ctrl_ok == 0 || (control & SE_DACL_PRESENT) == 0 || dacl.is_null() {
        return Err(IdentityError::SecretStore(format!(
            "refusing {label} with missing or NULL DACL"
        )));
    }
    if (control & SE_DACL_PROTECTED) == 0 {
        return Err(IdentityError::SecretStore(format!(
            "refusing {label} with unprotected inherited DACL"
        )));
    }

    let user_sid = query_token_sid_bytes(TokenUser)?;
    let token_owner = query_token_sid_bytes(TokenOwner).ok();
    verify_owner_matches(owner_sid, &user_sid, token_owner.as_deref(), label)?;
    verify_dacl_aces(dacl, &user_sid, label)
}

fn verify_owner_matches(
    owner_sid: PSID,
    user_sid: &[u8],
    token_owner: Option<&[u8]>,
    label: &str,
) -> Result<(), IdentityError> {
    if owner_sid.is_null() {
        return Err(IdentityError::SecretStore(format!(
            "refusing {label} with missing owner SID"
        )));
    }
    #[allow(
        unsafe_code,
        reason = "Compare Win32 owner SID against current user, token owner, and LocalSystem."
    )]
    // SAFETY: owner_sid came from GetSecurityInfo; user_sid and token_owner are valid Win32 SIDs.
    let allowed = unsafe {
        IsValidSid(owner_sid) != 0
            && (EqualSid(owner_sid, user_sid.as_ptr() as PSID) != 0
                || token_owner.is_some_and(|to| EqualSid(owner_sid, to.as_ptr() as PSID) != 0)
                || IsWellKnownSid(owner_sid, WinLocalSystemSid) != 0)
    };
    if !allowed {
        return Err(IdentityError::SecretStore(format!(
            "refusing {label} owned by unexpected principal"
        )));
    }
    Ok(())
}

fn verify_dacl_aces(dacl: *mut ACL, user_sid: &[u8], label: &str) -> Result<(), IdentityError> {
    #[allow(
        unsafe_code,
        reason = "Validate Win32 ACL structure before inspecting ACEs."
    )]
    // SAFETY: dacl was verified non-null above.
    let valid_acl = unsafe { IsValidAcl(dacl) != 0 };
    if !valid_acl {
        return Err(IdentityError::SecretStore(format!(
            "refusing {label} with invalid DACL"
        )));
    }
    let mut size_info = ACL_SIZE_INFORMATION::default();
    let info_len = u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(0);
    #[allow(unsafe_code, reason = "Read Win32 ACL byte size and ACE count.")]
    // SAFETY: dacl passed IsValidAcl and size_info matches AclSizeInformation.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&mut size_info as *mut ACL_SIZE_INFORMATION).cast(),
            info_len,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err(IdentityError::SecretStore(format!(
            "failed inspecting DACL size on {label}"
        )));
    }
    let bytes_in_use = usize::try_from(size_info.AclBytesInUse).unwrap_or(0);
    if bytes_in_use < std::mem::size_of::<ACL>() || bytes_in_use > usize::from(u16::MAX) {
        return Err(IdentityError::SecretStore(format!(
            "malformed DACL byte length on {label}"
        )));
    }
    #[allow(
        unsafe_code,
        reason = "Slice validated Win32 DACL buffer by AclBytesInUse."
    )]
    // SAFETY: dacl passed IsValidAcl and bytes_in_use came from GetAclInformation.
    let dacl_bytes = unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), bytes_in_use) };
    verify_dacl_bytes(dacl_bytes, size_info.AceCount, user_sid, label)
}

fn verify_dacl_bytes(
    dacl_bytes: &[u8],
    ace_count: u32,
    user_sid: &[u8],
    label: &str,
) -> Result<(), IdentityError> {
    let mut offset = std::mem::size_of::<ACL>();
    let ace_hdr_len = std::mem::size_of::<ACE_HEADER>();
    let mut allowed_aces: u32 = 0;
    for _ in 0..ace_count {
        let hdr: [u8; 4] = offset
            .checked_add(ace_hdr_len)
            .and_then(|end| dacl_bytes.get(offset..end))
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| {
                IdentityError::SecretStore(format!("truncated ACE header on {label}"))
            })?;
        let [ace_type, ace_flags, size_lo, size_hi] = hdr;
        let ace_size = usize::from(u16::from_ne_bytes([size_lo, size_hi]));
        let ace_end = (ace_size >= ace_hdr_len)
            .then(|| offset.checked_add(ace_size))
            .flatten()
            .filter(|end| *end <= dacl_bytes.len())
            .ok_or_else(|| IdentityError::SecretStore(format!("malformed ACE size on {label}")))?;
        let ace_bytes = dacl_bytes
            .get(offset..ace_end)
            .ok_or_else(|| IdentityError::SecretStore(format!("malformed ACE size on {label}")))?;
        if (u32::from(ace_flags) & INHERITED_ACE) != 0 {
            return Err(IdentityError::SecretStore(format!(
                "refusing {label} with inherited ACE"
            )));
        }
        match u32::from(ace_type) {
            ACCESS_ALLOWED_ACE_TYPE => {
                check_allowed_ace_sid(ace_bytes, user_sid, label)?;
                allowed_aces = allowed_aces.saturating_add(1);
            }
            ACCESS_DENIED_ACE_TYPE => {}
            _ => {
                return Err(IdentityError::SecretStore(format!(
                    "refusing {label} with unsupported ACE type"
                )));
            }
        }
        offset = ace_end;
    }
    if allowed_aces == 0 {
        return Err(IdentityError::SecretStore(format!(
            "refusing {label} with empty allow DACL"
        )));
    }
    Ok(())
}

fn check_allowed_ace_sid(
    ace_bytes: &[u8],
    user_sid: &[u8],
    label: &str,
) -> Result<(), IdentityError> {
    let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
    let Some(raw_sid) = (ace_bytes.len() >= sid_offset.saturating_add(MIN_WIN32_SID_BYTES))
        .then(|| ace_bytes.get(sid_offset..))
        .flatten()
    else {
        return Err(IdentityError::SecretStore(format!(
            "truncated ACE SID on {label}"
        )));
    };
    let (Some(&rev), Some(&sub_auth)) = (raw_sid.first(), raw_sid.get(1)) else {
        return Err(IdentityError::SecretStore(format!(
            "malformed ACE SID on {label}"
        )));
    };
    let valid_bounds = rev == 1
        && usize::from(sub_auth) <= MAX_WIN32_SUB_AUTHORITIES
        && usize::from(sub_auth)
            .checked_mul(4)
            .and_then(|n| MIN_WIN32_SID_BYTES.checked_add(n))
            .is_some_and(|needed| needed <= raw_sid.len());
    if !valid_bounds {
        return Err(IdentityError::SecretStore(format!(
            "out-of-bounds ACE SID on {label}"
        )));
    }
    let ace_sid = raw_sid.as_ptr().cast::<core::ffi::c_void>() as PSID;
    #[allow(
        unsafe_code,
        reason = "Validate bounded ACE SID and enforce user/SYSTEM-only allow list."
    )]
    // SAFETY: ace_sid bounds inside ace_bytes were verified above.
    let permitted = unsafe {
        if IsValidSid(ace_sid) == 0 {
            false
        } else {
            let sid_len = usize::try_from(GetLengthSid(ace_sid)).unwrap_or(usize::MAX);
            let fits = sid_offset
                .checked_add(sid_len)
                .is_some_and(|end| end <= ace_bytes.len());
            let broad = IsWellKnownSid(ace_sid, WinWorldSid) != 0
                || IsWellKnownSid(ace_sid, WinBuiltinUsersSid) != 0
                || IsWellKnownSid(ace_sid, WinAuthenticatedUserSid) != 0
                || IsWellKnownSid(ace_sid, WinAnonymousSid) != 0;
            fits && !broad
                && (EqualSid(ace_sid, user_sid.as_ptr() as PSID) != 0
                    || IsWellKnownSid(ace_sid, WinLocalSystemSid) != 0)
        }
    };
    if !permitted {
        return Err(IdentityError::SecretStore(format!(
            "refusing {label} granting broad or non-owner SID access"
        )));
    }
    Ok(())
}

fn query_token_sid_bytes(info_class: TOKEN_INFORMATION_CLASS) -> Result<Vec<u8>, IdentityError> {
    let mut token: HANDLE = null_mut();
    #[allow(unsafe_code, reason = "Open current process token to read SID.")]
    // SAFETY: GetCurrentProcess returns current pseudo-handle; token receives handle.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 || token.is_null() {
        return Err(IdentityError::SecretStore(
            "OpenProcessToken failed reading current process SID".to_string(),
        ));
    }
    #[allow(unsafe_code, reason = "Wrap process token HANDLE in RAII OwnedHandle.")]
    // SAFETY: token was verified non-null immediately above.
    let tok_guard = unsafe {
        <std::os::windows::io::OwnedHandle as std::os::windows::io::FromRawHandle>::from_raw_handle(
            token as std::os::windows::io::RawHandle,
        )
    };
    let raw_tok = std::os::windows::io::AsRawHandle::as_raw_handle(&tok_guard) as HANDLE;

    let mut needed: u32 = 0;
    #[allow(unsafe_code, reason = "Query process token info buffer size.")]
    // SAFETY: Querying size writes required length into needed.
    unsafe {
        let _ = GetTokenInformation(raw_tok, info_class, null_mut(), 0, &mut needed);
    }
    let len = usize::try_from(needed).unwrap_or(0);
    if len == 0 || len > 4_096 {
        return Err(IdentityError::SecretStore(
            "unexpected process token buffer length".to_string(),
        ));
    }
    let mut buf = vec![0u64; len.div_ceil(8)];
    #[allow(unsafe_code, reason = "Read process token SID into aligned buffer.")]
    // SAFETY: buf is 8-byte aligned and sized for needed bytes.
    let ok = unsafe {
        GetTokenInformation(
            raw_tok,
            info_class,
            buf.as_mut_ptr().cast::<core::ffi::c_void>(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        let code = std::io::Error::last_os_error();
        if code.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER.cast_signed()) {
            return Err(IdentityError::SecretStore(
                "GetTokenInformation buffer grew unexpectedly".to_string(),
            ));
        }
        return Err(IdentityError::SecretStore(
            "GetTokenInformation failed reading process SID".to_string(),
        ));
    }
    let sid_ptr: PSID = if info_class == TokenUser {
        if len < std::mem::size_of::<TOKEN_USER>() {
            return Err(IdentityError::SecretStore(
                "truncated TOKEN_USER buffer".to_string(),
            ));
        }
        #[allow(
            unsafe_code,
            reason = "Read User.Sid from validated TOKEN_USER buffer."
        )]
        // SAFETY: len verified >= size_of::<TOKEN_USER>().
        unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) }
            .User
            .Sid
    } else {
        if len < std::mem::size_of::<TOKEN_OWNER>() {
            return Err(IdentityError::SecretStore(
                "truncated TOKEN_OWNER buffer".to_string(),
            ));
        }
        #[allow(unsafe_code, reason = "Read Owner from validated TOKEN_OWNER buffer.")]
        // SAFETY: len verified >= size_of::<TOKEN_OWNER>().
        unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_OWNER>()) }.Owner
    };
    #[allow(
        unsafe_code,
        reason = "Copy validated Win32 SID into owned byte buffer."
    )]
    // SAFETY: sid_ptr points inside buf and is validated with IsValidSid before reading.
    unsafe {
        if sid_ptr.is_null() || IsValidSid(sid_ptr) == 0 {
            return Err(IdentityError::SecretStore(
                "process token yielded invalid SID".to_string(),
            ));
        }
        let sid_len = usize::try_from(GetLengthSid(sid_ptr)).unwrap_or(0);
        if !(MIN_WIN32_SID_BYTES..=256).contains(&sid_len) {
            return Err(IdentityError::SecretStore(
                "unexpected Win32 SID byte length".to_string(),
            ));
        }
        Ok(std::slice::from_raw_parts(sid_ptr.cast::<u8>(), sid_len).to_vec())
    }
}

pub(crate) fn current_user_sid_string() -> Result<String, IdentityError> {
    let sid_bytes = query_token_sid_bytes(TokenUser)?;
    #[allow(
        unsafe_code,
        reason = "Convert validated TokenUser SID to SDDL string."
    )]
    // SAFETY: sid_bytes holds a validated Win32 SID.
    unsafe {
        sid_to_string(sid_bytes.as_ptr() as PSID)
    }
}

#[allow(unsafe_code, reason = "Convert Win32 PSID pointer to SDDL SID string.")]
// SAFETY: Caller passes valid initialized PSID inside live SID buffer.
unsafe fn sid_to_string(sid: PSID) -> Result<String, IdentityError> {
    let mut ptr: windows_sys::core::PWSTR = null_mut();
    #[allow(unsafe_code, reason = "Convert binary Win32 SID to UTF-16 string.")]
    // SAFETY: sid is non-null initialized Win32 SID and ptr receives LocalAlloc string.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut ptr) };
    if ok == 0 || ptr.is_null() {
        return Err(IdentityError::SecretStore(
            "ConvertSidToStringSidW failed".to_string(),
        ));
    }
    let _guard = LocalFreePtr(ptr as *mut core::ffi::c_void);
    let mut len = 0usize;
    while len < 512 {
        #[allow(unsafe_code, reason = "Scan NUL-terminated UTF-16 SID string.")]
        // SAFETY: ptr is NUL-terminated UTF-16 SID string returned by Windows.
        let ch = unsafe { *ptr.add(len) };
        if ch == 0 {
            break;
        }
        len = len.saturating_add(1);
    }
    #[allow(unsafe_code, reason = "Convert UTF-16 SID units to Rust String.")]
    // SAFETY: ptr is valid for len UTF-16 code units.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Ok(String::from_utf16_lossy(slice))
}
