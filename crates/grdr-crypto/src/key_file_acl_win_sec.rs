// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Win32 handle, token principal, and owner-only DACL security descriptor verification.

use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GetLastError, HANDLE, HLOCAL,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    CheckTokenMembership, CreateWellKnownSid, DACL_SECURITY_INFORMATION, GetAclInformation,
    GetLengthSid, GetSecurityDescriptorControl, GetTokenInformation, INHERITED_ACE, IsValidAcl,
    IsValidSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PRESENT,
    SE_DACL_PROTECTED, SECURITY_DESCRIPTOR_CONTROL, SECURITY_MAX_SID_SIZE, TOKEN_OWNER,
    TOKEN_QUERY, TOKEN_USER, TokenOwner, TokenUser, WinAnonymousSid, WinAuthenticatedUserSid,
    WinBuiltinAdministratorsSid, WinBuiltinUsersSid, WinLocalSystemSid, WinWorldSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_TYPE_DISK, GetFileInformationByHandle, GetFileType,
};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::CryptoError;
use crate::key_file_acl::KeyFileScope;
use crate::key_file_acl_win::{
    HandleGuard, LocalFreeGuard, equal_sid, is_nt_service_sid_str, is_protected_scope_sid,
    is_well_known, sid_to_string,
};

const MIN_WIN32_SID_BYTES: usize = 8;
const MAX_WIN32_SUB_AUTHORITIES: usize = 15;

pub(crate) struct TokenPrincipal {
    pub(crate) user_sid: Vec<u8>,
    pub(crate) owner_sid: Option<Vec<u8>>,
    pub(crate) user_sid_str: String,
    pub(crate) is_system: bool,
    pub(crate) is_service: bool,
    pub(crate) in_admins: bool,
}

impl TokenPrincipal {
    pub(crate) fn user_sid_ptr(&self) -> PSID {
        self.user_sid.as_ptr() as PSID
    }
}

pub(crate) fn current_token_principal() -> Result<TokenPrincipal, CryptoError> {
    let mut raw_token: HANDLE = null_mut();
    #[allow(
        unsafe_code,
        reason = "Open current process token with TOKEN_QUERY for owner SID."
    )]
    // SAFETY: GetCurrentProcess returns a pseudo-handle valid in this process; raw_token is valid.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
    if opened == 0 {
        return Err(CryptoError::Io("OpenProcessToken failed".into()));
    }
    let token = HandleGuard::from_raw(raw_token)?;
    let user_buf = query_token_info(token.0, TokenUser)?;
    if user_buf.len() < std::mem::size_of::<TOKEN_USER>() {
        return Err(CryptoError::Io("truncated TOKEN_USER buffer".into()));
    }
    #[allow(
        unsafe_code,
        reason = "Read TOKEN_USER returned by GetTokenInformation using unaligned read."
    )]
    // SAFETY: user_buf length verified >= size_of::<TOKEN_USER>() and buffer originates from Win32.
    let user_sid_raw = unsafe { std::ptr::read_unaligned(user_buf.as_ptr().cast::<TOKEN_USER>()) }
        .User
        .Sid;
    let user_sid = copy_sid_bytes(user_sid_raw)?;
    let user_sid_str = sid_to_string(user_sid.as_ptr() as PSID)?;

    let owner_sid = match query_token_info(token.0, TokenOwner) {
        Ok(owner_buf) => {
            if owner_buf.len() >= std::mem::size_of::<TOKEN_OWNER>() {
                let sid_ptr;
                #[allow(
                    unsafe_code,
                    reason = "Read TOKEN_OWNER returned by GetTokenInformation using unaligned read."
                )]
                // SAFETY: owner_buf length checked >= size_of::<TOKEN_OWNER>().
                unsafe {
                    sid_ptr =
                        std::ptr::read_unaligned(owner_buf.as_ptr().cast::<TOKEN_OWNER>()).Owner;
                }
                copy_sid_bytes(sid_ptr).ok()
            } else {
                None
            }
        }
        Err(_) => None,
    };

    let is_system = is_well_known(user_sid.as_ptr() as PSID, WinLocalSystemSid);
    let is_service = is_nt_service_sid_str(&user_sid_str);
    let mut admin_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut admin_len = SECURITY_MAX_SID_SIZE;
    #[allow(
        unsafe_code,
        reason = "Check whether current token has Builtin Administrators membership."
    )]
    // SAFETY: admin_sid has capacity SECURITY_MAX_SID_SIZE and admin_len tracks exact buffer size.
    let in_admins = unsafe {
        if CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            admin_sid.as_mut_ptr() as PSID,
            &mut admin_len,
        ) != 0
        {
            let mut is_member: i32 = 0;
            CheckTokenMembership(null_mut(), admin_sid.as_mut_ptr() as PSID, &mut is_member) != 0
                && is_member != 0
        } else {
            false
        }
    };

    Ok(TokenPrincipal {
        user_sid,
        owner_sid,
        user_sid_str,
        is_system,
        is_service,
        in_admins,
    })
}

fn query_token_info(token: HANDLE, class: i32) -> Result<Vec<u8>, CryptoError> {
    let mut needed: u32 = 0;
    #[allow(
        unsafe_code,
        reason = "Query required buffer length from GetTokenInformation."
    )]
    // SAFETY: token is valid and needed receives byte count on ERROR_INSUFFICIENT_BUFFER.
    unsafe {
        let _ = GetTokenInformation(token, class, null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(CryptoError::Io(
            "GetTokenInformation returned empty size".into(),
        ));
    }
    let mut buf = vec![0u8; needed as usize];
    let mut out_len: u32 = 0;
    let ok;
    #[allow(
        unsafe_code,
        reason = "Populate token information into exact sized buffer."
    )]
    // SAFETY: buf matches needed byte length returned by Win32 GetTokenInformation.
    unsafe {
        ok = GetTokenInformation(token, class, buf.as_mut_ptr().cast(), needed, &mut out_len);
    }
    if ok == 0 {
        #[allow(unsafe_code, reason = "Check GetLastError after GetTokenInformation.")]
        // SAFETY: GetLastError has no pointer arguments.
        let code = unsafe { GetLastError() };
        if code == ERROR_INSUFFICIENT_BUFFER {
            return Err(CryptoError::Io(
                "token info size changed unexpectedly".into(),
            ));
        }
        return Err(CryptoError::Io(format!(
            "GetTokenInformation failed: {code}"
        )));
    }
    buf.truncate(usize::try_from(out_len).unwrap_or(buf.len()));
    Ok(buf)
}

fn copy_sid_bytes(sid: PSID) -> Result<Vec<u8>, CryptoError> {
    if sid.is_null() {
        return Err(CryptoError::Io("null Win32 SID pointer".into()));
    }
    #[allow(
        unsafe_code,
        reason = "Validate SID and read byte length before copying."
    )]
    // SAFETY: sid is non-null; IsValidSid validates structure before GetLengthSid.
    unsafe {
        if IsValidSid(sid) == 0 {
            return Err(CryptoError::Io("invalid Win32 SID".into()));
        }
        let len = GetLengthSid(sid) as usize;
        if len == 0 || len > SECURITY_MAX_SID_SIZE as usize {
            return Err(CryptoError::Io("unexpected Win32 SID length".into()));
        }
        Ok(std::slice::from_raw_parts(sid.cast::<u8>(), len).to_vec())
    }
}

pub(crate) fn verify_handle_security(
    handle: HANDLE,
    path: &Path,
    max_bytes: usize,
    scope: KeyFileScope,
) -> Result<usize, CryptoError> {
    #[allow(
        unsafe_code,
        reason = "Verify open handle refers to an on-disk regular file."
    )]
    // SAFETY: handle is a valid open Win32 file HANDLE.
    let file_type = unsafe { GetFileType(handle) };
    if file_type != FILE_TYPE_DISK {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing non-disk key file {}",
            path.display()
        )));
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    #[allow(
        unsafe_code,
        reason = "Inspect handle attributes and file size atomically without path TOCTOU."
    )]
    // SAFETY: handle is open and info points to initialized stack storage.
    let info_ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if info_ok == 0 {
        return Err(CryptoError::Io(format!(
            "GetFileInformationByHandle failed for {}",
            path.display()
        )));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
    {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing symlink, reparse point, or directory key path {}",
            path.display()
        )));
    }
    let size_u64 = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    if size_u64 > u64::try_from(max_bytes).unwrap_or(u64::MAX) {
        return Err(CryptoError::Io(format!(
            "key file {} exceeds max size {} bytes",
            path.display(),
            max_bytes
        )));
    }
    let size = usize::try_from(size_u64).unwrap_or(max_bytes);

    let principal = current_token_principal()?;
    let mut owner_sid: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd_ptr: PSECURITY_DESCRIPTOR = null_mut();
    #[allow(
        unsafe_code,
        reason = "Query owner SID and DACL directly on the open file handle."
    )]
    // SAFETY: handle is open and out-pointers live on stack; sd_ptr is freed by LocalFreeGuard.
    let sec_err = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd_ptr,
        )
    };
    if sec_err != ERROR_SUCCESS || sd_ptr.is_null() {
        return Err(CryptoError::InsecurePermissions(format!(
            "failed inspecting security descriptor on {} (error {sec_err})",
            path.display()
        )));
    }
    let _sd_guard = LocalFreeGuard(sd_ptr as HLOCAL);

    verify_security_descriptor_handles(sd_ptr, owner_sid, dacl, path, scope, &principal)?;
    Ok(size)
}

pub(crate) fn verify_security_descriptor_handles(
    sd_ptr: PSECURITY_DESCRIPTOR,
    owner_sid: PSID,
    dacl: *mut ACL,
    label: &Path,
    scope: KeyFileScope,
    principal: &TokenPrincipal,
) -> Result<(), CryptoError> {
    let mut control: SECURITY_DESCRIPTOR_CONTROL = 0;
    let mut rev: u32 = 0;
    #[allow(
        unsafe_code,
        reason = "Read DACL presence and SE_DACL_PROTECTED flags."
    )]
    // SAFETY: sd_ptr is valid self-relative security descriptor.
    let ctrl_ok = unsafe { GetSecurityDescriptorControl(sd_ptr, &mut control, &mut rev) };
    if ctrl_ok == 0 {
        return Err(CryptoError::InsecurePermissions(format!(
            "failed reading DACL control bits on {}",
            label.display()
        )));
    }
    if (control & SE_DACL_PRESENT) == 0 || dacl.is_null() {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing key file {} with missing or NULL DACL",
            label.display()
        )));
    }
    if (control & SE_DACL_PROTECTED) == 0 {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing key file {} with unprotected inherited DACL",
            label.display()
        )));
    }

    crate::key_file_acl_win::verify_owner_sid(owner_sid, label, scope, principal)?;
    verify_dacl_aces(dacl, label, scope, principal)
}

fn acl_err(path: &Path, msg: &str) -> CryptoError {
    CryptoError::InsecurePermissions(format!("{msg} on {}", path.display()))
}

fn verify_dacl_aces(
    dacl: *mut ACL,
    path: &Path,
    scope: KeyFileScope,
    principal: &TokenPrincipal,
) -> Result<(), CryptoError> {
    if dacl.is_null() {
        return Err(acl_err(path, "refusing key file with missing or NULL DACL"));
    }
    #[allow(
        unsafe_code,
        reason = "Validate Win32 ACL structure before querying bounded byte size."
    )]
    // SAFETY: dacl is non-null and originates from GetSecurityInfo or a validated SD.
    let acl_valid = unsafe { IsValidAcl(dacl) };
    if acl_valid == 0 {
        return Err(acl_err(path, "refusing key file with malformed DACL"));
    }
    let mut size_info = ACL_SIZE_INFORMATION::default();
    let info_len = u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(12);
    #[allow(
        unsafe_code,
        reason = "Read ACE count and used byte span from verified non-null Win32 DACL."
    )]
    // SAFETY: dacl passed IsValidAcl and size_info is stack storage of info_len bytes.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&mut size_info as *mut ACL_SIZE_INFORMATION).cast(),
            info_len,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err(acl_err(path, "failed reading DACL ACE count"));
    }
    let bytes_in_use = usize::try_from(size_info.AclBytesInUse).unwrap_or(0);
    if bytes_in_use < std::mem::size_of::<ACL>() || bytes_in_use > usize::from(u16::MAX) {
        return Err(acl_err(path, "malformed DACL byte length"));
    }
    #[allow(
        unsafe_code,
        reason = "Slice bounded Win32 DACL buffer using validated AclBytesInUse."
    )]
    // SAFETY: dacl passed IsValidAcl and GetAclInformation reports bytes_in_use within the ACL.
    let dacl_bytes = unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), bytes_in_use) };
    verify_dacl_bytes(dacl_bytes, size_info.AceCount, path, scope, principal)
}

pub(crate) fn verify_dacl_bytes(
    dacl_bytes: &[u8],
    ace_count: u32,
    path: &Path,
    scope: KeyFileScope,
    principal: &TokenPrincipal,
) -> Result<(), CryptoError> {
    let acl_hdr_len = std::mem::size_of::<ACL>();
    let ace_hdr_len = std::mem::size_of::<ACE_HEADER>();
    if dacl_bytes.len() < acl_hdr_len {
        return Err(acl_err(path, "malformed DACL byte length"));
    }
    let mut offset = acl_hdr_len;
    let mut allowed_aces: u32 = 0;
    for idx in 0..ace_count {
        let hdr_bytes: [u8; 4] = offset
            .checked_add(ace_hdr_len)
            .and_then(|end| dacl_bytes.get(offset..end))
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| acl_err(path, &format!("failed reading ACE {idx}")))?;
        let [ace_type, ace_flags, size_lo, size_hi] = hdr_bytes;
        let ace_size = usize::from(u16::from_ne_bytes([size_lo, size_hi]));
        let ace_end = (ace_size >= ace_hdr_len)
            .then(|| offset.checked_add(ace_size))
            .flatten()
            .filter(|end| *end <= dacl_bytes.len())
            .ok_or_else(|| acl_err(path, "malformed ACE size"))?;
        let ace_bytes = dacl_bytes
            .get(offset..ace_end)
            .ok_or_else(|| acl_err(path, "malformed ACE size"))?;
        if (u32::from(ace_flags) & INHERITED_ACE) != 0 {
            return Err(acl_err(path, "refusing key file with inherited ACE"));
        }
        match u32::from(ace_type) {
            ACCESS_ALLOWED_ACE_TYPE => {
                check_allowed_ace_bytes(ace_bytes, path, scope, principal)?;
                allowed_aces = allowed_aces.saturating_add(1);
            }
            ACCESS_DENIED_ACE_TYPE => {}
            other => {
                return Err(acl_err(
                    path,
                    &format!("refusing unsupported ACE type {other}"),
                ));
            }
        }
        offset = ace_end;
    }
    if allowed_aces == 0 {
        return Err(acl_err(path, "refusing key file with empty allow DACL"));
    }
    Ok(())
}

pub(crate) fn validate_raw_sid_bounds(sid_bytes: &[u8]) -> bool {
    let Some((&revision, rest)) = sid_bytes.split_first() else {
        return false;
    };
    let Some(&sub_auth) = rest.first() else {
        return false;
    };
    if sid_bytes.len() < MIN_WIN32_SID_BYTES
        || revision != 1
        || usize::from(sub_auth) > MAX_WIN32_SUB_AUTHORITIES
    {
        return false;
    }
    usize::from(sub_auth)
        .checked_mul(4)
        .and_then(|bytes| MIN_WIN32_SID_BYTES.checked_add(bytes))
        .is_some_and(|needed| needed <= sid_bytes.len())
}

pub(crate) fn check_allowed_ace_bytes(
    ace_bytes: &[u8],
    path: &Path,
    scope: KeyFileScope,
    principal: &TokenPrincipal,
) -> Result<(), CryptoError> {
    let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
    if ace_bytes.len() < sid_offset.saturating_add(MIN_WIN32_SID_BYTES) {
        return Err(CryptoError::InsecurePermissions(format!(
            "malformed ACE size on {}",
            path.display()
        )));
    }
    let Some(raw_sid) = ace_bytes.get(sid_offset..) else {
        return Err(CryptoError::InsecurePermissions(format!(
            "malformed ACE size on {}",
            path.display()
        )));
    };
    if !validate_raw_sid_bounds(raw_sid) {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing key file {} with malformed or truncated ACE SID",
            path.display()
        )));
    }
    let ace_sid = raw_sid.as_ptr().cast::<std::ffi::c_void>() as PSID;
    check_allowed_ace_sid(ace_sid, ace_bytes.len(), path, scope, principal)
}

fn check_allowed_ace_sid(
    ace_sid: PSID,
    ace_size: usize,
    path: &Path,
    scope: KeyFileScope,
    principal: &TokenPrincipal,
) -> Result<(), CryptoError> {
    if ace_sid.is_null() {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing key file {} with null ACE SID",
            path.display()
        )));
    }
    #[allow(
        unsafe_code,
        reason = "Validate ACE SID structure and bounds inside ACE buffer before reading SID."
    )]
    // SAFETY: ace_sid bounds were verified in validate_raw_sid_bounds before calling IsValidSid.
    let sid_in_bounds = unsafe {
        if IsValidSid(ace_sid) == 0 {
            false
        } else {
            let sid_len = usize::try_from(GetLengthSid(ace_sid)).unwrap_or(usize::MAX);
            std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart)
                .checked_add(sid_len)
                .is_some_and(|end| end <= ace_size)
        }
    };
    if !sid_in_bounds {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing key file {} with malformed or truncated ACE SID",
            path.display()
        )));
    }
    if is_well_known(ace_sid, WinWorldSid) {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing key file {} granting Everyone access",
            path.display()
        )));
    }
    if is_well_known(ace_sid, WinBuiltinUsersSid) {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing key file {} granting Builtin Users access",
            path.display()
        )));
    }
    if is_well_known(ace_sid, WinAuthenticatedUserSid) || is_well_known(ace_sid, WinAnonymousSid) {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing key file {} granting broad principal access",
            path.display()
        )));
    }
    let permitted = match scope {
        KeyFileScope::User => {
            equal_sid(ace_sid, principal.user_sid_ptr())
                || (principal.is_system && is_well_known(ace_sid, WinLocalSystemSid))
        }
        KeyFileScope::Protected => is_protected_scope_sid(ace_sid),
    };
    if !permitted {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing key file {} granting non-owner SID access",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::Path;
    use std::ptr::null;

    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
    };

    pub(crate) fn verify_dir_dacl_for_test(
        dir: &Path,
        scope: KeyFileScope,
    ) -> Result<(), CryptoError> {
        let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
        wide.push(0);
        #[allow(unsafe_code, reason = "Open directory handle in test to verify DACL.")]
        // SAFETY: wide is NUL-terminated UTF-16.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(CryptoError::Io("CreateFileW(dir) failed".into()));
        }
        let guard = HandleGuard::from_raw(raw)?;
        let principal = current_token_principal()?;
        let mut owner_sid: PSID = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut sd_ptr: PSECURITY_DESCRIPTOR = null_mut();
        #[allow(unsafe_code, reason = "Inspect directory DACL in test.")]
        // SAFETY: guard.0 is a valid directory handle; sd_ptr freed by LocalFreeGuard.
        let sec_err = unsafe {
            GetSecurityInfo(
                guard.0,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner_sid,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd_ptr,
            )
        };
        if sec_err != ERROR_SUCCESS || sd_ptr.is_null() {
            return Err(CryptoError::InsecurePermissions(
                "GetSecurityInfo failed".into(),
            ));
        }
        let _sd_guard = LocalFreeGuard(sd_ptr as HLOCAL);
        verify_security_descriptor_handles(sd_ptr, owner_sid, dacl, dir, scope, &principal)
    }

    #[test]
    fn malformed_short_or_truncated_ace_is_rejected_before_win32_sid_read() {
        let principal = current_token_principal().unwrap();
        let path = Path::new("short-ace.key");

        // 12..=15-byte ACE buffers hold less than an 8-byte SID header after SidStart (offset 8).
        for short_len in [12usize, 13, 14, 15] {
            let mut buf = vec![0u8; short_len];
            buf[2..4].copy_from_slice(&(short_len as u16).to_le_bytes());
            let err =
                check_allowed_ace_bytes(&buf, path, KeyFileScope::User, &principal).unwrap_err();
            assert_eq!(err.code(), crate::CODE_CRYPTO_INSECURE_PERMISSIONS);
        }

        // 16-byte buffer claiming SubAuthorityCount=2 requires 8 + 8 + 8 = 24 bytes and must fail.
        let mut truncated = vec![0u8; 16];
        truncated[2..4].copy_from_slice(&16u16.to_le_bytes());
        truncated[8] = 1;
        truncated[9] = 2;
        let truncated_err =
            check_allowed_ace_bytes(&truncated, path, KeyFileScope::User, &principal).unwrap_err();
        assert_eq!(
            truncated_err.code(),
            crate::CODE_CRYPTO_INSECURE_PERMISSIONS
        );
    }

    #[test]
    fn verify_dacl_bytes_validates_bounds_ace_types_and_allows_principal() {
        let principal = current_token_principal().unwrap();
        let path = Path::new("dacl-slice.key");

        let make_acl = |ace_count: u16, aces: &[u8]| -> Vec<u8> {
            let total = u16::try_from(8usize.saturating_add(aces.len())).unwrap();
            let mut buf = Vec::with_capacity(usize::from(total));
            buf.extend_from_slice(&[2, 0]);
            buf.extend_from_slice(&total.to_ne_bytes());
            buf.extend_from_slice(&ace_count.to_ne_bytes());
            buf.extend_from_slice(&0u16.to_ne_bytes());
            buf.extend_from_slice(aces);
            buf
        };

        assert_eq!(
            verify_dacl_bytes(&[2u8; 7], 0, path, KeyFileScope::User, &principal)
                .unwrap_err()
                .code(),
            crate::CODE_CRYPTO_INSECURE_PERMISSIONS
        );
        assert_eq!(
            verify_dacl_bytes(&make_acl(0, &[]), 0, path, KeyFileScope::User, &principal)
                .unwrap_err()
                .code(),
            crate::CODE_CRYPTO_INSECURE_PERMISSIONS
        );

        let short_ace = [ACCESS_ALLOWED_ACE_TYPE as u8, 0, 3, 0];
        assert_eq!(
            verify_dacl_bytes(
                &make_acl(1, &short_ace),
                1,
                path,
                KeyFileScope::User,
                &principal
            )
            .unwrap_err()
            .code(),
            crate::CODE_CRYPTO_INSECURE_PERMISSIONS
        );

        let mut oob_ace = vec![0u8; 16];
        oob_ace[0] = ACCESS_ALLOWED_ACE_TYPE as u8;
        oob_ace[2..4].copy_from_slice(&40u16.to_ne_bytes());
        assert_eq!(
            verify_dacl_bytes(
                &make_acl(1, &oob_ace),
                1,
                path,
                KeyFileScope::User,
                &principal
            )
            .unwrap_err()
            .code(),
            crate::CODE_CRYPTO_INSECURE_PERMISSIONS
        );

        let mut valid_ace = Vec::with_capacity(8usize.saturating_add(principal.user_sid.len()));
        let ace_len = u16::try_from(8usize.saturating_add(principal.user_sid.len())).unwrap();
        valid_ace.push(ACCESS_ALLOWED_ACE_TYPE as u8);
        valid_ace.push(0);
        valid_ace.extend_from_slice(&ace_len.to_ne_bytes());
        valid_ace.extend_from_slice(&0x001f_01ffu32.to_ne_bytes());
        valid_ace.extend_from_slice(&principal.user_sid);
        verify_dacl_bytes(
            &make_acl(1, &valid_ace),
            1,
            path,
            KeyFileScope::User,
            &principal,
        )
        .unwrap();

        let mut inherited = valid_ace.clone();
        inherited[1] = INHERITED_ACE as u8;
        assert_eq!(
            verify_dacl_bytes(
                &make_acl(1, &inherited),
                1,
                path,
                KeyFileScope::User,
                &principal
            )
            .unwrap_err()
            .code(),
            crate::CODE_CRYPTO_INSECURE_PERMISSIONS
        );

        let mut audit = valid_ace.clone();
        audit[0] = 2;
        assert_eq!(
            verify_dacl_bytes(
                &make_acl(1, &audit),
                1,
                path,
                KeyFileScope::User,
                &principal
            )
            .unwrap_err()
            .code(),
            crate::CODE_CRYPTO_INSECURE_PERMISSIONS
        );

        let mut deny_only = valid_ace;
        deny_only[0] = ACCESS_DENIED_ACE_TYPE as u8;
        assert_eq!(
            verify_dacl_bytes(
                &make_acl(1, &deny_only),
                1,
                path,
                KeyFileScope::User,
                &principal
            )
            .unwrap_err()
            .code(),
            crate::CODE_CRYPTO_INSECURE_PERMISSIONS
        );
    }
}
