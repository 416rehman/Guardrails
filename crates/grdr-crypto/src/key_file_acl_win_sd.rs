// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Win32 self-relative security descriptor validation for key files and hardware tokens.

use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HLOCAL};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorLength,
    GetSecurityDescriptorOwner, IsValidSecurityDescriptor, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_SELF_RELATIVE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL,
};

use crate::CryptoError;
use crate::key_file_acl::KeyFileScope;
use crate::key_file_acl_win::{LocalFreeGuard, Win32OpenSpec, open_win32_handle};
use crate::key_file_acl_win_sec::{
    current_token_principal, validate_raw_sid_bounds, verify_security_descriptor_handles,
};

const MIN_SELF_RELATIVE_SD_BYTES: usize = 20;
const ACL_HEADER_BYTES: usize = 8;

fn sd_err(label: &Path, msg: &str) -> CryptoError {
    CryptoError::InsecurePermissions(format!("{msg} for {}", label.display()))
}

fn validate_acl_bounds(sd_bytes: &[u8], off: usize, label: &Path) -> Result<(), CryptoError> {
    let hdr_end = off
        .checked_add(ACL_HEADER_BYTES)
        .filter(|_| off >= MIN_SELF_RELATIVE_SD_BYTES);
    let hdr: [u8; 8] = hdr_end
        .and_then(|end| sd_bytes.get(off..end))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| sd_err(label, "truncated ACL header in security descriptor"))?;
    let [_, _, size_lo, size_hi, ace_lo, ace_hi, _, _] = hdr;
    let acl_size = usize::from(u16::from_le_bytes([size_lo, size_hi]));
    let ace_count = usize::from(u16::from_le_bytes([ace_lo, ace_hi]));
    let acl_slice = (acl_size >= ACL_HEADER_BYTES)
        .then(|| off.checked_add(acl_size))
        .flatten()
        .and_then(|end| sd_bytes.get(off..end))
        .ok_or_else(|| sd_err(label, "invalid or truncated ACL in security descriptor"))?;
    let mut pos = ACL_HEADER_BYTES;
    for _ in 0..ace_count {
        let ace_hdr: [u8; 4] = pos
            .checked_add(4)
            .and_then(|end| acl_slice.get(pos..end))
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| sd_err(label, "truncated ACE header in security descriptor"))?;
        let [_, _, ace_size_lo, ace_size_hi] = ace_hdr;
        let ace_size = usize::from(u16::from_le_bytes([ace_size_lo, ace_size_hi]));
        let next = (ace_size >= 4)
            .then(|| pos.checked_add(ace_size))
            .flatten()
            .filter(|n| *n <= acl_slice.len())
            .ok_or_else(|| sd_err(label, "malformed or out-of-bounds ACE size"))?;
        pos = next;
    }
    Ok(())
}

fn validate_self_relative_sd_bounds(sd_bytes: &[u8], label: &Path) -> Result<(), CryptoError> {
    let hdr: [u8; 20] = sd_bytes
        .get(..MIN_SELF_RELATIVE_SD_BYTES)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| sd_err(label, "truncated security descriptor"))?;
    let [
        rev,
        _,
        ctl0,
        ctl1,
        o0,
        o1,
        o2,
        o3,
        g0,
        g1,
        g2,
        g3,
        s0,
        s1,
        s2,
        s3,
        d0,
        d1,
        d2,
        d3,
    ] = hdr;
    let control = u16::from_le_bytes([ctl0, ctl1]);
    if rev != 1 || (control & SE_SELF_RELATIVE) == 0 {
        return Err(sd_err(
            label,
            "refusing non-self-relative or invalid security descriptor",
        ));
    }
    for sid_off in [
        u32::from_le_bytes([o0, o1, o2, o3]),
        u32::from_le_bytes([g0, g1, g2, g3]),
    ] {
        if sid_off != 0 {
            let off = usize::try_from(sid_off).unwrap_or(usize::MAX);
            if off < MIN_SELF_RELATIVE_SD_BYTES
                || !sd_bytes.get(off..).is_some_and(validate_raw_sid_bounds)
            {
                return Err(sd_err(
                    label,
                    "out-of-bounds SID offset in security descriptor",
                ));
            }
        }
    }
    for acl_off in [
        u32::from_le_bytes([s0, s1, s2, s3]),
        u32::from_le_bytes([d0, d1, d2, d3]),
    ] {
        if acl_off != 0 {
            let off = usize::try_from(acl_off).unwrap_or(usize::MAX);
            validate_acl_bounds(sd_bytes, off, label)?;
        }
    }
    Ok(())
}

/// Validates a Win32 self-relative security descriptor byte slice against `scope` ACL policy.
pub fn verify_win32_security_descriptor(
    sd_bytes: &[u8],
    label: &Path,
    scope: KeyFileScope,
) -> Result<(), CryptoError> {
    validate_self_relative_sd_bounds(sd_bytes, label)?;
    let word_bytes = std::mem::size_of::<usize>();
    let words = sd_bytes
        .len()
        .saturating_add(word_bytes.saturating_sub(1))
        .checked_div(word_bytes)
        .unwrap_or(0);
    let mut aligned = vec![0usize; words];
    #[allow(
        unsafe_code,
        reason = "Copy bounds-checked self-relative security descriptor into pointer-aligned storage."
    )]
    // SAFETY: aligned allocates words * size_of::<usize>() >= sd_bytes.len() bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(
            sd_bytes.as_ptr(),
            aligned.as_mut_ptr().cast::<u8>(),
            sd_bytes.len(),
        );
    }
    let sd_ptr = aligned.as_ptr().cast::<std::ffi::c_void>() as PSECURITY_DESCRIPTOR;
    let mut owner_sid: PSID = null_mut();
    let mut owner_defaulted: i32 = 0;
    let mut dacl: *mut ACL = null_mut();
    let mut present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    #[allow(
        unsafe_code,
        reason = "Validate bounded self-relative Win32 security descriptor and extract owner/DACL."
    )]
    // SAFETY: sd_ptr points to bounds-checked aligned self-relative descriptor of sd_bytes.len().
    let (valid_sd, sd_len, owner_ok, dacl_ok) = unsafe {
        (
            IsValidSecurityDescriptor(sd_ptr),
            GetSecurityDescriptorLength(sd_ptr),
            GetSecurityDescriptorOwner(sd_ptr, &mut owner_sid, &mut owner_defaulted),
            GetSecurityDescriptorDacl(sd_ptr, &mut present, &mut dacl, &mut dacl_defaulted),
        )
    };
    if valid_sd == 0
        || usize::try_from(sd_len).unwrap_or(usize::MAX) > sd_bytes.len()
        || owner_ok == 0
        || owner_defaulted != 0
        || owner_sid.is_null()
        || dacl_ok == 0
        || present == 0
        || dacl_defaulted != 0
        || dacl.is_null()
    {
        return Err(sd_err(
            label,
            "refusing invalid, defaulted, or missing-DACL/owner security descriptor",
        ));
    }
    let principal = current_token_principal()?;
    verify_security_descriptor_handles(sd_ptr, owner_sid, dacl, label, scope, &principal)
}

/// Verifies an existing directory handle's attributes, owner SID, and protected DACL.
pub(crate) fn verify_private_dir_windows(
    dir: &Path,
    scope: KeyFileScope,
) -> Result<(), CryptoError> {
    let Some(guard) = open_win32_handle(
        dir,
        Win32OpenSpec {
            access: READ_CONTROL,
            share_mode: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            sa: None,
            disposition: OPEN_EXISTING,
            flags: FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            missing_returns_none: false,
            access_denied_msg: "access denied opening directory",
        },
    )?
    else {
        return Err(CryptoError::Io(format!(
            "directory {} disappeared",
            dir.display()
        )));
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    #[allow(
        unsafe_code,
        reason = "Inspect open directory handle attributes atomically without path TOCTOU."
    )]
    // SAFETY: guard.0 is a valid open directory HANDLE and info is stack storage.
    let info_ok = unsafe { GetFileInformationByHandle(guard.0, &mut info) };
    if info_ok == 0 {
        return Err(CryptoError::Io(format!(
            "GetFileInformationByHandle failed for {}",
            dir.display()
        )));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
    {
        return Err(CryptoError::InsecurePermissions(format!(
            "refusing symlink, reparse point, or non-directory {}",
            dir.display()
        )));
    }
    let principal = current_token_principal()?;
    let mut owner_sid: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd_ptr: PSECURITY_DESCRIPTOR = null_mut();
    #[allow(
        unsafe_code,
        reason = "Query owner SID and DACL directly on the open directory handle."
    )]
    // SAFETY: guard.0 is open and out-pointers live on stack; sd_ptr is freed by LocalFreeGuard.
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
        return Err(CryptoError::InsecurePermissions(format!(
            "failed inspecting security descriptor on {} (error {sec_err})",
            dir.display()
        )));
    }
    let _sd_guard = LocalFreeGuard(sd_ptr as HLOCAL);
    verify_security_descriptor_handles(sd_ptr, owner_sid, dacl, dir, scope, &principal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_file_acl_win::parse_sddl_descriptor;

    fn sddl_to_bytes(sddl: &str) -> Vec<u8> {
        let sd_guard = parse_sddl_descriptor(sddl).unwrap();
        let sd = sd_guard.0 as PSECURITY_DESCRIPTOR;
        #[allow(
            unsafe_code,
            reason = "Read Win32 SDDL descriptor byte length in unit test."
        )]
        // SAFETY: sd is a valid self-relative security descriptor from parse_sddl_descriptor.
        let len = unsafe { GetSecurityDescriptorLength(sd) as usize };
        #[allow(
            unsafe_code,
            reason = "Copy self-relative Win32 descriptor bytes in unit test."
        )]
        // SAFETY: sd is valid for len bytes.
        unsafe {
            std::slice::from_raw_parts(sd.cast::<u8>(), len).to_vec()
        }
    }

    #[test]
    fn win32_security_descriptor_validator_enforces_owner_dacl_and_bounds() {
        let label = Path::new("cng-tpm-protected-key");
        let valid_protected = sddl_to_bytes("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)");
        verify_win32_security_descriptor(&valid_protected, label, KeyFileScope::Protected).unwrap();

        for bad_sddl in [
            "O:SYG:SYD:P(A;;FA;;;WD)",
            "O:SYG:SYD:P",
            "O:WDG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)",
            "O:SYG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)",
        ] {
            let bytes = sddl_to_bytes(bad_sddl);
            let err = verify_win32_security_descriptor(&bytes, label, KeyFileScope::Protected)
                .unwrap_err();
            assert_eq!(
                err.code(),
                crate::CODE_CRYPTO_INSECURE_PERMISSIONS,
                "expected refusal for {bad_sddl}"
            );
        }

        // Truncated buffer and out-of-bounds self-relative offsets must fail closed.
        assert!(
            verify_win32_security_descriptor(&[1u8; 10], label, KeyFileScope::Protected).is_err()
        );
        let mut oob = vec![0u8; 20];
        oob[0] = 1;
        oob[2..4].copy_from_slice(&SE_SELF_RELATIVE.to_le_bytes());
        oob[4..8].copy_from_slice(&999u32.to_le_bytes());
        assert!(verify_win32_security_descriptor(&oob, label, KeyFileScope::Protected).is_err());
    }
}
