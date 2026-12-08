// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Win32 file and directory owner/DACL security verification (`GetSecurityInfo` + SDDL).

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
use crate::win_peer::current_process_sid;
use crate::win_token::{LocalAllocGuard, psid_to_string};

const MAX_SDDL_CODE_UNITS: usize = 65_536;
/// type;flags;rights;object;inherited-object;trustee;condition
pub(crate) const SDDL_ACE_FIELDS: usize = 7;
const SDDL_REVISION_1: u32 = 1;
// Generic/standard/file-specific write, append, delete, DAC, owner, and take-control bits.
const WIN_WRITE_ACCESS_MASK: u32 = 0x500D_0156;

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

fn validate_private_file_dacl(sddl: &str, caller_sid: Option<&str>) -> Result<(), PeerError> {
    let Some(header) = sddl
        .strip_prefix("D:")
        .map(|rest| rest.split('(').next().unwrap_or_default())
    else {
        return Err(PeerError::PathUnsafe(
            "Private file requires a DACL.".into(),
        ));
    };
    if sddl.contains("NO_ACCESS_CONTROL") || !header.contains('P') {
        return Err(PeerError::PathUnsafe(
            "Private file requires a protected DACL (SE_DACL_PROTECTED).".into(),
        ));
    }
    for body in sddl_ace_bodies(sddl)? {
        let mut fields = body.splitn(SDDL_ACE_FIELDS, ';');
        let kind = fields.next().unwrap_or_default();
        let flags = fields.next().unwrap_or_default();
        let trustee = fields.nth(3).unwrap_or_default();
        if matches!(kind, "D" | "OD" | "XD" | "ZD") || ace_has_flag(flags, b"IO") {
            continue;
        }
        if !matches!(trustee, "OW" | "S-1-3-4") && !private_file_principal(trustee, caller_sid) {
            return Err(PeerError::PathForeign);
        }
    }
    Ok(())
}

fn private_file_principal(sid: &str, caller_sid: Option<&str>) -> bool {
    matches!(sid, "SY" | "BA" | "LA" | "S-1-5-18" | "S-1-5-32-544") || caller_sid == Some(sid)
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
    if !caller_sid.starts_with("S-1-")
        || !caller_sid
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'S' | b'-'))
    {
        return Err(PeerError::Unverifiable(
            "unexpected characters in current process SID".to_string(),
        ));
    }

    let sddl = format!(
        "D:P(A;{ace_flags};FA;;;SY)(A;{ace_flags};FA;;;BA)(A;{ace_flags};FA;;;{caller_sid})"
    );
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

pub(crate) fn parse_owner_sddl_token(sddl: &str) -> Option<&str> {
    sddl.strip_prefix("O:")
        .filter(|token| !token.is_empty() && !token.contains(':'))
}

fn validate_owner_sid(
    owner_sid: &str,
    owner_sddl_token: Option<&str>,
    caller_sid: Option<&str>,
    protected: bool,
) -> Result<(), PeerError> {
    if is_privileged_windows_sid(owner_sid)
        || owner_sddl_token.is_some_and(is_privileged_windows_sid)
    {
        return Ok(());
    }
    if !protected && caller_sid.is_some_and(|caller| caller == owner_sid) {
        return Ok(());
    }
    Err(PeerError::PathForeign)
}

fn validate_dacl_sddl(
    sddl: &str,
    owner_sid: &str,
    owner_sddl_token: Option<&str>,
    caller_sid: Option<&str>,
    protected: bool,
) -> Result<(), PeerError> {
    if sddl.contains("NO_ACCESS_CONTROL") || !sddl.starts_with("D:") {
        return Err(PeerError::PathUnsafe(
            "DACL missing or grants unrestricted access".to_string(),
        ));
    }
    for ace_body in sddl_ace_bodies(sddl)? {
        let mut fields = ace_body.splitn(SDDL_ACE_FIELDS, ';');
        let ace_type = fields.next().unwrap_or("");
        let ace_flags = fields.next().unwrap_or("");
        let rights = fields.next().unwrap_or("");
        let _obj_guid = fields.next();
        let _inherit_guid = fields.next();
        let trustee = fields.next().unwrap_or("");

        if !matches!(ace_type, "A" | "OA" | "XA" | "ZA") {
            continue;
        }
        if !ace_grants_write(rights) {
            continue;
        }
        let inherit_only = ace_has_flag(ace_flags, b"IO");
        if is_trusted_write_trustee(
            trustee,
            owner_sid,
            owner_sddl_token,
            caller_sid,
            protected,
            inherit_only,
        ) {
            continue;
        }
        if is_broad_sddl_trustee(trustee) {
            return Err(PeerError::PathUnsafe(format!(
                "untrusted broad write ACE for principal {trustee}"
            )));
        }
        return Err(PeerError::PathForeign);
    }
    Ok(())
}

/// The body of every top-level ACE in an SDDL string. Conditional ACEs (`XA`, `ZA`, `XD`, ...)
/// carry a parenthesised, possibly quoted expression, so ACEs are delimited by depth rather than
/// by the next `(`.
pub(crate) fn sddl_ace_bodies(sddl: &str) -> Result<Vec<&str>, PeerError> {
    let malformed = || PeerError::PathUnsafe("malformed SDDL ACE".to_string());
    let mut bodies = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut quoted = false;
    for (index, byte) in sddl.bytes().enumerate() {
        match byte {
            b'"' if depth > 0 => quoted = !quoted,
            _ if quoted => {}
            b'(' => {
                if depth == 0 {
                    start = index.checked_add(1).ok_or_else(malformed)?;
                }
                depth = depth.checked_add(1).ok_or_else(malformed)?;
            }
            b')' => {
                depth = depth.checked_sub(1).ok_or_else(malformed)?;
                if depth == 0 {
                    bodies.push(sddl.get(start..index).ok_or_else(malformed)?);
                }
            }
            _ => {}
        }
    }
    if depth != 0 || quoted {
        return Err(malformed());
    }
    Ok(bodies)
}

pub(crate) fn is_privileged_windows_sid(sid: &str) -> bool {
    let Ok(identities) = grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded() else {
        return false;
    };
    is_privileged_windows_sid_for(sid, identities)
}

fn is_privileged_windows_sid_for(
    sid: &str,
    identities: &grdr_wire::windows_identity::DeclaredWindowsIdentities,
) -> bool {
    matches!(
        sid,
        "S-1-5-32-544" | "BA" | "LA" | grdr_wire::windows_identity::SID_TRUSTED_INSTALLER
    ) || identities.is_trusted_service_sid(sid)
}

pub(crate) fn is_broad_sddl_trustee(trustee: &str) -> bool {
    matches!(
        trustee,
        "WD" | "AN"
            | "AU"
            | "BU"
            | "IU"
            | "NU"
            | "SU"
            | "DU"
            | "AC"
            | "S-1-1-0"
            | "S-1-5-7"
            | "S-1-5-11"
            | "S-1-5-32-545"
            | "S-1-15-2-1"
    )
}

fn is_trusted_write_trustee(
    trustee: &str,
    owner_sid: &str,
    owner_sddl_token: Option<&str>,
    caller_sid: Option<&str>,
    protected: bool,
    inherit_only: bool,
) -> bool {
    if is_privileged_windows_sid(trustee) {
        return true;
    }
    if inherit_only && matches!(trustee, "CO" | "CG" | "S-1-3-0" | "S-1-3-1") {
        return true;
    }
    if !protected {
        if caller_sid.is_some_and(|caller| caller == trustee) {
            return true;
        }
        if matches!(trustee, "OW" | "S-1-3-4")
            && (is_privileged_windows_sid(owner_sid)
                || owner_sddl_token.is_some_and(is_privileged_windows_sid)
                || caller_sid.is_some_and(|caller| caller == owner_sid))
        {
            return true;
        }
    }
    false
}

pub(crate) fn ace_has_flag(flags: &str, target: &[u8; 2]) -> bool {
    let bytes = flags.as_bytes();
    bytes.len().is_multiple_of(2) && bytes.as_chunks::<2>().0.iter().any(|pair| pair == target)
}

pub(crate) fn ace_grants_write(rights: &str) -> bool {
    if rights.is_empty() {
        return false;
    }
    if let Some(hex) = rights
        .strip_prefix("0x")
        .or_else(|| rights.strip_prefix("0X"))
    {
        return match u32::from_str_radix(hex, 16) {
            Ok(mask) => (mask & WIN_WRITE_ACCESS_MASK) != 0,
            Err(_) => true,
        };
    }
    let bytes = rights.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return true;
    }
    bytes.as_chunks::<2>().0.iter().any(|pair| {
        matches!(
            pair,
            b"FA" | b"FW" | b"GA" | b"GW" | b"WD" | b"WO" | b"SD" | b"DC" | b"CC" | b"WP"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_file_refuses_read_access_for_other_accounts() {
        let service = "S-1-5-21-100-200-300-1001";
        assert!(
            validate_private_file_dacl(
                &format!("D:P(A;;FA;;;SY)(A;;FR;;;{service})"),
                Some(service)
            )
            .is_ok()
        );
        assert!(
            validate_private_file_dacl(
                &format!("D:PAI(A;;FA;;;SY)(A;;FR;;;{service})"),
                Some(service)
            )
            .is_ok()
        );
        assert!(
            validate_private_file_dacl(
                &format!("D:AI(A;ID;FA;;;SY)(A;ID;FR;;;{service})"),
                Some(service)
            )
            .is_err()
        );
        assert!(validate_private_file_dacl("D:(A;;FA;;;SY)", Some(service)).is_err());
        assert!(validate_private_file_dacl("D:P(A;;FA;;;SY)(A;;FR;;;AU)", Some(service)).is_err());
        assert!(validate_private_file_dacl("D:P(A;;FA;;;SY)(A;;FR;;;NS)", Some(service)).is_err());
        assert!(validate_private_file_dacl("D:NO_ACCESS_CONTROL", Some(service)).is_err());
    }

    #[test]
    fn conditional_allow_aces_with_broad_write_fail_closed() {
        for sddl in [
            r#"D:P(A;;FA;;;SY)(XA;;FA;;;WD;(@User.department == "eng"))"#,
            "D:P(A;;FA;;;SY)(ZA;;GW;;;AU;(Member_of {SID(BA)}))",
            r#"D:P(A;;FA;;;SY)(XA;;FA;;;S-1-5-21-7-8-9-1001;(@User.tag == ")("))"#,
        ] {
            assert!(
                validate_dacl_sddl(sddl, "S-1-5-18", Some("SY"), None, true).is_err(),
                "{sddl}"
            );
        }
        assert!(
            validate_dacl_sddl(
                "D:P(A;;FA;;;SY)(XA;;FA;;;BA;(Member_of {SID(BA)}))(XA;;0x1200a9;;;AU;(Exists x))",
                "S-1-5-18",
                Some("SY"),
                None,
                true,
            )
            .is_ok()
        );
        assert_eq!(
            sddl_ace_bodies(r#"D:(XA;;FR;;;AU;(@User.a == ")"))(A;;FA;;;SY)"#).expect("aces"),
            [r#"XA;;FR;;;AU;(@User.a == ")")"#, "A;;FA;;;SY"]
        );
        for malformed in [
            "D:(A;;FA;;;SY",
            "D:(A;;FA;;;SY))",
            r#"D:(XA;;FA;;;SY;(@User.a == "x))"#,
        ] {
            assert!(sddl_ace_bodies(malformed).is_err(), "{malformed}");
        }
        assert!(
            validate_private_file_dacl(
                "D:P(A;;FA;;;SY)(XA;;FR;;;WD;(Exists x))",
                Some("S-1-5-21-7-8-9-1001")
            )
            .is_err()
        );
    }

    #[test]
    fn sddl_write_classification_distinguishes_read_from_write_and_broad_principals() {
        assert!(!ace_grants_write("FRFX"));
        assert!(!ace_grants_write("0x1200a9"));
        assert!(ace_grants_write("FA"));
        assert!(ace_grants_write("GW"));
        assert!(ace_grants_write("0x1301bf"));
        assert!(ace_grants_write("0x40000000"));

        assert!(
            validate_dacl_sddl(
                "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;AU)",
                "S-1-5-18",
                Some("SY"),
                None,
                true,
            )
            .is_ok()
        );
        assert!(
            validate_dacl_sddl(
                "D:(A;;FA;;;SY)(A;;FW;;;WD)",
                "S-1-5-18",
                Some("SY"),
                Some("S-1-5-21-100-200"),
                false,
            )
            .is_err()
        );
        assert!(
            validate_dacl_sddl(
                "D:(A;;FA;;;SY)(A;;FA;;;S-1-5-21-100-200)",
                "S-1-5-18",
                Some("SY"),
                Some("S-1-5-21-100-200"),
                true,
            )
            .is_err()
        );
        assert!(
            validate_dacl_sddl(
                "D:(A;;FA;;;SY)(A;;FA;;;S-1-5-21-100-200)",
                "S-1-5-21-100-200",
                Some("S-1-5-21-100-200"),
                Some("S-1-5-21-100-200"),
                false,
            )
            .is_ok()
        );
    }

    #[test]
    fn local_admin_sddl_la_and_owner_token_are_accepted_while_foreign_500_fails_closed() {
        let local_admin_numeric = "S-1-5-21-100-200-300-500";
        let foreign_admin_numeric = "S-1-5-21-999-888-777-500";
        let local_caller = "S-1-5-21-100-200-300-1001";

        assert!(is_privileged_windows_sid("LA"));
        assert_eq!(parse_owner_sddl_token("O:LA"), Some("LA"));
        assert_eq!(
            parse_owner_sddl_token("O:S-1-5-21-999-888-777-500"),
            Some(foreign_admin_numeric)
        );
        for malformed in ["", "D:P", "O:", "O:LA:extra"] {
            assert_eq!(parse_owner_sddl_token(malformed), None);
            assert_eq!(
                validate_owner_sid(
                    local_admin_numeric,
                    parse_owner_sddl_token(malformed),
                    None,
                    true,
                ),
                Err(PeerError::PathForeign)
            );
        }

        let la_token = parse_owner_sddl_token("O:LA");
        assert!(validate_owner_sid(local_admin_numeric, la_token, None, true).is_ok());
        assert!(
            validate_owner_sid(local_admin_numeric, la_token, Some(local_caller), false).is_ok()
        );
        assert!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LA)",
                local_admin_numeric,
                la_token,
                Some(local_caller),
                false,
            )
            .is_ok()
        );
        assert!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LA)(A;;FA;;;OW)",
                local_admin_numeric,
                la_token,
                Some(local_caller),
                false,
            )
            .is_ok()
        );
        assert!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LA)",
                local_admin_numeric,
                la_token,
                None,
                true,
            )
            .is_ok()
        );
        assert_eq!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;;FA;;;OW)",
                local_admin_numeric,
                la_token,
                None,
                true,
            ),
            Err(PeerError::PathForeign)
        );

        let foreign_token = parse_owner_sddl_token("O:S-1-5-21-999-888-777-500");
        assert_eq!(
            validate_owner_sid(foreign_admin_numeric, foreign_token, None, true),
            Err(PeerError::PathForeign)
        );
        assert_eq!(
            validate_owner_sid(
                foreign_admin_numeric,
                foreign_token,
                Some(local_caller),
                false,
            ),
            Err(PeerError::PathForeign)
        );
        assert_eq!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;;FA;;;OW)",
                foreign_admin_numeric,
                foreign_token,
                Some(local_caller),
                false,
            ),
            Err(PeerError::PathForeign)
        );
    }

    #[test]
    fn unprivileged_and_broad_sddl_trustees_fail_closed() {
        let foreign_user = "S-1-5-21-100-200-300-1001";
        for sid in ["LG", "BU", "WD", foreign_user] {
            assert!(!is_privileged_windows_sid(sid));
            assert_eq!(
                validate_owner_sid(sid, Some(sid), None, true),
                Err(PeerError::PathForeign)
            );
            assert_eq!(
                validate_owner_sid(sid, Some(sid), Some("S-1-5-21-100-200-300-500"), false),
                Err(PeerError::PathForeign)
            );
        }

        assert_eq!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;LG)",
                "S-1-5-18",
                Some("SY"),
                Some("S-1-5-21-100-200-300-500"),
                false,
            ),
            Err(PeerError::PathForeign)
        );
        assert!(matches!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BU)",
                "S-1-5-18",
                Some("SY"),
                Some("S-1-5-21-100-200-300-500"),
                false,
            ),
            Err(PeerError::PathUnsafe(_))
        ));
        assert!(matches!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;WD)",
                "S-1-5-18",
                Some("SY"),
                Some("S-1-5-21-100-200-300-500"),
                false,
            ),
            Err(PeerError::PathUnsafe(_))
        ));
        assert_eq!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-100-200-300-1001)",
                "S-1-5-18",
                Some("SY"),
                Some("S-1-5-21-100-200-300-500"),
                false,
            ),
            Err(PeerError::PathForeign)
        );
        assert_eq!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-100-200-300-1001)",
                "S-1-5-18",
                Some("SY"),
                Some(foreign_user),
                true,
            ),
            Err(PeerError::PathForeign)
        );
    }

    #[test]
    fn foreign_service_sid_and_undeclared_builtin_services_are_refused_in_acls() {
        let spooler = grdr_wire::windows_identity::derive_windows_service_sid("Spooler").unwrap();
        let declared_engine =
            grdr_wire::windows_identity::derive_windows_service_sid("grdr-engine").unwrap();
        assert!(is_privileged_windows_sid(&declared_engine));
        assert!(validate_owner_sid(&declared_engine, None, None, true).is_ok());
        assert!(is_privileged_windows_sid(
            grdr_wire::windows_identity::SID_TRUSTED_INSTALLER
        ));

        for denied in [spooler.as_str(), "S-1-5-19", "LS", "S-1-5-20", "NS"] {
            assert!(!is_privileged_windows_sid(denied), "{denied}");
            assert!(
                validate_owner_sid(denied, Some(denied), None, true).is_err(),
                "owner {denied} should fail closed"
            );
            let dacl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{denied})");
            assert!(
                validate_dacl_sddl(&dacl, "S-1-5-18", Some("SY"), None, true).is_err(),
                "write ACE for {denied} should fail closed"
            );
        }

        let brand = include_str!("../../../contracts/interface/brand/brand.toml");
        let custom = r#"{
          "schema": "grdr.windows.services.v1alpha1",
          "services": [
            {
              "role": "daemon",
              "brand_key": "windows_daemon_service",
              "account_kind": "local_system",
              "start_type": "auto",
              "sid_type": "unrestricted",
              "network": "none",
              "outbound_network": false
            },
            {
              "role": "uplink",
              "brand_key": "windows_uplink_service",
              "account_kind": "local_service",
              "start_type": "demand",
              "sid_type": "restricted",
              "network": "outbound_server_and_updates",
              "outbound_network": true
            }
          ]
        }"#;
        let ids =
            grdr_wire::windows_identity::DeclaredWindowsIdentities::from_manifests(brand, custom)
                .unwrap();
        assert!(is_privileged_windows_sid_for("S-1-5-19", &ids));
        assert!(is_privileged_windows_sid_for("LS", &ids));
        assert!(!is_privileged_windows_sid_for("S-1-5-20", &ids));
        assert!(!is_privileged_windows_sid_for("NS", &ids));
    }
}
