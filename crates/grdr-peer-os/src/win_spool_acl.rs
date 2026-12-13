// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::{LookupAccountNameW, PSID, SID_NAME_USE};

use crate::PeerError;
use crate::win_acl::{
    SDDL_ACE_FIELDS, ace_grants_write, ace_has_flag, apply_handle_protected_sddl_dacl,
    is_broad_sddl_trustee, is_privileged_windows_sid, parse_owner_sddl_token,
    query_handle_security_sddl, sddl_ace_bodies,
};
use crate::win_peer::current_process_sid;
use crate::win_tcb_trust::{ByHandleFileInformation, GetFileInformationByHandle};
use crate::win_token::psid_to_string;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const DROPBOX_AU_WRITE_MASK: u32 = 0x0012_00A6;
const DROPBOX_AU_ALLOWED_MASK: u32 = 0x0012_01AF;
const MAX_SID_BYTES: usize = 256;
static CACHED_SERVICE_SID: OnceLock<Option<String>> = OnceLock::new();

fn is_valid_sddl_sid(sid: &str) -> bool {
    sid.starts_with("S-1-")
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'S' | b'-'))
}

#[allow(
    unsafe_code,
    reason = "Win32 LookupAccountNameW resolves virtual NT SERVICE SID from brand service name"
)]
pub(crate) fn lookup_windows_service_sid(service_name: &str) -> Option<String> {
    if service_name.is_empty()
        || service_name.contains('\\')
        || service_name.contains('/')
        || service_name.contains('\0')
    {
        return None;
    }
    let account = format!("NT SERVICE\\{service_name}");
    let account_w: Vec<u16> = account.encode_utf16().chain([0]).collect();
    let mut sid_len: u32 = 0;
    let mut dom_len: u32 = 0;
    let mut sid_use: SID_NAME_USE = 0;

    // SAFETY: probes required SID and domain buffer sizes with null output buffers.
    unsafe {
        LookupAccountNameW(
            null(),
            account_w.as_ptr(),
            null_mut(),
            &mut sid_len,
            null_mut(),
            &mut dom_len,
            &mut sid_use,
        );
    }
    let sid_cap = usize::try_from(sid_len).ok()?;
    let dom_cap = usize::try_from(dom_len).ok()?;
    if sid_cap == 0 || sid_cap > MAX_SID_BYTES || dom_cap == 0 || dom_cap > 256 {
        return None;
    }
    let mut sid_buf = vec![0u8; sid_cap];
    let mut dom_buf = vec![0u16; dom_cap];
    // SAFETY: `sid_buf` and `dom_buf` match the sizes reported by the probe call above.
    let ok = unsafe {
        LookupAccountNameW(
            null(),
            account_w.as_ptr(),
            sid_buf.as_mut_ptr().cast::<std::ffi::c_void>(),
            &mut sid_len,
            dom_buf.as_mut_ptr(),
            &mut dom_len,
            &mut sid_use,
        )
    };
    if ok == 0 {
        return None;
    }
    let sid = psid_to_string(sid_buf.as_mut_ptr().cast::<std::ffi::c_void>() as PSID).ok()?;
    if sid.starts_with("S-1-5-80-") && is_valid_sddl_sid(&sid) {
        Some(sid)
    } else {
        None
    }
}

pub(crate) fn daemon_service_sid() -> Option<String> {
    CACHED_SERVICE_SID
        .get_or_init(|| {
            let svc = grdr_wire::hook_spool::daemon_windows_service_name()?;
            lookup_windows_service_sid(&svc)
        })
        .clone()
}

pub(crate) fn collect_service_sids(extra: &[String]) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(svc_sid) = daemon_service_sid() {
        set.insert(svc_sid);
    }
    for sid in extra {
        if sid.starts_with("S-1-5-80-") && is_valid_sddl_sid(sid) {
            set.insert(sid.clone());
        }
    }
    set
}

fn push_full_ace(out: &mut String, ace_flags: &str, trustee: &str) {
    out.push_str(&format!("(A;{ace_flags};FA;;;{trustee})"));
}

fn require_protected_dacl(sddl: &str, context: &str) -> Result<(), PeerError> {
    let Some(header) = sddl
        .strip_prefix("D:")
        .map(|rest| rest.split('(').next().unwrap_or_default())
    else {
        return Err(PeerError::PathUnsafe(format!("{context} DACL is missing")));
    };
    if sddl.contains("NO_ACCESS_CONTROL") || !header.contains('P') {
        return Err(PeerError::PathUnsafe(format!(
            "{context} requires a protected DACL (SE_DACL_PROTECTED)"
        )));
    }
    Ok(())
}

pub(crate) fn build_dropbox_dir_sddl(
    caller_sid: Option<&str>,
    service_sids: &BTreeSet<String>,
) -> Result<String, PeerError> {
    if let Some(sid) = caller_sid
        && !is_valid_sddl_sid(sid)
    {
        return Err(PeerError::Unverifiable(
            "unexpected characters in current process SID".to_string(),
        ));
    }
    let mut sddl = String::from("D:P");
    push_full_ace(&mut sddl, "OICI", "SY");
    push_full_ace(&mut sddl, "OICI", "BA");
    for svc_sid in service_sids {
        push_full_ace(&mut sddl, "OICI", svc_sid);
    }
    if let Some(sid) = caller_sid
        && !is_privileged_windows_sid(sid)
    {
        push_full_ace(&mut sddl, "OICI", sid);
    }
    push_full_ace(&mut sddl, "OICIIO", "CO");
    sddl.push_str(&format!("(A;;0x{DROPBOX_AU_WRITE_MASK:08x};;;AU)"));
    Ok(sddl)
}

pub(crate) fn build_protected_spool_entry_sddl(
    caller_sid: Option<&str>,
    ace_flags: &str,
    service_sids: &BTreeSet<String>,
) -> Result<String, PeerError> {
    if let Some(sid) = caller_sid
        && !is_valid_sddl_sid(sid)
    {
        return Err(PeerError::Unverifiable(
            "unexpected characters in current process SID".to_string(),
        ));
    }
    let mut sddl = String::from("D:P");
    push_full_ace(&mut sddl, ace_flags, "SY");
    push_full_ace(&mut sddl, ace_flags, "BA");
    for svc_sid in service_sids {
        if caller_sid != Some(svc_sid.as_str()) {
            push_full_ace(&mut sddl, ace_flags, svc_sid);
        }
    }
    if let Some(sid) = caller_sid
        && !is_privileged_windows_sid(sid)
    {
        push_full_ace(&mut sddl, ace_flags, sid);
    }
    Ok(sddl)
}

pub(crate) fn set_windows_dropbox_dir_acl(handle: BorrowedHandle<'_>) -> Result<(), PeerError> {
    let sec = query_handle_security_sddl(handle)?;
    let caller_sid = current_process_sid()?;
    if sec.owner_sid != caller_sid && !is_privileged_windows_sid(&sec.owner_sid) {
        return Err(PeerError::PathForeign);
    }
    let trustee_sid = (sec.owner_sid == caller_sid && !is_privileged_windows_sid(&sec.owner_sid))
        .then_some(caller_sid.as_str());
    let service_sids = collect_service_sids(&[]);
    let sddl = build_dropbox_dir_sddl(trustee_sid, &service_sids)?;
    apply_handle_protected_sddl_dacl(handle, &sddl, "dropbox directory")
}

pub(crate) fn set_windows_protected_spool_acl(
    handle: BorrowedHandle<'_>,
    is_dir: bool,
    extra_service_sids: &[String],
) -> Result<(), PeerError> {
    let sec = query_handle_security_sddl(handle)?;
    let caller_sid = current_process_sid()?;
    if sec.owner_sid != caller_sid && !is_privileged_windows_sid(&sec.owner_sid) {
        return Err(PeerError::PathForeign);
    }
    let ace_flags = if is_dir { "OICI" } else { "" };
    let label = if is_dir { "directory" } else { "file" };
    let trustee_sid = (sec.owner_sid == caller_sid && !is_privileged_windows_sid(&sec.owner_sid))
        .then_some(caller_sid.as_str());
    let service_sids = collect_service_sids(extra_service_sids);
    let sddl = build_protected_spool_entry_sddl(trustee_sid, ace_flags, &service_sids)?;
    apply_handle_protected_sddl_dacl(handle, &sddl, label)
}

pub(crate) fn verify_windows_dropbox_dir_acl(
    handle: BorrowedHandle<'_>,
) -> Result<Vec<String>, PeerError> {
    let sec = query_handle_security_sddl(handle)?;
    let caller_sid = current_process_sid()?;
    let owner_token = parse_owner_sddl_token(&sec.owner_sddl);
    let owner_ok = sec.owner_sid == caller_sid
        || is_privileged_windows_sid(&sec.owner_sid)
        || owner_token.is_some_and(is_privileged_windows_sid);
    if !owner_ok || is_broad_sddl_trustee(&sec.owner_sid) {
        return Err(PeerError::PathForeign);
    }
    validate_dropbox_dir_dacl_sddl(&sec.dacl_sddl, &sec.owner_sid, Some(&caller_sid))
}

fn is_allowed_bucket_owner(owner_sid: &str, owner_token: Option<&str>, expected_sid: &str) -> bool {
    is_allowed_bucket_owner_with(owner_sid, owner_token, expected_sid, daemon_service_sid)
}

fn is_allowed_bucket_owner_with<F>(
    owner_sid: &str,
    owner_token: Option<&str>,
    expected_sid: &str,
    lookup_service_sid: F,
) -> bool
where
    F: FnOnce() -> Option<String>,
{
    if owner_sid == expected_sid {
        return true;
    }
    if matches!(owner_sid, "S-1-5-18" | "S-1-5-32-544" | "SY" | "BA")
        || owner_token.is_some_and(|t| matches!(t, "SY" | "BA"))
    {
        return true;
    }
    owner_sid.starts_with("S-1-5-80-") && lookup_service_sid().as_deref() == Some(owner_sid)
}

pub(crate) fn inspect_windows_bucket_owner(
    handle: BorrowedHandle<'_>,
    expected_sid: &str,
) -> Result<String, PeerError> {
    let sec = query_handle_security_sddl(handle)?;
    let owner_token = parse_owner_sddl_token(&sec.owner_sddl);
    if !is_valid_sddl_sid(&sec.owner_sid)
        || is_broad_sddl_trustee(&sec.owner_sid)
        || owner_token.is_some_and(is_broad_sddl_trustee)
    {
        return Err(PeerError::PathForeign);
    }
    if !is_allowed_bucket_owner(&sec.owner_sid, owner_token, expected_sid) {
        return Err(PeerError::PathForeign);
    }
    validate_dropbox_claim_dacl_sddl_with_extra(
        &sec.dacl_sddl,
        &sec.owner_sid,
        owner_token,
        Some(expected_sid),
    )?;
    Ok(sec.owner_sid)
}

pub(crate) fn verify_windows_bucket_dir_acl(handle: BorrowedHandle<'_>) -> Result<(), PeerError> {
    let sec = query_handle_security_sddl(handle)?;
    let caller_sid = current_process_sid()?;
    let owner_token = parse_owner_sddl_token(&sec.owner_sddl);
    let owner_ok = sec.owner_sid == caller_sid
        || is_privileged_windows_sid(&sec.owner_sid)
        || owner_token.is_some_and(is_privileged_windows_sid);
    if !owner_ok || is_broad_sddl_trustee(&sec.owner_sid) {
        return Err(PeerError::PathForeign);
    }
    validate_dropbox_claim_dacl_sddl(&sec.dacl_sddl, &sec.owner_sid, owner_token)
}

fn dropbox_au_rights_safe(rights: &str) -> bool {
    if let Some(hex) = rights
        .strip_prefix("0x")
        .or_else(|| rights.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16)
            .is_ok_and(|mask| (mask & !DROPBOX_AU_ALLOWED_MASK) == 0);
    }
    let bytes = rights.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return false;
    }
    bytes.as_chunks::<2>().0.iter().all(|pair| {
        matches!(
            pair,
            b"CC" | b"DC" | b"LC" | b"SW" | b"WP" | b"LO" | b"CR" | b"RC"
        )
    })
}

pub(crate) fn validate_dropbox_dir_dacl_sddl(
    sddl: &str,
    owner_sid: &str,
    caller_sid: Option<&str>,
) -> Result<Vec<String>, PeerError> {
    require_protected_dacl(sddl, "dropbox directory")?;
    let mut service_sids = BTreeSet::new();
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
        if trustee.starts_with("S-1-5-80-") && is_valid_sddl_sid(trustee) {
            service_sids.insert(trustee.to_owned());
        }
        if !ace_grants_write(rights) {
            continue;
        }
        let inherit_only = ace_has_flag(ace_flags, b"IO");
        if trustee == "AU"
            && !ace_has_flag(ace_flags, b"OI")
            && !ace_has_flag(ace_flags, b"CI")
            && dropbox_au_rights_safe(rights)
        {
            continue;
        }
        if is_broad_sddl_trustee(trustee) {
            return Err(PeerError::PathUnsafe(format!(
                "broad Windows trustee {trustee} holds unsafe rights on dropbox directory"
            )));
        }
        let allowed = is_privileged_windows_sid(trustee)
            || (inherit_only && matches!(trustee, "CO" | "CG" | "S-1-3-0" | "S-1-3-1"))
            || trustee == owner_sid
            || caller_sid == Some(trustee);
        if !allowed {
            return Err(PeerError::PathForeign);
        }
    }
    Ok(service_sids.into_iter().collect())
}

#[allow(
    unsafe_code,
    reason = "Win32 GetFileInformationByHandle inspects link count and reparse attributes on open HANDLE"
)]
pub(crate) fn verify_windows_dropbox_claim_file(
    handle: BorrowedHandle<'_>,
) -> Result<(), PeerError> {
    let raw = handle.as_raw_handle() as HANDLE;
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(PeerError::PathUnsafe(
            "invalid Windows file handle".to_string(),
        ));
    }
    let mut info = ByHandleFileInformation::zeroed();
    // SAFETY: `raw` is a live open handle and `info` is stack-allocated POD.
    let ok = unsafe { GetFileInformationByHandle(raw, &mut info) };
    if ok == 0
        || (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
    {
        return Err(PeerError::PathUnsafe(
            "spool claim target is a directory or reparse point".to_string(),
        ));
    }
    if info.n_number_of_links != 1 {
        return Err(PeerError::PathUnsafe(format!(
            "spool claim file has link count {}, expected 1",
            info.n_number_of_links
        )));
    }
    let sec = query_handle_security_sddl(handle)?;
    let owner_token = parse_owner_sddl_token(&sec.owner_sddl);
    validate_dropbox_claim_dacl_sddl(&sec.dacl_sddl, &sec.owner_sid, owner_token)
}

pub(crate) fn validate_dropbox_claim_dacl_sddl(
    sddl: &str,
    owner_sid: &str,
    owner_sddl_token: Option<&str>,
) -> Result<(), PeerError> {
    validate_dropbox_claim_dacl_sddl_with_extra(sddl, owner_sid, owner_sddl_token, None)
}

fn validate_dropbox_claim_dacl_sddl_with_extra(
    sddl: &str,
    owner_sid: &str,
    owner_sddl_token: Option<&str>,
    extra_trusted_sid: Option<&str>,
) -> Result<(), PeerError> {
    if !is_valid_sddl_sid(owner_sid)
        || is_broad_sddl_trustee(owner_sid)
        || owner_sddl_token.is_some_and(is_broad_sddl_trustee)
    {
        return Err(PeerError::PathUnsafe(
            "untrusted or broad Windows owner SID on spool claim file".to_string(),
        ));
    }
    require_protected_dacl(sddl, "spool claim file")?;
    let mut saw_foreign = false;
    for ace_body in sddl_ace_bodies(sddl)? {
        let mut fields = ace_body.splitn(SDDL_ACE_FIELDS, ';');
        let ace_type = fields.next().unwrap_or("");
        let _ace_flags = fields.next().unwrap_or("");
        let rights = fields.next().unwrap_or("");
        let _obj_guid = fields.next();
        let _inherit_guid = fields.next();
        let trustee = fields.next().unwrap_or("");

        if !matches!(ace_type, "A" | "OA" | "XA" | "ZA") || !ace_grants_write(rights) {
            continue;
        }
        if is_broad_sddl_trustee(trustee) {
            return Err(PeerError::PathUnsafe(format!(
                "broad Windows trustee {trustee} has write access to spool claim file"
            )));
        }
        let trusted = is_privileged_windows_sid(trustee)
            || trustee == owner_sid
            || owner_sddl_token == Some(trustee)
            || extra_trusted_sid.is_some_and(|extra| trustee == extra)
            || matches!(trustee, "OW" | "S-1-3-4");
        if !trusted {
            saw_foreign = true;
        }
    }
    if saw_foreign {
        return Err(PeerError::PathForeign);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropbox_claim_dacl_accepts_owner_privileged_and_service_sid() {
        let owner = "S-1-5-21-100-200-300-1001";
        let svc = "S-1-5-80-12345-67890";
        let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{svc})(A;;FA;;;{owner})");
        assert!(validate_dropbox_claim_dacl_sddl(&sddl, owner, None).is_ok());
        assert!(
            validate_dropbox_claim_dacl_sddl(
                "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)",
                owner,
                None,
            )
            .is_ok()
        );
    }

    #[test]
    fn dropbox_claim_dacl_rejects_broad_or_foreign_writers() {
        let owner = "S-1-5-21-100-200-300-1001";
        for bad_trustee in ["WD", "AU", "BU"] {
            let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;{owner})(A;;FW;;;{bad_trustee})");
            assert!(matches!(
                validate_dropbox_claim_dacl_sddl(&sddl, owner, None),
                Err(PeerError::PathUnsafe(_))
            ));
        }
        let foreign_sddl =
            format!("D:P(A;;FA;;;SY)(A;;FA;;;{owner})(A;;FA;;;S-1-5-21-100-200-300-1002)");
        assert_eq!(
            validate_dropbox_claim_dacl_sddl(&foreign_sddl, owner, None),
            Err(PeerError::PathForeign)
        );
        assert!(matches!(
            validate_dropbox_claim_dacl_sddl("D:P(A;;FA;;;SY)", "WD", Some("WD")),
            Err(PeerError::PathUnsafe(_))
        ));
    }

    #[test]
    fn dropbox_dir_dacl_allows_non_inheritable_au_create_and_rejects_inheritable_au() {
        let mut svcs = BTreeSet::new();
        svcs.insert("S-1-5-80-111-222".to_string());
        let sddl = build_dropbox_dir_sddl(Some("S-1-5-18"), &svcs).expect("build dropbox sddl");
        let parsed = validate_dropbox_dir_dacl_sddl(&sddl, "S-1-5-18", Some("S-1-5-18"))
            .expect("validate generated dropbox sddl");
        assert_eq!(parsed, vec!["S-1-5-80-111-222".to_string()]);

        let symbolic_ok = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;DCLCWPLOCR;;;AU)";
        assert!(validate_dropbox_dir_dacl_sddl(symbolic_ok, "S-1-5-18", None).is_ok());

        let symbolic_rp = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;DCRP;;;AU)";
        assert!(validate_dropbox_dir_dacl_sddl(symbolic_rp, "S-1-5-18", None).is_err());

        let unprotected = "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        assert!(validate_dropbox_dir_dacl_sddl(unprotected, "S-1-5-18", None).is_err());
        assert!(validate_dropbox_claim_dacl_sddl(unprotected, "S-1-5-18", None).is_err());

        let elevated_sddl = build_protected_spool_entry_sddl(None, "", &svcs).expect("elevated");
        assert!(
            validate_dropbox_claim_dacl_sddl(&elevated_sddl, "S-1-5-32-544", Some("BA")).is_ok()
        );
        assert!(
            validate_dropbox_claim_dacl_sddl(&elevated_sddl, "S-1-5-21-100-200-300-1001", None)
                .is_ok()
        );

        let inheritable_au = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x001200a6;;;AU)";
        assert!(validate_dropbox_dir_dacl_sddl(inheritable_au, "S-1-5-18", None).is_err());

        let list_au = "D:P(A;OICI;FA;;;SY)(A;;FA;;;AU)";
        assert!(validate_dropbox_dir_dacl_sddl(list_au, "S-1-5-18", None).is_err());
    }

    #[test]
    fn windows_dropbox_and_bucket_acl_round_trip_on_live_handles() {
        use std::os::windows::io::AsHandle as _;

        let root = std::env::temp_dir().join(format!(
            "grdr-win-spool-acl-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let dropbox = root.join("hook-spool");
        let bucket = dropbox.join("bucket");
        std::fs::create_dir_all(&bucket).expect("create test dirs");

        let dropbox_dac =
            crate::fs_open::open_nofollow_dir_write_dac(&dropbox).expect("dropbox write dac");
        set_windows_dropbox_dir_acl(dropbox_dac.as_handle()).expect("set dropbox acl");
        let dropbox_inspect =
            crate::fs_open::open_nofollow_dir_for_inspection(&dropbox).expect("inspect dropbox");
        let extra =
            verify_windows_dropbox_dir_acl(dropbox_inspect.as_handle()).expect("verify dropbox");

        let bucket_dac =
            crate::fs_open::open_nofollow_dir_write_dac(&bucket).expect("bucket write dac");
        set_windows_protected_spool_acl(bucket_dac.as_handle(), true, &extra)
            .expect("set bucket acl");
        let bucket_open = crate::fs_open::open_nofollow_dir(&bucket).expect("open bucket");
        verify_windows_bucket_dir_acl(bucket_open.as_handle()).expect("verify bucket acl");
        let caller_sid = current_process_sid().expect("caller sid");
        let owner_sid = inspect_windows_bucket_owner(bucket_open.as_handle(), &caller_sid)
            .expect("inspect matching bucket owner");
        assert!(!owner_sid.is_empty());
        assert_eq!(
            inspect_windows_bucket_owner(bucket_open.as_handle(), "S-1-5-21-999-888-777-4242"),
            Err(PeerError::PathForeign)
        );

        let claim = bucket.join("hook-offline-spool.jsonl");
        let claim_file = crate::fs_open::open_nofollow_file(
            &claim,
            crate::fs_open::OpenNofollowAccess::AppendCreate,
            0o600,
        )
        .expect("open claim file");
        set_windows_protected_spool_acl(claim_file.as_handle(), false, &extra)
            .expect("set claim acl");
        verify_windows_dropbox_claim_file(claim_file.as_handle()).expect("verify claim acl");

        drop(claim_file);
        drop(bucket_open);
        drop(bucket_dac);
        drop(dropbox_inspect);
        drop(dropbox_dac);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bucket_owner_check_rejects_la_token_mismatch_and_skips_unneeded_service_lookup() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let admin_user = "S-1-5-21-100-200-300-500";
        let foreign_user = "S-1-5-21-999-888-777-4242";
        let looked_up = AtomicBool::new(false);
        assert!(is_allowed_bucket_owner_with(
            admin_user,
            Some("LA"),
            admin_user,
            || {
                looked_up.store(true, Ordering::Relaxed);
                None
            },
        ));
        assert!(!looked_up.load(Ordering::Relaxed));

        assert!(!is_allowed_bucket_owner_with(
            admin_user,
            Some("LA"),
            foreign_user,
            || {
                looked_up.store(true, Ordering::Relaxed);
                None
            },
        ));
        assert!(!looked_up.load(Ordering::Relaxed));

        assert!(is_allowed_bucket_owner_with(
            "S-1-5-80-111-222",
            None,
            foreign_user,
            || {
                looked_up.store(true, Ordering::Relaxed);
                Some("S-1-5-80-111-222".to_string())
            },
        ));
        assert!(looked_up.load(Ordering::Relaxed));
    }
}
