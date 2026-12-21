// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::os::windows::io::{AsRawHandle, BorrowedHandle};

use grdr_schema::WindowsServiceSidType;
use grdr_wire::windows_identity::{
    DeclaredWindowsIdentities, SID_LOCAL_SYSTEM, SID_TRUSTED_INSTALLER,
};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};

use crate::PeerError;
use crate::win_acl::{
    HandleSecuritySddl, apply_handle_protected_sddl_dacl, query_handle_security_sddl,
};
use crate::win_acl_sddl::{
    SDDL_ACE_FIELDS, ace_grants_write, ace_has_flag, is_broad_sddl_trustee,
    is_bucket_privileged_trustee_for, is_declared_product_service_sid_for,
    is_trusted_product_service_principal_for, is_valid_sddl_sid, parse_owner_sddl_token,
    sddl_ace_bodies,
};
use crate::win_peer::current_process_sid;
use crate::win_tcb_trust::{ByHandleFileInformation, GetFileInformationByHandle};

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const DROPBOX_AU_WRITE_MASK: u32 = 0x0012_00A6;
const DROPBOX_AU_ALLOWED_MASK: u32 = 0x0012_01AF;

pub(crate) fn daemon_service_sid_for(identities: &DeclaredWindowsIdentities) -> Option<String> {
    let daemon = identities.daemon()?;
    (daemon.sid_type != WindowsServiceSidType::None).then(|| daemon.service_sid.clone())
}

#[cfg(test)]
pub(crate) fn collect_service_sids(extra: &[String]) -> BTreeSet<String> {
    let Ok(identities) = DeclaredWindowsIdentities::embedded() else {
        return BTreeSet::new();
    };
    collect_service_sids_for(extra, identities)
}

pub(crate) fn collect_service_sids_for(
    extra: &[String],
    identities: &DeclaredWindowsIdentities,
) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(svc_sid) = daemon_service_sid_for(identities) {
        set.insert(svc_sid);
    }
    for sid in extra {
        if is_declared_product_service_sid_for(sid, identities) {
            set.insert(sid.clone());
        }
    }
    set
}

fn push_full_ace(out: &mut String, ace_flags: &str, trustee: &str) {
    out.push_str(&format!("(A;{ace_flags};FA;;;{trustee})"));
}

fn daemon_account_sddl_trustee(identities: &DeclaredWindowsIdentities) -> Result<&str, PeerError> {
    let daemon = identities.daemon().ok_or_else(|| {
        PeerError::Unverifiable("declared Windows daemon identity missing".to_string())
    })?;
    if daemon.account_sid == SID_LOCAL_SYSTEM {
        Ok("SY")
    } else {
        Ok(daemon.account_sid.as_str())
    }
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

#[cfg(test)]
pub(crate) fn build_dropbox_dir_sddl(
    caller_sid: Option<&str>,
    service_sids: &BTreeSet<String>,
) -> Result<String, PeerError> {
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    build_dropbox_dir_sddl_for(caller_sid, service_sids, identities)
}

pub(crate) fn build_dropbox_dir_sddl_for(
    caller_sid: Option<&str>,
    service_sids: &BTreeSet<String>,
    identities: &DeclaredWindowsIdentities,
) -> Result<String, PeerError> {
    if let Some(sid) = caller_sid
        && !is_valid_sddl_sid(sid)
    {
        return Err(PeerError::Unverifiable(
            "unexpected characters in current process SID".to_string(),
        ));
    }
    let daemon_trustee = daemon_account_sddl_trustee(identities)?;
    let mut sddl = String::from("D:P");
    push_full_ace(&mut sddl, "OICI", daemon_trustee);
    push_full_ace(&mut sddl, "OICI", "BA");
    for svc_sid in service_sids {
        push_full_ace(&mut sddl, "OICI", svc_sid);
    }
    if let Some(sid) = caller_sid
        && !is_trusted_product_service_principal_for(sid, identities)
    {
        push_full_ace(&mut sddl, "OICI", sid);
    }
    push_full_ace(&mut sddl, "OICIIO", "CO");
    sddl.push_str(&format!("(A;;0x{DROPBOX_AU_WRITE_MASK:08x};;;AU)"));
    Ok(sddl)
}

#[cfg(test)]
pub(crate) fn build_protected_spool_entry_sddl(
    caller_sid: Option<&str>,
    ace_flags: &str,
    service_sids: &BTreeSet<String>,
) -> Result<String, PeerError> {
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    build_protected_spool_entry_sddl_for(caller_sid, ace_flags, service_sids, identities)
}

pub(crate) fn build_protected_spool_entry_sddl_for(
    caller_sid: Option<&str>,
    ace_flags: &str,
    service_sids: &BTreeSet<String>,
    identities: &DeclaredWindowsIdentities,
) -> Result<String, PeerError> {
    if let Some(sid) = caller_sid
        && !is_valid_sddl_sid(sid)
    {
        return Err(PeerError::Unverifiable(
            "unexpected characters in current process SID".to_string(),
        ));
    }
    let daemon_trustee = daemon_account_sddl_trustee(identities)?;
    let mut sddl = String::from("D:P");
    push_full_ace(&mut sddl, ace_flags, daemon_trustee);
    push_full_ace(&mut sddl, ace_flags, "BA");
    for svc_sid in service_sids {
        if caller_sid != Some(svc_sid.as_str()) {
            push_full_ace(&mut sddl, ace_flags, svc_sid);
        }
    }
    if let Some(sid) = caller_sid
        && !is_trusted_product_service_principal_for(sid, identities)
    {
        push_full_ace(&mut sddl, ace_flags, sid);
    }
    Ok(sddl)
}

fn is_trusted_spool_dir_owner(
    owner_sid: &str,
    owner_token: Option<&str>,
    caller_sid: &str,
) -> bool {
    let Ok(identities) = DeclaredWindowsIdentities::embedded() else {
        return false;
    };
    is_trusted_spool_dir_owner_for(owner_sid, owner_token, caller_sid, identities)
}

fn has_untrusted_spool_owner(owner_sid: &str, owner_token: Option<&str>) -> bool {
    owner_sid == SID_TRUSTED_INSTALLER
        || owner_token == Some(SID_TRUSTED_INSTALLER)
        || is_broad_sddl_trustee(owner_sid)
        || owner_token.is_some_and(is_broad_sddl_trustee)
}

fn is_trusted_spool_dir_owner_for(
    owner_sid: &str,
    owner_token: Option<&str>,
    caller_sid: &str,
    identities: &DeclaredWindowsIdentities,
) -> bool {
    if has_untrusted_spool_owner(owner_sid, owner_token) {
        return false;
    }
    owner_sid == caller_sid
        || is_trusted_product_service_principal_for(owner_sid, identities)
        || owner_token.is_some_and(|tok| is_trusted_product_service_principal_for(tok, identities))
}

fn is_caller_owned_protected_spool_entry_for(
    owner_sid: &str,
    owner_token: Option<&str>,
    caller_sid: &str,
    caller_is_elevated_admin: bool,
    identities: &DeclaredWindowsIdentities,
) -> bool {
    if has_untrusted_spool_owner(owner_sid, owner_token) {
        return false;
    }
    owner_sid == caller_sid
        || (caller_is_elevated_admin
            && (matches!(owner_sid, "S-1-5-32-544" | "BA") || matches!(owner_token, Some("BA"))))
        || (identities.is_trusted_service_sid(caller_sid)
            && is_trusted_product_service_principal_for(owner_sid, identities))
}

fn caller_entry_trustee<'a>(
    owner_sid: &str,
    caller_sid: &'a str,
    identities: &DeclaredWindowsIdentities,
) -> Option<&'a str> {
    (owner_sid == caller_sid && !is_trusted_product_service_principal_for(owner_sid, identities))
        .then_some(caller_sid)
}

fn plan_protected_spool_entry_sddl_for(
    owner_sid: &str,
    owner_token: Option<&str>,
    caller_sid: &str,
    caller_is_elevated_admin: bool,
    ace_flags: &str,
    extra_service_sids: &[String],
    identities: &DeclaredWindowsIdentities,
) -> Result<String, PeerError> {
    if !is_caller_owned_protected_spool_entry_for(
        owner_sid,
        owner_token,
        caller_sid,
        caller_is_elevated_admin,
        identities,
    ) {
        return Err(PeerError::PathForeign);
    }
    let trustee_sid = caller_entry_trustee(owner_sid, caller_sid, identities);
    let service_sids = collect_service_sids_for(extra_service_sids, identities);
    build_protected_spool_entry_sddl_for(trustee_sid, ace_flags, &service_sids, identities)
}

fn load_caller_owned_entry_security(
    handle: BorrowedHandle<'_>,
) -> Result<(HandleSecuritySddl, String, bool), PeerError> {
    let sec = query_handle_security_sddl(handle)?;
    let caller_sid = current_process_sid()?;
    let caller_elevated =
        crate::win_peer::windows_pid_is_elevated_admin(std::process::id()).unwrap_or(false);
    let owner_token = parse_owner_sddl_token(&sec.owner_sddl);
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    if !is_caller_owned_protected_spool_entry_for(
        &sec.owner_sid,
        owner_token,
        &caller_sid,
        caller_elevated,
        identities,
    ) {
        return Err(PeerError::PathForeign);
    }
    Ok((sec, caller_sid, caller_elevated))
}

pub(crate) fn set_windows_dropbox_dir_acl(handle: BorrowedHandle<'_>) -> Result<(), PeerError> {
    let (sec, caller_sid, _) = load_caller_owned_entry_security(handle)?;
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    let trustee_sid = caller_entry_trustee(&sec.owner_sid, &caller_sid, identities);
    let service_sids = collect_service_sids_for(&[], identities);
    let sddl = build_dropbox_dir_sddl_for(trustee_sid, &service_sids, identities)?;
    apply_handle_protected_sddl_dacl(handle, &sddl, "dropbox directory")
}

pub(crate) fn set_windows_protected_spool_acl(
    handle: BorrowedHandle<'_>,
    is_dir: bool,
    extra_service_sids: &[String],
) -> Result<(), PeerError> {
    let (sec, caller_sid, caller_elevated) = load_caller_owned_entry_security(handle)?;
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    let owner_token = parse_owner_sddl_token(&sec.owner_sddl);
    let ace_flags = if is_dir { "OICI" } else { "" };
    let label = if is_dir { "directory" } else { "file" };
    let sddl = plan_protected_spool_entry_sddl_for(
        &sec.owner_sid,
        owner_token,
        &caller_sid,
        caller_elevated,
        ace_flags,
        extra_service_sids,
        identities,
    )?;
    apply_handle_protected_sddl_dacl(handle, &sddl, label)
}

pub(crate) fn verify_windows_dropbox_dir_acl(
    handle: BorrowedHandle<'_>,
) -> Result<Vec<String>, PeerError> {
    let sec = query_handle_security_sddl(handle)?;
    let caller_sid = current_process_sid()?;
    let owner_token = parse_owner_sddl_token(&sec.owner_sddl);
    if !is_trusted_spool_dir_owner(&sec.owner_sid, owner_token, &caller_sid) {
        return Err(PeerError::PathForeign);
    }
    validate_dropbox_dir_dacl_sddl(&sec.dacl_sddl, &sec.owner_sid, Some(&caller_sid))
}

fn is_allowed_bucket_owner_for(
    owner_sid: &str,
    owner_token: Option<&str>,
    expected_sid: &str,
    identities: &DeclaredWindowsIdentities,
) -> bool {
    if has_untrusted_spool_owner(owner_sid, owner_token) {
        return false;
    }
    owner_sid == expected_sid
        || is_bucket_privileged_trustee_for(owner_sid, identities)
        || owner_token.is_some_and(|tok| is_bucket_privileged_trustee_for(tok, identities))
}

pub(crate) fn is_bucket_owner_sid_privileged(owner_sid: &str) -> Result<bool, PeerError> {
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    Ok(is_bucket_privileged_trustee_for(owner_sid, identities))
}

pub(crate) fn inspect_windows_bucket_owner(
    handle: BorrowedHandle<'_>,
    expected_sid: &str,
) -> Result<String, PeerError> {
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    let sec = query_handle_security_sddl(handle)?;
    let owner_token = parse_owner_sddl_token(&sec.owner_sddl);
    if !is_valid_sddl_sid(&sec.owner_sid)
        || !is_allowed_bucket_owner_for(&sec.owner_sid, owner_token, expected_sid, identities)
    {
        return Err(PeerError::PathForeign);
    }
    validate_dropbox_claim_dacl_sddl_for_with_extra(
        &sec.dacl_sddl,
        &sec.owner_sid,
        owner_token,
        identities,
        Some(expected_sid),
    )?;
    Ok(sec.owner_sid)
}

pub(crate) fn verify_windows_bucket_dir_acl(handle: BorrowedHandle<'_>) -> Result<(), PeerError> {
    let (sec, _, _) = load_caller_owned_entry_security(handle)?;
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    let owner_token = parse_owner_sddl_token(&sec.owner_sddl);
    validate_dropbox_claim_dacl_sddl_for_with_extra(
        &sec.dacl_sddl,
        &sec.owner_sid,
        owner_token,
        identities,
        None,
    )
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
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    validate_dropbox_dir_dacl_sddl_for(sddl, owner_sid, caller_sid, identities)
}

pub(crate) fn validate_dropbox_dir_dacl_sddl_for(
    sddl: &str,
    owner_sid: &str,
    caller_sid: Option<&str>,
    identities: &DeclaredWindowsIdentities,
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
        if is_declared_product_service_sid_for(trustee, identities) {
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
        let allowed = is_trusted_product_service_principal_for(trustee, identities)
            || (inherit_only && matches!(trustee, "CO" | "CG" | "S-1-3-0" | "S-1-3-1"))
            || (trustee != SID_TRUSTED_INSTALLER
                && (trustee == owner_sid || caller_sid == Some(trustee)));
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
pub(crate) fn verify_windows_dropbox_claim_file_owner(
    handle: BorrowedHandle<'_>,
) -> Result<String, PeerError> {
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
    validate_dropbox_claim_dacl_sddl(&sec.dacl_sddl, &sec.owner_sid, owner_token)?;
    Ok(sec.owner_sid)
}

pub(crate) fn validate_dropbox_claim_dacl_sddl(
    sddl: &str,
    owner_sid: &str,
    owner_sddl_token: Option<&str>,
) -> Result<(), PeerError> {
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    validate_dropbox_claim_dacl_sddl_for_with_extra(
        sddl,
        owner_sid,
        owner_sddl_token,
        identities,
        None,
    )
}

#[cfg(test)]
pub(crate) fn validate_dropbox_claim_dacl_sddl_for(
    sddl: &str,
    owner_sid: &str,
    owner_sddl_token: Option<&str>,
    identities: &DeclaredWindowsIdentities,
) -> Result<(), PeerError> {
    validate_dropbox_claim_dacl_sddl_for_with_extra(
        sddl,
        owner_sid,
        owner_sddl_token,
        identities,
        None,
    )
}

fn validate_dropbox_claim_dacl_sddl_for_with_extra(
    sddl: &str,
    owner_sid: &str,
    owner_sddl_token: Option<&str>,
    identities: &DeclaredWindowsIdentities,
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
    if owner_sid == SID_TRUSTED_INSTALLER || owner_sddl_token == Some(SID_TRUSTED_INSTALLER) {
        return Err(PeerError::PathForeign);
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
        let trusted = is_trusted_product_service_principal_for(trustee, identities)
            || (trustee != SID_TRUSTED_INSTALLER
                && (trustee == owner_sid
                    || owner_sddl_token == Some(trustee)
                    || extra_trusted_sid.is_some_and(|extra| trustee == extra)))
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

    fn daemon_service_sid() -> Option<String> {
        let identities = DeclaredWindowsIdentities::embedded().ok()?;
        daemon_service_sid_for(identities)
    }

    #[test]
    fn dropbox_claim_dacl_accepts_owner_privileged_and_service_sid() {
        let owner = "S-1-5-21-100-200-300-1001";
        let identities =
            DeclaredWindowsIdentities::embedded().expect("embedded windows identities");
        let svc = identities
            .daemon()
            .expect("declared daemon service")
            .service_sid
            .as_str();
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
        let foreign_svc_sddl =
            format!("D:P(A;;FA;;;SY)(A;;FA;;;S-1-5-80-12345-67890)(A;;FA;;;{owner})");
        assert_eq!(
            validate_dropbox_claim_dacl_sddl(&foreign_svc_sddl, owner, None),
            Err(PeerError::PathForeign)
        );
    }

    #[test]
    fn trusted_installer_and_undeclared_local_system_are_rejected_in_spool_acls() {
        let user_owner = "S-1-5-21-100-200-300-1001";
        let collected = collect_service_sids(&[SID_TRUSTED_INSTALLER.to_owned()]);
        assert!(
            !collected.contains(SID_TRUSTED_INSTALLER),
            "TrustedInstaller must never be collected as a spool service SID"
        );
        assert_eq!(
            daemon_service_sid(),
            DeclaredWindowsIdentities::embedded()
                .ok()
                .and_then(|ids| ids.daemon().map(|d| d.service_sid.clone()))
        );

        let embedded = DeclaredWindowsIdentities::embedded().unwrap();
        assert!(!is_trusted_spool_dir_owner_for(
            SID_TRUSTED_INSTALLER,
            Some(SID_TRUSTED_INSTALLER),
            SID_TRUSTED_INSTALLER,
            embedded,
        ));
        assert!(!is_trusted_spool_dir_owner_for(
            user_owner,
            Some(SID_TRUSTED_INSTALLER),
            user_owner,
            embedded,
        ));
        assert!(is_trusted_spool_dir_owner_for(
            user_owner,
            Some(user_owner),
            user_owner,
            embedded,
        ));

        let dir_with_ti =
            format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{SID_TRUSTED_INSTALLER})");
        assert_eq!(
            validate_dropbox_dir_dacl_sddl(&dir_with_ti, "S-1-5-18", None),
            Err(PeerError::PathForeign)
        );
        let dir_ti_owner = format!("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;{SID_TRUSTED_INSTALLER})");
        assert_eq!(
            validate_dropbox_dir_dacl_sddl(&dir_ti_owner, SID_TRUSTED_INSTALLER, None),
            Err(PeerError::PathForeign)
        );

        let claim_with_ti =
            format!("D:P(A;;FA;;;SY)(A;;FA;;;{user_owner})(A;;FA;;;{SID_TRUSTED_INSTALLER})");
        assert_eq!(
            validate_dropbox_claim_dacl_sddl(&claim_with_ti, user_owner, None),
            Err(PeerError::PathForeign)
        );
        assert_eq!(
            validate_dropbox_claim_dacl_sddl("D:P(A;;FA;;;BA)", SID_TRUSTED_INSTALLER, None,),
            Err(PeerError::PathForeign)
        );

        let brand = include_str!("../../../contracts/interface/brand/brand.toml");
        let custom = r#"{
          "schema": "grdr.windows.services.v1alpha1",
          "services": [
            {
              "role": "daemon",
              "brand_key": "windows_daemon_service",
              "account_kind": "local_service",
              "start_type": "auto",
              "sid_type": "unrestricted",
              "network": "none",
              "outbound_network": false
            }
          ]
        }"#;
        let ids = DeclaredWindowsIdentities::from_manifests(brand, custom).unwrap();
        assert_eq!(
            validate_dropbox_dir_dacl_sddl_for(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
                user_owner,
                None,
                &ids,
            ),
            Err(PeerError::PathForeign)
        );
        assert!(
            validate_dropbox_dir_dacl_sddl_for(
                "D:P(A;OICI;FA;;;LS)(A;OICI;FA;;;BA)",
                user_owner,
                None,
                &ids,
            )
            .is_ok()
        );
        assert_eq!(
            validate_dropbox_claim_dacl_sddl_for(
                &format!("D:P(A;;FA;;;SY)(A;;FA;;;{user_owner})"),
                user_owner,
                None,
                &ids,
            ),
            Err(PeerError::PathForeign)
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
        let identities =
            DeclaredWindowsIdentities::embedded().expect("embedded windows identities");
        let daemon_svc_sid = identities
            .daemon()
            .expect("declared daemon service")
            .service_sid
            .clone();
        let mut svcs = BTreeSet::new();
        svcs.insert(daemon_svc_sid.clone());
        let sddl = build_dropbox_dir_sddl(Some("S-1-5-18"), &svcs).expect("build dropbox sddl");
        let parsed = validate_dropbox_dir_dacl_sddl(&sddl, "S-1-5-18", Some("S-1-5-18"))
            .expect("validate generated dropbox sddl");
        assert_eq!(parsed, vec![daemon_svc_sid]);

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
        let claim_owner = verify_windows_dropbox_claim_file_owner(claim_file.as_handle())
            .expect("verify claim acl");
        assert!(!claim_owner.is_empty());

        drop(claim_file);
        drop(bucket_open);
        drop(bucket_dac);
        drop(dropbox_inspect);
        drop(dropbox_dac);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bucket_owner_check_enforces_declared_services_and_rejects_la_token_mismatch() {
        let admin_user = "S-1-5-21-100-200-300-500";
        let foreign_user = "S-1-5-21-999-888-777-4242";
        let embedded = DeclaredWindowsIdentities::embedded().expect("embedded windows identities");
        let daemon_svc_sid = daemon_service_sid().expect("declared daemon service sid");

        assert!(is_allowed_bucket_owner_for(
            admin_user,
            Some("LA"),
            admin_user,
            embedded,
        ));
        assert!(!is_allowed_bucket_owner_for(
            admin_user,
            Some("LA"),
            foreign_user,
            embedded,
        ));
        assert!(is_allowed_bucket_owner_for(
            &daemon_svc_sid,
            None,
            foreign_user,
            embedded,
        ));
        assert!(is_allowed_bucket_owner_for(
            SID_LOCAL_SYSTEM,
            Some("SY"),
            foreign_user,
            embedded,
        ));
        assert!(!is_allowed_bucket_owner_for(
            "S-1-5-80-111-222",
            None,
            foreign_user,
            embedded,
        ));
        assert!(!is_allowed_bucket_owner_for(
            SID_TRUSTED_INSTALLER,
            Some("BA"),
            SID_TRUSTED_INSTALLER,
            embedded,
        ));

        let brand = include_str!("../../../contracts/interface/brand/brand.toml");
        let custom = r#"{
          "schema": "grdr.windows.services.v1alpha1",
          "services": [
            {
              "role": "daemon",
              "brand_key": "windows_daemon_service",
              "account_kind": "local_service",
              "start_type": "auto",
              "sid_type": "unrestricted",
              "network": "none",
              "outbound_network": false
            }
          ]
        }"#;
        let local_svc_ids = DeclaredWindowsIdentities::from_manifests(brand, custom).unwrap();
        assert!(!is_allowed_bucket_owner_for(
            SID_LOCAL_SYSTEM,
            Some("SY"),
            foreign_user,
            &local_svc_ids,
        ));
        assert!(is_allowed_bucket_owner_for(
            "S-1-5-19",
            Some("LS"),
            foreign_user,
            &local_svc_ids,
        ));
    }

    #[test]
    fn non_admin_caller_refuses_daemon_or_admin_owned_entry_without_stripping_ace() {
        let user = "S-1-5-21-100-200-300-1001";
        let embedded = DeclaredWindowsIdentities::embedded().expect("embedded windows identities");

        assert_eq!(
            plan_protected_spool_entry_sddl_for(
                SID_LOCAL_SYSTEM,
                Some("SY"),
                user,
                false,
                "",
                &[],
                embedded,
            ),
            Err(PeerError::PathForeign)
        );
        assert_eq!(
            plan_protected_spool_entry_sddl_for(
                "S-1-5-32-544",
                Some("BA"),
                user,
                false,
                "",
                &[],
                embedded,
            ),
            Err(PeerError::PathForeign)
        );
        assert_eq!(
            plan_protected_spool_entry_sddl_for(
                SID_LOCAL_SYSTEM,
                Some("SY"),
                user,
                true,
                "",
                &[],
                embedded,
            ),
            Err(PeerError::PathForeign)
        );

        let admin_sddl = plan_protected_spool_entry_sddl_for(
            "S-1-5-32-544",
            Some("BA"),
            user,
            true,
            "",
            &[],
            embedded,
        )
        .expect("elevated admin owns BA-created entry");
        assert!(admin_sddl.contains(";;;BA)"), "{admin_sddl}");

        let user_sddl =
            plan_protected_spool_entry_sddl_for(user, Some(user), user, false, "", &[], embedded)
                .expect("non-admin owns own entry");
        assert!(user_sddl.contains(&format!(";;;{user})")), "{user_sddl}");

        let system_sddl = plan_protected_spool_entry_sddl_for(
            SID_LOCAL_SYSTEM,
            Some("SY"),
            SID_LOCAL_SYSTEM,
            false,
            "",
            &[],
            embedded,
        )
        .expect("SYSTEM owns own entry");
        assert!(system_sddl.contains(";;;SY)"), "{system_sddl}");
    }
}
