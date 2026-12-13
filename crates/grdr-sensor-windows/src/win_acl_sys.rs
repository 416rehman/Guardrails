// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{
    GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, DENY_ACCESS,
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, SE_FILE_OBJECT, SetEntriesInAclW,
    SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACCESS_DENIED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, CONTAINER_INHERIT_ACE,
    DACL_SECURITY_INFORMATION, DeleteAce, EqualSid, GetAce, GetAclInformation,
    GetSecurityDescriptorSacl, INHERIT_ONLY_ACE, LABEL_SECURITY_INFORMATION, NO_INHERITANCE,
    OBJECT_INHERIT_ACE, PSECURITY_DESCRIPTOR, PSID,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
    WRITE_OWNER,
};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};

use crate::WindowsSensorError;
use crate::containment::DenyAcePlan;
use crate::win_containment::AclJournalEntry;
use crate::win_containment_sys::encode_utf16_nul;

const WORKER_MODIFY_MASK: u32 = 0x0013_01bf;
const WORKER_RX_MASK: u32 = 0x0012_00a9;
const ALL_APPLICATION_PACKAGES_SID: &str = "S-1-15-2-1";
const SDDL_REVISION_1: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DenyKey {
    path: String,
    sid: String,
}

/// Sessions that currently rely on one Deny ACE, keyed by object and sandbox SID.
///
/// Holding the lock for a whole apply or restore serialises every DACL edit made by
/// this process, so overlapping sessions never overwrite each other's changes. Another
/// process cannot share an entry: the engine applies Deny ACEs only for the ephemeral
/// AppContainer it provisions for that launch, and refuses account and caller-supplied
/// package SIDs.
static ACTIVE_DENIES: Mutex<BTreeMap<DenyKey, usize>> = Mutex::new(BTreeMap::new());

struct LocalMemGuard {
    ptr: *mut core::ffi::c_void,
}

struct SidGuard {
    ptr: PSID,
    _free: LocalMemGuard,
}

impl Drop for LocalMemGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            #[allow(unsafe_code, reason = "Release Win32 LocalAlloc security buffer.")]
            // SAFETY: self.ptr came from Win32 security APIs and is freed once via LocalFree.
            unsafe {
                let _ = LocalFree(self.ptr);
            }
            self.ptr = null_mut();
        }
    }
}

fn lock_ledger()
-> Result<std::sync::MutexGuard<'static, BTreeMap<DenyKey, usize>>, WindowsSensorError> {
    ACTIVE_DENIES
        .lock()
        .map_err(|_| WindowsSensorError::Containment("Deny ACE ledger lock poisoned".to_string()))
}

fn deny_mask(plan: &DenyAcePlan) -> u32 {
    let mut mask = 0u32;
    if plan.deny_read_write {
        mask |= GENERIC_READ | GENERIC_WRITE;
    }
    if plan.deny_execute {
        mask |= GENERIC_EXECUTE;
    }
    mask
}

fn deny_key(path: &str, sid: &str) -> DenyKey {
    DenyKey {
        path: path.to_ascii_lowercase(),
        sid: sid.to_ascii_uppercase(),
    }
}

pub(crate) fn apply_win_deny_aces(
    plans: &[DenyAcePlan],
) -> Result<Vec<AclJournalEntry>, WindowsSensorError> {
    let mut ledger = lock_ledger()?;
    let mut journal = Vec::with_capacity(plans.len());
    for plan in plans {
        if let Err(err) = apply_single_deny_ace(&mut ledger, plan, &mut journal) {
            let _ = restore_entries(&mut ledger, &journal);
            return Err(err);
        }
    }
    Ok(journal)
}

fn apply_single_deny_ace(
    ledger: &mut BTreeMap<DenyKey, usize>,
    plan: &DenyAcePlan,
    journal: &mut Vec<AclJournalEntry>,
) -> Result<(), WindowsSensorError> {
    let access_mask = deny_mask(plan);
    let entry = AclJournalEntry {
        target_path: plan.target_path.clone(),
        sandbox_sid: plan.sandbox_sid.clone(),
        access_mask,
    };
    let key = deny_key(&plan.target_path, &plan.sandbox_sid);
    if let Some(holders) = ledger.get_mut(&key) {
        *holders = holders.saturating_add(1);
        journal.push(entry);
        return Ok(());
    }

    let (handle_guard, is_dir) =
        open_non_reparse_acl_handle(&plan.target_path, READ_CONTROL | WRITE_DAC)?;
    let obj_handle = handle_guard.as_raw_handle() as HANDLE;
    let target_sid = convert_sid(&plan.sandbox_sid)?;

    let mut cur_dacl: *mut ACL = null_mut();
    let mut cur_sd: PSECURITY_DESCRIPTOR = null_mut();
    #[allow(
        unsafe_code,
        reason = "Read existing object DACL on non-reparse handle before inserting Deny ACE."
    )]
    // SAFETY: obj_handle is open and cur_sd receives LocalAlloc descriptor freed by LocalMemGuard.
    let get_rc = unsafe {
        GetSecurityInfo(
            obj_handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut cur_dacl,
            null_mut(),
            &mut cur_sd,
        )
    };
    if get_rc != 0 {
        return Err(WindowsSensorError::Containment(format!(
            "GetSecurityInfo failed on `{}` (win32={get_rc})",
            plan.target_path
        )));
    }
    let _sd_guard = LocalMemGuard { ptr: cur_sd };

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: access_mask,
        grfAccessMode: DENY_ACCESS,
        grfInheritance: if is_dir {
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
        } else {
            NO_INHERITANCE
        },
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: target_sid.ptr as windows_sys::core::PWSTR,
        },
    };
    let mut new_dacl: *mut ACL = null_mut();
    #[allow(unsafe_code, reason = "Merge explicit Deny ACE into object DACL.")]
    // SAFETY: ea Trustee SID and cur_dacl are live during SetEntriesInAclW; new_dacl freed below.
    let acl_rc = unsafe { SetEntriesInAclW(1, &ea, cur_dacl, &mut new_dacl) };
    if acl_rc != 0 || new_dacl.is_null() {
        return Err(WindowsSensorError::Containment(format!(
            "SetEntriesInAclW failed on `{}` (win32={acl_rc})",
            plan.target_path
        )));
    }
    let _new_dacl_guard = LocalMemGuard {
        ptr: new_dacl as *mut core::ffi::c_void,
    };
    write_dacl(obj_handle, new_dacl, &plan.target_path)?;
    ledger.insert(key, 1);
    journal.push(entry);
    Ok(())
}

pub(crate) fn restore_win_deny_aces(
    entries: &[AclJournalEntry],
) -> Result<usize, WindowsSensorError> {
    let mut ledger = lock_ledger()?;
    restore_entries(&mut ledger, entries)
}

fn restore_entries(
    ledger: &mut BTreeMap<DenyKey, usize>,
    entries: &[AclJournalEntry],
) -> Result<usize, WindowsSensorError> {
    let mut restored = 0usize;
    let mut first_err: Option<WindowsSensorError> = None;
    for entry in entries.iter().rev() {
        match release_deny_ace(ledger, entry) {
            Ok(()) => restored = restored.saturating_add(1),
            Err(err) => {
                first_err.get_or_insert(err);
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(restored),
    }
}

fn release_deny_ace(
    ledger: &mut BTreeMap<DenyKey, usize>,
    entry: &AclJournalEntry,
) -> Result<(), WindowsSensorError> {
    let key = deny_key(&entry.target_path, &entry.sandbox_sid);
    if let Some(holders) = ledger.get_mut(&key)
        && *holders > 1
    {
        *holders = holders.saturating_sub(1);
        return Ok(());
    }
    ledger.remove(&key);
    remove_session_deny_ace(entry)
}

/// Deletes only the Deny ACE this session added, leaving every other entry untouched.
fn remove_session_deny_ace(entry: &AclJournalEntry) -> Result<(), WindowsSensorError> {
    remove_session_ace(entry, ACCESS_DENIED_ACE_TYPE)
}

fn remove_session_ace(
    entry: &AclJournalEntry,
    expected_ace_type: u32,
) -> Result<(), WindowsSensorError> {
    let (handle_guard, _) =
        open_non_reparse_acl_handle(&entry.target_path, READ_CONTROL | WRITE_DAC)?;
    let obj_handle = handle_guard.as_raw_handle() as HANDLE;
    let sid = convert_sid(&entry.sandbox_sid)?;

    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    #[allow(
        unsafe_code,
        reason = "Read current DACL so only this session's ACE is removed."
    )]
    // SAFETY: obj_handle is open and sd receives a LocalAlloc descriptor freed by LocalMemGuard.
    let get_rc = unsafe {
        GetSecurityInfo(
            obj_handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if get_rc != 0 {
        return Err(WindowsSensorError::Containment(format!(
            "GetSecurityInfo failed on `{}` (win32={get_rc})",
            entry.target_path
        )));
    }
    let _sd_guard = LocalMemGuard { ptr: sd };
    if dacl.is_null() {
        return Ok(());
    }
    let Some(index) = find_ace_index(dacl, sid.ptr, expected_ace_type, entry.access_mask) else {
        return Ok(());
    };
    #[allow(
        unsafe_code,
        reason = "Delete the session ACE from the private DACL copy returned by GetSecurityInfo."
    )]
    // SAFETY: dacl points into the live descriptor owned by _sd_guard and index is a valid ACE slot.
    let deleted = unsafe { DeleteAce(dacl, index) };
    if deleted == 0 {
        return Err(WindowsSensorError::Containment(format!(
            "DeleteAce failed on `{}` ({})",
            entry.target_path,
            std::io::Error::last_os_error()
        )));
    }
    write_dacl(obj_handle, dacl, &entry.target_path)
}

pub(crate) fn apply_win_worker_dir_acls(
    workdir: Option<&Path>,
    writable: &[PathBuf],
    read_only: &[PathBuf],
    package_sid: &str,
) -> Result<Vec<AclJournalEntry>, WindowsSensorError> {
    let mut entries = Vec::new();
    for dir in workdir
        .into_iter()
        .chain(writable.iter().map(PathBuf::as_path))
    {
        if let Err(err) = grant_dir_ace(dir, package_sid, WORKER_MODIFY_MASK, true, &mut entries) {
            let _ = restore_win_allow_aces(&entries);
            return Err(err);
        }
    }
    for dir in read_only {
        if dacl_grants_rx_to_sid(dir, ALL_APPLICATION_PACKAGES_SID) {
            continue;
        }
        if let Err(err) = grant_dir_ace(dir, package_sid, WORKER_RX_MASK, false, &mut entries) {
            let _ = restore_win_allow_aces(&entries);
            return Err(err);
        }
    }
    Ok(entries)
}

pub(crate) fn restore_win_allow_aces(
    entries: &[AclJournalEntry],
) -> Result<usize, WindowsSensorError> {
    let mut restored = 0usize;
    let mut first_err: Option<WindowsSensorError> = None;
    for entry in entries.iter().rev() {
        match remove_session_ace(entry, ACCESS_ALLOWED_ACE_TYPE) {
            Ok(()) => restored = restored.saturating_add(1),
            Err(err) => {
                first_err.get_or_insert(err);
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(restored),
    }
}

fn grant_dir_ace(
    dir: &Path,
    package_sid: &str,
    access_mask: u32,
    apply_low_il: bool,
    journal: &mut Vec<AclJournalEntry>,
) -> Result<(), WindowsSensorError> {
    let target_path = dir.to_string_lossy().into_owned();
    let desired = if apply_low_il {
        READ_CONTROL | WRITE_DAC | WRITE_OWNER
    } else {
        READ_CONTROL | WRITE_DAC
    };
    let (handle_guard, is_dir) = open_non_reparse_acl_handle(&target_path, desired)?;
    if !is_dir {
        return Err(WindowsSensorError::Containment(format!(
            "worker ACL target `{target_path}` must be a directory"
        )));
    }
    let obj_handle = handle_guard.as_raw_handle() as HANDLE;
    let target_sid = convert_sid(package_sid)?;

    let mut cur_dacl: *mut ACL = null_mut();
    let mut cur_sd: PSECURITY_DESCRIPTOR = null_mut();
    #[allow(
        unsafe_code,
        reason = "Read existing object DACL on non-reparse handle before granting worker ACE."
    )]
    // SAFETY: obj_handle is open and cur_sd receives LocalAlloc descriptor freed by LocalMemGuard.
    let get_rc = unsafe {
        GetSecurityInfo(
            obj_handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut cur_dacl,
            null_mut(),
            &mut cur_sd,
        )
    };
    if get_rc != 0 {
        return Err(WindowsSensorError::Containment(format!(
            "GetSecurityInfo failed on `{target_path}` (win32={get_rc})"
        )));
    }
    let _sd_guard = LocalMemGuard { ptr: cur_sd };

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: access_mask,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: target_sid.ptr as windows_sys::core::PWSTR,
        },
    };
    let mut new_dacl: *mut ACL = null_mut();
    #[allow(
        unsafe_code,
        reason = "Merge explicit worker Allow ACE into directory DACL."
    )]
    // SAFETY: ea Trustee SID and cur_dacl are live during SetEntriesInAclW; new_dacl freed below.
    let acl_rc = unsafe { SetEntriesInAclW(1, &ea, cur_dacl, &mut new_dacl) };
    if acl_rc != 0 || new_dacl.is_null() {
        return Err(WindowsSensorError::Containment(format!(
            "SetEntriesInAclW(GRANT) failed on `{target_path}` (win32={acl_rc})"
        )));
    }
    let _new_dacl_guard = LocalMemGuard {
        ptr: new_dacl as *mut core::ffi::c_void,
    };
    write_dacl(obj_handle, new_dacl, &target_path)?;
    journal.push(AclJournalEntry {
        target_path: target_path.clone(),
        sandbox_sid: package_sid.to_string(),
        access_mask,
    });
    if apply_low_il {
        write_low_integrity_label(obj_handle, &target_path)?;
    }
    Ok(())
}

fn write_low_integrity_label(
    obj_handle: HANDLE,
    target_path: &str,
) -> Result<(), WindowsSensorError> {
    let wide_sddl = encode_utf16_nul("S:(ML;OICI;NW;;;LW)")?;
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    #[allow(
        unsafe_code,
        reason = "Parse Low Mandatory Label SACL SDDL for worker directory."
    )]
    // SAFETY: `wide_sddl` is NUL-terminated UTF-16 and `sd` is freed by `LocalMemGuard`.
    let conv_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    let _sd_guard = LocalMemGuard { ptr: sd };
    if conv_ok == 0 || sd.is_null() {
        return Err(WindowsSensorError::Containment(format!(
            "parse Low-IL SDDL failed for `{target_path}` ({})",
            std::io::Error::last_os_error()
        )));
    }
    let mut sacl_present: i32 = 0;
    let mut sacl_defaulted: i32 = 0;
    let mut sacl: *mut ACL = null_mut();
    #[allow(unsafe_code, reason = "Extract SACL pointer from parsed Low-IL SD.")]
    let sacl_ok = {
        // SAFETY: `sd` is a valid security descriptor owned by `_sd_guard`.
        unsafe { GetSecurityDescriptorSacl(sd, &mut sacl_present, &mut sacl, &mut sacl_defaulted) }
    };
    if sacl_ok == 0 || sacl_present == 0 || sacl.is_null() {
        return Err(WindowsSensorError::Containment(
            "Low-IL descriptor missing SACL".to_string(),
        ));
    }
    #[allow(
        unsafe_code,
        reason = "Apply Low Mandatory Integrity Label SACL on verified directory handle."
    )]
    // SAFETY: `obj_handle` is open with WRITE_OWNER and `sacl` lives inside `_sd_guard`.
    let set_rc = unsafe {
        SetSecurityInfo(
            obj_handle,
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            sacl,
        )
    };
    if set_rc != 0 {
        return Err(WindowsSensorError::Containment(format!(
            "SetSecurityInfo(LABEL) failed on `{target_path}` (win32={set_rc})"
        )));
    }
    Ok(())
}

fn dacl_grants_rx_to_sid(dir: &Path, sid_str: &str) -> bool {
    let target_path = dir.to_string_lossy();
    let Ok((handle_guard, true)) = open_non_reparse_acl_handle(&target_path, READ_CONTROL) else {
        return false;
    };
    let Ok(sid) = convert_sid(sid_str) else {
        return false;
    };
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    #[allow(
        unsafe_code,
        reason = "Inspect directory DACL for pre-existing RX grant."
    )]
    // SAFETY: handle is open with READ_CONTROL and sd is freed by LocalMemGuard.
    let rc = unsafe {
        GetSecurityInfo(
            handle_guard.as_raw_handle() as HANDLE,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if rc != 0 || dacl.is_null() {
        return false;
    }
    let _sd_guard = LocalMemGuard { ptr: sd };
    let mut info = ACL_SIZE_INFORMATION::default();
    #[allow(unsafe_code, reason = "Query ACE count of live directory DACL.")]
    // SAFETY: dacl is live and info has matching size.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(0),
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return false;
    }
    (0..info.AceCount).any(|index| {
        let mut ace_ptr: *mut core::ffi::c_void = null_mut();
        #[allow(unsafe_code, reason = "Read ACE from live directory DACL.")]
        // SAFETY: index is strictly below info.AceCount.
        if unsafe { GetAce(dacl, index, &mut ace_ptr) } == 0 {
            return false;
        }
        #[allow(unsafe_code, reason = "Inspect ACE header/mask inside live DACL.")]
        // SAFETY: GetAce guarantees non-null pointer into live DACL.
        let Some(ace) = (unsafe { ace_ptr.cast_const().cast::<ACCESS_DENIED_ACE>().as_ref() })
        else {
            return false;
        };
        if u32::from(ace.Header.AceType) != ACCESS_ALLOWED_ACE_TYPE
            || (u32::from(ace.Header.AceFlags) & INHERIT_ONLY_ACE) != 0
        {
            return false;
        }
        let has_rx = (ace.Mask & WORKER_RX_MASK) == WORKER_RX_MASK
            || (ace.Mask & GENERIC_ALL) != 0
            || (ace.Mask & (GENERIC_READ | GENERIC_EXECUTE)) == (GENERIC_READ | GENERIC_EXECUTE);
        if !has_rx {
            return false;
        }
        let ace_sid = (&ace.SidStart as *const u32)
            .cast_mut()
            .cast::<core::ffi::c_void>();
        #[allow(unsafe_code, reason = "Compare ACE trustee SID against expected SID.")]
        // SAFETY: SidStart begins valid SID inside ACE and sid.ptr is valid.
        unsafe {
            EqualSid(ace_sid, sid.ptr) != 0
        }
    })
}

fn write_dacl(
    obj_handle: HANDLE,
    dacl: *mut ACL,
    target_path: &str,
) -> Result<(), WindowsSensorError> {
    #[allow(
        unsafe_code,
        reason = "Apply updated DACL on verified non-reparse object handle."
    )]
    // SAFETY: obj_handle is an open file handle and dacl is a valid ACL for SetSecurityInfo.
    let set_rc = unsafe {
        SetSecurityInfo(
            obj_handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null_mut(),
        )
    };
    if set_rc != 0 {
        return Err(WindowsSensorError::Containment(format!(
            "SetSecurityInfo failed on `{target_path}` (win32={set_rc})"
        )));
    }
    Ok(())
}

fn convert_sid(sid_text: &str) -> Result<SidGuard, WindowsSensorError> {
    let wide = encode_utf16_nul(sid_text)?;
    let mut sid: PSID = null_mut();
    #[allow(
        unsafe_code,
        reason = "Convert sandbox SID string for Deny ACE matching."
    )]
    // SAFETY: wide is NUL-terminated UTF-16 and sid receives a LocalAlloc SID freed by SidGuard.
    let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) };
    if ok == 0 || sid.is_null() {
        return Err(WindowsSensorError::Containment(format!(
            "ConvertStringSidToSidW failed for `{sid_text}`"
        )));
    }
    Ok(SidGuard {
        ptr: sid,
        _free: LocalMemGuard { ptr: sid },
    })
}

fn ace_matches(dacl: *const ACL, index: u32, sid: PSID, expected_ace_type: u32, mask: u32) -> bool {
    let mut ace_ptr: *mut core::ffi::c_void = null_mut();
    #[allow(unsafe_code, reason = "Fetch one ACE from a live DACL by index.")]
    // SAFETY: dacl is a valid ACL and index is below its ACE count.
    let got = unsafe { GetAce(dacl, index, &mut ace_ptr) };
    if got == 0 {
        return false;
    }
    #[allow(
        unsafe_code,
        reason = "Inspect ACE header and mask of the fetched ACE."
    )]
    // SAFETY: GetAce returned a pointer to an ACE inside the live ACL; null becomes None.
    let ace = unsafe { ace_ptr.cast_const().cast::<ACCESS_DENIED_ACE>().as_ref() };
    let Some(ace) = ace else {
        return false;
    };
    if u32::from(ace.Header.AceType) != expected_ace_type || ace.Mask != mask {
        return false;
    }
    let ace_sid = (&ace.SidStart as *const u32)
        .cast_mut()
        .cast::<core::ffi::c_void>();
    #[allow(unsafe_code, reason = "Compare the ACE SID with the session SID.")]
    // SAFETY: SidStart begins a valid SID inside the ACE and sid is a valid SID.
    unsafe {
        EqualSid(ace_sid, sid) != 0
    }
}

fn find_ace_index(dacl: *const ACL, sid: PSID, expected_ace_type: u32, mask: u32) -> Option<u32> {
    let mut info = ACL_SIZE_INFORMATION::default();
    #[allow(unsafe_code, reason = "Read ACE count of a live DACL.")]
    // SAFETY: dacl is a valid ACL and info is a correctly sized stack struct.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).ok()?,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return None;
    }
    (0..info.AceCount).find(|&index| ace_matches(dacl, index, sid, expected_ace_type, mask))
}

fn open_non_reparse_acl_handle(
    target_path: &str,
    desired_access: u32,
) -> Result<(OwnedHandle, bool), WindowsSensorError> {
    let link_meta = fs::symlink_metadata(target_path).map_err(|e| {
        WindowsSensorError::Containment(format!("cannot stat `{target_path}`: {e}"))
    })?;
    if link_meta.file_type().is_symlink()
        || (link_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(WindowsSensorError::Containment(format!(
            "refusing symlink or reparse target `{target_path}`"
        )));
    }
    let is_dir = link_meta.is_dir();
    if !is_dir && !link_meta.is_file() {
        return Err(WindowsSensorError::Containment(format!(
            "target `{target_path}` is not a regular file or directory"
        )));
    }

    let wide_path = encode_utf16_nul(target_path)?;
    #[allow(
        unsafe_code,
        reason = "Open ACL handle without following symlinks or reparse points."
    )]
    // SAFETY: wide_path is NUL-terminated UTF-16 and FILE_FLAG_OPEN_REPARSE_POINT prevents traversal.
    let raw = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(WindowsSensorError::Containment(format!(
            "CreateFileW ACL handle failed for `{target_path}` ({})",
            std::io::Error::last_os_error()
        )));
    }
    #[allow(unsafe_code, reason = "Wrap ACL handle in RAII OwnedHandle.")]
    // SAFETY: raw was verified valid immediately above.
    let owned = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };
    #[allow(
        unsafe_code,
        reason = "Verify opened handle attributes via GetFileInformationByHandle without cloning handle."
    )]
    // SAFETY: owned holds a valid open handle and info is zero-initialized POD stack storage.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    #[allow(
        unsafe_code,
        reason = "Query file attributes directly on opened ACL handle."
    )]
    // SAFETY: owned is a live Win32 handle and info points to initialized stack struct.
    let info_ok = unsafe { GetFileInformationByHandle(owned.as_raw_handle() as HANDLE, &mut info) };
    if info_ok == 0 {
        return Err(WindowsSensorError::Containment(format!(
            "GetFileInformationByHandle failed for `{target_path}` ({})",
            std::io::Error::last_os_error()
        )));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(WindowsSensorError::Containment(format!(
            "opened handle `{target_path}` resolved to reparse point"
        )));
    }
    Ok((owned, is_dir))
}

#[cfg(test)]
pub(crate) fn count_deny_aces(
    target_path: &str,
    sandbox_sid: &str,
    mask: u32,
) -> Result<usize, WindowsSensorError> {
    let (handle_guard, _) = open_non_reparse_acl_handle(target_path, READ_CONTROL)?;
    let sid = convert_sid(sandbox_sid)?;
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    #[allow(unsafe_code, reason = "Read DACL for test assertions.")]
    // SAFETY: handle is open and sd is freed by LocalMemGuard.
    let rc = unsafe {
        GetSecurityInfo(
            handle_guard.as_raw_handle() as HANDLE,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if rc != 0 || dacl.is_null() {
        return Err(WindowsSensorError::Containment(format!(
            "GetSecurityInfo failed (win32={rc})"
        )));
    }
    let _sd_guard = LocalMemGuard { ptr: sd };
    let mut info = ACL_SIZE_INFORMATION::default();
    #[allow(unsafe_code, reason = "Read ACE count for test assertions.")]
    // SAFETY: dacl is valid and info is a correctly sized stack struct.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(0),
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err(WindowsSensorError::Containment(
            "GetAclInformation failed".to_string(),
        ));
    }
    Ok((0..info.AceCount)
        .filter(|&index| ace_matches(dacl, index, sid.ptr, ACCESS_DENIED_ACE_TYPE, mask))
        .count())
}
