// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Directory access for an AppContainer worker: modify on its work folders, read and execute on
//! the folders it runs from, and the Low integrity label that lets a Low worker write.

use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use grdr_wire::windows_identity::{WORKER_DIR_LOW_LABEL_SDDL, WORKER_DIR_MODIFY_MASK};
use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, EXPLICIT_ACCESS_W, GRANT_ACCESS,
    GetSecurityInfo, SE_FILE_OBJECT, SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID,
    TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACCESS_DENIED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, CONTAINER_INHERIT_ACE,
    DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetSecurityDescriptorSacl,
    INHERIT_ONLY_ACE, LABEL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE, PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC, WRITE_OWNER};
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

use crate::WindowsSensorError;
use crate::win_acl_sys::{
    LocalMemGuard, SDDL_REVISION_1, convert_sid, open_non_reparse_acl_handle, remove_session_ace,
    write_dacl,
};
use crate::win_containment::AclJournalEntry;
use crate::win_containment_sys::encode_utf16_nul;

const WORKER_RX_MASK: u32 = 0x0012_00a9;
const ALL_APPLICATION_PACKAGES_SID: &str = "S-1-15-2-1";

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
        if let Err(err) =
            grant_dir_ace(dir, package_sid, WORKER_DIR_MODIFY_MASK, true, &mut entries)
        {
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
    let wide_sddl = encode_utf16_nul(WORKER_DIR_LOW_LABEL_SDDL)?;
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
