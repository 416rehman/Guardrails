// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE, FreeSid, LUA_TOKEN, PSID,
    SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_ELEVATION_TYPE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenElevationType,
    TokenElevationTypeFull, TokenIntegrityLevel, WinLowLabelSid,
};
use windows_sys::Win32::System::SystemServices::{SE_GROUP_INTEGRITY, SE_GROUP_INTEGRITY_ENABLED};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcessToken, ProcessChildProcessPolicy, ProcessDynamicCodePolicy,
    ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, ProcessSystemCallDisablePolicy,
    SetProcessMitigationPolicy,
};

use crate::WindowsSensorError;
use crate::win_containment::AppContainerProvisioned;
use crate::win_containment_sys::encode_utf16_nul;

const MAX_WELL_KNOWN_SID_BYTES: usize = 68;
const HRESULT_ALREADY_EXISTS: i32 = 0x8007_00b7_u32 as i32;

struct AppContainerSidGuard {
    sid: PSID,
}

struct LocalAllocPtr(*mut core::ffi::c_void);

impl Drop for AppContainerSidGuard {
    fn drop(&mut self) {
        if !self.sid.is_null() {
            #[allow(unsafe_code, reason = "Release AppContainer SID via FreeSid.")]
            // SAFETY: self.sid came from CreateAppContainerProfile or DeriveAppContainerSidFromAppContainerName.
            unsafe {
                let _ = FreeSid(self.sid);
            }
            self.sid = null_mut();
        }
    }
}

impl Drop for LocalAllocPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            #[allow(unsafe_code, reason = "Release LocalAlloc buffer allocated by Win32.")]
            // SAFETY: self.0 came from ConvertSidToStringSidW and is released once on Drop.
            unsafe {
                let _ = LocalFree(self.0);
            }
            self.0 = null_mut();
        }
    }
}

pub(crate) fn apply_win_low_integrity_label(
    token_handle: HANDLE,
) -> Result<(), WindowsSensorError> {
    if token_handle.is_null() {
        return Err(WindowsSensorError::Containment(
            "cannot apply Low integrity label to null token handle".to_string(),
        ));
    }
    let mut sid_buf = [0u8; MAX_WELL_KNOWN_SID_BYTES];
    let mut sid_len = u32::try_from(sid_buf.len()).unwrap_or(68);
    #[allow(
        unsafe_code,
        reason = "Construct WinLowLabelSid well-known mandatory integrity SID."
    )]
    // SAFETY: sid_buf provides MAX_WELL_KNOWN_SID_BYTES writable bytes and sid_len matches capacity.
    let sid_ok = unsafe {
        CreateWellKnownSid(
            WinLowLabelSid,
            null_mut(),
            sid_buf.as_mut_ptr() as PSID,
            &mut sid_len,
        )
    };
    if sid_ok == 0 {
        return Err(WindowsSensorError::Containment(format!(
            "CreateWellKnownSid(WinLowLabelSid) failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    let attrs = u32::try_from(SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED).unwrap_or(0x60);
    let tml = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: sid_buf.as_mut_ptr() as PSID,
            Attributes: attrs,
        },
    };
    let info_len = u32::try_from(std::mem::size_of::<TOKEN_MANDATORY_LABEL>()).unwrap_or(16);
    #[allow(
        unsafe_code,
        reason = "Lower token mandatory integrity level to Low IL via SetTokenInformation."
    )]
    // SAFETY: token_handle is valid with TOKEN_ADJUST_DEFAULT and tml references live sid_buf.
    let ok = unsafe {
        SetTokenInformation(
            token_handle,
            TokenIntegrityLevel,
            (&tml as *const TOKEN_MANDATORY_LABEL).cast(),
            info_len,
        )
    };
    if ok == 0 {
        return Err(WindowsSensorError::Containment(format!(
            "SetTokenInformation(TokenIntegrityLevel) failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

pub(crate) fn lower_current_win_process_integrity_to_low() -> Result<(), WindowsSensorError> {
    let mut raw_current: HANDLE = null_mut();
    #[allow(
        unsafe_code,
        reason = "Open current process token with TOKEN_ADJUST_DEFAULT to lower integrity to Low IL."
    )]
    // SAFETY: GetCurrentProcess returns a valid pseudo-handle and raw_current receives the token handle.
    let open_ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_DEFAULT | TOKEN_QUERY,
            &mut raw_current,
        )
    };
    if open_ok == 0 || raw_current.is_null() {
        return Err(WindowsSensorError::Containment(format!(
            "OpenProcessToken(TOKEN_ADJUST_DEFAULT) failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    #[allow(
        unsafe_code,
        reason = "Wrap current process token HANDLE in OwnedHandle."
    )]
    // SAFETY: raw_current was verified non-null immediately above.
    let current = unsafe { OwnedHandle::from_raw_handle(raw_current as RawHandle) };
    apply_win_low_integrity_label(current.as_raw_handle() as HANDLE)
}

#[allow(clippy::cast_possible_truncation)]
fn engine_mitigation_specs(allow_child_processes: bool) -> Vec<(i32, u32, &'static str)> {
    let mut specs = vec![
        (
            ProcessSystemCallDisablePolicy,
            0x0000_0001u32,
            "ProcessSystemCallDisablePolicy",
        ),
        (
            ProcessExtensionPointDisablePolicy,
            0x0000_0001u32,
            "ProcessExtensionPointDisablePolicy",
        ),
        (
            ProcessDynamicCodePolicy,
            0x0000_0001u32,
            "ProcessDynamicCodePolicy",
        ),
        (
            ProcessImageLoadPolicy,
            0x0000_0007u32,
            "ProcessImageLoadPolicy",
        ),
    ];
    if !allow_child_processes {
        specs.push((
            ProcessChildProcessPolicy,
            0x0000_0001u32,
            "ProcessChildProcessPolicy",
        ));
    }
    specs
}

pub(crate) fn apply_win_engine_process_mitigations(
    allow_child_processes: bool,
) -> Result<(), WindowsSensorError> {
    let len = std::mem::size_of::<u32>();
    for (policy, flags, label) in engine_mitigation_specs(allow_child_processes) {
        #[allow(
            unsafe_code,
            reason = "Apply Win32 process exploit mitigation flags via SetProcessMitigationPolicy."
        )]
        // SAFETY: `flags` is stack-local 4-byte bitfield struct matching Win32 PROCESS_MITIGATION_* layout.
        let ok = unsafe { SetProcessMitigationPolicy(policy, (&raw const flags).cast(), len) };
        if ok == 0 {
            return Err(WindowsSensorError::Containment(format!(
                "SetProcessMitigationPolicy({label}) failed ({})",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

pub(crate) fn create_current_lua_restricted_token(
    deny_elevate: bool,
    low_integrity: bool,
) -> Result<OwnedHandle, WindowsSensorError> {
    let mut raw_current: HANDLE = null_mut();
    #[allow(
        unsafe_code,
        reason = "Open current process token for restricted child derivation."
    )]
    // SAFETY: GetCurrentProcess returns pseudo-handle; raw_current receives newly opened token.
    let open_ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            &mut raw_current,
        )
    };
    if open_ok == 0 || raw_current.is_null() {
        return Err(WindowsSensorError::Containment(format!(
            "OpenProcessToken failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    #[allow(
        unsafe_code,
        reason = "Wrap current process token HANDLE in OwnedHandle."
    )]
    // SAFETY: raw_current was verified non-null immediately above.
    let current = unsafe { OwnedHandle::from_raw_handle(raw_current as RawHandle) };

    let mut elev_type: TOKEN_ELEVATION_TYPE = 0;
    let mut elev_len: u32 = 0;
    let elev_sz = u32::try_from(std::mem::size_of::<TOKEN_ELEVATION_TYPE>()).unwrap_or(4);
    #[allow(
        unsafe_code,
        reason = "Query TokenElevationType before conditionally adding LUA_TOKEN."
    )]
    // SAFETY: current holds valid TOKEN_QUERY token handle.
    let elev_ok = unsafe {
        windows_sys::Win32::Security::GetTokenInformation(
            current.as_raw_handle() as HANDLE,
            TokenElevationType,
            (&mut elev_type as *mut TOKEN_ELEVATION_TYPE).cast(),
            elev_sz,
            &mut elev_len,
        )
    };
    if elev_ok == 0 {
        return Err(WindowsSensorError::Containment(format!(
            "GetTokenInformation(TokenElevationType) failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    let mut flags = if deny_elevate {
        DISABLE_MAX_PRIVILEGE
    } else {
        0
    };
    if elev_type == TokenElevationTypeFull {
        flags |= LUA_TOKEN;
    }

    let mut raw_out: HANDLE = null_mut();
    #[allow(
        unsafe_code,
        reason = "Derive least-privilege primary token via CreateRestrictedToken."
    )]
    // SAFETY: current token is live and raw_out receives new restricted primary token.
    let res_ok = unsafe {
        CreateRestrictedToken(
            current.as_raw_handle() as HANDLE,
            flags,
            0,
            null(),
            0,
            null(),
            0,
            null(),
            &mut raw_out,
        )
    };
    if res_ok == 0 || raw_out.is_null() {
        return Err(WindowsSensorError::Containment(format!(
            "CreateRestrictedToken failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    #[allow(
        unsafe_code,
        reason = "Wrap derived restricted token HANDLE in OwnedHandle."
    )]
    // SAFETY: raw_out was verified non-null immediately above.
    let out = unsafe { OwnedHandle::from_raw_handle(raw_out as RawHandle) };
    if low_integrity {
        apply_win_low_integrity_label(out.as_raw_handle() as HANDLE)?;
    }
    Ok(out)
}

pub(crate) fn provision_win_app_container(
    profile_name: &str,
    display_name: &str,
    description: &str,
) -> Result<AppContainerProvisioned, WindowsSensorError> {
    let wide_name = encode_utf16_nul(profile_name)?;
    let wide_disp = encode_utf16_nul(display_name)?;
    let wide_desc = encode_utf16_nul(description)?;
    let mut sid: PSID = null_mut();

    #[allow(unsafe_code, reason = "Create Windows AppContainer isolation profile.")]
    // SAFETY: All strings are NUL-terminated UTF-16 and sid receives profile SID on S_OK.
    let hr = unsafe {
        CreateAppContainerProfile(
            wide_name.as_ptr(),
            wide_disp.as_ptr(),
            wide_desc.as_ptr(),
            null(),
            0,
            &mut sid,
        )
    };
    let sid_guard = if hr == 0 && !sid.is_null() {
        AppContainerSidGuard { sid }
    } else if hr == HRESULT_ALREADY_EXISTS
        || hr == i32::from_ne_bytes((0x8007_0000_u32 | ERROR_ALREADY_EXISTS).to_ne_bytes())
    {
        let mut derived: PSID = null_mut();
        #[allow(unsafe_code, reason = "Derive existing Windows AppContainer SID.")]
        let d_hr = {
            // SAFETY: wide_name is NUL-terminated UTF-16 and derived receives profile SID.
            unsafe { DeriveAppContainerSidFromAppContainerName(wide_name.as_ptr(), &mut derived) }
        };
        if d_hr != 0 || derived.is_null() {
            return Err(WindowsSensorError::Containment(format!(
                "DeriveAppContainerSidFromAppContainerName failed (0x{d_hr:08x})"
            )));
        }
        AppContainerSidGuard { sid: derived }
    } else {
        return Err(WindowsSensorError::Containment(format!(
            "CreateAppContainerProfile failed (0x{hr:08x})"
        )));
    };

    let sid_string = sid_to_string(sid_guard.sid)?;
    Ok(AppContainerProvisioned {
        profile_name: profile_name.to_string(),
        sid_string,
    })
}

pub(crate) fn delete_win_app_container(profile_name: &str) -> Result<(), WindowsSensorError> {
    let wide = encode_utf16_nul(profile_name)?;
    #[allow(unsafe_code, reason = "Remove Windows AppContainer isolation profile.")]
    // SAFETY: wide is NUL-terminated UTF-16 profile name.
    let hr = unsafe { DeleteAppContainerProfile(wide.as_ptr()) };
    if hr != 0 && hr != i32::from_ne_bytes(0x8007_0002_u32.to_ne_bytes()) {
        return Err(WindowsSensorError::Containment(format!(
            "DeleteAppContainerProfile failed (0x{hr:08x})"
        )));
    }
    Ok(())
}

fn sid_to_string(sid: PSID) -> Result<String, WindowsSensorError> {
    let mut raw_str: windows_sys::core::PWSTR = null_mut();
    #[allow(unsafe_code, reason = "Format binary Win32 SID into SDDL string.")]
    // SAFETY: sid is non-null PSID and raw_str receives LocalAlloc UTF-16 string.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut raw_str) };
    if ok == 0 || raw_str.is_null() {
        return Err(WindowsSensorError::Containment(
            "ConvertSidToStringSidW failed".to_string(),
        ));
    }
    let _guard = LocalAllocPtr(raw_str as *mut core::ffi::c_void);
    let mut len = 0usize;
    while len < 512 {
        #[allow(unsafe_code, reason = "Measure NUL-terminated SID string length.")]
        // SAFETY: raw_str is NUL-terminated UTF-16 string owned by _guard.
        let ch = unsafe { *raw_str.add(len) };
        if ch == 0 {
            break;
        }
        len = len.saturating_add(1);
    }
    #[allow(unsafe_code, reason = "Convert Win32 SID UTF-16 slice to Rust String.")]
    // SAFETY: Verified NUL-terminated slice of len UTF-16 units inside live _guard.
    let formatted = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(raw_str, len)) };
    Ok(formatted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_mitigation_specs_lock_child_processes_unless_helper_is_configured() {
        let locked = engine_mitigation_specs(false);
        assert_eq!(locked.len(), 5);
        assert!(
            locked
                .iter()
                .any(|(_, _, n)| *n == "ProcessChildProcessPolicy")
        );

        let helper_allowed = engine_mitigation_specs(true);
        assert_eq!(helper_allowed.len(), 4);
        assert!(
            helper_allowed
                .iter()
                .all(|(_, _, n)| *n != "ProcessChildProcessPolicy")
        );
    }
}
