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
    CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE, EqualSid, FreeSid,
    GetTokenInformation, LUA_TOKEN, PSID, SID_AND_ATTRIBUTES, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_ELEVATION_TYPE,
    TOKEN_GROUPS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenElevationType, TokenElevationTypeFull,
    TokenGroups, TokenIntegrityLevel, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid,
    WinLowLabelSid, WinMediumLabelSid,
};
use windows_sys::Win32::System::SystemServices::{
    SE_GROUP_INTEGRITY, SE_GROUP_INTEGRITY_ENABLED, SE_GROUP_USE_FOR_DENY_ONLY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::WindowsSensorError;
use crate::win_containment::{AppContainerProvisioned, TokenIntegrityLevel};
use crate::win_containment_sys::encode_utf16_nul;

const MAX_WELL_KNOWN_SID_BYTES: usize = 68;
const MAX_TOKEN_GROUPS_BYTES: usize = 65_536;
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
    apply_win_integrity_label(token_handle, WinLowLabelSid, "WinLowLabelSid")
}

fn apply_win_integrity_label(
    token_handle: HANDLE,
    well_known_sid: WELL_KNOWN_SID_TYPE,
    label_name: &str,
) -> Result<(), WindowsSensorError> {
    if token_handle.is_null() {
        return Err(WindowsSensorError::Containment(format!(
            "cannot apply {label_name} integrity label to null token handle"
        )));
    }
    let mut sid_buf = [0u8; MAX_WELL_KNOWN_SID_BYTES];
    let mut sid_len = u32::try_from(sid_buf.len()).unwrap_or(68);
    #[allow(unsafe_code, reason = "Construct well-known mandatory integrity SID.")]
    // SAFETY: sid_buf provides MAX_WELL_KNOWN_SID_BYTES writable bytes and sid_len matches capacity.
    let sid_ok = unsafe {
        CreateWellKnownSid(
            well_known_sid,
            null_mut(),
            sid_buf.as_mut_ptr() as PSID,
            &mut sid_len,
        )
    };
    if sid_ok == 0 {
        return Err(WindowsSensorError::Containment(format!(
            "CreateWellKnownSid({label_name}) failed ({})",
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
        reason = "Set token mandatory integrity level via SetTokenInformation."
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
            "SetTokenInformation({label_name}) failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn token_has_enabled_administrators(
    token: HANDLE,
    admin_sid: &mut [u8; MAX_WELL_KNOWN_SID_BYTES],
) -> Result<bool, WindowsSensorError> {
    let mut sid_len = u32::try_from(admin_sid.len()).unwrap_or(68);
    #[allow(
        unsafe_code,
        reason = "Construct Builtin Administrators well-known SID for token group filtering."
    )]
    // SAFETY: admin_sid has MAX_WELL_KNOWN_SID_BYTES writable bytes matching sid_len.
    let sid_ok = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            admin_sid.as_mut_ptr() as PSID,
            &mut sid_len,
        )
    };
    if sid_ok == 0 {
        return Err(WindowsSensorError::Containment(format!(
            "CreateWellKnownSid(WinBuiltinAdministratorsSid) failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    let mut needed: u32 = 0;
    #[allow(unsafe_code, reason = "Query required buffer size for TokenGroups.")]
    // SAFETY: null buffer queries required byte length into needed.
    unsafe {
        GetTokenInformation(token, TokenGroups, null_mut(), 0, &mut needed);
    }
    let needed_usize = usize::try_from(needed).unwrap_or(MAX_TOKEN_GROUPS_BYTES.saturating_add(1));
    if needed == 0 || needed_usize > MAX_TOKEN_GROUPS_BYTES {
        return Err(WindowsSensorError::Containment(format!(
            "GetTokenInformation(TokenGroups) returned invalid size {needed}"
        )));
    }
    let mut buf = vec![0u64; needed_usize.div_ceil(std::mem::size_of::<u64>()).max(1)];
    let cap =
        u32::try_from(buf.len().saturating_mul(std::mem::size_of::<u64>())).unwrap_or(u32::MAX);
    #[allow(
        unsafe_code,
        reason = "Read TokenGroups to check Builtin Administrators membership."
    )]
    // SAFETY: buf is 8-byte aligned and provides cap writable bytes for GetTokenInformation.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenGroups,
            buf.as_mut_ptr().cast(),
            cap,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(WindowsSensorError::Containment(format!(
            "GetTokenInformation(TokenGroups) failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    let buf_bytes = buf.len().saturating_mul(std::mem::size_of::<u64>());
    #[allow(
        unsafe_code,
        reason = "Inspect initialized TOKEN_GROUPS array returned by kernel."
    )]
    // SAFETY: GetTokenInformation initialized GroupCount SID_AND_ATTRIBUTES entries within buf,
    // verified against buf_bytes before forming the slice.
    let found = unsafe {
        let header_offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
        if buf_bytes < header_offset {
            return Err(WindowsSensorError::Containment(
                "TOKEN_GROUPS buffer smaller than header".to_string(),
            ));
        }
        let groups = &*buf.as_ptr().cast::<TOKEN_GROUPS>();
        let count = usize::try_from(groups.GroupCount).unwrap_or(0);
        let entries_bytes = count.saturating_mul(std::mem::size_of::<SID_AND_ATTRIBUTES>());
        if header_offset.saturating_add(entries_bytes) > buf_bytes {
            return Err(WindowsSensorError::Containment(
                "TOKEN_GROUPS entry count exceeds returned buffer".to_string(),
            ));
        }
        let slice = std::slice::from_raw_parts(groups.Groups.as_ptr(), count);
        let deny_only = u32::try_from(SE_GROUP_USE_FOR_DENY_ONLY).unwrap_or(0x10);
        slice.iter().any(|entry| {
            !entry.Sid.is_null()
                && (entry.Attributes & deny_only) == 0
                && EqualSid(entry.Sid, admin_sid.as_mut_ptr() as PSID) != 0
        })
    };
    Ok(found)
}

pub(crate) fn create_current_lua_restricted_token(
    deny_elevate: bool,
    low_integrity: bool,
) -> Result<OwnedHandle, WindowsSensorError> {
    let integrity = if low_integrity {
        TokenIntegrityLevel::Low
    } else {
        TokenIntegrityLevel::Inherit
    };
    create_restricted_child_token(deny_elevate, integrity, false)
}

pub(crate) fn create_restricted_child_token(
    deny_elevate: bool,
    integrity: TokenIntegrityLevel,
    disable_admins: bool,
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
        GetTokenInformation(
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

    let mut admin_sid_buf = [0u8; MAX_WELL_KNOWN_SID_BYTES];
    let sids_to_disable = if disable_admins
        && token_has_enabled_administrators(current.as_raw_handle() as HANDLE, &mut admin_sid_buf)?
    {
        vec![SID_AND_ATTRIBUTES {
            Sid: admin_sid_buf.as_mut_ptr() as PSID,
            Attributes: 0,
        }]
    } else {
        Vec::new()
    };
    let disable_count = u32::try_from(sids_to_disable.len()).unwrap_or(0);
    let disable_ptr = if sids_to_disable.is_empty() {
        null()
    } else {
        sids_to_disable.as_ptr()
    };

    let mut raw_out: HANDLE = null_mut();
    #[allow(
        unsafe_code,
        reason = "Derive least-privilege primary token via CreateRestrictedToken."
    )]
    // SAFETY: current token and admin_sid_buf remain alive across CreateRestrictedToken.
    let res_ok = unsafe {
        CreateRestrictedToken(
            current.as_raw_handle() as HANDLE,
            flags,
            disable_count,
            disable_ptr,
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
    match integrity {
        TokenIntegrityLevel::Low => {
            apply_win_integrity_label(
                out.as_raw_handle() as HANDLE,
                WinLowLabelSid,
                "WinLowLabelSid",
            )?;
        }
        TokenIntegrityLevel::Medium => {
            apply_win_integrity_label(
                out.as_raw_handle() as HANDLE,
                WinMediumLabelSid,
                "WinMediumLabelSid",
            )?;
        }
        TokenIntegrityLevel::Inherit => {}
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
