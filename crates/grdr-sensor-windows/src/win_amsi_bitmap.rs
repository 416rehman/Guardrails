// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE,
    TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, PAGE_READWRITE,
    UnmapViewOfFile,
};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::WindowsSensorError;
use crate::brand_config::load_windows_brand_config;
use crate::win_amsi_host::{AMSI_LINEAGE_BITMAP_BITS, AMSI_LINEAGE_BITMAP_BYTES, AmsiTamperState};

pub struct AmsiLineageBitmapWriter {
    map_name: String,
    _mapping: OwnedHandle,
    view: MEMORY_MAPPED_VIEW_ADDRESS,
    active_pids: BTreeSet<u32>,
    slot_refs: Vec<u16>,
}

pub(crate) struct LocalSdGuard(pub(crate) PSECURITY_DESCRIPTOR);

impl Drop for LocalSdGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            #[allow(unsafe_code, reason = "Release Win32 LocalAlloc SECURITY_DESCRIPTOR.")]
            // SAFETY: self.0 was returned by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe {
                let _ = LocalFree(self.0);
            }
            self.0 = null_mut();
        }
    }
}

impl Drop for AmsiLineageBitmapWriter {
    fn drop(&mut self) {
        if !self.view.Value.is_null() {
            #[allow(unsafe_code, reason = "Unmap Win32 shared memory AMSI lineage bitmap.")]
            // SAFETY: self.view came from MapViewOfFile and is unmapped once in Drop.
            unsafe {
                let _ = UnmapViewOfFile(self.view);
            }
            self.view.Value = null_mut();
        }
    }
}

#[allow(
    unsafe_code,
    reason = "AmsiLineageBitmapWriter enforces synchronized exclusive writes through &mut self."
)]
// SAFETY: AmsiLineageBitmapWriter owns an exclusive Win32 section handle and mapped view;
// concurrent access requires &mut self.
unsafe impl Send for AmsiLineageBitmapWriter {}

impl AmsiLineageBitmapWriter {
    pub fn create_default() -> Result<Self, WindowsSensorError> {
        let brand = load_windows_brand_config()?;
        Self::create_named(&brand.amsi_lineage_map_name)
    }

    pub fn create_named(map_name: &str) -> Result<Self, WindowsSensorError> {
        let sddl = if map_name.starts_with("Global\\") {
            "O:SYD:P(A;;GA;;;SY)(A;;FR;;;AU)(A;;FR;;;AC)".to_string()
        } else if map_name.starts_with("Local\\") {
            let sid = current_process_owner_sid()?;
            format!("O:{sid}D:P(A;;GA;;;{sid})(A;;FR;;;{sid})")
        } else {
            return Err(WindowsSensorError::Containment(format!(
                "AMSI bitmap name `{map_name}` must use Global\\ or Local\\ namespace"
            )));
        };
        Self::create_named_with_sddl(map_name, &sddl)
    }

    fn create_named_with_sddl(map_name: &str, sddl: &str) -> Result<Self, WindowsSensorError> {
        let wide = encode_utf16_nul(map_name)?;
        let sd_guard = parse_sddl_descriptor(sddl, map_name)?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: sd_guard.0,
            bInheritHandle: 0,
        };
        let len_u32 = u32::try_from(AMSI_LINEAGE_BITMAP_BYTES).unwrap_or(8_192);
        #[allow(
            unsafe_code,
            reason = "Create Win32 file mapping with explicit SECURITY_ATTRIBUTES for AMSI PID bitmap."
        )]
        // SAFETY: wide is NUL-terminated UTF-16 and sa references live descriptor sd_guard.0.
        let raw_map = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                &sa,
                PAGE_READWRITE,
                0,
                len_u32,
                wide.as_ptr(),
            )
        };
        #[allow(unsafe_code, reason = "Inspect GetLastError for ERROR_ALREADY_EXISTS.")]
        // SAFETY: Immediate same-thread error inspection after CreateFileMappingW.
        let create_err = unsafe { GetLastError() };
        if raw_map.is_null() {
            return Err(WindowsSensorError::Containment(format!(
                "CreateFileMappingW failed for `{map_name}` (win32={create_err})"
            )));
        }
        #[allow(unsafe_code, reason = "Wrap section HANDLE in RAII OwnedHandle.")]
        // SAFETY: raw_map was verified non-null immediately above.
        let mapping = unsafe { OwnedHandle::from_raw_handle(raw_map as RawHandle) };
        if create_err == ERROR_ALREADY_EXISTS {
            return Err(WindowsSensorError::Containment(format!(
                "AMSI bitmap `{map_name}` already exists (squatting rejected)"
            )));
        }
        #[allow(unsafe_code, reason = "Map writable view of AMSI lineage bitmap.")]
        let view = {
            // SAFETY: mapping is a fresh PAGE_READWRITE section of size AMSI_LINEAGE_BITMAP_BYTES.
            unsafe { MapViewOfFile(raw_map, FILE_MAP_WRITE, 0, 0, AMSI_LINEAGE_BITMAP_BYTES) }
        };
        if view.Value.is_null() {
            return Err(WindowsSensorError::Containment(format!(
                "MapViewOfFile failed for `{map_name}` ({})",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self {
            map_name: map_name.to_string(),
            _mapping: mapping,
            view,
            active_pids: BTreeSet::new(),
            slot_refs: vec![0u16; AMSI_LINEAGE_BITMAP_BITS],
        })
    }

    pub fn map_name(&self) -> &str {
        &self.map_name
    }

    pub fn set_pid_active(&mut self, pid: u32, active: bool) {
        let bit_idx = usize::try_from(pid).unwrap_or(0) % AMSI_LINEAGE_BITMAP_BITS;
        let Some(ref_slot) = self.slot_refs.get_mut(bit_idx) else {
            return;
        };
        if active {
            if !self.active_pids.insert(pid) {
                return;
            }
            *ref_slot = ref_slot.saturating_add(1);
            if *ref_slot != 1 {
                return;
            }
        } else {
            if !self.active_pids.remove(&pid) {
                return;
            }
            *ref_slot = ref_slot.saturating_sub(1);
            if *ref_slot > 0 {
                return;
            }
        }
        let byte_idx = bit_idx / 8;
        let bit_mask = 1u8 << (bit_idx % 8);
        #[allow(
            unsafe_code,
            reason = "Update ref-counted bit in exclusive mapped AMSI lineage bitmap slice."
        )]
        // SAFETY: self.view.Value points to AMSI_LINEAGE_BITMAP_BYTES mapped writable bytes.
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(self.view.Value.cast::<u8>(), AMSI_LINEAGE_BITMAP_BYTES)
        };
        if let Some(slot) = bytes.get_mut(byte_idx) {
            if active {
                *slot |= bit_mask;
            } else {
                *slot &= !bit_mask;
            }
        }
    }

    pub fn is_pid_active(&self, pid: u32) -> bool {
        let bit_idx = usize::try_from(pid).unwrap_or(0) % AMSI_LINEAGE_BITMAP_BITS;
        let byte_idx = bit_idx / 8;
        let bit_mask = 1u8 << (bit_idx % 8);
        #[allow(
            unsafe_code,
            reason = "Inspect bit in mapped AMSI lineage bitmap slice."
        )]
        // SAFETY: self.view.Value points to AMSI_LINEAGE_BITMAP_BYTES mapped bytes.
        let bytes = unsafe {
            std::slice::from_raw_parts(self.view.Value.cast::<u8>(), AMSI_LINEAGE_BITMAP_BYTES)
        };
        bytes.get(byte_idx).is_some_and(|b| (*b & bit_mask) != 0)
    }
}

pub(crate) fn read_amsi_tamper_registry(product_name: &str) -> AmsiTamperState {
    let subkey: Vec<u16> = format!(r"SOFTWARE\{product_name}\Amsi")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let read_dword = |name: &str| -> u32 {
        let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut val: u32 = 0;
        let mut val_type: u32 = 0;
        let mut size: u32 = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
        #[allow(unsafe_code, reason = "Read AMSI crash telemetry DWORD from HKLM.")]
        // SAFETY: subkey and name_w are NUL-terminated UTF-16 and val points to stack u32.
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                name_w.as_ptr(),
                RRF_RT_REG_DWORD,
                &mut val_type,
                (&mut val as *mut u32).cast(),
                &mut size,
            )
        };
        if rc == 0 { val } else { 0 }
    };
    let self_unreg = read_dword("SelfUnregistered") != 0;
    let count = read_dword("CrashCount24h");
    AmsiTamperState {
        self_unregistered: self_unreg,
        crash_count_24h: count,
        detail: if self_unreg {
            format!("AMSI provider self-unregistered after {count} faults in 24h")
        } else {
            format!("AMSI provider healthy (faults_24h={count})")
        },
    }
}

pub(crate) fn parse_sddl_descriptor(
    sddl: &str,
    label: &str,
) -> Result<LocalSdGuard, WindowsSensorError> {
    let sddl_w = encode_utf16_nul(sddl)?;
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    #[allow(unsafe_code, reason = "Parse SDDL into Win32 SECURITY_DESCRIPTOR.")]
    // SAFETY: sddl_w is NUL-terminated UTF-16 and sd is owned by LocalSdGuard.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(WindowsSensorError::Containment(format!(
            "invalid SDDL for `{label}`"
        )));
    }
    Ok(LocalSdGuard(sd))
}

fn current_process_owner_sid() -> Result<String, WindowsSensorError> {
    let mut raw_tok: HANDLE = null_mut();
    #[allow(
        unsafe_code,
        reason = "Open current process token for Local section owner SID."
    )]
    // SAFETY: GetCurrentProcess returns pseudo-handle and raw_tok receives token handle.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_tok) };
    if ok == 0 || raw_tok.is_null() {
        return Err(WindowsSensorError::Containment(
            "OpenProcessToken failed for AMSI bitmap DACL".to_string(),
        ));
    }
    #[allow(unsafe_code, reason = "Wrap current token HANDLE in OwnedHandle.")]
    // SAFETY: raw_tok was verified non-null immediately above.
    let tok = unsafe { OwnedHandle::from_raw_handle(raw_tok as RawHandle) };
    let mut buf =
        vec![0u8; std::mem::size_of::<TOKEN_USER>().saturating_add(SECURITY_MAX_SID_SIZE as usize)];
    let mut ret_len: u32 = 0;
    #[allow(unsafe_code, reason = "Query TokenUser SID for current process.")]
    // SAFETY: tok is live TOKEN_QUERY handle and buf fits TOKEN_USER + max SID.
    let got = unsafe {
        GetTokenInformation(
            tok.as_raw_handle() as HANDLE,
            TokenUser,
            buf.as_mut_ptr().cast(),
            u32::try_from(buf.len()).unwrap_or(0),
            &mut ret_len,
        )
    };
    if got == 0 {
        return Err(WindowsSensorError::Containment(
            "GetTokenInformation(TokenUser) failed".to_string(),
        ));
    }
    #[allow(
        unsafe_code,
        reason = "Read TOKEN_USER prefix populated by GetTokenInformation."
    )]
    // SAFETY: GetTokenInformation succeeded and buf holds valid TOKEN_USER.
    let sid_ptr = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let mut raw_str: windows_sys::core::PWSTR = null_mut();
    #[allow(unsafe_code, reason = "Format current user PSID to SDDL string.")]
    // SAFETY: sid_ptr points inside live buf and raw_str is freed below via LocalFree.
    let fmt_ok = unsafe { ConvertSidToStringSidW(sid_ptr, &mut raw_str) };
    if fmt_ok == 0 || raw_str.is_null() {
        return Err(WindowsSensorError::Containment(
            "ConvertSidToStringSidW failed".to_string(),
        ));
    }
    let mut len = 0usize;
    while len < 128 {
        #[allow(unsafe_code, reason = "Scan NUL-terminated UTF-16 SID length.")]
        // SAFETY: raw_str is NUL-terminated UTF-16 from Win32 API.
        let ch = unsafe { *raw_str.add(len) };
        if ch == 0 {
            break;
        }
        len = len.saturating_add(1);
    }
    #[allow(
        unsafe_code,
        reason = "Copy UTF-16 SID slice and release LocalAlloc string."
    )]
    // SAFETY: Verified length <= 128 and raw_str is released once via LocalFree.
    let s = unsafe {
        let out = String::from_utf16_lossy(std::slice::from_raw_parts(raw_str, len));
        let _ = LocalFree(raw_str.cast());
        out
    };
    Ok(s)
}

pub(crate) fn encode_utf16_nul(value: &str) -> Result<Vec<u16>, WindowsSensorError> {
    if value.trim().is_empty() || value.chars().any(|c| c == '\0') {
        return Err(WindowsSensorError::Containment(
            "AMSI host name must be non-empty and NUL-free".to_string(),
        ));
    }
    Ok(value.encode_utf16().chain(std::iter::once(0)).collect())
}
