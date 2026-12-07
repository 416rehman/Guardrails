// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::null_mut;
use std::sync::atomic::AtomicU64;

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

use grdr_windows_wire::amsi_lineage::{
    AMSI_LINEAGE_SLOT_WORDS, LineageTable, ProcessInstance, lineage_table_bytes,
};

use crate::WindowsSensorError;
use crate::brand_config::load_windows_brand_config;
use crate::sensor_limits::windows_sensor_limits;
use crate::win_amsi_host::AmsiTamperState;

/// The daemon's writable view of the shared agent-lineage table the AMSI provider reads.
pub struct AmsiLineageWriter {
    map_name: String,
    _mapping: OwnedHandle,
    view: MEMORY_MAPPED_VIEW_ADDRESS,
    slots: usize,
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

impl Drop for AmsiLineageWriter {
    fn drop(&mut self) {
        if !self.view.Value.is_null() {
            #[allow(unsafe_code, reason = "Unmap Win32 shared memory AMSI lineage table.")]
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
    reason = "AmsiLineageWriter enforces exclusive writes through &mut self."
)]
// SAFETY: AmsiLineageWriter owns an exclusive Win32 section handle and mapped view; writes
// require &mut self and the slot words are atomics.
unsafe impl Send for AmsiLineageWriter {}

impl AmsiLineageWriter {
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
                "AMSI lineage table name `{map_name}` must use Global\\ or Local\\ namespace"
            )));
        };
        let slots = windows_sensor_limits()?.amsi_lineage_max_processes;
        Self::create_named_with_sddl(map_name, &sddl, slots)
    }

    fn create_named_with_sddl(
        map_name: &str,
        sddl: &str,
        slots: usize,
    ) -> Result<Self, WindowsSensorError> {
        let wide = encode_utf16_nul(map_name)?;
        let sd_guard = parse_sddl_descriptor(sddl, map_name)?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: sd_guard.0,
            bInheritHandle: 0,
        };
        let too_large = || {
            WindowsSensorError::Limits(format!(
                "amsi_lineage_max_processes={slots} does not fit one section"
            ))
        };
        let table_bytes = lineage_table_bytes(slots).ok_or_else(too_large)?;
        let len_u32 = u32::try_from(table_bytes).map_err(|_| too_large())?;
        #[allow(
            unsafe_code,
            reason = "Create Win32 file mapping with explicit SECURITY_ATTRIBUTES for the AMSI lineage table."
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
                "AMSI lineage table `{map_name}` already exists (squatting rejected)"
            )));
        }
        #[allow(unsafe_code, reason = "Map writable view of the AMSI lineage table.")]
        let view = {
            // SAFETY: mapping is a fresh PAGE_READWRITE section of table_bytes bytes.
            unsafe { MapViewOfFile(raw_map, FILE_MAP_WRITE, 0, 0, table_bytes) }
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
            slots,
        })
    }

    pub fn map_name(&self) -> &str {
        &self.map_name
    }

    /// Marks one process instance as part of an agent lineage.
    pub fn mark_active(&mut self, instance: ProcessInstance) -> Result<(), WindowsSensorError> {
        self.table()
            .insert(instance)
            .map_err(|err| WindowsSensorError::Containment(err.to_string()))
    }

    /// Clears one process instance; returns whether it was marked.
    pub fn mark_ended(&mut self, instance: ProcessInstance) -> bool {
        self.table().remove(instance)
    }

    pub fn is_active(&self, instance: ProcessInstance) -> bool {
        self.table().contains(instance)
    }

    fn table(&self) -> LineageTable<'_> {
        let words = self.slots.saturating_mul(AMSI_LINEAGE_SLOT_WORDS);
        #[allow(
            unsafe_code,
            reason = "View the mapped lineage table as atomic words shared with provider readers."
        )]
        // SAFETY: the view maps slots * AMSI_LINEAGE_SLOT_BYTES zero-initialised, page-aligned
        // bytes that live as long as self, and every access goes through AtomicU64.
        let slice =
            unsafe { std::slice::from_raw_parts(self.view.Value.cast::<AtomicU64>(), words) };
        LineageTable::new(slice)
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

pub(crate) fn current_process_owner_sid() -> Result<String, WindowsSensorError> {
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
