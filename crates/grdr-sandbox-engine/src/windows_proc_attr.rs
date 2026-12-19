// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Win32 handle and process attribute list wrappers for a contained launch.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, FALSE, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::SECURITY_CAPABILITIES;
use windows_sys::Win32::System::Threading::{
    DeleteProcThreadAttributeList, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    UpdateProcThreadAttribute,
};

use crate::SandboxError;

pub(crate) struct ScopedWinHandle(pub(crate) HANDLE);

pub(crate) struct ScopedAttrList(Vec<u64>);

impl ScopedWinHandle {
    pub(crate) fn into_owned_handle(self) -> std::os::windows::io::OwnedHandle {
        use std::mem::ManuallyDrop;
        use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
        let mut this = ManuallyDrop::new(self);
        let raw = this.0;
        this.0 = std::ptr::null_mut();
        #[allow(
            unsafe_code,
            reason = "Transfers validated owned Win32 handle into std OwnedHandle without double-close"
        )]
        // SAFETY: `raw` is a unique owned valid HANDLE transferred out of ManuallyDrop.
        unsafe {
            OwnedHandle::from_raw_handle(raw as RawHandle)
        }
    }
}

impl Drop for ScopedWinHandle {
    #[allow(unsafe_code, reason = "close owned Win32 HANDLE on drop")]
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: self.0 is a valid Win32 handle owned exclusively by this guard.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

impl Drop for ScopedAttrList {
    #[allow(
        unsafe_code,
        reason = "release initialized Win32 proc thread attribute list"
    )]
    fn drop(&mut self) {
        if !self.0.is_empty() {
            // SAFETY: buffer was initialized via InitializeProcThreadAttributeList.
            unsafe {
                DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast());
            }
        }
    }
}

#[allow(unsafe_code, reason = "read thread-local Win32 last error code")]
pub(crate) fn last_win32_error() -> u32 {
    // SAFETY: GetLastError has no pointer arguments or aliasing constraints.
    unsafe { GetLastError() }
}

#[allow(unsafe_code, reason = "update single PROC_THREAD_ATTRIBUTE_LIST entry")]
// SAFETY: list_ptr must be initialized and value_ptr must outlive CreateProcess*.
unsafe fn update_attr(
    list_ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
    attr_id: u32,
    value_ptr: *mut c_void,
    byte_len: usize,
    label: &str,
) -> Result<(), SandboxError> {
    // SAFETY: Caller guarantees value_ptr remains valid across CreateProcess*.
    let ok = unsafe {
        UpdateProcThreadAttribute(
            list_ptr,
            0,
            attr_id as usize,
            value_ptr,
            byte_len,
            null_mut(),
            null(),
        )
    };
    if ok == FALSE {
        return Err(SandboxError::ContainmentSetup(format!(
            "UpdateProcThreadAttribute({label}) failed: win32 error {}",
            last_win32_error()
        )));
    }
    Ok(())
}

#[allow(
    unsafe_code,
    reason = "initialize PROC_THREAD_ATTRIBUTE_LIST with mitigations and optional isolation attributes"
)]
pub(crate) fn create_process_attr_list(
    mitigation_flags: &mut u64,
    handle_list: &mut [HANDLE],
    sec_caps: Option<&mut SECURITY_CAPABILITIES>,
    child_policy: Option<&mut u32>,
) -> Result<(ScopedAttrList, LPPROC_THREAD_ATTRIBUTE_LIST), SandboxError> {
    let count = 1u32
        .saturating_add(u32::from(!handle_list.is_empty()))
        .saturating_add(u32::from(sec_caps.is_some()))
        .saturating_add(u32::from(child_policy.is_some()));

    let mut size: usize = 0;
    // SAFETY: queries required attribute list size with null pointer.
    unsafe {
        InitializeProcThreadAttributeList(null_mut(), count, 0, &raw mut size);
    }
    if size == 0 {
        return Err(SandboxError::ContainmentSetup(
            "InitializeProcThreadAttributeList returned zero size".into(),
        ));
    }
    let mut buffer = vec![0u64; size.div_ceil(size_of::<u64>()).max(1)];
    // SAFETY: buffer matches queried byte capacity with 8-byte alignment.
    let ok_init = unsafe {
        InitializeProcThreadAttributeList(buffer.as_mut_ptr().cast(), count, 0, &raw mut size)
    };
    if ok_init == FALSE {
        return Err(SandboxError::ContainmentSetup(format!(
            "InitializeProcThreadAttributeList failed: win32 error {}",
            last_win32_error()
        )));
    }
    let mut guard = ScopedAttrList(buffer);
    let list_ptr: LPPROC_THREAD_ATTRIBUTE_LIST = guard.0.as_mut_ptr().cast();

    // SAFETY: pointed values stay live on caller stack until CreateProcess* finishes.
    unsafe {
        update_attr(
            list_ptr,
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            (mitigation_flags as *mut u64).cast::<c_void>(),
            size_of::<u64>(),
            "MITIGATION",
        )?;
        if let Some(policy_val) = child_policy {
            update_attr(
                list_ptr,
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                (policy_val as *mut u32).cast::<c_void>(),
                size_of::<u32>(),
                "CHILD_PROCESS_POLICY",
            )?;
        }
        if let Some(caps) = sec_caps {
            update_attr(
                list_ptr,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                (caps as *mut SECURITY_CAPABILITIES).cast::<c_void>(),
                size_of::<SECURITY_CAPABILITIES>(),
                "SECURITY_CAPABILITIES",
            )?;
        }
        if !handle_list.is_empty() {
            update_attr(
                list_ptr,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handle_list.as_mut_ptr().cast::<c_void>(),
                handle_list.len().saturating_mul(size_of::<HANDLE>()),
                "HANDLE_LIST",
            )?;
        }
    }
    Ok((guard, list_ptr))
}
