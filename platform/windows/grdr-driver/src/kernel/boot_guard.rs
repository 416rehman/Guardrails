// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Kernel-mode boot-loop guard: increments `EarlyBugcheckCount` on driver load, refuses load
//! after `MAX_EARLY_BUGCHECKS`, and resets the counter to zero strictly via a delayed
//! `KTIMER` -> `KDPC` -> `PIO_WORKITEM` callback after `CLEAN_UPTIME_RESET_S` seconds.

use core::mem::size_of;
use core::ptr::null_mut;

use grdr_windows_wire::driver_engine::BootLoadAction;
use wdk_sys::{
    HANDLE, KDPC, KEY_READ, KEY_WRITE, KTIMER, LARGE_INTEGER, NTSTATUS, OBJ_CASE_INSENSITIVE,
    OBJ_KERNEL_HANDLE, OBJECT_ATTRIBUTES, PDRIVER_OBJECT, PIO_WORKITEM, PUNICODE_STRING, PVOID,
    REG_DWORD, STATUS_CANCELLED, STATUS_SUCCESS, ULONG, UNICODE_STRING,
};

use crate::kernel::ffi::{
    DELAYED_WORK_QUEUE, IoAllocateWorkItem, IoFreeWorkItem, IoQueueWorkItem, KeCancelTimer,
    KeInitializeDpc, KeInitializeTimer, KeSetTimer, ZwClose, ZwOpenKey, ZwQueryValueKey,
    ZwSetValueKey, nt_success,
};
use crate::kernel::runtime;

const KEY_VALUE_PARTIAL_INFORMATION_CLASS: u32 = 2;
const BOOT_COUNTER_NAME_UTF16: &[u16] = &[
    b'E' as u16,
    b'a' as u16,
    b'r' as u16,
    b'l' as u16,
    b'y' as u16,
    b'B' as u16,
    b'u' as u16,
    b'g' as u16,
    b'c' as u16,
    b'h' as u16,
    b'e' as u16,
    b'c' as u16,
    b'k' as u16,
    b'C' as u16,
    b'o' as u16,
    b'u' as u16,
    b'n' as u16,
    b't' as u16,
    0,
];

#[repr(C)]
struct KeyValuePartialU32 {
    title_index: ULONG,
    value_type: ULONG,
    data_length: ULONG,
    data: ULONG,
}

#[allow(
    unsafe_code,
    reason = "Check EarlyBugcheckCount registry value and arm clean-uptime reset work item."
)]
pub(crate) unsafe fn check_and_arm_boot_guard(
    driver_object: PDRIVER_OBJECT,
    registry_path: PUNICODE_STRING,
) -> NTSTATUS {
    // SAFETY: Caller passes valid DriverEntry registry_path and driver_object at PASSIVE_LEVEL.
    let persisted = unsafe { read_boot_counter(registry_path) }.unwrap_or(0);
    let action =
        unsafe { runtime().with_core_exclusive(|core| core.start_with_boot_count(persisted)) };
    match action {
        BootLoadAction::RefuseLoadDisabled => STATUS_CANCELLED,
        BootLoadAction::PersistAndArmCleanUptimeTimer {
            next_count,
            delay_secs,
        } => {
            // SAFETY: Persisting incremented boot counter before enabling callbacks prevents boot loops.
            unsafe {
                save_registry_path(registry_path);
                write_boot_counter(registry_path, next_count);
                arm_clean_uptime_timer(driver_object, delay_secs);
            }
            STATUS_SUCCESS
        }
    }
}

#[allow(
    unsafe_code,
    reason = "Cancel clean-uptime timer and release work item on driver unload."
)]
pub(crate) unsafe fn disarm_boot_guard() {
    // SAFETY: Called once during GrdrFilterUnload at PASSIVE_LEVEL.
    unsafe {
        let rt = runtime();
        let _ = KeCancelTimer(&mut rt.clean_uptime_timer as *mut KTIMER);
        let wi = rt.clean_uptime_work_item;
        rt.clean_uptime_work_item = null_mut();
        if !wi.is_null() {
            IoFreeWorkItem(wi);
        }
    }
}

#[allow(
    unsafe_code,
    reason = "Arm KTIMER and KDPC that queues PASSIVE_LEVEL work item after clean uptime."
)]
unsafe fn arm_clean_uptime_timer(driver_object: PDRIVER_OBJECT, delay_secs: u64) {
    // SAFETY: driver_object is valid for the driver's lifetime until GrdrFilterUnload.
    unsafe {
        let rt = runtime();
        let wi = IoAllocateWorkItem(driver_object.cast());
        if wi.is_null() {
            return;
        }
        rt.clean_uptime_work_item = wi;
        KeInitializeTimer(&mut rt.clean_uptime_timer as *mut KTIMER);
        KeInitializeDpc(
            &mut rt.clean_uptime_dpc as *mut KDPC,
            clean_uptime_dpc_routine,
            null_mut(),
        );
        let ticks_100ns = i64::try_from(delay_secs.saturating_mul(10_000_000)).unwrap_or(i64::MAX);
        let mut due: LARGE_INTEGER = core::mem::zeroed();
        due.QuadPart = ticks_100ns.saturating_neg();
        let _ = KeSetTimer(
            &mut rt.clean_uptime_timer as *mut KTIMER,
            due,
            &mut rt.clean_uptime_dpc as *mut KDPC,
        );
    }
}

#[allow(
    unsafe_code,
    reason = "DPC routine runs at DISPATCH_LEVEL and queues PASSIVE_LEVEL registry reset work item."
)]
unsafe extern "system" fn clean_uptime_dpc_routine(
    _dpc: *mut KDPC,
    _context: PVOID,
    _arg1: PVOID,
    _arg2: PVOID,
) {
    // SAFETY: IoQueueWorkItem is legal at DISPATCH_LEVEL when work item is non-null.
    unsafe {
        let wi = runtime().clean_uptime_work_item;
        if !wi.is_null() {
            IoQueueWorkItem(
                wi,
                clean_uptime_work_item_routine,
                DELAYED_WORK_QUEUE,
                null_mut(),
            );
        }
    }
}

#[allow(
    unsafe_code,
    reason = "PASSIVE_LEVEL work item resets EarlyBugcheckCount to zero after clean uptime."
)]
unsafe extern "system" fn clean_uptime_work_item_routine(_device_object: PVOID, _context: PVOID) {
    // SAFETY: Runs at PASSIVE_LEVEL; updates state machine and writes zero to driver registry key.
    unsafe {
        let reset = runtime().with_core_exclusive(|core| core.complete_clean_uptime_work_item());
        if let Some(zero) = reset {
            let rt = runtime();
            if rt.registry_path_bytes > 0 {
                let mut reg = UNICODE_STRING {
                    Length: rt.registry_path_bytes,
                    MaximumLength: u16::try_from(size_of::<[u16; 260]>()).unwrap_or(520),
                    Buffer: rt.registry_path_buf.as_mut_ptr(),
                };
                write_boot_counter(&mut reg as *mut UNICODE_STRING, zero);
            }
        }
    }
}

#[allow(
    unsafe_code,
    reason = "Copy DriverEntry registry path into bounded static UTF-16 buffer."
)]
unsafe fn save_registry_path(registry_path: PUNICODE_STRING) {
    // SAFETY: Validates non-null registry_path and bounds copy length to buffer capacity - 1.
    unsafe {
        if registry_path.is_null() {
            return;
        }
        let src = &*registry_path;
        if src.Buffer.is_null() || src.Length == 0 {
            return;
        }
        let max_bytes = u16::try_from(259usize.saturating_mul(2)).unwrap_or(518);
        let copy_bytes = src.Length.min(max_bytes) & !1u16;
        let units = usize::from(copy_bytes / 2);
        let rt = runtime();
        rt.registry_path_buf.fill(0);
        let src_slice = core::slice::from_raw_parts(src.Buffer, units);
        if let Some(dst_slice) = rt.registry_path_buf.get_mut(..units) {
            dst_slice.copy_from_slice(src_slice);
            rt.registry_path_bytes = copy_bytes;
        }
    }
}

#[allow(
    unsafe_code,
    reason = "Query EarlyBugcheckCount DWORD from driver registry key."
)]
unsafe fn read_boot_counter(registry_path: PUNICODE_STRING) -> Option<u32> {
    if registry_path.is_null() {
        return None;
    }
    // SAFETY: Opens kernel handle to registry_path and queries bounded stack struct.
    unsafe {
        let mut oa: OBJECT_ATTRIBUTES = core::mem::zeroed();
        oa.Length = u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(48);
        oa.ObjectName = registry_path;
        oa.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;

        let mut handle: HANDLE = null_mut();
        if !nt_success(ZwOpenKey(&mut handle, KEY_READ, &mut oa)) {
            return None;
        }
        let mut val_name = make_unicode_string(BOOT_COUNTER_NAME_UTF16);
        let mut info = KeyValuePartialU32 {
            title_index: 0,
            value_type: 0,
            data_length: 0,
            data: 0,
        };
        let mut result_len: ULONG = 0;
        let status = ZwQueryValueKey(
            handle,
            &mut val_name,
            KEY_VALUE_PARTIAL_INFORMATION_CLASS,
            (&mut info as *mut KeyValuePartialU32).cast(),
            u32::try_from(size_of::<KeyValuePartialU32>()).unwrap_or(16),
            &mut result_len,
        );
        let _ = ZwClose(handle);
        if nt_success(status)
            && info.value_type == REG_DWORD
            && info.data_length == u32::try_from(size_of::<ULONG>()).unwrap_or(4)
        {
            Some(info.data)
        } else {
            None
        }
    }
}

#[allow(
    unsafe_code,
    reason = "Write EarlyBugcheckCount DWORD to driver registry key."
)]
unsafe fn write_boot_counter(registry_path: PUNICODE_STRING, count: u32) {
    if registry_path.is_null() {
        return;
    }
    // SAFETY: Opens kernel handle with KEY_WRITE and writes stack u32 REG_DWORD.
    unsafe {
        let mut oa: OBJECT_ATTRIBUTES = core::mem::zeroed();
        oa.Length = u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(48);
        oa.ObjectName = registry_path;
        oa.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;

        let mut handle: HANDLE = null_mut();
        if !nt_success(ZwOpenKey(&mut handle, KEY_WRITE, &mut oa)) {
            return;
        }
        let mut val_name = make_unicode_string(BOOT_COUNTER_NAME_UTF16);
        let mut val = count;
        let _ = ZwSetValueKey(
            handle,
            &mut val_name,
            0,
            REG_DWORD,
            (&mut val as *mut u32).cast(),
            u32::try_from(size_of::<u32>()).unwrap_or(4),
        );
        let _ = ZwClose(handle);
    }
}

fn make_unicode_string(nul_terminated: &'static [u16]) -> UNICODE_STRING {
    let chars = nul_terminated.len().saturating_sub(1);
    let len_bytes = u16::try_from(chars.saturating_mul(2)).unwrap_or(0);
    let max_bytes = u16::try_from(nul_terminated.len().saturating_mul(2)).unwrap_or(0);
    UNICODE_STRING {
        Length: len_bytes,
        MaximumLength: max_bytes,
        Buffer: nul_terminated.as_ptr().cast_mut(),
    }
}
