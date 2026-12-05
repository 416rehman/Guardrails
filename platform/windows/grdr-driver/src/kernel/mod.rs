// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! WDK kernel-mode entry point (`DriverEntry`), synchronization primitives (`KSPIN_LOCK`,
//! `EX_PUSH_LOCK`, `FAST_MUTEX`, `EX_RUNDOWN_REF`), filter/process/WFP registration and unload.

pub mod boot_guard;
pub mod ffi;
pub mod hooks;
pub mod port;

extern crate wdk_panic;

use core::cell::UnsafeCell;
use core::mem::{MaybeUninit, size_of};
use core::ptr::{null, null_mut};

use grdr_windows_wire::driver_wire::DriverProcessKey;
use wdk_sys::{
    EX_RUNDOWN_REF, FAST_MUTEX, GUID, KDPC, KSPIN_LOCK, KTIMER, NTSTATUS, PDRIVER_OBJECT,
    PIO_WORKITEM, PUNICODE_STRING, STATUS_SUCCESS, ULONG,
};

use crate::core_state::DriverCoreState;
use crate::kernel::boot_guard::{check_and_arm_boot_guard, disarm_boot_guard};
use crate::kernel::ffi::{
    ExAcquirePushLockExclusiveEx, ExAcquirePushLockSharedEx, ExInitializeFastMutex,
    ExInitializePushLock, ExInitializeRundownProtection, ExPushLock, ExReleasePushLockExclusiveEx,
    ExReleasePushLockSharedEx, ExRundownCompleted, FLT_REGISTRATION_VERSION,
    FltOperationRegistration, FltRegisterFilter, FltRegistration, FltStartFiltering,
    FltUnregisterFilter, FwpsCallout1, FwpsCalloutRegister1, FwpsCalloutUnregisterById0,
    IRP_MJ_CREATE, IRP_MJ_OPERATION_END, IRP_MJ_SET_INFORMATION, KeAcquireSpinLockRaiseToDpc,
    KeEnterCriticalRegion, KeInitializeSpinLock, KeLeaveCriticalRegion, KeReleaseSpinLock,
    PFLT_FILTER, PFLT_PORT, PS_CREATE_PROCESS_NOTIFY_SUBSYSTEMS,
    PsSetCreateProcessNotifyRoutineEx2, nt_success,
};
use crate::kernel::hooks::{
    pre_create_callback, pre_set_info_callback, process_notify_ex2, wfp_callout_notify,
    wfp_connect_classify,
};
use crate::kernel::port::{close_server_port, create_server_port};

const WFP_CONNECT_V4_CALLOUT_GUID: GUID = GUID {
    Data1: 0x4752_4452,
    Data2: 0x5732,
    Data3: 0x4334,
    Data4: [0x91, 0x0A, 0x47, 0x52, 0x44, 0x52, 0x00, 0x01],
};

static CALLBACKS: [FltOperationRegistration; 3] = [
    FltOperationRegistration {
        major_function: IRP_MJ_CREATE,
        flags: 0,
        pre_operation: Some(pre_create_callback),
        post_operation: None,
        reserved1: null_mut(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_SET_INFORMATION,
        flags: 0,
        pre_operation: Some(pre_set_info_callback),
        post_operation: None,
        reserved1: null_mut(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_OPERATION_END,
        flags: 0,
        pre_operation: None,
        post_operation: None,
        reserved1: null_mut(),
    },
];

static FILTER_REGISTRATION: FltRegistration = FltRegistration {
    size: size_of::<FltRegistration>() as u16,
    version: FLT_REGISTRATION_VERSION,
    flags: 0,
    context_registration: null(),
    operation_registration: CALLBACKS.as_ptr(),
    filter_unload_callback: Some(filter_unload),
    instance_setup_callback: null_mut(),
    instance_query_teardown_callback: null_mut(),
    instance_teardown_start_callback: null_mut(),
    instance_teardown_complete_callback: null_mut(),
    generate_file_name_callback: null_mut(),
    normalize_name_component_callback: null_mut(),
    normalize_context_cleanup_callback: null_mut(),
    transaction_notification_callback: null_mut(),
    normalize_name_component_ex_callback: null_mut(),
    section_notification_callback: null_mut(),
};

pub(crate) struct DriverRuntime {
    pub(crate) filter_handle: PFLT_FILTER,
    pub(crate) server_port: PFLT_PORT,
    pub(crate) client_port: PFLT_PORT,
    pub(crate) client_rundown: EX_RUNDOWN_REF,
    pub(crate) connect_lock: FAST_MUTEX,
    pub(crate) tracked_spin_lock: KSPIN_LOCK,
    pub(crate) floor_push_lock: ExPushLock,
    pub(crate) notify_registered: bool,
    pub(crate) wfp_callout_id: u32,
    pub(crate) clean_uptime_timer: KTIMER,
    pub(crate) clean_uptime_dpc: KDPC,
    pub(crate) clean_uptime_work_item: PIO_WORKITEM,
    pub(crate) registry_path_bytes: u16,
    pub(crate) registry_path_buf: [u16; 260],
    core: UnsafeCell<DriverCoreState>,
}

struct RuntimeSlot(UnsafeCell<MaybeUninit<DriverRuntime>>);

#[allow(
    unsafe_code,
    reason = "Kernel singleton runtime synchronizes interior fields via KSPIN_LOCK, EX_PUSH_LOCK and FAST_MUTEX."
)]
// SAFETY: DriverEntry initializes once before callbacks run; concurrent access uses kernel locks.
unsafe impl Sync for RuntimeSlot {}

static RUNTIME: RuntimeSlot = RuntimeSlot(UnsafeCell::new(MaybeUninit::uninit()));

#[allow(
    unsafe_code,
    reason = "Access initialized kernel DriverRuntime singleton."
)]
pub(crate) unsafe fn runtime() -> &'static mut DriverRuntime {
    // SAFETY: Caller only invokes after init_runtime() in DriverEntry.
    unsafe { (*RUNTIME.0.get()).assume_init_mut() }
}

impl DriverRuntime {
    #[allow(
        unsafe_code,
        reason = "Query tracked process membership under KSPIN_LOCK for DISPATCH_LEVEL safety."
    )]
    pub(crate) unsafe fn is_tracked_process(&mut self, actor: DriverProcessKey) -> bool {
        // SAFETY: Acquires and releases tracked_spin_lock around read-only membership check.
        unsafe {
            let old_irql = KeAcquireSpinLockRaiseToDpc(&mut self.tracked_spin_lock);
            let tracked = (*self.core.get()).is_tracked(actor);
            KeReleaseSpinLock(&mut self.tracked_spin_lock, old_irql);
            tracked
        }
    }

    #[allow(
        unsafe_code,
        reason = "Remove exiting process key from tracked table under KSPIN_LOCK."
    )]
    pub(crate) unsafe fn remove_tracked_process(&mut self, exiting: DriverProcessKey) {
        // SAFETY: Acquires tracked_spin_lock before mutating tracked table on process exit.
        unsafe {
            let old_irql = KeAcquireSpinLockRaiseToDpc(&mut self.tracked_spin_lock);
            let _ = (*self.core.get()).on_process_exit(exiting);
            KeReleaseSpinLock(&mut self.tracked_spin_lock, old_irql);
        }
    }

    #[allow(
        unsafe_code,
        reason = "Acquire shared EX_PUSH_LOCK inside critical region to evaluate floor and state."
    )]
    pub(crate) unsafe fn with_core_shared<R>(
        &mut self,
        f: impl FnOnce(&DriverCoreState) -> R,
    ) -> R {
        // SAFETY: Critical region prevents APC suspension while holding shared EX_PUSH_LOCK.
        unsafe {
            KeEnterCriticalRegion();
            ExAcquirePushLockSharedEx(&mut self.floor_push_lock, 0);
            let res = f(&*self.core.get());
            ExReleasePushLockSharedEx(&mut self.floor_push_lock, 0);
            KeLeaveCriticalRegion();
            res
        }
    }

    #[allow(
        unsafe_code,
        reason = "Acquire exclusive EX_PUSH_LOCK and KSPIN_LOCK to mutate driver control state."
    )]
    pub(crate) unsafe fn with_core_exclusive<R>(
        &mut self,
        f: impl FnOnce(&mut DriverCoreState) -> R,
    ) -> R {
        // SAFETY: Serializes exclusive updates to floor table, tracked table and lifecycle state.
        unsafe {
            KeEnterCriticalRegion();
            ExAcquirePushLockExclusiveEx(&mut self.floor_push_lock, 0);
            let old_irql = KeAcquireSpinLockRaiseToDpc(&mut self.tracked_spin_lock);
            let res = f(&mut *self.core.get());
            KeReleaseSpinLock(&mut self.tracked_spin_lock, old_irql);
            ExReleasePushLockExclusiveEx(&mut self.floor_push_lock, 0);
            KeLeaveCriticalRegion();
            res
        }
    }
}

#[allow(
    unsafe_code,
    reason = "WDK DriverEntry export initializes locks, boot guard, FltMgr, process notify and WFP."
)]
#[unsafe(export_name = "DriverEntry")]
pub unsafe extern "system" fn driver_entry(
    driver_object: PDRIVER_OBJECT,
    registry_path: PUNICODE_STRING,
) -> NTSTATUS {
    // SAFETY: Windows I/O manager invokes DriverEntry once at PASSIVE_LEVEL with valid pointers.
    unsafe {
        init_runtime();
        let boot_status = check_and_arm_boot_guard(driver_object, registry_path);
        if !nt_success(boot_status) {
            return boot_status;
        }

        let rt = runtime();
        let reg_status =
            FltRegisterFilter(driver_object, &FILTER_REGISTRATION, &mut rt.filter_handle);
        if !nt_success(reg_status) {
            disarm_boot_guard();
            return reg_status;
        }

        let port_status = create_server_port();
        if !nt_success(port_status) {
            let _ = filter_unload(0);
            return port_status;
        }

        let notify_status = PsSetCreateProcessNotifyRoutineEx2(
            PS_CREATE_PROCESS_NOTIFY_SUBSYSTEMS,
            process_notify_ex2 as *const () as *mut core::ffi::c_void,
            0,
        );
        if nt_success(notify_status) {
            rt.notify_registered = true;
        }

        let callout = FwpsCallout1 {
            callout_key: WFP_CONNECT_V4_CALLOUT_GUID,
            flags: 0,
            classify_fn: Some(wfp_connect_classify),
            notify_fn: Some(wfp_callout_notify),
            flow_delete_fn: None,
        };
        let mut callout_id: u32 = 0;
        if nt_success(FwpsCalloutRegister1(
            driver_object,
            &callout,
            &mut callout_id,
        )) {
            rt.wfp_callout_id = callout_id;
        }

        let start_status = FltStartFiltering(rt.filter_handle);
        if !nt_success(start_status) {
            let _ = filter_unload(0);
            return start_status;
        }
        STATUS_SUCCESS
    }
}

#[allow(
    unsafe_code,
    reason = "Initialize global DriverRuntime locks and state before enabling kernel callbacks."
)]
unsafe fn init_runtime() {
    // SAFETY: Called exactly once at the start of DriverEntry before any callbacks exist.
    unsafe {
        let slot = (*RUNTIME.0.get()).as_mut_ptr();
        slot.write(DriverRuntime {
            filter_handle: null_mut(),
            server_port: null_mut(),
            client_port: null_mut(),
            client_rundown: core::mem::zeroed(),
            connect_lock: core::mem::zeroed(),
            tracked_spin_lock: 0,
            floor_push_lock: ExPushLock { inner: 0 },
            notify_registered: false,
            wfp_callout_id: 0,
            clean_uptime_timer: core::mem::zeroed(),
            clean_uptime_dpc: core::mem::zeroed(),
            clean_uptime_work_item: null_mut(),
            registry_path_bytes: 0,
            registry_path_buf: [0; 260],
            core: UnsafeCell::new(DriverCoreState::new()),
        });
        let rt = runtime();
        ExInitializeFastMutex(&mut rt.connect_lock);
        ExInitializeRundownProtection(&mut rt.client_rundown);
        ExRundownCompleted(&mut rt.client_rundown);
        KeInitializeSpinLock(&mut rt.tracked_spin_lock);
        ExInitializePushLock(&mut rt.floor_push_lock);
    }
}

#[allow(
    unsafe_code,
    reason = "FltMgr unload callback unregisters WFP, process notify, port, filter and boot timer."
)]
unsafe extern "system" fn filter_unload(_flags: ULONG) -> NTSTATUS {
    // SAFETY: Tears down callbacks in reverse registration order at PASSIVE_LEVEL.
    unsafe {
        let rt = runtime();
        rt.with_core_exclusive(|core| core.begin_unload());
        disarm_boot_guard();
        if rt.wfp_callout_id != 0 {
            let _ = FwpsCalloutUnregisterById0(rt.wfp_callout_id);
            rt.wfp_callout_id = 0;
        }
        if rt.notify_registered {
            let _ = PsSetCreateProcessNotifyRoutineEx2(
                PS_CREATE_PROCESS_NOTIFY_SUBSYSTEMS,
                process_notify_ex2 as *const () as *mut core::ffi::c_void,
                1,
            );
            rt.notify_registered = false;
        }
        close_server_port();
        if !rt.filter_handle.is_null() {
            FltUnregisterFilter(rt.filter_handle);
            rt.filter_handle = null_mut();
        }
        STATUS_SUCCESS
    }
}
