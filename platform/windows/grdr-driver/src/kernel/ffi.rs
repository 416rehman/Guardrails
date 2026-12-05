// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Kernel-mode FFI declarations for FltMgr, WFP (`fwpkclnt`), process notification,
//! spinlocks, push locks, rundown protection and LocalSystem SID checks.

use core::ffi::c_void;

use wdk_sys::{
    ACCESS_MASK, ACL, BOOLEAN, DRIVER_OBJECT, EPROCESS, EX_RUNDOWN_REF, FAST_MUTEX, GUID, HANDLE,
    IO_STATUS_BLOCK, KDPC, KIRQL, KSPIN_LOCK, KTIMER, LARGE_INTEGER, NTSTATUS, OBJECT_ATTRIBUTES,
    PDRIVER_OBJECT, PEPROCESS, PIO_WORKITEM, POBJECT_ATTRIBUTES, PUNICODE_STRING, PVOID,
    SECURITY_DESCRIPTOR, ULONG, UNICODE_STRING, USHORT,
};

pub type PFLT_FILTER = *mut c_void;
pub type PFLT_PORT = *mut c_void;
pub type PFLT_INSTANCE = *mut c_void;
pub type PFLT_VOLUME = *mut c_void;
pub type PFLT_CONTEXT = *mut c_void;
pub type PFILE_OBJECT = *mut FileObjectMinimal;

pub const IRP_MJ_CREATE: u8 = 0x00;
pub const IRP_MJ_SET_INFORMATION: u8 = 0x06;
pub const IRP_MJ_OPERATION_END: u8 = 0x80;

pub const FLT_REGISTRATION_VERSION: u16 = 0x0203;
pub const FLT_PREOP_SUCCESS_NO_CALLBACK: i32 = 1;
pub const FLT_PREOP_COMPLETE: i32 = 4;
pub const FLT_PORT_ALL_ACCESS: ACCESS_MASK = 0x001F_0001;
pub const FLT_FILE_NAME_NORMALIZED: ULONG = 0x0000_0001;
pub const FLT_FILE_NAME_QUERY_DEFAULT: ULONG = 0x0000_0100;

pub const FILE_RENAME_INFORMATION: u32 = 10;
pub const FILE_LINK_INFORMATION: u32 = 11;
pub const FILE_DISPOSITION_INFORMATION: u32 = 13;
pub const FILE_DISPOSITION_INFORMATION_EX: u32 = 64;
pub const FILE_RENAME_INFORMATION_EX: u32 = 65;
pub const FILE_LINK_INFORMATION_EX: u32 = 72;

pub const FWP_ACTION_BLOCK: u32 = 0x0000_1001;
pub const FWP_ACTION_PERMIT: u32 = 0x0000_1002;
pub const FWPS_RIGHT_ACTION_WRITE: u32 = 0x0000_0001;

pub const POOL_FLAG_PAGED: u64 = 0x0000_0000_0000_0100;
pub const POOL_FLAG_NON_PAGED: u64 = 0x0000_0000_0000_0040;
pub const GRDR_POOL_TAG: u32 = u32::from_le_bytes(*b"rdrG");

pub const ACL_REVISION: ULONG = 2;
pub const SECURITY_DESCRIPTOR_REVISION: ULONG = 1;
pub const TOKEN_USER_CLASS: u32 = 1;
pub const DELAYED_WORK_QUEUE: u32 = 1;
pub const PS_CREATE_PROCESS_NOTIFY_SUBSYSTEMS: u32 = 0;

#[repr(C)]
pub struct ExPushLock {
    pub inner: usize,
}

#[repr(C)]
pub struct FileObjectMinimal {
    pub _reserved: [u8; 0x58],
    pub file_name: UNICODE_STRING,
}

#[repr(C)]
pub struct FltIoParameterBlock {
    pub irp_flags: ULONG,
    pub major_function: u8,
    pub minor_function: u8,
    pub operation_flags: u8,
    pub reserved: u8,
    pub target_file_object: PFILE_OBJECT,
    pub target_instance: PFLT_INSTANCE,
    pub parameters: [usize; 8],
}

#[repr(C)]
pub struct FltCallbackData {
    pub flags: ULONG,
    pub thread: PVOID,
    pub iopb: *mut FltIoParameterBlock,
    pub io_status: IO_STATUS_BLOCK,
    pub tag_data: PVOID,
    pub queue_links_or_context: [usize; 4],
    pub requestor_mode: i8,
}

#[repr(C)]
pub struct FltRelatedObjects {
    pub size: USHORT,
    pub transaction_context: USHORT,
    pub filter: PFLT_FILTER,
    pub volume: PFLT_VOLUME,
    pub instance: PFLT_INSTANCE,
    pub file_object: PFILE_OBJECT,
    pub transaction: PVOID,
}

#[repr(C)]
pub struct FltFileNameInformation {
    pub size: USHORT,
    pub names_parsed: USHORT,
    pub format: ULONG,
    pub name: UNICODE_STRING,
}

#[repr(C)]
pub struct FileRenameOrLinkInfoHeader {
    pub replace_or_flags: usize,
    pub root_directory: HANDLE,
    pub file_name_length: ULONG,
    pub file_name: [u16; 1],
}

#[repr(C)]
pub struct PsCreateNotifyInfo {
    pub size: usize,
    pub flags: ULONG,
    pub parent_process_id: HANDLE,
    pub creating_thread_process_id: HANDLE,
    pub creating_thread_id: HANDLE,
    pub file_object: PVOID,
    pub image_file_name: PUNICODE_STRING,
    pub command_line: PUNICODE_STRING,
    pub creation_status: NTSTATUS,
}

#[repr(C)]
pub struct FwpsClassifyOut0 {
    pub action_type: u32,
    pub out_context: u64,
    pub filter_id: u64,
    pub rights: u32,
    pub flags: u32,
}

#[repr(C)]
pub struct FltOperationRegistration {
    pub major_function: u8,
    pub flags: ULONG,
    pub pre_operation: Option<
        unsafe extern "system" fn(
            *mut FltCallbackData,
            *const FltRelatedObjects,
            *mut PVOID,
        ) -> i32,
    >,
    pub post_operation: Option<
        unsafe extern "system" fn(
            *mut FltCallbackData,
            *const FltRelatedObjects,
            PVOID,
            ULONG,
        ) -> i32,
    >,
    pub reserved1: PVOID,
}

#[repr(C)]
pub struct FltRegistration {
    pub size: USHORT,
    pub version: USHORT,
    pub flags: ULONG,
    pub context_registration: *const c_void,
    pub operation_registration: *const FltOperationRegistration,
    pub filter_unload_callback: Option<unsafe extern "system" fn(ULONG) -> NTSTATUS>,
    pub instance_setup_callback: PVOID,
    pub instance_query_teardown_callback: PVOID,
    pub instance_teardown_start_callback: PVOID,
    pub instance_teardown_complete_callback: PVOID,
    pub generate_file_name_callback: PVOID,
    pub normalize_name_component_callback: PVOID,
    pub normalize_context_cleanup_callback: PVOID,
    pub transaction_notification_callback: PVOID,
    pub normalize_name_component_ex_callback: PVOID,
    pub section_notification_callback: PVOID,
}

#[repr(C)]
pub struct TokenUserMinimal {
    pub sid: PVOID,
    pub attributes: ULONG,
}

#[repr(C)]
pub struct SeExportsMinimal {
    pub _prefix: [PVOID; 20],
    pub se_local_system_sid: PVOID,
}

#[repr(C)]
pub struct FwpsCallout1 {
    pub callout_key: GUID,
    pub flags: u32,
    pub classify_fn: Option<
        unsafe extern "system" fn(
            *const c_void,
            *const c_void,
            *mut c_void,
            *const c_void,
            *const c_void,
            u64,
            *mut FwpsClassifyOut0,
        ),
    >,
    pub notify_fn: Option<unsafe extern "system" fn(u32, *const GUID, *mut c_void) -> NTSTATUS>,
    pub flow_delete_fn: Option<unsafe extern "system" fn(u16, u32, u64)>,
}

#[allow(
    unsafe_code,
    reason = "Static FFI registration descriptors are immutable kernel tables."
)]
// SAFETY: FltOperationRegistration and FltRegistration hold function pointers and null pointers.
unsafe impl Sync for FltOperationRegistration {}

#[allow(
    unsafe_code,
    reason = "Static FFI registration descriptors are immutable kernel tables."
)]
// SAFETY: FltRegistration is read-only after static initialization.
unsafe impl Sync for FltRegistration {}

#[allow(
    unsafe_code,
    reason = "Declare WDK kernel imports for FltMgr, ntoskrnl and fwpkclnt."
)]
unsafe extern "system" {
    pub static SeExports: *const SeExportsMinimal;

    pub fn FltRegisterFilter(
        driver: PDRIVER_OBJECT,
        registration: *const FltRegistration,
        ret_filter: *mut PFLT_FILTER,
    ) -> NTSTATUS;
    pub fn FltStartFiltering(filter: PFLT_FILTER) -> NTSTATUS;
    pub fn FltUnregisterFilter(filter: PFLT_FILTER);
    pub fn FltCreateCommunicationPort(
        filter: PFLT_FILTER,
        server_port: *mut PFLT_PORT,
        object_attributes: POBJECT_ATTRIBUTES,
        server_port_cookie: PVOID,
        connect_notify: Option<
            unsafe extern "system" fn(PFLT_PORT, PVOID, PVOID, ULONG, *mut PVOID) -> NTSTATUS,
        >,
        disconnect_notify: Option<unsafe extern "system" fn(PVOID)>,
        message_notify: Option<
            unsafe extern "system" fn(PVOID, PVOID, ULONG, PVOID, ULONG, *mut ULONG) -> NTSTATUS,
        >,
        max_connections: i32,
    ) -> NTSTATUS;
    pub fn FltCloseCommunicationPort(server_port: PFLT_PORT);
    pub fn FltCloseClientPort(filter: PFLT_FILTER, client_port: *mut PFLT_PORT);
    pub fn FltSendMessage(
        filter: PFLT_FILTER,
        client_port: *mut PFLT_PORT,
        sender_buffer: PVOID,
        sender_buffer_length: ULONG,
        reply_buffer: PVOID,
        reply_length: *mut ULONG,
        timeout: *const LARGE_INTEGER,
    ) -> NTSTATUS;
    pub fn FltGetFileNameInformation(
        callback_data: *mut FltCallbackData,
        name_options: ULONG,
        file_name_information: *mut *mut FltFileNameInformation,
    ) -> NTSTATUS;
    pub fn FltParseFileNameInformation(
        file_name_information: *mut FltFileNameInformation,
    ) -> NTSTATUS;
    pub fn FltReleaseFileNameInformation(file_name_information: *mut FltFileNameInformation);
    pub fn FltGetRequestorProcessId(callback_data: *mut FltCallbackData) -> ULONG;
    pub fn FltGetRequestorProcess(callback_data: *mut FltCallbackData) -> PEPROCESS;

    pub fn PsSetCreateProcessNotifyRoutineEx2(
        notify_type: u32,
        notify_information: PVOID,
        remove: BOOLEAN,
    ) -> NTSTATUS;
    pub fn PsGetCurrentProcess() -> PEPROCESS;
    pub fn PsGetCurrentProcessId() -> HANDLE;
    pub fn PsGetProcessCreateTimeQuadPart(process: PEPROCESS) -> i64;
    pub fn PsReferencePrimaryToken(process: PEPROCESS) -> PVOID;
    pub fn PsDereferencePrimaryToken(token: PVOID);
    pub fn SeQueryInformationToken(token: PVOID, info_class: u32, out_info: *mut PVOID)
    -> NTSTATUS;

    pub fn ExAllocatePool2(flags: u64, number_of_bytes: usize, tag: ULONG) -> PVOID;
    pub fn ExFreePoolWithTag(p: PVOID, tag: ULONG);
    pub fn ExFreePool(p: PVOID);
    pub fn ExInitializeFastMutex(mutex: *mut FAST_MUTEX);
    pub fn ExAcquireFastMutex(mutex: *mut FAST_MUTEX);
    pub fn ExReleaseFastMutex(mutex: *mut FAST_MUTEX);
    pub fn ExInitializeRundownProtection(run_ref: *mut EX_RUNDOWN_REF);
    pub fn ExReInitializeRundownProtection(run_ref: *mut EX_RUNDOWN_REF);
    pub fn ExRundownCompleted(run_ref: *mut EX_RUNDOWN_REF);
    pub fn ExAcquireRundownProtection(run_ref: *mut EX_RUNDOWN_REF) -> BOOLEAN;
    pub fn ExReleaseRundownProtection(run_ref: *mut EX_RUNDOWN_REF);
    pub fn ExWaitForRundownProtectionRelease(run_ref: *mut EX_RUNDOWN_REF);

    pub fn KeInitializeSpinLock(lock: *mut KSPIN_LOCK);
    pub fn KeAcquireSpinLockRaiseToDpc(lock: *mut KSPIN_LOCK) -> KIRQL;
    pub fn KeReleaseSpinLock(lock: *mut KSPIN_LOCK, old_irql: KIRQL);

    pub fn ExInitializePushLock(push_lock: *mut ExPushLock);
    pub fn ExAcquirePushLockSharedEx(push_lock: *mut ExPushLock, flags: ULONG);
    pub fn ExAcquirePushLockExclusiveEx(push_lock: *mut ExPushLock, flags: ULONG);
    pub fn ExReleasePushLockSharedEx(push_lock: *mut ExPushLock, flags: ULONG);
    pub fn ExReleasePushLockExclusiveEx(push_lock: *mut ExPushLock, flags: ULONG);
    pub fn KeEnterCriticalRegion();
    pub fn KeLeaveCriticalRegion();

    pub fn KeInitializeTimer(timer: *mut KTIMER);
    pub fn KeInitializeDpc(
        dpc: *mut KDPC,
        deferred_routine: unsafe extern "system" fn(*mut KDPC, PVOID, PVOID, PVOID),
        deferred_context: PVOID,
    );
    pub fn KeSetTimer(timer: *mut KTIMER, due_time: LARGE_INTEGER, dpc: *mut KDPC) -> BOOLEAN;
    pub fn KeCancelTimer(timer: *mut KTIMER) -> BOOLEAN;
    pub fn KeQueryInterruptTime() -> u64;

    pub fn IoAllocateWorkItem(io_object: PVOID) -> PIO_WORKITEM;
    pub fn IoQueueWorkItem(
        io_work_item: PIO_WORKITEM,
        worker_routine: unsafe extern "system" fn(PVOID, PVOID),
        queue_type: u32,
        context: PVOID,
    );
    pub fn IoFreeWorkItem(io_work_item: PIO_WORKITEM);

    pub fn RtlCreateSecurityDescriptor(sd: *mut SECURITY_DESCRIPTOR, revision: ULONG) -> NTSTATUS;
    pub fn RtlLengthSid(sid: PVOID) -> ULONG;
    pub fn RtlCreateAcl(acl: *mut ACL, acl_len: ULONG, revision: ULONG) -> NTSTATUS;
    pub fn RtlAddAccessAllowedAce(
        acl: *mut ACL,
        ace_revision: ULONG,
        access_mask: ACCESS_MASK,
        sid: PVOID,
    ) -> NTSTATUS;
    pub fn RtlSetDaclSecurityDescriptor(
        sd: *mut SECURITY_DESCRIPTOR,
        dacl_present: BOOLEAN,
        dacl: *mut ACL,
        dacl_defaulted: BOOLEAN,
    ) -> NTSTATUS;
    pub fn RtlEqualSid(sid1: PVOID, sid2: PVOID) -> BOOLEAN;

    pub fn ZwOpenKey(
        key_handle: *mut HANDLE,
        desired_access: ACCESS_MASK,
        object_attributes: *mut OBJECT_ATTRIBUTES,
    ) -> NTSTATUS;
    pub fn ZwQueryValueKey(
        key_handle: HANDLE,
        value_name: *mut UNICODE_STRING,
        info_class: u32,
        info: PVOID,
        length: ULONG,
        result_length: *mut ULONG,
    ) -> NTSTATUS;
    pub fn ZwSetValueKey(
        key_handle: HANDLE,
        value_name: *mut UNICODE_STRING,
        title_index: ULONG,
        value_type: ULONG,
        data: PVOID,
        data_size: ULONG,
    ) -> NTSTATUS;
    pub fn ZwClose(handle: HANDLE) -> NTSTATUS;

    pub fn FwpsCalloutRegister1(
        device_object: *mut DRIVER_OBJECT,
        callout: *const FwpsCallout1,
        callout_id: *mut u32,
    ) -> NTSTATUS;
    pub fn FwpsCalloutUnregisterById0(callout_id: u32) -> NTSTATUS;
}

pub fn nt_success(status: NTSTATUS) -> bool {
    wdk::nt_success(status)
}
