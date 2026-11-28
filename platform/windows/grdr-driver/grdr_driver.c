// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

/*
 * Optional Windows Kernel Sensor Driver (W2 tier) entry & lifecycle management.
 * [EXT] Production signing requires WDK build + EV certificate + WHCP HLK certification.
 */

#include "grdr_driver_internal.h"

GrdrDriverGlobals g_grdr = { 0 };
const uint8_t k_protocol_magic[8] = GRDR_DRIVER_PROTOCOL_MAGIC_BYTES;

/* {67726472-0002-4000-8000-000000000010} */
const GUID GRDR_WFP_CALLOUT_CONNECT_V4_GUID = {
    0x67726472u,
    0x0002u,
    0x4000u,
    { 0x80u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u }
};

DRIVER_INITIALIZE DriverEntry;
static NTSTATUS GrdrFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS flags);
static KDEFERRED_ROUTINE GrdrBootGuardTimerDpc;
static FLT_GENERIC_WORKITEM_ROUTINE GrdrBootGuardResetWorkItem;

static const FLT_OPERATION_REGISTRATION g_callbacks[] = {
    { IRP_MJ_CREATE, 0, GrdrPreCreateCallback, NULL },
    { IRP_MJ_SET_INFORMATION, 0, GrdrPreSetInfoCallback, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION g_filter_registration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    g_callbacks,
    GrdrFilterUnload,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

static NTSTATUS GrdrCheckBootGuard(_In_ PUNICODE_STRING registry_path, _Out_ PBOOLEAN disabled_out) {
    *disabled_out = FALSE;
    if (registry_path == NULL) {
        return STATUS_SUCCESS;
    }
    HANDLE key_handle = NULL;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, registry_path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    NTSTATUS status = ZwOpenKey(&key_handle, KEY_READ | KEY_WRITE, &oa);
    if (!NT_SUCCESS(status)) {
        return STATUS_SUCCESS;
    }
    UNICODE_STRING val_name = RTL_CONSTANT_STRING(GRDR_BOOT_COUNTER_VALUE_NAME);
    UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
    ULONG result_len = 0;
    ULONG current_count = 0;
    status = ZwQueryValueKey(key_handle, &val_name, KeyValuePartialInformation, buf, sizeof(buf), &result_len);
    if (NT_SUCCESS(status)) {
        PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
        if (info->Type == REG_DWORD && info->DataLength == sizeof(ULONG)) {
            current_count = *(ULONG*)info->Data;
            if (current_count >= GRDR_MAX_EARLY_BUGCHECKS) {
                *disabled_out = TRUE;
                ZwClose(key_handle);
                return STATUS_SUCCESS;
            }
        }
    }
    ULONG next_count = current_count + 1u;
    (void)ZwSetValueKey(key_handle, &val_name, 0, REG_DWORD, &next_count, sizeof(next_count));
    ZwClose(key_handle);
    return STATUS_SUCCESS;
}

static VOID GrdrWriteBootGuardCounter(_In_ PUNICODE_STRING registry_path, _In_ ULONG count) {
    if (registry_path == NULL || registry_path->Buffer == NULL || registry_path->Length == 0) {
        return;
    }
    HANDLE key_handle = NULL;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, registry_path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (NT_SUCCESS(ZwOpenKey(&key_handle, KEY_WRITE, &oa))) {
        UNICODE_STRING val_name = RTL_CONSTANT_STRING(GRDR_BOOT_COUNTER_VALUE_NAME);
        (void)ZwSetValueKey(key_handle, &val_name, 0, REG_DWORD, &count, sizeof(count));
        ZwClose(key_handle);
    }
}

static VOID GrdrBootGuardTimerDpc(
    _In_ PKDPC dpc,
    _In_opt_ PVOID deferred_context,
    _In_opt_ PVOID sys_arg1,
    _In_opt_ PVOID sys_arg2
) {
    UNREFERENCED_PARAMETER(dpc);
    UNREFERENCED_PARAMETER(deferred_context);
    UNREFERENCED_PARAMETER(sys_arg1);
    UNREFERENCED_PARAMETER(sys_arg2);
    if (InterlockedCompareExchange(&g_grdr.active_state, 0, 0) == 0 || g_grdr.boot_workitem == NULL) {
        return;
    }
    if (InterlockedCompareExchange(&g_grdr.workitem_queued, 1, 0) == 0) {
        KeClearEvent(&g_grdr.workitem_done_event);
        NTSTATUS q = FltQueueGenericWorkItem(
            g_grdr.boot_workitem,
            g_grdr.filter_handle,
            GrdrBootGuardResetWorkItem,
            DelayedWorkQueue,
            NULL
        );
        if (!NT_SUCCESS(q)) {
            InterlockedExchange(&g_grdr.workitem_queued, 0);
            KeSetEvent(&g_grdr.workitem_done_event, IO_NO_INCREMENT, FALSE);
        }
    }
}

static VOID GrdrBootGuardResetWorkItem(
    _In_ PFLT_GENERIC_WORKITEM work_item,
    _In_ PVOID flt_object,
    _In_opt_ PVOID context
) {
    UNREFERENCED_PARAMETER(work_item);
    UNREFERENCED_PARAMETER(flt_object);
    UNREFERENCED_PARAMETER(context);
    if (g_grdr.registry_path_len > 0) {
        UNICODE_STRING reg_path;
        reg_path.Length = g_grdr.registry_path_len;
        reg_path.MaximumLength = (USHORT)sizeof(g_grdr.registry_path_buf);
        reg_path.Buffer = g_grdr.registry_path_buf;
        GrdrWriteBootGuardCounter(&reg_path, 0);
    }
    InterlockedExchange(&g_grdr.workitem_queued, 0);
    KeSetEvent(&g_grdr.workitem_done_event, IO_NO_INCREMENT, FALSE);
}

static NTSTATUS GrdrBuildSystemOnlySecurityDescriptor(
    _Out_ PSECURITY_DESCRIPTOR sd_out,
    _Outptr_ PACL* dacl_out
) {
    *dacl_out = NULL;
    if (SeExports == NULL || SeExports->SeLocalSystemSid == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    NTSTATUS status = RtlCreateSecurityDescriptor(sd_out, SECURITY_DESCRIPTOR_REVISION);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    ULONG sid_len = RtlLengthSid(SeExports->SeLocalSystemSid);
    ULONG acl_len = (ULONG)(sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) - sizeof(ULONG) + sid_len);
    PACL dacl = (PACL)ExAllocatePool2(POOL_FLAG_PAGED, acl_len, GRDR_POOL_TAG);
    if (dacl == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = RtlCreateAcl(dacl, acl_len, ACL_REVISION);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(dacl, GRDR_POOL_TAG);
        return status;
    }
    status = RtlAddAccessAllowedAce(dacl, ACL_REVISION, FLT_PORT_ALL_ACCESS, SeExports->SeLocalSystemSid);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(dacl, GRDR_POOL_TAG);
        return status;
    }
    status = RtlSetDaclSecurityDescriptor(sd_out, TRUE, dacl, FALSE);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(dacl, GRDR_POOL_TAG);
        return status;
    }
    *dacl_out = dacl;
    return STATUS_SUCCESS;
}

BOOLEAN GrdrCallerIsLocalSystem(VOID) {
    if (SeExports == NULL || SeExports->SeLocalSystemSid == NULL) {
        return FALSE;
    }
    PACCESS_TOKEN token = PsReferencePrimaryToken(PsGetCurrentProcess());
    if (token == NULL) {
        return FALSE;
    }
    PTOKEN_USER token_user = NULL;
    BOOLEAN is_system = FALSE;
    NTSTATUS status = SeQueryInformationToken(token, TokenUser, (PVOID*)&token_user);
    if (NT_SUCCESS(status) && token_user != NULL) {
        is_system = RtlEqualSid(token_user->User.Sid, SeExports->SeLocalSystemSid);
        ExFreePool(token_user);
    }
    PsDereferencePrimaryToken(token);
    return is_system;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT driver_object, _In_ PUNICODE_STRING registry_path) {
    ExInitializeFastMutex(&g_grdr.connect_lock);
    KeInitializeSpinLock(&g_grdr.pid_lock);
    FltInitializePushLock(&g_grdr.floor_lock);
    ExInitializeRundownProtection(&g_grdr.client_rundown);
    ExRundownCompleted(&g_grdr.client_rundown);
    KeInitializeEvent(&g_grdr.workitem_done_event, NotificationEvent, TRUE);
    GrdrSeedDefaultFloorPatterns();

    if (registry_path != NULL && registry_path->Buffer != NULL) {
        USHORT max_bytes = (USHORT)((GRDR_MAX_PATH_WCHARS - 1u) * sizeof(wchar_t));
        if (registry_path->Length > max_bytes) {
            return STATUS_NAME_TOO_LONG;
        }
        RtlCopyMemory(g_grdr.registry_path_buf, registry_path->Buffer, registry_path->Length);
        g_grdr.registry_path_buf[registry_path->Length / sizeof(wchar_t)] = L'\0';
        g_grdr.registry_path_len = registry_path->Length;
    }

    BOOLEAN boot_disabled = FALSE;
    NTSTATUS status = GrdrCheckBootGuard(registry_path, &boot_disabled);
    if (!NT_SUCCESS(status) || boot_disabled) {
        return STATUS_CANCELLED;
    }

    status = FltRegisterFilter(driver_object, &g_filter_registration, &g_grdr.filter_handle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    SECURITY_DESCRIPTOR sd_storage = { 0 };
    PACL system_dacl = NULL;
    status = GrdrBuildSystemOnlySecurityDescriptor(&sd_storage, &system_dacl);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_grdr.filter_handle);
        g_grdr.filter_handle = NULL;
        return status;
    }

    UNICODE_STRING port_name = RTL_CONSTANT_STRING(GRDR_PORT_NAME);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &port_name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, &sd_storage);
    status = FltCreateCommunicationPort(
        g_grdr.filter_handle,
        &g_grdr.server_port,
        &oa,
        NULL,
        GrdrConnectNotify,
        GrdrDisconnectNotify,
        GrdrMessageNotify,
        1
    );
    ExFreePoolWithTag(system_dacl, GRDR_POOL_TAG);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_grdr.filter_handle);
        g_grdr.filter_handle = NULL;
        return status;
    }

    status = PsSetCreateProcessNotifyRoutineEx2(PsCreateProcessNotifySubsystems, GrdrProcessNotifyEx2, FALSE);
    if (NT_SUCCESS(status)) {
        g_grdr.notify_registered = TRUE;
    }

    (void)GrdrRegisterWfpCallout(driver_object);

    status = FltStartFiltering(g_grdr.filter_handle);
    if (!NT_SUCCESS(status)) {
        GrdrFilterUnload(0);
        return status;
    }

    g_grdr.boot_workitem = FltAllocateGenericWorkItem();
    if (g_grdr.boot_workitem != NULL && g_grdr.registry_path_len > 0) {
        KeInitializeTimer(&g_grdr.boot_reset_timer);
        KeInitializeDpc(&g_grdr.boot_reset_dpc, GrdrBootGuardTimerDpc, NULL);
        LARGE_INTEGER due;
        due.QuadPart = -((LONGLONG)GRDR_UPTIME_RESET_MS * 10000LL);
        InterlockedExchange(&g_grdr.timer_armed, 1);
        KeSetTimer(&g_grdr.boot_reset_timer, due, &g_grdr.boot_reset_dpc);
    }

    InterlockedExchange(&g_grdr.active_state, 1);
    return STATUS_SUCCESS;
}

static NTSTATUS GrdrFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS flags) {
    UNREFERENCED_PARAMETER(flags);
    InterlockedExchange(&g_grdr.active_state, 0);
    if (InterlockedExchange(&g_grdr.timer_armed, 0) != 0) {
        (void)KeCancelTimer(&g_grdr.boot_reset_timer);
        KeFlushQueuedDpcs();
    }
    KeWaitForSingleObject(&g_grdr.workitem_done_event, Executive, KernelMode, FALSE, NULL);
    if (g_grdr.boot_workitem != NULL) {
        FltFreeGenericWorkItem(g_grdr.boot_workitem);
        g_grdr.boot_workitem = NULL;
    }

    GrdrUnregisterWfpCallout();
    if (g_grdr.notify_registered) {
        PsSetCreateProcessNotifyRoutineEx2(PsCreateProcessNotifySubsystems, GrdrProcessNotifyEx2, TRUE);
        g_grdr.notify_registered = FALSE;
    }
    GrdrDisconnectNotify(NULL);
    if (g_grdr.server_port != NULL) {
        FltCloseCommunicationPort(g_grdr.server_port);
        g_grdr.server_port = NULL;
    }
    if (g_grdr.filter_handle != NULL) {
        FltUnregisterFilter(g_grdr.filter_handle);
        g_grdr.filter_handle = NULL;
    }
    FltDeletePushLock(&g_grdr.floor_lock);
    return STATUS_SUCCESS;
}
