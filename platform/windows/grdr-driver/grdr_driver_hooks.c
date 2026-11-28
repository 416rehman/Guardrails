// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#include "grdr_driver_internal.h"

static BOOLEAN GrdrIsConnectedDaemonPid(_In_ uint32_t pid) {
    LONG dpid = InterlockedCompareExchange(&g_grdr.daemon_pid, 0, 0);
    return (pid != 0u && dpid != 0 && pid == (uint32_t)dpid);
}

static FLT_PREOP_CALLBACK_STATUS GrdrEvaluateFileOperation(
    _Inout_ PFLT_CALLBACK_DATA data,
    _In_ PCFLT_RELATED_OBJECTS flt_objects,
    _In_ uint32_t msg_kind,
    _In_ uint32_t action_bit,
    _In_opt_ PCUNICODE_STRING extra_dest_path
) {
    if (ExGetPreviousMode() == KernelMode || InterlockedCompareExchange(&g_grdr.active_state, 0, 0) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    uint32_t req_pid = IoGetRequestorProcessId(data);
    if (GrdrIsConnectedDaemonPid(req_pid)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PFLT_FILE_NAME_INFORMATION name_info = NULL;
    PCUNICODE_STRING target_name = (flt_objects != NULL && flt_objects->FileObject != NULL)
        ? &flt_objects->FileObject->FileName
        : NULL;
    if (NT_SUCCESS(FltGetFileNameInformation(
            data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
            &name_info
        ))) {
        (void)FltParseFileNameInformation(name_info);
        target_name = &name_info->Name;
    }

    BOOLEAN is_tracked = GrdrIsPidTracked(req_pid);
    BOOLEAN is_protected = FALSE;
    BOOLEAN floor_deny = GrdrEvaluateInKernelFloor(action_bit, target_name, &is_protected);
    BOOLEAN dest_protected = FALSE;
    BOOLEAN dest_floor_deny = FALSE;
    if (extra_dest_path != NULL) {
        dest_floor_deny = GrdrEvaluateInKernelFloor(action_bit, extra_dest_path, &dest_protected);
    }
    BOOLEAN combined_protected = is_protected || dest_protected;
    BOOLEAN combined_floor_deny = floor_deny || dest_floor_deny;
    if (!is_tracked && !combined_protected) {
        if (name_info != NULL) {
            FltReleaseFileNameInformation(name_info);
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PCUNICODE_STRING ipc_path = (dest_floor_deny || (extra_dest_path != NULL && dest_protected))
        ? extra_dest_path
        : target_name;
    BOOLEAN deny = combined_floor_deny;
    if (!deny) {
        NTSTATUS ipc_status = GrdrSendVerdictSync(msg_kind, req_pid, req_pid, ipc_path, &deny);
        if (!NT_SUCCESS(ipc_status) || ipc_status == STATUS_TIMEOUT) {
            deny = combined_floor_deny || (InterlockedCompareExchange(&g_grdr.fail_closed_on_fault, 0, 0) != 0);
        }
    }
    if (name_info != NULL) {
        FltReleaseFileNameInformation(name_info);
    }
    if (deny) {
        data->IoStatus.Status = STATUS_ACCESS_DENIED;
        data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS GrdrPreCreateCallback(
    _Inout_ PFLT_CALLBACK_DATA data,
    _In_ PCFLT_RELATED_OBJECTS flt_objects,
    _Outptr_result_maybenull_ PVOID* completion_context
) {
    if (completion_context != NULL) {
        *completion_context = NULL;
    }
    return GrdrEvaluateFileOperation(data, flt_objects, GRDR_MSG_FILE_PRE_CREATE, 0x00000002u, NULL);
}

FLT_PREOP_CALLBACK_STATUS GrdrPreSetInfoCallback(
    _Inout_ PFLT_CALLBACK_DATA data,
    _In_ PCFLT_RELATED_OBJECTS flt_objects,
    _Outptr_result_maybenull_ PVOID* completion_context
) {
    if (completion_context != NULL) {
        *completion_context = NULL;
    }
    FILE_INFORMATION_CLASS cls = data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (cls != FileDispositionInformation
        && cls != FileDispositionInformationEx
        && cls != FileRenameInformation
        && cls != FileRenameInformationEx
        && cls != FileLinkInformation) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PFLT_FILE_NAME_INFORMATION dest_info = NULL;
    PCUNICODE_STRING dest_path = NULL;
    if ((cls == FileRenameInformation || cls == FileRenameInformationEx || cls == FileLinkInformation)
        && data->Iopb->Parameters.SetFileInformation.InfoBuffer != NULL
        && data->Iopb->Parameters.SetFileInformation.Length >= sizeof(FILE_RENAME_INFORMATION)
        && flt_objects != NULL
        && flt_objects->FileObject != NULL) {
        const FILE_RENAME_INFORMATION* rinfo =
            (const FILE_RENAME_INFORMATION*)data->Iopb->Parameters.SetFileInformation.InfoBuffer;
        ULONG hdr_min = (ULONG)FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
        if (rinfo->FileNameLength > 0
            && rinfo->FileNameLength <= data->Iopb->Parameters.SetFileInformation.Length - hdr_min) {
            if (NT_SUCCESS(FltGetDestinationFileNameInformation(
                    flt_objects->Instance,
                    flt_objects->FileObject,
                    rinfo->RootDirectory,
                    (PWSTR)rinfo->FileName,
                    rinfo->FileNameLength,
                    FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                    &dest_info
                ))) {
                (void)FltParseFileNameInformation(dest_info);
                dest_path = &dest_info->Name;
            }
        }
    }

    FLT_PREOP_CALLBACK_STATUS res = GrdrEvaluateFileOperation(
        data,
        flt_objects,
        GRDR_MSG_FILE_SET_INFO,
        0x0000000Cu,
        dest_path
    );
    if (dest_info != NULL) {
        FltReleaseFileNameInformation(dest_info);
    }
    return res;
}

VOID GrdrProcessNotifyEx2(
    _Inout_ PEPROCESS process,
    _In_ HANDLE process_id,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO create_info
) {
    UNREFERENCED_PARAMETER(process);
    uint32_t target_pid = HandleToULong(process_id);
    if (create_info == NULL) {
        (void)GrdrSetPidTracked(target_pid, FALSE);
        return;
    }
    if (InterlockedCompareExchange(&g_grdr.active_state, 0, 0) == 0) {
        return;
    }

    uint32_t actor_pid = HandleToULong(PsGetCurrentProcessId());
    if (GrdrIsConnectedDaemonPid(actor_pid)) {
        return;
    }
    BOOLEAN actor_tracked = GrdrIsPidTracked(actor_pid);
    BOOLEAN target_protected = FALSE;
    BOOLEAN floor_deny = GrdrEvaluateInKernelFloor(0x00000001u, create_info->ImageFileName, &target_protected);
    if (!actor_tracked && !target_protected) {
        return;
    }

    BOOLEAN deny = floor_deny;
    if (!deny) {
        NTSTATUS ipc_status = GrdrSendVerdictSync(
            GRDR_MSG_PROCESS_CREATE,
            actor_pid,
            target_pid,
            create_info->ImageFileName,
            &deny
        );
        if (!NT_SUCCESS(ipc_status) || ipc_status == STATUS_TIMEOUT) {
            deny = floor_deny || (InterlockedCompareExchange(&g_grdr.fail_closed_on_fault, 0, 0) != 0);
        }
    }
    if (deny) {
        create_info->CreationStatus = STATUS_ACCESS_DENIED;
        return;
    }
    if (actor_tracked && !GrdrSetPidTracked(target_pid, TRUE)) {
        create_info->CreationStatus = STATUS_ACCESS_DENIED;
    }
}

static NTSTATUS NTAPI GrdrWfpNotifyFn(
    _In_ FWPS_CALLOUT_NOTIFY_TYPE notify_type,
    _In_ const GUID* filter_key,
    _Inout_ FWPS_FILTER* filter
) {
    UNREFERENCED_PARAMETER(notify_type);
    UNREFERENCED_PARAMETER(filter_key);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

static VOID NTAPI GrdrWfpClassifyConnectV4(
    _In_ const FWPS_INCOMING_VALUES* in_fixed_values,
    _In_ const FWPS_INCOMING_METADATA_VALUES* in_meta_values,
    _Inout_opt_ PVOID layer_data,
    _In_opt_ const PVOID classify_context,
    _In_ const FWPS_FILTER* filter,
    _In_ UINT64 flow_context,
    _Inout_ FWPS_CLASSIFY_OUT* classify_out
) {
    UNREFERENCED_PARAMETER(in_fixed_values);
    UNREFERENCED_PARAMETER(layer_data);
    UNREFERENCED_PARAMETER(classify_context);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flow_context);

    if (classify_out == NULL || (classify_out->rights & FWPS_RIGHT_ACTION_WRITE) == 0) {
        return;
    }
    if (in_meta_values == NULL || !FWPS_IS_METADATA_FIELD_PRESENT(in_meta_values, FWPS_METADATA_FIELD_PROCESS_ID)) {
        return;
    }
    uint32_t pid = (uint32_t)in_meta_values->processId;
    if (!GrdrIsPidTracked(pid)) {
        return;
    }
    if (InterlockedCompareExchange(&g_grdr.fail_closed_on_fault, 0, 0) != 0) {
        classify_out->actionType = FWP_ACTION_BLOCK;
        classify_out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }
}

NTSTATUS GrdrRegisterWfpCallout(_In_ PDRIVER_OBJECT driver_object) {
    FWPS_CALLOUT callout = { 0 };
    callout.calloutKey = GRDR_WFP_CALLOUT_CONNECT_V4_GUID;
    callout.classifyFn = GrdrWfpClassifyConnectV4;
    callout.notifyFn = GrdrWfpNotifyFn;
    NTSTATUS status = FwpsCalloutRegister(driver_object, &callout, &g_grdr.wfp_callout_id);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    FWPM_SESSION session = { 0 };
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    status = FwpmEngineOpen(NULL, RPC_C_AUTHN_DEFAULT, NULL, &session, &g_grdr.bfe_engine);
    if (NT_SUCCESS(status)) {
        FWPM_CALLOUT mcallout = { 0 };
        mcallout.calloutKey = GRDR_WFP_CALLOUT_CONNECT_V4_GUID;
        mcallout.displayData.name = GRDR_PORT_NAME;
        mcallout.applicableLayer = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        (void)FwpmCalloutAdd(g_grdr.bfe_engine, &mcallout, NULL, NULL);
    }
    g_grdr.wfp_registered = TRUE;
    return STATUS_SUCCESS;
}

VOID GrdrUnregisterWfpCallout(VOID) {
    if (g_grdr.bfe_engine != NULL) {
        (void)FwpmEngineClose(g_grdr.bfe_engine);
        g_grdr.bfe_engine = NULL;
    }
    if (g_grdr.wfp_registered) {
        (void)FwpsCalloutUnregisterById(g_grdr.wfp_callout_id);
        g_grdr.wfp_registered = FALSE;
        g_grdr.wfp_callout_id = 0;
    }
}
