// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#ifndef GRDR_DRIVER_INTERNAL_H
#define GRDR_DRIVER_INTERNAL_H

#include <fltKernel.h>
#include <ntddk.h>
#ifndef NDIS680
#define NDIS680 1
#endif
#include <fwpsk.h>
#include <fwpmk.h>

#include "grdr_driver_protocol.h"

#define GRDR_POOL_TAG 'rdrG'
#define GRDR_BOOT_COUNTER_VALUE_NAME L"EarlyBugcheckCount"
#define GRDR_MAX_PATH_WCHARS 260u
#define GRDR_MAX_TRACKED_PIDS 256u
#define GRDR_MAX_FLOOR_PATTERNS 32u

typedef struct GrdrDriverEventMessage {
    GrdrDriverProtocolHeader header;
    uint32_t actor_pid;
    uint32_t target_pid;
    uint32_t path_bytes;
    uint32_t reserved;
    wchar_t path_preview[GRDR_MAX_PATH_WCHARS];
} GrdrDriverEventMessage;

typedef struct GrdrFloorEvalBodyWire {
    uint32_t action_bit;
    uint16_t agent_len;
    uint16_t target_len;
} GrdrFloorEvalBodyWire;

typedef struct GrdrDriverGlobals {
    PFLT_FILTER filter_handle;
    PFLT_PORT server_port;
    volatile PFLT_PORT client_port;
    volatile LONG daemon_pid;
    EX_RUNDOWN_REF client_rundown;
    FAST_MUTEX connect_lock;
    KSPIN_LOCK pid_lock;
    EX_PUSH_LOCK floor_lock;
    BOOLEAN notify_registered;
    BOOLEAN wfp_registered;
    uint32_t wfp_callout_id;
    HANDLE bfe_engine;
    volatile LONG active_state;
    volatile LONG fail_closed_on_fault;
    volatile LONG timer_armed;
    volatile LONG workitem_queued;
    KTIMER boot_reset_timer;
    KDPC boot_reset_dpc;
    PFLT_GENERIC_WORKITEM boot_workitem;
    KEVENT workitem_done_event;
    uint32_t tracked_pids[GRDR_MAX_TRACKED_PIDS];
    uint32_t tracked_pid_count;
    GrdrKernelFloorPattern floor_patterns[GRDR_MAX_FLOOR_PATTERNS];
    uint32_t floor_pattern_count;
    USHORT registry_path_len;
    wchar_t registry_path_buf[GRDR_MAX_PATH_WCHARS];
} GrdrDriverGlobals;

extern GrdrDriverGlobals g_grdr;
extern const uint8_t k_protocol_magic[8];
extern const GUID GRDR_WFP_CALLOUT_CONNECT_V4_GUID;

BOOLEAN GrdrIsPidTracked(_In_ uint32_t pid);
BOOLEAN GrdrSetPidTracked(_In_ uint32_t pid, _In_ BOOLEAN track);
VOID GrdrSeedDefaultFloorPatterns(VOID);
BOOLEAN GrdrEvaluateInKernelFloor(
    _In_ uint32_t action_bit,
    _In_opt_ PCUNICODE_STRING path,
    _Out_ PBOOLEAN is_protected_path
);
BOOLEAN GrdrCallerIsLocalSystem(VOID);
NTSTATUS GrdrConnectNotify(
    _In_ PFLT_PORT client_port,
    _In_opt_ PVOID server_port_cookie,
    _In_reads_bytes_opt_(size_of_context) PVOID connection_context,
    _In_ ULONG size_of_context,
    _Outptr_result_maybenull_ PVOID* connection_cookie
);
VOID GrdrDisconnectNotify(_In_opt_ PVOID connection_cookie);
NTSTATUS GrdrMessageNotify(
    _In_opt_ PVOID port_cookie,
    _In_reads_bytes_opt_(in_size) PVOID in_buf,
    _In_ ULONG in_size,
    _Out_writes_bytes_to_opt_(out_size, *ret_len) PVOID out_buf,
    _In_ ULONG out_size,
    _Out_ PULONG ret_len
);
NTSTATUS GrdrSendVerdictSync(
    _In_ uint32_t kind,
    _In_ uint32_t actor_pid,
    _In_ uint32_t target_pid,
    _In_opt_ PCUNICODE_STRING path,
    _Out_ PBOOLEAN deny_out
);

FLT_PREOP_CALLBACK_STATUS GrdrPreCreateCallback(
    _Inout_ PFLT_CALLBACK_DATA data,
    _In_ PCFLT_RELATED_OBJECTS flt_objects,
    _Outptr_result_maybenull_ PVOID* completion_context
);
FLT_PREOP_CALLBACK_STATUS GrdrPreSetInfoCallback(
    _Inout_ PFLT_CALLBACK_DATA data,
    _In_ PCFLT_RELATED_OBJECTS flt_objects,
    _Outptr_result_maybenull_ PVOID* completion_context
);
VOID GrdrProcessNotifyEx2(
    _Inout_ PEPROCESS process,
    _In_ HANDLE process_id,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO create_info
);
NTSTATUS GrdrRegisterWfpCallout(_In_ PDRIVER_OBJECT driver_object);
VOID GrdrUnregisterWfpCallout(VOID);

#endif
