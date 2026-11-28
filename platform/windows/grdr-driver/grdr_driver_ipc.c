// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#include "grdr_driver_internal.h"

static wchar_t GrdrFastFoldAsciiWchar(_In_ wchar_t ch) {
    return (ch >= L'A' && ch <= L'Z') ? (wchar_t)(ch + (L'a' - L'A')) : ch;
}

static BOOLEAN GrdrContainsCaseInsensitive(_In_ PCUNICODE_STRING hay, _In_ PCWSTR needle_w) {
    if (hay == NULL || hay->Buffer == NULL || needle_w == NULL) {
        return FALSE;
    }
    size_t ndl_chars = wcslen(needle_w);
    USHORT hay_chars = hay->Length / sizeof(wchar_t);
    if (ndl_chars == 0 || hay_chars < ndl_chars) {
        return FALSE;
    }
    for (size_t i = 0; i + ndl_chars <= hay_chars; ++i) {
        BOOLEAN matched = TRUE;
        for (size_t j = 0; j < ndl_chars; ++j) {
            if (GrdrFastFoldAsciiWchar(hay->Buffer[i + j]) != GrdrFastFoldAsciiWchar(needle_w[j])) {
                matched = FALSE;
                break;
            }
        }
        if (matched) {
            return TRUE;
        }
    }
    return FALSE;
}

VOID GrdrSeedDefaultFloorPatterns(VOID) {
    static const wchar_t* k_default_protected[] = {
        L"\\.ssh\\",
        L"\\.aws\\",
        L"\\.kube\\",
        L"\\.gnupg\\",
        L"\\.grdr\\"
    };
    FltAcquirePushLockExclusive(&g_grdr.floor_lock);
    g_grdr.floor_pattern_count = 0;
    for (uint32_t i = 0; i < ARRAYSIZE(k_default_protected) && i < GRDR_MAX_FLOOR_PATTERNS; ++i) {
        g_grdr.floor_patterns[i].action_bit = 0xFFFFFFFFu;
        g_grdr.floor_patterns[i].verdict = GRDR_VERDICT_DENY;
        wcsncpy_s(g_grdr.floor_patterns[i].substring, 64u, k_default_protected[i], _TRUNCATE);
        g_grdr.floor_pattern_count++;
    }
    FltReleasePushLock(&g_grdr.floor_lock);
}

BOOLEAN GrdrIsPidTracked(_In_ uint32_t pid) {
    if (pid == 0) {
        return FALSE;
    }
    KIRQL old_irql;
    KeAcquireSpinLock(&g_grdr.pid_lock, &old_irql);
    BOOLEAN found = FALSE;
    for (uint32_t i = 0; i < g_grdr.tracked_pid_count; ++i) {
        if (g_grdr.tracked_pids[i] == pid) {
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_grdr.pid_lock, old_irql);
    return found;
}

BOOLEAN GrdrSetPidTracked(_In_ uint32_t pid, _In_ BOOLEAN track) {
    if (pid == 0) {
        return FALSE;
    }
    KIRQL old_irql;
    KeAcquireSpinLock(&g_grdr.pid_lock, &old_irql);
    uint32_t count = g_grdr.tracked_pid_count;
    BOOLEAN ok = TRUE;
    if (track) {
        for (uint32_t i = 0; i < count; ++i) {
            if (g_grdr.tracked_pids[i] == pid) {
                KeReleaseSpinLock(&g_grdr.pid_lock, old_irql);
                return TRUE;
            }
        }
        if (count < GRDR_MAX_TRACKED_PIDS) {
            g_grdr.tracked_pids[count] = pid;
            g_grdr.tracked_pid_count = count + 1u;
        } else {
            ok = FALSE;
        }
    } else {
        for (uint32_t i = 0; i < count; ++i) {
            if (g_grdr.tracked_pids[i] == pid) {
                g_grdr.tracked_pids[i] = g_grdr.tracked_pids[count - 1u];
                g_grdr.tracked_pids[count - 1u] = 0;
                g_grdr.tracked_pid_count = count - 1u;
                break;
            }
        }
    }
    KeReleaseSpinLock(&g_grdr.pid_lock, old_irql);
    return ok;
}

BOOLEAN GrdrEvaluateInKernelFloor(
    _In_ uint32_t action_bit,
    _In_opt_ PCUNICODE_STRING path,
    _Out_ PBOOLEAN is_protected_path
) {
    *is_protected_path = FALSE;
    if (path == NULL || path->Buffer == NULL || path->Length == 0) {
        return FALSE;
    }
    FltAcquirePushLockShared(&g_grdr.floor_lock);
    BOOLEAN deny = FALSE;
    for (uint32_t i = 0; i < g_grdr.floor_pattern_count; ++i) {
        if ((g_grdr.floor_patterns[i].action_bit & action_bit) == 0) {
            continue;
        }
        if (GrdrContainsCaseInsensitive(path, g_grdr.floor_patterns[i].substring)) {
            *is_protected_path = TRUE;
            if (g_grdr.floor_patterns[i].verdict == GRDR_VERDICT_DENY) {
                deny = TRUE;
                break;
            }
        }
    }
    FltReleasePushLock(&g_grdr.floor_lock);
    return deny;
}

NTSTATUS GrdrConnectNotify(
    _In_ PFLT_PORT client_port,
    _In_opt_ PVOID server_port_cookie,
    _In_reads_bytes_opt_(size_of_context) PVOID connection_context,
    _In_ ULONG size_of_context,
    _Outptr_result_maybenull_ PVOID* connection_cookie
) {
    UNREFERENCED_PARAMETER(server_port_cookie);
    UNREFERENCED_PARAMETER(connection_context);
    UNREFERENCED_PARAMETER(size_of_context);
    if (connection_cookie != NULL) {
        *connection_cookie = NULL;
    }
    if (!GrdrCallerIsLocalSystem()) {
        return STATUS_ACCESS_DENIED;
    }
    ExAcquireFastMutex(&g_grdr.connect_lock);
    if (g_grdr.client_port != NULL) {
        ExReleaseFastMutex(&g_grdr.connect_lock);
        return STATUS_CONNECTION_ACTIVE;
    }
    ExReInitializeRundownProtection(&g_grdr.client_rundown);
    InterlockedExchange(&g_grdr.daemon_pid, (LONG)HandleToULong(PsGetCurrentProcessId()));
    InterlockedExchangePointer((volatile PVOID*)&g_grdr.client_port, client_port);
    ExReleaseFastMutex(&g_grdr.connect_lock);
    return STATUS_SUCCESS;
}

VOID GrdrDisconnectNotify(_In_opt_ PVOID connection_cookie) {
    UNREFERENCED_PARAMETER(connection_cookie);
    ExAcquireFastMutex(&g_grdr.connect_lock);
    PFLT_PORT port = (PFLT_PORT)InterlockedExchangePointer((volatile PVOID*)&g_grdr.client_port, NULL);
    InterlockedExchange(&g_grdr.daemon_pid, 0);
    ExWaitForRundownProtectionRelease(&g_grdr.client_rundown);
    if (port != NULL) {
        FltCloseClientPort(g_grdr.filter_handle, &port);
    }
    ExReleaseFastMutex(&g_grdr.connect_lock);
}

static NTSTATUS GrdrHandleFloorEvalMessage(
    _In_reads_bytes_(in_len) const uint8_t* kernel_in,
    _In_ ULONG in_len,
    _Out_writes_bytes_(out_size) PVOID out_buf,
    _In_ ULONG out_size,
    _Out_ PULONG ret_len
) {
    if (out_buf == NULL || out_size < sizeof(GrdrDriverVerdictReply)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    ULONG min_bytes = (ULONG)(sizeof(GrdrDriverProtocolHeader) + sizeof(GrdrFloorEvalBodyWire));
    if (in_len < min_bytes) {
        return STATUS_INVALID_PARAMETER;
    }
    const GrdrFloorEvalBodyWire* body = (const GrdrFloorEvalBodyWire*)(kernel_in + sizeof(GrdrDriverProtocolHeader));
    const GrdrDriverProtocolHeader* hdr = (const GrdrDriverProtocolHeader*)kernel_in;
    ULONG expected = min_bytes + body->agent_len + body->target_len;
    ULONG body_declared = (ULONG)sizeof(GrdrFloorEvalBodyWire) + body->agent_len + body->target_len;
    if (expected > in_len || body_declared != hdr->payload_len || body->target_len >= GRDR_MAX_PATH_WCHARS) {
        return STATUS_INVALID_PARAMETER;
    }
    const uint8_t* target_utf8 = kernel_in + min_bytes + body->agent_len;
    wchar_t wtarget[GRDR_MAX_PATH_WCHARS] = { 0 };
    for (USHORT i = 0; i < body->target_len; ++i) {
        wtarget[i] = (wchar_t)target_utf8[i];
    }
    UNICODE_STRING target_uc;
    target_uc.Buffer = wtarget;
    target_uc.Length = (USHORT)(body->target_len * sizeof(wchar_t));
    target_uc.MaximumLength = (USHORT)sizeof(wtarget);

    BOOLEAN is_prot = FALSE;
    BOOLEAN deny = GrdrEvaluateInKernelFloor(body->action_bit, &target_uc, &is_prot);

    GrdrDriverVerdictReply reply = { 0 };
    RtlCopyMemory(reply.header.magic, k_protocol_magic, sizeof(k_protocol_magic));
    reply.header.version = GRDR_DRIVER_PROTOCOL_VERSION;
    reply.header.message_kind = GRDR_MSG_FLOOR_VERDICT;
    reply.header.reply_deadline_ms = GRDR_DRIVER_REPLY_DEADLINE_MS;
    reply.verdict = deny ? GRDR_VERDICT_DENY : GRDR_VERDICT_ALLOW;

    __try {
        if (ExGetPreviousMode() != KernelMode) {
            ProbeForWrite(out_buf, sizeof(GrdrDriverVerdictReply), 1);
        }
        RtlCopyMemory(out_buf, &reply, sizeof(reply));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    if (ret_len != NULL) {
        *ret_len = sizeof(reply);
    }
    return STATUS_SUCCESS;
}

NTSTATUS GrdrMessageNotify(
    _In_opt_ PVOID port_cookie,
    _In_reads_bytes_opt_(in_size) PVOID in_buf,
    _In_ ULONG in_size,
    _Out_writes_bytes_to_opt_(out_size, *ret_len) PVOID out_buf,
    _In_ ULONG out_size,
    _Out_ PULONG ret_len
) {
    UNREFERENCED_PARAMETER(port_cookie);
    if (ret_len != NULL) {
        *ret_len = 0;
    }
    ULONG max_msg = (ULONG)(sizeof(GrdrDriverProtocolHeader) + GRDR_MAX_DRIVER_PAYLOAD_LEN);
    if (in_buf == NULL || in_size < sizeof(GrdrDriverProtocolHeader) || in_size > max_msg) {
        return STATUS_INVALID_PARAMETER;
    }

    uint8_t* kbuf = (uint8_t*)ExAllocatePool2(POOL_FLAG_PAGED, in_size, GRDR_POOL_TAG);
    if (kbuf == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    NTSTATUS copy_status = STATUS_SUCCESS;
    __try {
        if (ExGetPreviousMode() != KernelMode) {
            ProbeForRead(in_buf, in_size, 1);
        }
        RtlCopyMemory(kbuf, in_buf, in_size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        copy_status = GetExceptionCode();
    }
    if (!NT_SUCCESS(copy_status)) {
        ExFreePoolWithTag(kbuf, GRDR_POOL_TAG);
        return copy_status;
    }

    const GrdrDriverProtocolHeader* hdr = (const GrdrDriverProtocolHeader*)kbuf;
    if (!RtlEqualMemory(hdr->magic, k_protocol_magic, sizeof(k_protocol_magic))
        || hdr->version != GRDR_DRIVER_PROTOCOL_VERSION
        || hdr->payload_len > GRDR_MAX_DRIVER_PAYLOAD_LEN
        || hdr->reply_deadline_ms == 0u
        || hdr->reply_deadline_ms > 5000u
        || (in_size - sizeof(GrdrDriverProtocolHeader)) < hdr->payload_len) {
        ExFreePoolWithTag(kbuf, GRDR_POOL_TAG);
        return STATUS_INVALID_PARAMETER;
    }

    NTSTATUS status = STATUS_INVALID_PARAMETER;
    if (hdr->message_kind == GRDR_MSG_TRACKED_PID_SYNC) {
        if (in_size >= sizeof(GrdrTrackedPidSync) && hdr->payload_len == (sizeof(uint32_t) * 2u)) {
            const GrdrTrackedPidSync* upd = (const GrdrTrackedPidSync*)kbuf;
            if (GrdrSetPidTracked(upd->pid, upd->add_flag != 0)) {
                status = STATUS_SUCCESS;
            } else {
                status = STATUS_INSUFFICIENT_RESOURCES;
            }
        }
    } else if (hdr->message_kind == GRDR_MSG_FLOOR_VERDICT) {
        status = GrdrHandleFloorEvalMessage(kbuf, in_size, out_buf, out_size, ret_len);
    }

    ExFreePoolWithTag(kbuf, GRDR_POOL_TAG);
    return status;
}

static BOOLEAN GrdrReplyIsValid(_In_ const GrdrDriverVerdictReply* reply, _In_ ULONG reply_len) {
    if (reply_len < sizeof(GrdrDriverVerdictReply)) {
        return FALSE;
    }
    if (!RtlEqualMemory(reply->header.magic, k_protocol_magic, sizeof(k_protocol_magic))) {
        return FALSE;
    }
    return reply->header.version == GRDR_DRIVER_PROTOCOL_VERSION;
}

static VOID GrdrPopulatePath(_Out_ GrdrDriverEventMessage* msg, _In_opt_ PCUNICODE_STRING path) {
    RtlZeroMemory(msg->path_preview, sizeof(msg->path_preview));
    msg->path_bytes = 0;
    if (path == NULL || path->Buffer == NULL || path->Length == 0) {
        return;
    }
    USHORT max_bytes = (USHORT)((GRDR_MAX_PATH_WCHARS - 1u) * sizeof(wchar_t));
    USHORT copy_bytes = (path->Length > max_bytes) ? max_bytes : path->Length;
    RtlCopyMemory(msg->path_preview, path->Buffer, copy_bytes);
    msg->path_bytes = copy_bytes;
}

NTSTATUS GrdrSendVerdictSync(
    _In_ uint32_t kind,
    _In_ uint32_t actor_pid,
    _In_ uint32_t target_pid,
    _In_opt_ PCUNICODE_STRING path,
    _Out_ PBOOLEAN deny_out
) {
    *deny_out = FALSE;
    if (!ExAcquireRundownProtection(&g_grdr.client_rundown)) {
        return STATUS_PORT_DISCONNECTED;
    }
    PFLT_PORT local_port = (PFLT_PORT)InterlockedCompareExchangePointer((volatile PVOID*)&g_grdr.client_port, NULL, NULL);
    if (local_port == NULL) {
        ExReleaseRundownProtection(&g_grdr.client_rundown);
        return STATUS_PORT_DISCONNECTED;
    }

    GrdrDriverEventMessage msg = { 0 };
    RtlCopyMemory(msg.header.magic, k_protocol_magic, sizeof(k_protocol_magic));
    msg.header.version = GRDR_DRIVER_PROTOCOL_VERSION;
    msg.header.message_kind = kind;
    msg.actor_pid = actor_pid;
    msg.target_pid = target_pid;
    GrdrPopulatePath(&msg, path);
    msg.header.payload_len = (uint32_t)(sizeof(msg.actor_pid) + sizeof(msg.target_pid)
        + sizeof(msg.path_bytes) + sizeof(msg.reserved) + msg.path_bytes);
    msg.header.reply_deadline_ms = GRDR_DRIVER_REPLY_DEADLINE_MS;

    GrdrDriverVerdictReply reply = { 0 };
    ULONG reply_len = sizeof(reply);
    LARGE_INTEGER timeout;
    timeout.QuadPart = -((LONGLONG)GRDR_DRIVER_REPLY_DEADLINE_MS * 10000LL);

    NTSTATUS status = FltSendMessage(
        g_grdr.filter_handle,
        &local_port,
        &msg,
        sizeof(GrdrDriverProtocolHeader) + msg.header.payload_len,
        &reply,
        &reply_len,
        &timeout
    );
    ExReleaseRundownProtection(&g_grdr.client_rundown);

    if (status == STATUS_TIMEOUT) {
        return STATUS_IO_TIMEOUT;
    }
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (!GrdrReplyIsValid(&reply, reply_len)) {
        return STATUS_UNSUCCESSFUL;
    }
    if (reply.verdict == GRDR_VERDICT_DENY) {
        *deny_out = TRUE;
    }
    return STATUS_SUCCESS;
}
