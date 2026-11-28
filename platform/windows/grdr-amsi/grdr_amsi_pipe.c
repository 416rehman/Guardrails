// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#include "grdr_amsi_internal.h"

static BOOL grdr_is_valid_amsi_pipe_name(const wchar_t* pipe_name) {
    if (pipe_name == NULL || wcsncmp(pipe_name, L"\\\\.\\pipe\\", 9) != 0) {
        return FALSE;
    }
    if (pipe_name[9] == L'\0' || wcsstr(pipe_name, L"..") != NULL) {
        return FALSE;
    }
    return TRUE;
}

static BOOL grdr_is_valid_global_map_name(const wchar_t* map_name) {
    if (map_name == NULL || wcsncmp(map_name, L"Global\\", 7) != 0) {
        return FALSE;
    }
    if (map_name[7] == L'\0' || wcschr(map_name + 7, L'\\') != NULL || wcsstr(map_name, L"..") != NULL) {
        return FALSE;
    }
    return TRUE;
}

static BOOL grdr_pid_in_agent_lineage(uint32_t pid) {
    wchar_t map_name[256] = { 0 };
    grdr_read_config_wstr(L"AmsiLineageMapName", GRDR_AMSI_DEFAULT_MAP, map_name, 256u);
    if (!grdr_is_valid_global_map_name(map_name)) {
        wcsncpy_s(map_name, 256u, GRDR_AMSI_DEFAULT_MAP, _TRUNCATE);
    }

    HANDLE mapping = OpenFileMappingW(FILE_MAP_READ, FALSE, map_name);
    if (mapping == NULL) {
        return FALSE;
    }
    const void* view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, GRDR_AMSI_BITMAP_BYTES);
    BOOL match = FALSE;
    if (view != NULL) {
        MEMORY_BASIC_INFORMATION mbi = { 0 };
        if (VirtualQuery(view, &mbi, sizeof(mbi)) == sizeof(mbi)
            && mbi.RegionSize >= (SIZE_T)GRDR_AMSI_BITMAP_BYTES) {
            const uint8_t* bits = (const uint8_t*)view;
            uint32_t idx = pid % GRDR_AMSI_BITMAP_BITS;
            match = ((bits[idx / 8u] >> (idx % 8u)) & 1u) != 0;
        }
        UnmapViewOfFile(view);
    }
    CloseHandle(mapping);
    return match;
}

static BOOL grdr_verify_scm_daemon_pid(ULONG server_pid) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (scm == NULL) {
        return TRUE;
    }
    SC_HANDLE svc = OpenServiceW(scm, GRDR_DAEMON_SERVICE_W, SERVICE_QUERY_STATUS);
    if (svc == NULL) {
        DWORD err = GetLastError();
        CloseServiceHandle(scm);
        return (err == ERROR_SERVICE_DOES_NOT_EXIST);
    }
    SERVICE_STATUS_PROCESS ssp = { 0 };
    DWORD needed = 0;
    BOOL matched = FALSE;
    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, (DWORD)sizeof(ssp), &needed)) {
        matched = (ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0
            && ssp.dwProcessId == server_pid);
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return matched;
}

static BOOL grdr_verify_system_pipe_server(HANDLE pipe) {
    ULONG server_pid = 0;
    if (!GetNamedPipeServerProcessId(pipe, &server_pid) || server_pid == 0) {
        return FALSE;
    }

    PSID owner_sid = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    DWORD sec_rc = GetSecurityInfo(
        pipe,
        SE_KERNEL_OBJECT,
        OWNER_SECURITY_INFORMATION,
        &owner_sid,
        NULL,
        NULL,
        NULL,
        &sd
    );
    BOOL is_system_owner = (sec_rc == ERROR_SUCCESS && owner_sid != NULL
        && IsWellKnownSid(owner_sid, WinLocalSystemSid));
    if (sd != NULL) {
        LocalFree(sd);
    }
    if (!is_system_owner) {
        return FALSE;
    }
    return grdr_verify_scm_daemon_pid(server_pid);
}

static BOOL grdr_wait_overlapped(HANDLE pipe, OVERLAPPED* ov, DWORD* transferred_out) {
    DWORD wait_rc = WaitForSingleObject(ov->hEvent, GRDR_AMSI_TIMEOUT_MS);
    if (wait_rc != WAIT_OBJECT_0) {
        (void)CancelIoEx(pipe, ov);
        DWORD dummy = 0;
        (void)GetOverlappedResult(pipe, ov, &dummy, TRUE);
        return FALSE;
    }
    return GetOverlappedResult(pipe, ov, transferred_out, FALSE);
}

static BOOL grdr_write_all_overlapped(HANDLE pipe, const void* buf, uint32_t len, HANDLE ev) {
    const uint8_t* cursor = (const uint8_t*)buf;
    uint32_t remaining = len;
    while (remaining > 0) {
        ResetEvent(ev);
        OVERLAPPED ov = { 0 };
        ov.hEvent = ev;
        DWORD chunk = 0;
        if (!WriteFile(pipe, cursor, remaining, &chunk, &ov)) {
            if (GetLastError() != ERROR_IO_PENDING) {
                return FALSE;
            }
            if (!grdr_wait_overlapped(pipe, &ov, &chunk)) {
                return FALSE;
            }
        }
        if (chunk == 0 || chunk > remaining) {
            return FALSE;
        }
        cursor += chunk;
        remaining -= chunk;
    }
    return TRUE;
}

static BOOL grdr_read_exact_overlapped(HANDLE pipe, void* buf, uint32_t len, HANDLE ev) {
    uint8_t* cursor = (uint8_t*)buf;
    uint32_t remaining = len;
    while (remaining > 0) {
        ResetEvent(ev);
        OVERLAPPED ov = { 0 };
        ov.hEvent = ev;
        DWORD chunk = 0;
        if (!ReadFile(pipe, cursor, remaining, &chunk, &ov)) {
            if (GetLastError() != ERROR_IO_PENDING) {
                return FALSE;
            }
            if (!grdr_wait_overlapped(pipe, &ov, &chunk)) {
                return FALSE;
            }
        }
        if (chunk == 0 || chunk > remaining) {
            return FALSE;
        }
        cursor += chunk;
        remaining -= chunk;
    }
    return TRUE;
}

static BOOL grdr_copy_untrusted_buffer_seh(
    const void* src,
    void* dst,
    uint32_t length_bytes
) {
#ifdef _MSC_VER
    __try {
        CopyMemory(dst, src, length_bytes);
        return TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
#else
    CopyMemory(dst, src, length_bytes);
    return TRUE;
#endif
}

static uint32_t grdr_scan_buffer_inner(const void* buffer, uint32_t length_bytes) {
    uint32_t current_pid = GetCurrentProcessId();
    if (!grdr_pid_in_agent_lineage(current_pid)) {
        return AMSI_RESULT_NOT_DETECTED;
    }
    if (buffer == NULL || length_bytes == 0u || length_bytes > GRDR_AMSI_MAX_PAYLOAD) {
        return AMSI_RESULT_NOT_DETECTED;
    }

    void* staging = HeapAlloc(GetProcessHeap(), 0, length_bytes);
    if (staging == NULL) {
        return AMSI_RESULT_NOT_DETECTED;
    }
    if (!grdr_copy_untrusted_buffer_seh(buffer, staging, length_bytes)) {
        HeapFree(GetProcessHeap(), 0, staging);
        grdr_record_fault_and_trip_if_needed();
        return AMSI_RESULT_NOT_DETECTED;
    }

    wchar_t pipe_name[256] = { 0 };
    grdr_read_config_wstr(L"AmsiPipeName", GRDR_AMSI_DEFAULT_PIPE, pipe_name, 256u);
    if (!grdr_is_valid_amsi_pipe_name(pipe_name)) {
        wcsncpy_s(pipe_name, 256u, GRDR_AMSI_DEFAULT_PIPE, _TRUNCATE);
    }

    uint32_t verdict = AMSI_RESULT_NOT_DETECTED;
    HANDLE pipe = INVALID_HANDLE_VALUE;
    HANDLE ev = NULL;
    do {
        if (!WaitNamedPipeW(pipe_name, GRDR_AMSI_TIMEOUT_MS)) {
            break;
        }
        pipe = CreateFileW(
            pipe_name,
            GENERIC_READ | GENERIC_WRITE,
            0,
            NULL,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | FILE_FLAG_OVERLAPPED,
            NULL
        );
        if (pipe == INVALID_HANDLE_VALUE) {
            break;
        }
        if (!grdr_verify_system_pipe_server(pipe)) {
            grdr_record_fault_and_trip_if_needed();
            break;
        }
        ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ev == NULL) {
            break;
        }
        GrdrAmsiForwardHeader hdr = { GRDR_AMSI_MAGIC, current_pid, length_bytes };
        uint32_t reply = 0;
        if (grdr_write_all_overlapped(pipe, &hdr, (uint32_t)sizeof(hdr), ev)
            && grdr_write_all_overlapped(pipe, staging, length_bytes, ev)
            && grdr_read_exact_overlapped(pipe, &reply, (uint32_t)sizeof(reply), ev)) {
            if (reply == 1u) {
                verdict = AMSI_RESULT_DETECTED;
            }
        } else {
            grdr_record_fault_and_trip_if_needed();
        }
    } while (0);

    if (ev != NULL) {
        CloseHandle(ev);
    }
    if (pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(pipe);
    }
    SecureZeroMemory(staging, length_bytes);
    HeapFree(GetProcessHeap(), 0, staging);
    return verdict;
}

uint32_t __stdcall GrdrAmsiScanBuffer(
    const void* buffer,
    uint32_t length_bytes,
    const wchar_t* content_name
) {
    (void)content_name;
    if (InterlockedCompareExchange(&g_circuit_open, 0, 0) != 0) {
        return AMSI_RESULT_NOT_DETECTED;
    }
    return grdr_scan_buffer_inner(buffer, length_bytes);
}
