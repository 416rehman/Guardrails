// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

/*
 * Opt-in WSL2 Plugin DLL (grdr-wsl.dll).
 * Registered under HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss\Plugins.
 *
 * Security invariants:
 * - Zero text parsing in C plugin; JSON/YAML rules stay inside host daemon/engine.
 * - Enrollment token handed to guest sensor ONLY via stdin pipe (never argv or env).
 * - Verifies guest binary execution BEFORE consuming single-use token; non-blocking & fail-open.
 * - Guest binary path and enroll pipe derive from brand manifest / HKLM config.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <wchar.h>

#ifndef GRDR_BRAND_NS
#define GRDR_BRAND_NS "grdr"
#endif
#ifndef GRDR_BRAND_NS_W
#define GRDR_BRAND_NS_W L"grdr"
#endif
#ifndef GRDR_PRODUCT_NAME_W
#define GRDR_PRODUCT_NAME_W L"Guardrails ADR"
#endif

#define GRDR_WSL_GUEST_BIN_DEF "/usr/local/libexec/" GRDR_BRAND_NS "/wsl-guest"
#define GRDR_WSL_ENROLL_PIPE_DEF L"\\\\.\\pipe\\" GRDR_BRAND_NS_W L"-wsl-enroll"
#define GRDR_WSL_CFG_SUBKEY L"SOFTWARE\\" GRDR_PRODUCT_NAME_W L"\\Config"
#define GRDR_MAX_ENROLL_TOKEN 256u
#define GRDR_MAX_GUEST_PATH 512u
#define GRDR_WSL_PIPE_TIMEOUT_MS 500u
#define GRDR_MAX_ACTIVE_SESSIONS 16u

typedef struct WSLSessionInformation {
    uint32_t session_id;
    uint32_t vm_id;
} WSLSessionInformation;

typedef struct WSLVmCreationSettings {
    const wchar_t* custom_config_path;
} WSLVmCreationSettings;

typedef struct WSLDistributionInformation {
    const wchar_t* name;
    const wchar_t* package_family_name;
    uint32_t pid_namespace;
} WSLDistributionInformation;

typedef struct WSLPluginHooksV1 {
    HRESULT (CALLBACK* on_vm_started)(const WSLSessionInformation* session, const WSLVmCreationSettings* settings);
    HRESULT (CALLBACK* on_vm_stopping)(const WSLSessionInformation* session);
    HRESULT (CALLBACK* on_distribution_started)(const WSLSessionInformation* session, const WSLDistributionInformation* distro);
    HRESULT (CALLBACK* on_distribution_stopping)(const WSLSessionInformation* session, const WSLDistributionInformation* distro);
    HRESULT (CALLBACK* on_distribution_registered)(const WSLSessionInformation* session, const WSLDistributionInformation* distro);
    HRESULT (CALLBACK* on_distribution_unregistered)(const WSLSessionInformation* session, const WSLDistributionInformation* distro);
} WSLPluginHooksV1;

typedef HRESULT (CALLBACK* PFN_EXECUTE_BINARY)(
    uint32_t session_id,
    const char* path,
    const char* const* argv,
    HANDLE* socket_handle
);

typedef struct WSLPluginAPIV1 {
    struct {
        uint32_t major;
        uint32_t minor;
        uint32_t revision;
    } version;
    PFN_EXECUTE_BINARY execute_binary;
    HRESULT (CALLBACK* plugin_error)(const wchar_t* message);
} WSLPluginAPIV1;

static WSLPluginAPIV1 g_wsl_api = { 0 };
static CRITICAL_SECTION g_session_lock;
static LONG g_lock_init = 0;
static uint32_t g_enrolled_sessions[GRDR_MAX_ACTIVE_SESSIONS] = { 0 };
static uint32_t g_next_evict_idx = 0;

static void grdr_ensure_lock(void) {
    if (InterlockedCompareExchange(&g_lock_init, 1, 0) == 0) {
        InitializeCriticalSection(&g_session_lock);
        InterlockedExchange(&g_lock_init, 2);
    }
    while (InterlockedCompareExchange(&g_lock_init, 2, 2) != 2) {
        SwitchToThread();
    }
}

static BOOL grdr_is_session_enrolled(uint32_t session_id) {
    if (session_id == 0) {
        return FALSE;
    }
    grdr_ensure_lock();
    EnterCriticalSection(&g_session_lock);
    BOOL found = FALSE;
    for (uint32_t i = 0; i < GRDR_MAX_ACTIVE_SESSIONS; ++i) {
        if (g_enrolled_sessions[i] == session_id) {
            found = TRUE;
            break;
        }
    }
    LeaveCriticalSection(&g_session_lock);
    return found;
}

static void grdr_mark_session_enrolled(uint32_t session_id) {
    if (session_id == 0) {
        return;
    }
    grdr_ensure_lock();
    EnterCriticalSection(&g_session_lock);
    for (uint32_t i = 0; i < GRDR_MAX_ACTIVE_SESSIONS; ++i) {
        if (g_enrolled_sessions[i] == 0 || g_enrolled_sessions[i] == session_id) {
            g_enrolled_sessions[i] = session_id;
            LeaveCriticalSection(&g_session_lock);
            return;
        }
    }
    g_enrolled_sessions[g_next_evict_idx] = session_id;
    g_next_evict_idx = (g_next_evict_idx + 1u) % GRDR_MAX_ACTIVE_SESSIONS;
    LeaveCriticalSection(&g_session_lock);
}

static void grdr_clear_session_enrolled(uint32_t session_id) {
    if (session_id == 0) {
        return;
    }
    grdr_ensure_lock();
    EnterCriticalSection(&g_session_lock);
    for (uint32_t i = 0; i < GRDR_MAX_ACTIVE_SESSIONS; ++i) {
        if (g_enrolled_sessions[i] == session_id) {
            g_enrolled_sessions[i] = 0;
        }
    }
    LeaveCriticalSection(&g_session_lock);
}

static void grdr_read_config_pipe(wchar_t* out_buf, DWORD out_wchars) {
    DWORD bytes = out_wchars * (DWORD)sizeof(wchar_t);
    if (RegGetValueW(
            HKEY_LOCAL_MACHINE,
            GRDR_WSL_CFG_SUBKEY,
            L"WslEnrollPipeName",
            RRF_RT_REG_SZ,
            NULL,
            out_buf,
            &bytes
        ) == ERROR_SUCCESS
        && out_buf[0] != L'\0') {
        out_buf[out_wchars - 1u] = L'\0';
        if (wcsncmp(out_buf, L"\\\\.\\pipe\\", 9) == 0 && wcsstr(out_buf, L"..") == NULL) {
            return;
        }
    }
    wcsncpy_s(out_buf, out_wchars, GRDR_WSL_ENROLL_PIPE_DEF, _TRUNCATE);
}

static void grdr_read_config_guest_bin(char* out_buf, size_t out_cap) {
    wchar_t wide[GRDR_MAX_GUEST_PATH] = { 0 };
    DWORD bytes = (DWORD)sizeof(wide);
    if (RegGetValueW(
            HKEY_LOCAL_MACHINE,
            GRDR_WSL_CFG_SUBKEY,
            L"WslGuestPath",
            RRF_RT_REG_SZ,
            NULL,
            wide,
            &bytes
        ) == ERROR_SUCCESS
        && wide[0] != L'\0') {
        int conv = WideCharToMultiByte(CP_UTF8, 0, wide, -1, out_buf, (int)out_cap, NULL, NULL);
        if (conv > 1 && out_buf[0] == '/') {
            out_buf[out_cap - 1u] = '\0';
            return;
        }
    }
    strncpy_s(out_buf, out_cap, GRDR_WSL_GUEST_BIN_DEF, _TRUNCATE);
}

static BOOL grdr_verify_system_pipe_server(HANDLE pipe) {
    ULONG server_pid = 0;
    if (!GetNamedPipeServerProcessId(pipe, &server_pid) || server_pid == 0) {
        return FALSE;
    }
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, server_pid);
    if (proc == NULL) {
        return FALSE;
    }
    HANDLE token = NULL;
    BOOL ok = FALSE;
    if (OpenProcessToken(proc, TOKEN_QUERY, &token)) {
        uint8_t sid_buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
        DWORD ret_len = 0;
        if (GetTokenInformation(token, TokenUser, sid_buf, sizeof(sid_buf), &ret_len)) {
            PTOKEN_USER tu = (PTOKEN_USER)sid_buf;
            ok = IsWellKnownSid(tu->User.Sid, WinLocalSystemSid);
        }
        CloseHandle(token);
    }
    CloseHandle(proc);
    return ok;
}

static void grdr_fetch_single_use_token(char* out_buf, size_t out_cap, DWORD* out_len) {
    *out_len = 0;
    if (out_cap < 2u || out_cap > GRDR_MAX_ENROLL_TOKEN) {
        return;
    }
    wchar_t pipe_name[256];
    grdr_read_config_pipe(pipe_name, 256u);
    if (!WaitNamedPipeW(pipe_name, GRDR_WSL_PIPE_TIMEOUT_MS)) {
        return;
    }
    HANDLE pipe = CreateFileW(
        pipe_name,
        GENERIC_READ,
        0,
        NULL,
        OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | FILE_FLAG_OVERLAPPED,
        NULL
    );
    if (pipe == INVALID_HANDLE_VALUE) {
        return;
    }
    if (!grdr_verify_system_pipe_server(pipe)) {
        CloseHandle(pipe);
        return;
    }

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (ev == NULL) {
        CloseHandle(pipe);
        return;
    }

    DWORD total_read = 0;
    BOOL read_ok = TRUE;
    while (total_read < (DWORD)out_cap) {
        ResetEvent(ev);
        OVERLAPPED ov = { 0 };
        ov.hEvent = ev;
        DWORD chunk = 0;
        if (!ReadFile(pipe, out_buf + total_read, (DWORD)(out_cap - total_read), &chunk, &ov)) {
            DWORD err = GetLastError();
            if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) {
                break;
            }
            if (err != ERROR_IO_PENDING) {
                read_ok = FALSE;
                break;
            }
            if (WaitForSingleObject(ev, GRDR_WSL_PIPE_TIMEOUT_MS) != WAIT_OBJECT_0) {
                (void)CancelIoEx(pipe, &ov);
                DWORD dummy = 0;
                (void)GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                read_ok = FALSE;
                break;
            }
            if (!GetOverlappedResult(pipe, &ov, &chunk, FALSE)) {
                DWORD ov_err = GetLastError();
                if (ov_err == ERROR_BROKEN_PIPE || ov_err == ERROR_HANDLE_EOF) {
                    break;
                }
                read_ok = FALSE;
                break;
            }
        }
        if (chunk == 0) {
            break;
        }
        total_read += chunk;
    }

    CloseHandle(ev);
    CloseHandle(pipe);

    if (!read_ok || total_read == 0 || total_read >= (DWORD)out_cap) {
        SecureZeroMemory(out_buf, out_cap);
        *out_len = 0;
        return;
    }
    out_buf[total_read] = '\0';
    *out_len = total_read;
}

static BOOL grdr_verify_guest_binary(uint32_t session_id, const char* guest_bin) {
    if (guest_bin == NULL || guest_bin[0] != '/' || strstr(guest_bin, "..") != NULL) {
        return FALSE;
    }
    for (size_t i = 0; guest_bin[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)guest_bin[i];
        if (c < 0x20u || c == 0x7fu || c == ' ' || c == '\t') {
            return FALSE;
        }
    }
    const char* test_argv[] = {
        "/bin/sh",
        "-c",
        "/usr/bin/test -x \"$1\" && printf GRDR_OK",
        "grdr",
        guest_bin,
        NULL
    };
    HANDLE probe_sock = INVALID_HANDLE_VALUE;
    HRESULT hr = g_wsl_api.execute_binary(session_id, "/bin/sh", test_argv, &probe_sock);
    if (FAILED(hr) || probe_sock == INVALID_HANDLE_VALUE || probe_sock == NULL) {
        return FALSE;
    }
    char out_buf[16] = { 0 };
    DWORD total = 0;
    while (total < 7u) {
        DWORD chunk = 0;
        if (!ReadFile(probe_sock, out_buf + total, (DWORD)(sizeof(out_buf) - 1u - total), &chunk, NULL)
            || chunk == 0u) {
            break;
        }
        total += chunk;
    }
    CloseHandle(probe_sock);
    out_buf[total] = '\0';
    return strcmp(out_buf, "GRDR_OK") == 0;
}

static void grdr_try_enroll_session(uint32_t session_id) {
    if (session_id == 0 || g_wsl_api.execute_binary == NULL) {
        return;
    }
    if (grdr_is_session_enrolled(session_id)) {
        return;
    }

    char guest_bin[GRDR_MAX_GUEST_PATH] = { 0 };
    grdr_read_config_guest_bin(guest_bin, sizeof(guest_bin));
    if (!grdr_verify_guest_binary(session_id, guest_bin)) {
        if (g_wsl_api.plugin_error != NULL) {
            (void)g_wsl_api.plugin_error(L"WSL guest sensor binary missing or non-executable");
        }
        return;
    }

    const char* guest_argv[] = { guest_bin, "--enroll-stdin", NULL };
    HANDLE guest_socket = INVALID_HANDLE_VALUE;
    HRESULT hr = g_wsl_api.execute_binary(session_id, guest_bin, guest_argv, &guest_socket);
    if (FAILED(hr) || guest_socket == INVALID_HANDLE_VALUE || guest_socket == NULL) {
        return;
    }

    char token_buf[GRDR_MAX_ENROLL_TOKEN] = { 0 };
    DWORD token_len = 0;
    grdr_fetch_single_use_token(token_buf, sizeof(token_buf), &token_len);
    if (token_len > 0) {
        DWORD offset = 0;
        BOOL wrote_all = TRUE;
        while (offset < token_len) {
            DWORD written = 0;
            if (!WriteFile(guest_socket, token_buf + offset, token_len - offset, &written, NULL)
                || written == 0) {
                wrote_all = FALSE;
                break;
            }
            offset += written;
        }
        if (wrote_all) {
            grdr_mark_session_enrolled(session_id);
        }
    }
    CloseHandle(guest_socket);
    SecureZeroMemory(token_buf, sizeof(token_buf));
}

static HRESULT CALLBACK GrdrOnVMStarted(
    const WSLSessionInformation* session,
    const WSLVmCreationSettings* settings
) {
    (void)settings;
    if (session != NULL) {
        grdr_try_enroll_session(session->session_id);
    }
    return S_OK;
}

static HRESULT CALLBACK GrdrOnVMStopping(const WSLSessionInformation* session) {
    if (session != NULL) {
        grdr_clear_session_enrolled(session->session_id);
    }
    return S_OK;
}

static HRESULT CALLBACK GrdrOnDistributionStarted(
    const WSLSessionInformation* session,
    const WSLDistributionInformation* distro
) {
    (void)distro;
    if (session != NULL) {
        grdr_try_enroll_session(session->session_id);
    }
    return S_OK;
}

static HRESULT CALLBACK GrdrOnDistributionStopping(
    const WSLSessionInformation* session,
    const WSLDistributionInformation* distro
) {
    (void)session;
    (void)distro;
    return S_OK;
}

HRESULT __cdecl WSLPLUGINAPI_ENTRYPOINTV1(
    const WSLPluginAPIV1* api,
    WSLPluginHooksV1* hooks
) {
    if (api == NULL || hooks == NULL) {
        return E_INVALIDARG;
    }
    if (api->version.major != 1u || api->execute_binary == NULL) {
        return E_NOINTERFACE;
    }
    memcpy(&g_wsl_api, api, sizeof(g_wsl_api));
    memset(hooks, 0, sizeof(*hooks));
    hooks->on_vm_started = GrdrOnVMStarted;
    hooks->on_vm_stopping = GrdrOnVMStopping;
    hooks->on_distribution_started = GrdrOnDistributionStarted;
    hooks->on_distribution_stopping = GrdrOnDistributionStopping;
    return S_OK;
}
