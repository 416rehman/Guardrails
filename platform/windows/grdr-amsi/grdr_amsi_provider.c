// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

/*
 * Opt-in Windows AMSI Provider COM layer (grdr-amsi.dll).
 * Pipe client forwarding, Global\ lineage bitmap probe, and SYSTEM server checks live in grdr_amsi_pipe.c.
 */

#include "grdr_amsi_internal.h"

static const IID GRDR_IID_IAntimalwareProvider = {
    0xb2cabfe3u,
    0xfe04u,
    0x42b1u,
    { 0xa5u, 0xdfu, 0x08u, 0xd4u, 0x83u, 0xd4u, 0xd1u, 0x25u }
};

/* {9D4B6C21-3E7A-4F8B-9C12-7A1E4D5B8F01} */
static const CLSID CLSID_GrdrAmsiProvider = {
    0x9d4b6c21u,
    0x3e7au,
    0x4f8bu,
    { 0x9cu, 0x12u, 0x7au, 0x1eu, 0x4du, 0x5bu, 0x8fu, 0x01u }
};

static HMODULE g_module_handle = NULL;
static LONG g_dll_ref_count = 0;
static LONG g_fault_count = 0;
volatile LONG g_circuit_open = 0;

typedef struct GrdrAmsiProviderObj {
    const IAntimalwareProviderVtbl* lpVtbl;
    LONG ref_count;
} GrdrAmsiProviderObj;

typedef struct GrdrClassFactoryObj {
    const IClassFactoryVtbl* lpVtbl;
    LONG ref_count;
} GrdrClassFactoryObj;

HRESULT __stdcall DllUnregisterServer(void);

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_module_handle = instance;
        DisableThreadLibraryCalls(instance);
    }
    return TRUE;
}

void grdr_read_config_wstr(
    const wchar_t* value_name,
    const wchar_t* fallback,
    wchar_t* out_buf,
    DWORD out_wchars
) {
    DWORD bytes = out_wchars * (DWORD)sizeof(wchar_t);
    LSTATUS rc = RegGetValueW(
        HKEY_LOCAL_MACHINE,
        GRDR_AMSI_CFG_SUBKEY,
        value_name,
        RRF_RT_REG_SZ,
        NULL,
        out_buf,
        &bytes
    );
    if (rc == ERROR_SUCCESS && out_buf[0] != L'\0') {
        out_buf[out_wchars - 1u] = L'\0';
        return;
    }
    wcsncpy_s(out_buf, out_wchars, fallback, _TRUNCATE);
}

static uint64_t grdr_now_filetime_100ns(void) {
    FILETIME ft = { 0 };
    GetSystemTimeAsFileTime(&ft);
    return (((uint64_t)ft.dwHighDateTime) << 32) | (uint64_t)ft.dwLowDateTime;
}

static void grdr_record_persistent_crash(void) {
    uint64_t now = grdr_now_filetime_100ns();
    uint64_t ring[GRDR_AMSI_MAX_FAULTS] = { 0 };
    uint32_t kept = 0;

    HKEY hkey = NULL;
    LSTATUS create_rc = RegCreateKeyExW(
        HKEY_LOCAL_MACHINE,
        GRDR_AMSI_STATE_SUBKEY,
        0,
        NULL,
        REG_OPTION_NON_VOLATILE,
        KEY_READ | KEY_WRITE,
        NULL,
        &hkey,
        NULL
    );
    if (create_rc != ERROR_SUCCESS || hkey == NULL) {
        return;
    }

    uint64_t existing[GRDR_AMSI_MAX_FAULTS] = { 0 };
    DWORD existing_bytes = (DWORD)sizeof(existing);
    DWORD val_type = 0;
    if (RegQueryValueExW(
            hkey,
            L"CrashTimestamps",
            NULL,
            &val_type,
            (LPBYTE)existing,
            &existing_bytes
        ) == ERROR_SUCCESS
        && val_type == REG_BINARY) {
        uint32_t count = existing_bytes / (uint32_t)sizeof(uint64_t);
        if (count > GRDR_AMSI_MAX_FAULTS) {
            count = GRDR_AMSI_MAX_FAULTS;
        }
        for (uint32_t i = 0; i < count; ++i) {
            if (existing[i] != 0 && now >= existing[i] && (now - existing[i]) <= GRDR_AMSI_WINDOW_100NS) {
                if (kept < GRDR_AMSI_MAX_FAULTS) {
                    ring[kept++] = existing[i];
                }
            }
        }
    }

    if (kept < GRDR_AMSI_MAX_FAULTS) {
        ring[kept++] = now;
    } else {
        ring[0] = ring[1];
        ring[1] = ring[2];
        ring[2] = now;
        kept = GRDR_AMSI_MAX_FAULTS;
    }

    (void)RegSetValueExW(hkey, L"CrashTimestamps", 0, REG_BINARY, (const BYTE*)ring, kept * (DWORD)sizeof(uint64_t));
    DWORD dword_count = (DWORD)kept;
    (void)RegSetValueExW(hkey, L"CrashCount24h", 0, REG_DWORD, (const BYTE*)&dword_count, sizeof(dword_count));

    if (kept >= GRDR_AMSI_MAX_FAULTS) {
        DWORD self_unreg = 1u;
        (void)RegSetValueExW(hkey, L"SelfUnregistered", 0, REG_DWORD, (const BYTE*)&self_unreg, sizeof(self_unreg));
        (void)RegSetValueExW(hkey, L"LastTamperFileTime", 0, REG_QWORD, (const BYTE*)&now, sizeof(now));
        InterlockedExchange(&g_circuit_open, 1);
        (void)DllUnregisterServer();
    }
    RegCloseKey(hkey);
}

void grdr_record_fault_and_trip_if_needed(void) {
    LONG faults = InterlockedIncrement(&g_fault_count);
    grdr_record_persistent_crash();
    if (faults >= (LONG)GRDR_AMSI_MAX_FAULTS) {
        InterlockedExchange(&g_circuit_open, 1);
    }
}

static HRESULT STDMETHODCALLTYPE GrdrProvider_QueryInterface(
    IAntimalwareProvider* this_ptr,
    REFIID riid,
    void** ppv
) {
    if (ppv == NULL) {
        return E_POINTER;
    }
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &GRDR_IID_IAntimalwareProvider)) {
        *ppv = this_ptr;
        IAntimalwareProvider_AddRef(this_ptr);
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE GrdrProvider_AddRef(IAntimalwareProvider* this_ptr) {
    GrdrAmsiProviderObj* self = (GrdrAmsiProviderObj*)this_ptr;
    return (ULONG)InterlockedIncrement(&self->ref_count);
}

static ULONG STDMETHODCALLTYPE GrdrProvider_Release(IAntimalwareProvider* this_ptr) {
    GrdrAmsiProviderObj* self = (GrdrAmsiProviderObj*)this_ptr;
    LONG refs = InterlockedDecrement(&self->ref_count);
    if (refs == 0) {
        HeapFree(GetProcessHeap(), 0, self);
        InterlockedDecrement(&g_dll_ref_count);
    }
    return (ULONG)refs;
}

static HRESULT STDMETHODCALLTYPE GrdrProvider_Scan(
    IAntimalwareProvider* this_ptr,
    IAmsiStream* stream,
    AMSI_RESULT* result
) {
    (void)this_ptr;
    if (result == NULL) {
        return E_POINTER;
    }
    *result = AMSI_RESULT_NOT_DETECTED;
    if (stream == NULL || InterlockedCompareExchange(&g_circuit_open, 0, 0) != 0) {
        return S_OK;
    }

    ULONGLONG content_size = 0;
    ULONG ret_len = 0;
    HRESULT hr = IAmsiStream_GetAttribute(
        stream,
        AMSI_ATTRIBUTE_CONTENT_SIZE,
        (ULONG)sizeof(content_size),
        (unsigned char*)&content_size,
        &ret_len
    );
    if (FAILED(hr)
        || ret_len != (ULONG)sizeof(content_size)
        || content_size == 0
        || content_size > GRDR_AMSI_MAX_PAYLOAD) {
        return S_OK;
    }

    void* addr = NULL;
    ret_len = 0;
    hr = IAmsiStream_GetAttribute(
        stream,
        AMSI_ATTRIBUTE_CONTENT_ADDRESS,
        (ULONG)sizeof(addr),
        (unsigned char*)&addr,
        &ret_len
    );
    if (SUCCEEDED(hr) && ret_len == (ULONG)sizeof(addr) && addr != NULL) {
        *result = (AMSI_RESULT)GrdrAmsiScanBuffer(addr, (uint32_t)content_size, NULL);
    }
    return S_OK;
}

static void STDMETHODCALLTYPE GrdrProvider_CloseSession(
    IAntimalwareProvider* this_ptr,
    ULONGLONG session
) {
    (void)this_ptr;
    (void)session;
}

static HRESULT STDMETHODCALLTYPE GrdrProvider_DisplayName(
    IAntimalwareProvider* this_ptr,
    LPWSTR* display_name
) {
    (void)this_ptr;
    if (display_name == NULL) {
        return E_POINTER;
    }
    wchar_t buf[256] = { 0 };
    grdr_read_config_wstr(L"AmsiDisplayName", GRDR_AMSI_DEFAULT_DISP, buf, 256u);
    size_t byte_len = (wcslen(buf) + 1u) * sizeof(wchar_t);
    LPWSTR copy = (LPWSTR)CoTaskMemAlloc(byte_len);
    if (copy == NULL) {
        return E_OUTOFMEMORY;
    }
    CopyMemory(copy, buf, byte_len);
    *display_name = copy;
    return S_OK;
}

static const IAntimalwareProviderVtbl g_provider_vtbl = {
    GrdrProvider_QueryInterface,
    GrdrProvider_AddRef,
    GrdrProvider_Release,
    GrdrProvider_Scan,
    GrdrProvider_CloseSession,
    GrdrProvider_DisplayName
};

static HRESULT STDMETHODCALLTYPE GrdrFactory_QueryInterface(
    IClassFactory* this_ptr,
    REFIID riid,
    void** ppv
) {
    if (ppv == NULL) {
        return E_POINTER;
    }
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = this_ptr;
        IClassFactory_AddRef(this_ptr);
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE GrdrFactory_AddRef(IClassFactory* this_ptr) {
    GrdrClassFactoryObj* self = (GrdrClassFactoryObj*)this_ptr;
    return (ULONG)InterlockedIncrement(&self->ref_count);
}

static ULONG STDMETHODCALLTYPE GrdrFactory_Release(IClassFactory* this_ptr) {
    GrdrClassFactoryObj* self = (GrdrClassFactoryObj*)this_ptr;
    LONG refs = InterlockedDecrement(&self->ref_count);
    if (refs == 0) {
        HeapFree(GetProcessHeap(), 0, self);
        InterlockedDecrement(&g_dll_ref_count);
    }
    return (ULONG)refs;
}

static HRESULT STDMETHODCALLTYPE GrdrFactory_CreateInstance(
    IClassFactory* this_ptr,
    IUnknown* pUnkOuter,
    REFIID riid,
    void** ppv
) {
    (void)this_ptr;
    if (pUnkOuter != NULL) {
        return CLASS_E_NOAGGREGATION;
    }
    GrdrAmsiProviderObj* provider = (GrdrAmsiProviderObj*)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        sizeof(GrdrAmsiProviderObj)
    );
    if (provider == NULL) {
        return E_OUTOFMEMORY;
    }
    provider->lpVtbl = &g_provider_vtbl;
    provider->ref_count = 1;
    InterlockedIncrement(&g_dll_ref_count);
    HRESULT hr = GrdrProvider_QueryInterface((IAntimalwareProvider*)provider, riid, ppv);
    GrdrProvider_Release((IAntimalwareProvider*)provider);
    return hr;
}

static HRESULT STDMETHODCALLTYPE GrdrFactory_LockServer(IClassFactory* this_ptr, BOOL flock) {
    (void)this_ptr;
    if (flock) {
        InterlockedIncrement(&g_dll_ref_count);
    } else {
        InterlockedDecrement(&g_dll_ref_count);
    }
    return S_OK;
}

static const IClassFactoryVtbl g_factory_vtbl = {
    GrdrFactory_QueryInterface,
    GrdrFactory_AddRef,
    GrdrFactory_Release,
    GrdrFactory_CreateInstance,
    GrdrFactory_LockServer
};

HRESULT __stdcall DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID* ppv) {
    if (ppv == NULL) {
        return E_POINTER;
    }
    *ppv = NULL;
    if (!IsEqualCLSID(rclsid, &CLSID_GrdrAmsiProvider)) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    GrdrClassFactoryObj* factory = (GrdrClassFactoryObj*)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        sizeof(GrdrClassFactoryObj)
    );
    if (factory == NULL) {
        return E_OUTOFMEMORY;
    }
    factory->lpVtbl = &g_factory_vtbl;
    factory->ref_count = 1;
    InterlockedIncrement(&g_dll_ref_count);
    HRESULT hr = GrdrFactory_QueryInterface((IClassFactory*)factory, riid, ppv);
    GrdrFactory_Release((IClassFactory*)factory);
    return hr;
}

HRESULT __stdcall DllCanUnloadNow(void) {
    return (InterlockedCompareExchange(&g_dll_ref_count, 0, 0) == 0) ? S_OK : S_FALSE;
}

static LSTATUS grdr_reg_set_sz(const wchar_t* subkey, const wchar_t* name, const wchar_t* value) {
    HKEY hkey = NULL;
    LSTATUS rc = RegCreateKeyExW(
        HKEY_LOCAL_MACHINE,
        subkey,
        0,
        NULL,
        REG_OPTION_NON_VOLATILE,
        KEY_WRITE,
        NULL,
        &hkey,
        NULL
    );
    if (rc != ERROR_SUCCESS || hkey == NULL) {
        return rc;
    }
    DWORD bytes = (DWORD)((wcslen(value) + 1u) * sizeof(wchar_t));
    rc = RegSetValueExW(hkey, name, 0, REG_SZ, (const BYTE*)value, bytes);
    RegCloseKey(hkey);
    return rc;
}

HRESULT __stdcall DllRegisterServer(void) {
    wchar_t dll_path[MAX_PATH] = { 0 };
    DWORD len = GetModuleFileNameW(g_module_handle, dll_path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
    }

    wchar_t disp[256] = { 0 };
    grdr_read_config_wstr(L"AmsiDisplayName", GRDR_AMSI_DEFAULT_DISP, disp, 256u);

    LSTATUS rc = grdr_reg_set_sz(GRDR_AMSI_CLSID_KEY, NULL, disp);
    if (rc != ERROR_SUCCESS) {
        return HRESULT_FROM_WIN32(rc);
    }
    rc = grdr_reg_set_sz(GRDR_AMSI_INPROC_KEY, NULL, dll_path);
    if (rc != ERROR_SUCCESS) {
        return HRESULT_FROM_WIN32(rc);
    }
    rc = grdr_reg_set_sz(GRDR_AMSI_INPROC_KEY, L"ThreadingModel", L"Both");
    if (rc != ERROR_SUCCESS) {
        return HRESULT_FROM_WIN32(rc);
    }
    rc = grdr_reg_set_sz(GRDR_AMSI_PROVIDERS_KEY, NULL, disp);
    if (rc != ERROR_SUCCESS) {
        return HRESULT_FROM_WIN32(rc);
    }
    InterlockedExchange(&g_circuit_open, 0);
    return S_OK;
}

HRESULT __stdcall DllUnregisterServer(void) {
    InterlockedExchange(&g_circuit_open, 1);
    LSTATUS rc1 = RegDeleteTreeW(HKEY_LOCAL_MACHINE, GRDR_AMSI_PROVIDERS_KEY);
    LSTATUS rc2 = RegDeleteTreeW(HKEY_LOCAL_MACHINE, GRDR_AMSI_CLSID_KEY);
    if (rc1 != ERROR_SUCCESS && rc1 != ERROR_FILE_NOT_FOUND) {
        return HRESULT_FROM_WIN32(rc1);
    }
    if (rc2 != ERROR_SUCCESS && rc2 != ERROR_FILE_NOT_FOUND) {
        return HRESULT_FROM_WIN32(rc2);
    }
    return S_OK;
}
