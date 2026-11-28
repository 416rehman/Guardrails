// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#ifndef GRDR_AMSI_INTERNAL_H
#define GRDR_AMSI_INTERNAL_H

#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <amsi.h>
#include <aclapi.h>
#include <stdint.h>
#include <stddef.h>
#include <wchar.h>

#ifndef GRDR_BRAND_NS_W
#define GRDR_BRAND_NS_W L"grdr"
#endif
#ifndef GRDR_BRAND_NS_CAP_W
#define GRDR_BRAND_NS_CAP_W L"Grdr"
#endif
#ifndef GRDR_PRODUCT_NAME_W
#define GRDR_PRODUCT_NAME_W L"Guardrails ADR"
#endif
#ifndef GRDR_DAEMON_SERVICE_W
#define GRDR_DAEMON_SERVICE_W L"grdr-daemon"
#endif

#define GRDR_AMSI_DEFAULT_MAP L"Global\\" GRDR_BRAND_NS_CAP_W L"AmsiLineageBitmapV1"
#define GRDR_AMSI_DEFAULT_PIPE L"\\\\.\\pipe\\" GRDR_BRAND_NS_W L"-amsi-eval"
#define GRDR_AMSI_DEFAULT_DISP GRDR_PRODUCT_NAME_W L" AMSI Provider"
#define GRDR_AMSI_CFG_SUBKEY L"SOFTWARE\\" GRDR_PRODUCT_NAME_W L"\\Config"
#define GRDR_AMSI_STATE_SUBKEY L"SOFTWARE\\" GRDR_PRODUCT_NAME_W L"\\Amsi"
#define GRDR_AMSI_CLSID_STR L"{9D4B6C21-3E7A-4F8B-9C12-7A1E4D5B8F01}"
#define GRDR_AMSI_CLSID_KEY L"SOFTWARE\\Classes\\CLSID\\" GRDR_AMSI_CLSID_STR
#define GRDR_AMSI_INPROC_KEY GRDR_AMSI_CLSID_KEY L"\\InprocServer32"
#define GRDR_AMSI_PROVIDERS_KEY L"SOFTWARE\\Microsoft\\AMSI\\Providers\\" GRDR_AMSI_CLSID_STR

#define GRDR_AMSI_BITMAP_BITS 65536u
#define GRDR_AMSI_BITMAP_BYTES (GRDR_AMSI_BITMAP_BITS / 8u)
#define GRDR_AMSI_TIMEOUT_MS 50u
#define GRDR_AMSI_MAX_FAULTS 3u
#define GRDR_AMSI_WINDOW_100NS (24ULL * 3600ULL * 10000000ULL)
#define GRDR_AMSI_MAX_PAYLOAD (256u * 1024u)
#define GRDR_AMSI_MAGIC 0x4752414Du

typedef struct GrdrAmsiForwardHeader {
    uint32_t magic;
    uint32_t pid;
    uint32_t content_bytes;
} GrdrAmsiForwardHeader;

extern volatile LONG g_circuit_open;

void grdr_read_config_wstr(
    const wchar_t* value_name,
    const wchar_t* fallback,
    wchar_t* out_buf,
    DWORD out_wchars
);
void grdr_record_fault_and_trip_if_needed(void);
uint32_t __stdcall GrdrAmsiScanBuffer(
    const void* buffer,
    uint32_t length_bytes,
    const wchar_t* content_name
);

#endif
