// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! COM surface of the provider, written against the documented `IAntimalwareProvider`,
//! `IAmsiStream` and `IClassFactory` vtable layouts.

use std::ffi::c_void;
use std::sync::atomic::{AtomicI32, AtomicPtr, AtomicU32, Ordering};

use windows_sys::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_NOINTERFACE, E_OUTOFMEMORY, E_POINTER,
    HMODULE, MAX_PATH, S_FALSE, S_OK,
};
use windows_sys::Win32::System::Com::CoTaskMemAlloc;
use windows_sys::Win32::System::LibraryLoader::{DisableThreadLibraryCalls, GetModuleFileNameW};
use windows_sys::core::{BOOL, GUID, HRESULT};

use crate::config::AmsiConfig;
use crate::faults::{circuit_is_open, close_circuit, handle_provider_fault};
use crate::lineage::{current_process_instance, process_in_agent_lineage};
use crate::registration::{register, unregister};
use crate::scan::{AMSI_RESULT_NOT_DETECTED, ContentSource, PipeForwarder, scan_content};

const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);
const IID_ICLASSFACTORY: GUID = GUID::from_u128(0x00000001_0000_0000_c000_000000000046);
const IID_IANTIMALWARE_PROVIDER: GUID = GUID::from_u128(0xb2cabfe3_fe04_42b1_a5df_08d483d4d125);
pub(crate) const CLSID_GRDR_PROVIDER: GUID =
    GUID::from_u128(0x9d4b6c21_3e7a_4f8b_9c12_7a1e4d5b8f01);
const AMSI_ATTRIBUTE_CONTENT_SIZE: i32 = 2;
const DLL_PROCESS_ATTACH: u32 = 1;

static DLL_REFS: AtomicI32 = AtomicI32::new(0);
static MODULE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

#[repr(C)]
struct IUnknownVtbl {
    query_interface: extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: extern "system" fn(*mut c_void) -> u32,
    release: extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct ProviderVtbl {
    base: IUnknownVtbl,
    scan: extern "system" fn(*mut c_void, *mut c_void, *mut i32) -> HRESULT,
    close_session: extern "system" fn(*mut c_void, u64),
    display_name: extern "system" fn(*mut c_void, *mut *mut u16) -> HRESULT,
}

#[repr(C)]
struct ClassFactoryVtbl {
    base: IUnknownVtbl,
    create_instance:
        extern "system" fn(*mut c_void, *mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    lock_server: extern "system" fn(*mut c_void, BOOL) -> HRESULT,
}

#[repr(C)]
struct AmsiStreamVtbl {
    base: IUnknownVtbl,
    get_attribute: extern "system" fn(*mut c_void, i32, u32, *mut u8, *mut u32) -> HRESULT,
    read: extern "system" fn(*mut c_void, u64, u32, *mut u8, *mut u32) -> HRESULT,
}

#[repr(C)]
struct ComObject<V: 'static> {
    vtbl: &'static V,
    refs: AtomicU32,
}

static PROVIDER_VTBL: ProviderVtbl = ProviderVtbl {
    base: IUnknownVtbl {
        query_interface: provider_query_interface,
        add_ref: provider_add_ref,
        release: provider_release,
    },
    scan: provider_scan,
    close_session: provider_close_session,
    display_name: provider_display_name,
};

static FACTORY_VTBL: ClassFactoryVtbl = ClassFactoryVtbl {
    base: IUnknownVtbl {
        query_interface: factory_query_interface,
        add_ref: factory_add_ref,
        release: factory_release,
    },
    create_instance: factory_create_instance,
    lock_server: factory_lock_server,
};

fn same_guid(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

fn new_object<V: 'static>(vtbl: &'static V) -> *mut ComObject<V> {
    DLL_REFS.fetch_add(1, Ordering::Relaxed);
    Box::into_raw(Box::new(ComObject {
        vtbl,
        refs: AtomicU32::new(1),
    }))
}

fn add_ref<V: 'static>(this: *mut c_void) -> u32 {
    #[allow(
        unsafe_code,
        reason = "Increment the reference count of a live COM object."
    )]
    // SAFETY: COM callers pass a pointer previously returned by new_object; null becomes None.
    let object = unsafe { this.cast_const().cast::<ComObject<V>>().as_ref() };
    let Some(object) = object else {
        return 0;
    };
    object
        .refs
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1)
}

fn release<V: 'static>(this: *mut c_void) -> u32 {
    #[allow(
        unsafe_code,
        reason = "Decrement the reference count of a live COM object."
    )]
    // SAFETY: COM callers pass a pointer previously returned by new_object; null becomes None.
    let object = unsafe { this.cast_const().cast::<ComObject<V>>().as_ref() };
    let Some(object) = object else {
        return 0;
    };
    let remaining = object.refs.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
    if remaining == 0 {
        #[allow(
            unsafe_code,
            reason = "Free the object when its last reference is released."
        )]
        // SAFETY: the count reached zero, so no other reference exists; the pointer came from Box::into_raw.
        drop(unsafe { Box::from_raw(this as *mut ComObject<V>) });
        DLL_REFS.fetch_sub(1, Ordering::Relaxed);
    }
    remaining
}

fn query_interface<V: 'static>(
    this: *mut c_void,
    iid: *const GUID,
    out: *mut *mut c_void,
    supported: &GUID,
) -> HRESULT {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    #[allow(
        unsafe_code,
        reason = "Compare the requested interface id and publish the object."
    )]
    // SAFETY: iid and out are non-null pointers supplied by the COM caller.
    unsafe {
        *out = std::ptr::null_mut();
        let requested = *iid;
        if same_guid(&requested, &IID_IUNKNOWN) || same_guid(&requested, supported) {
            add_ref::<V>(this);
            *out = this;
            return S_OK;
        }
    }
    E_NOINTERFACE
}

extern "system" fn provider_query_interface(
    this: *mut c_void,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    query_interface::<ProviderVtbl>(this, iid, out, &IID_IANTIMALWARE_PROVIDER)
}

extern "system" fn provider_add_ref(this: *mut c_void) -> u32 {
    add_ref::<ProviderVtbl>(this)
}

extern "system" fn provider_release(this: *mut c_void) -> u32 {
    release::<ProviderVtbl>(this)
}

extern "system" fn provider_close_session(_this: *mut c_void, _session: u64) {}

extern "system" fn provider_display_name(_this: *mut c_void, out: *mut *mut u16) -> HRESULT {
    if out.is_null() {
        return E_POINTER;
    }
    let Some(config) = AmsiConfig::current() else {
        return E_OUTOFMEMORY;
    };
    let wide: Vec<u16> = config
        .display_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let bytes = wide.len().saturating_mul(2);
    #[allow(unsafe_code, reason = "Return the display name in COM task memory.")]
    // SAFETY: CoTaskMemAlloc returns bytes of writable memory or null; out is non-null.
    unsafe {
        let buffer = CoTaskMemAlloc(bytes).cast::<u16>();
        if buffer.is_null() {
            return E_OUTOFMEMORY;
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), buffer, wide.len());
        *out = buffer;
    }
    S_OK
}

extern "system" fn provider_scan(
    _this: *mut c_void,
    stream: *mut c_void,
    result: *mut i32,
) -> HRESULT {
    if result.is_null() {
        return E_POINTER;
    }
    #[allow(unsafe_code, reason = "Default the out parameter to not detected.")]
    // SAFETY: result is non-null and writable per the IAntimalwareProvider contract.
    unsafe {
        *result = AMSI_RESULT_NOT_DETECTED;
    }
    if stream.is_null() || circuit_is_open() {
        return S_OK;
    }
    match std::panic::catch_unwind(|| scan_stream(stream)) {
        Ok(verdict) => {
            #[allow(unsafe_code, reason = "Publish the scan verdict.")]
            // SAFETY: result is non-null and writable per the IAntimalwareProvider contract.
            unsafe {
                *result = verdict;
            }
        }
        Err(_) => {
            if let Some(config) = AmsiConfig::current() {
                handle_provider_fault(config);
            }
        }
    }
    S_OK
}

fn scan_stream(stream: *mut c_void) -> i32 {
    let Some(config) = AmsiConfig::current() else {
        return AMSI_RESULT_NOT_DETECTED;
    };
    let Some(instance) = current_process_instance() else {
        return AMSI_RESULT_NOT_DETECTED;
    };
    if !process_in_agent_lineage(&config.lineage_map_name, config.lineage_slots, instance) {
        return AMSI_RESULT_NOT_DETECTED;
    }
    scan_content(
        &HostStream(stream),
        &mut PipeForwarder::new(config),
        instance.pid,
        config.stream,
    )
}

/// The host-provided `IAmsiStream`, read through its own vtable.
struct HostStream(*mut c_void);

impl HostStream {
    fn vtbl(&self) -> &AmsiStreamVtbl {
        #[allow(
            unsafe_code,
            reason = "Locate the vtable of the host-provided IAmsiStream."
        )]
        // SAFETY: self.0 is a non-null IAmsiStream whose first word is its vtable pointer.
        unsafe {
            &**(self.0 as *const *const AmsiStreamVtbl)
        }
    }
}

impl ContentSource for HostStream {
    fn size(&self) -> Option<u64> {
        let mut size_bytes = [0u8; 8];
        let mut returned: u32 = 0;
        let hr = (self.vtbl().get_attribute)(
            self.0,
            AMSI_ATTRIBUTE_CONTENT_SIZE,
            8,
            size_bytes.as_mut_ptr(),
            &mut returned,
        );
        (hr >= 0 && returned == 8).then(|| u64::from_le_bytes(size_bytes))
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Option<usize> {
        let mut actual: u32 = 0;
        let hr = (self.vtbl().read)(
            self.0,
            offset,
            u32::try_from(buf.len()).ok()?,
            buf.as_mut_ptr(),
            &mut actual,
        );
        if hr < 0 {
            return None;
        }
        usize::try_from(actual).ok().map(|n| n.min(buf.len()))
    }
}

extern "system" fn factory_query_interface(
    this: *mut c_void,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    query_interface::<ClassFactoryVtbl>(this, iid, out, &IID_ICLASSFACTORY)
}

extern "system" fn factory_add_ref(this: *mut c_void) -> u32 {
    add_ref::<ClassFactoryVtbl>(this)
}

extern "system" fn factory_release(this: *mut c_void) -> u32 {
    release::<ClassFactoryVtbl>(this)
}

extern "system" fn factory_create_instance(
    _this: *mut c_void,
    outer: *mut c_void,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    if !outer.is_null() {
        return CLASS_E_NOAGGREGATION;
    }
    let provider = new_object(&PROVIDER_VTBL).cast::<c_void>();
    let hr = provider_query_interface(provider, iid, out);
    provider_release(provider);
    hr
}

extern "system" fn factory_lock_server(_this: *mut c_void, lock: BOOL) -> HRESULT {
    if lock != 0 {
        DLL_REFS.fetch_add(1, Ordering::Relaxed);
    } else {
        DLL_REFS.fetch_sub(1, Ordering::Relaxed);
    }
    S_OK
}

fn module_path() -> Option<String> {
    let module: HMODULE = MODULE.load(Ordering::Acquire);
    if module.is_null() {
        return None;
    }
    let mut buf = vec![0u16; usize::try_from(MAX_PATH).ok()?];
    let capacity = u32::try_from(buf.len()).ok()?;
    #[allow(
        unsafe_code,
        reason = "Read the file name of this DLL for registration."
    )]
    // SAFETY: buf holds capacity UTF-16 units and module is this DLL's handle.
    let written = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), capacity) };
    let len = usize::try_from(written).ok()?;
    if len == 0 || len >= buf.len() {
        return None;
    }
    String::from_utf16(buf.get(..len)?).ok()
}

fn hresult_from_win32(code: u32) -> HRESULT {
    const FACILITY_WIN32: u32 = 7;
    if code == 0 {
        return S_OK;
    }
    ((code & 0xffff) | (FACILITY_WIN32 << 16) | 0x8000_0000) as HRESULT
}

#[allow(unsafe_code, non_snake_case, reason = "Exported DLL entry point.")]
// SAFETY: Called by the loader with this DLL's module handle and a reason code.
#[unsafe(no_mangle)]
pub extern "system" fn DllMain(module: HMODULE, reason: u32, _reserved: *mut c_void) -> BOOL {
    if reason == DLL_PROCESS_ATTACH {
        MODULE.store(module, Ordering::Release);
        #[allow(unsafe_code, reason = "Skip per-thread attach notifications.")]
        // SAFETY: module is this DLL's handle.
        unsafe {
            let _ = DisableThreadLibraryCalls(module);
        }
    }
    1
}

#[allow(unsafe_code, non_snake_case, reason = "Exported COM entry point.")]
// SAFETY: Called by COM with a class id, interface id and a writable out pointer.
#[unsafe(no_mangle)]
pub extern "system" fn DllGetClassObject(
    clsid: *const GUID,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    if clsid.is_null() || iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    #[allow(unsafe_code, reason = "Compare the requested class id.")]
    // SAFETY: clsid is non-null per the check above.
    let wanted = unsafe { *clsid };
    if !same_guid(&wanted, &CLSID_GRDR_PROVIDER) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    let factory = new_object(&FACTORY_VTBL).cast::<c_void>();
    let hr = factory_query_interface(factory, iid, out);
    factory_release(factory);
    hr
}

#[allow(unsafe_code, non_snake_case, reason = "Exported COM entry point.")]
// SAFETY: Takes no arguments and only reads an atomic counter.
#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    if DLL_REFS.load(Ordering::Acquire) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}

#[allow(unsafe_code, non_snake_case, reason = "Exported regsvr32 entry point.")]
// SAFETY: Takes no arguments; registry writes are bounds-checked wrappers.
#[unsafe(no_mangle)]
pub extern "system" fn DllRegisterServer() -> HRESULT {
    let (Some(path), Some(config)) = (module_path(), AmsiConfig::current()) else {
        return E_OUTOFMEMORY;
    };
    match register(&path, config) {
        Ok(()) => {
            close_circuit();
            S_OK
        }
        Err(code) => hresult_from_win32(code),
    }
}

#[allow(unsafe_code, non_snake_case, reason = "Exported regsvr32 entry point.")]
// SAFETY: Takes no arguments; registry deletions are bounds-checked wrappers.
#[unsafe(no_mangle)]
pub extern "system" fn DllUnregisterServer() -> HRESULT {
    match unregister() {
        Ok(()) => S_OK,
        Err(code) => hresult_from_win32(code),
    }
}

#[cfg(test)]
#[allow(unsafe_code, reason = "Test doubles implement raw COM callbacks.")]
mod tests {
    use super::*;

    #[repr(C)]
    struct FakeStream {
        vtbl: *const AmsiStreamVtbl,
        content: Vec<u8>,
    }

    extern "system" fn fake_unknown_qi(
        _: *mut c_void,
        _: *const GUID,
        _: *mut *mut c_void,
    ) -> HRESULT {
        E_NOINTERFACE
    }

    extern "system" fn fake_unknown_ref(_: *mut c_void) -> u32 {
        1
    }

    extern "system" fn fake_get_attribute(
        this: *mut c_void,
        attribute: i32,
        size: u32,
        data: *mut u8,
        returned: *mut u32,
    ) -> HRESULT {
        // SAFETY: the tests pass a pointer to a live FakeStream as `this`.
        let stream = unsafe { &*(this as *const FakeStream) };
        if attribute != AMSI_ATTRIBUTE_CONTENT_SIZE || size != 8 {
            return E_POINTER;
        }
        let bytes = u64::try_from(stream.content.len())
            .unwrap_or(0)
            .to_le_bytes();
        // SAFETY: the callers pass an 8-byte buffer and a valid length pointer.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), data, 8);
            *returned = 8;
        }
        S_OK
    }

    extern "system" fn fake_read(
        this: *mut c_void,
        position: u64,
        size: u32,
        buffer: *mut u8,
        actual: *mut u32,
    ) -> HRESULT {
        // SAFETY: the tests pass a pointer to a live FakeStream as `this`.
        let stream = unsafe { &*(this as *const FakeStream) };
        let start = usize::try_from(position).unwrap_or(0);
        let wanted = usize::try_from(size).unwrap_or(0);
        let end = stream.content.len().min(start.saturating_add(wanted));
        let slice = &stream.content[start..end];
        // SAFETY: the callers pass a buffer of `size` bytes and a valid length pointer.
        unsafe {
            std::ptr::copy_nonoverlapping(slice.as_ptr(), buffer, slice.len());
            *actual = u32::try_from(slice.len()).unwrap_or(0);
        }
        S_OK
    }

    static FAKE_STREAM_VTBL: AmsiStreamVtbl = AmsiStreamVtbl {
        base: IUnknownVtbl {
            query_interface: fake_unknown_qi,
            add_ref: fake_unknown_ref,
            release: fake_unknown_ref,
        },
        get_attribute: fake_get_attribute,
        read: fake_read,
    };

    #[test]
    fn stream_content_is_copied_through_read_not_a_raw_address() {
        let mut stream = FakeStream {
            vtbl: &FAKE_STREAM_VTBL,
            content: b"Invoke-Expression 'whoami'".to_vec(),
        };
        let host = HostStream((&mut stream as *mut FakeStream).cast());
        assert_eq!(host.size(), Some(26));
        let mut content = vec![0u8; 26];
        assert_eq!(host.read_at(0, &mut content), Some(26));
        assert_eq!(content, b"Invoke-Expression 'whoami'");
        let mut tail = vec![0u8; 8];
        assert_eq!(host.read_at(18, &mut tail), Some(8));
        assert_eq!(&tail, b"'whoami'");
        assert!(!stream.vtbl.is_null());
    }

    struct NeedleDaemon(Vec<usize>);

    impl crate::scan::ChunkSink for NeedleDaemon {
        fn send(
            &mut self,
            _pid: u32,
            chunk: &[u8],
            _position: grdr_windows_wire::amsi_frame::AmsiChunkPosition,
        ) -> Option<u32> {
            self.0.push(chunk.len());
            let hit = chunk.windows(11).any(|w| w == b"Invoke-Evil");
            Some(u32::from(hit))
        }
    }

    #[test]
    fn host_stream_larger_than_256_kib_is_scanned_through_read_in_chunks() {
        let limit = grdr_windows_wire::amsi_frame::AMSI_MAX_PAYLOAD_BYTES;
        let mut content = vec![b' '; limit + 4096];
        content[limit + 100..limit + 111].copy_from_slice(b"Invoke-Evil");
        let mut stream = FakeStream {
            vtbl: &FAKE_STREAM_VTBL,
            content,
        };
        let host = HostStream((&mut stream as *mut FakeStream).cast());
        let mut daemon = NeedleDaemon(Vec::new());
        let budget = crate::scan::StreamBudget {
            max_stream_bytes: 16 * 1024 * 1024,
            overlap_bytes: 4096,
        };
        assert_eq!(
            crate::scan::scan_content(&host, &mut daemon, 7, budget),
            crate::scan::AMSI_RESULT_DETECTED
        );
        assert_eq!(daemon.0.len(), 2);
    }

    #[test]
    fn provider_object_follows_the_com_reference_contract() {
        let provider = new_object(&PROVIDER_VTBL).cast::<c_void>();
        assert!(DLL_REFS.load(Ordering::Acquire) > 0);
        let mut out: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            provider_query_interface(provider, &IID_IANTIMALWARE_PROVIDER, &mut out),
            S_OK
        );
        assert_eq!(out, provider);
        assert_eq!(provider_release(provider), 1);
        let mut other: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            provider_query_interface(provider, &IID_ICLASSFACTORY, &mut other),
            E_NOINTERFACE
        );
        assert_eq!(provider_release(provider), 0);
    }

    #[test]
    fn class_factory_hands_out_a_provider_and_refuses_aggregation() {
        let mut factory: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            DllGetClassObject(&CLSID_GRDR_PROVIDER, &IID_ICLASSFACTORY, &mut factory),
            S_OK
        );
        let mut provider: *mut c_void = std::ptr::null_mut();
        let dummy = &mut 0u8 as *mut u8 as *mut c_void;
        assert_eq!(
            factory_create_instance(factory, dummy, &IID_IANTIMALWARE_PROVIDER, &mut provider),
            CLASS_E_NOAGGREGATION
        );
        assert_eq!(
            factory_create_instance(
                factory,
                std::ptr::null_mut(),
                &IID_IANTIMALWARE_PROVIDER,
                &mut provider
            ),
            S_OK
        );
        provider_release(provider);
        factory_release(factory);
        let unknown = GUID::from_u128(0x1234);
        let mut none: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            DllGetClassObject(&unknown, &IID_ICLASSFACTORY, &mut none),
            CLASS_E_CLASSNOTAVAILABLE
        );
    }

    #[test]
    fn scan_defaults_to_not_detected_for_a_null_stream() {
        let mut result = 0i32;
        assert_eq!(
            provider_scan(std::ptr::null_mut(), std::ptr::null_mut(), &mut result),
            S_OK
        );
        assert_eq!(result, AMSI_RESULT_NOT_DETECTED);
        assert_eq!(
            provider_scan(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            E_POINTER
        );
    }
}
