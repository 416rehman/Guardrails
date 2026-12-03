// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Layout of `WslPluginApi.h` (microsoft/WSL, `WSLPluginAPIV1`). Only the prefix of each
//! structure this plugin reads or fills is declared; the host allocates the full structures.

use std::ffi::c_void;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{E_INVALIDARG, E_NOINTERFACE, S_OK};
use windows_sys::Win32::Networking::WinSock::SOCKET;
use windows_sys::core::HRESULT;

use crate::enroll::Enroller;
use crate::host::{PipeTokenSource, WslApiHost, build_enroller};

const SUPPORTED_MAJOR_VERSION: u32 = 1;

pub(crate) type MountFolderFn = unsafe extern "C" fn(
    session: u32,
    windows_path: *const u16,
    linux_path: *const u16,
    read_only: i32,
    name: *const u16,
) -> HRESULT;
pub(crate) type ExecuteBinaryFn = unsafe extern "C" fn(
    session: u32,
    path: *const u8,
    arguments: *const *const u8,
    socket: *mut SOCKET,
) -> HRESULT;
pub(crate) type PluginErrorFn = unsafe extern "C" fn(message: *const u16) -> HRESULT;

type VmStartedHook = unsafe extern "C" fn(*const SessionInformation, *const c_void) -> HRESULT;
type SessionHook = unsafe extern "C" fn(*const SessionInformation) -> HRESULT;
type DistributionHook = unsafe extern "C" fn(*const SessionInformation, *const c_void) -> HRESULT;

#[repr(C)]
pub(crate) struct WslVersion {
    pub major: u32,
    pub minor: u32,
    pub revision: u32,
}

#[repr(C)]
pub(crate) struct WslPluginApiV1 {
    pub version: WslVersion,
    pub mount_folder: Option<MountFolderFn>,
    pub execute_binary: Option<ExecuteBinaryFn>,
    pub plugin_error: Option<PluginErrorFn>,
}

#[repr(C)]
pub(crate) struct SessionInformation {
    pub session_id: u32,
    pub user_token: *mut c_void,
    pub user_sid: *mut c_void,
}

#[repr(C)]
pub(crate) struct WslPluginHooksV1 {
    pub on_vm_started: Option<VmStartedHook>,
    pub on_vm_stopping: Option<SessionHook>,
    pub on_distribution_started: Option<DistributionHook>,
    pub on_distribution_stopping: Option<DistributionHook>,
}

static ENROLLER: OnceLock<Enroller<WslApiHost, PipeTokenSource>> = OnceLock::new();

fn with_session(session: *const SessionInformation, action: impl FnOnce(u32)) -> HRESULT {
    if session.is_null() {
        return S_OK;
    }
    #[allow(
        unsafe_code,
        reason = "Read the session id from the host-provided structure."
    )]
    // SAFETY: session is non-null and points to a WSLSessionInformation owned by wslservice
    // for the duration of the hook call.
    let session_id = unsafe { (*session).session_id };
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| action(session_id)));
    drop(outcome);
    S_OK
}

extern "C" fn on_vm_started(
    session: *const SessionInformation,
    _settings: *const c_void,
) -> HRESULT {
    with_session(session, |id| {
        if let Some(enroller) = ENROLLER.get() {
            let _outcome = enroller.enroll(id);
        }
    })
}

extern "C" fn on_vm_stopping(session: *const SessionInformation) -> HRESULT {
    with_session(session, |id| {
        if let Some(enroller) = ENROLLER.get() {
            enroller.forget(id);
        }
    })
}

extern "C" fn on_distribution_started(
    session: *const SessionInformation,
    _distribution: *const c_void,
) -> HRESULT {
    with_session(session, |id| {
        if let Some(enroller) = ENROLLER.get() {
            let _outcome = enroller.enroll(id);
        }
    })
}

extern "C" fn on_distribution_stopping(
    _session: *const SessionInformation,
    _distribution: *const c_void,
) -> HRESULT {
    S_OK
}

/// `WSLPLUGINAPI_ENTRYPOINTV1`: wslservice calls it once when it loads the plugin.
#[allow(
    unsafe_code,
    non_snake_case,
    reason = "Exported C entry point required by the WSL plugin ABI."
)]
// SAFETY: Called by wslservice with a valid API table and a writable hooks structure; both
// pointers are null-checked before use and only the declared prefix is accessed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn WSLPluginAPIV1_EntryPoint(
    api: *const WslPluginApiV1,
    hooks: *mut WslPluginHooksV1,
) -> HRESULT {
    if api.is_null() || hooks.is_null() {
        return E_INVALIDARG;
    }
    #[allow(
        unsafe_code,
        reason = "Read the API table prefix supplied by wslservice."
    )]
    // SAFETY: api is non-null and points to at least the declared prefix of WSLPluginAPIV1.
    let api = unsafe { &*api };
    let (Some(mount_folder), Some(execute_binary)) = (api.mount_folder, api.execute_binary) else {
        return E_NOINTERFACE;
    };
    if api.version.major != SUPPORTED_MAJOR_VERSION {
        return E_NOINTERFACE;
    }
    let Some(enroller) = build_enroller(mount_folder, execute_binary, api.plugin_error) else {
        return E_NOINTERFACE;
    };
    let _already_loaded = ENROLLER.set(enroller);
    #[allow(
        unsafe_code,
        reason = "Fill the hook table prefix owned by wslservice."
    )]
    // SAFETY: hooks is non-null and writable for the declared prefix of WSLPluginHooksV1.
    unsafe {
        (*hooks).on_vm_started = Some(on_vm_started);
        (*hooks).on_vm_stopping = Some(on_vm_stopping);
        (*hooks).on_distribution_started = Some(on_distribution_started);
        (*hooks).on_distribution_stopping = Some(on_distribution_stopping);
    }
    S_OK
}
