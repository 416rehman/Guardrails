// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Win32 Service Control Manager (SCM) hosting, status query, and demand-start.

#[cfg(windows)]
#[path = "win_scm_host.rs"]
mod host;

#[cfg(windows)]
pub use host::{dispatch_service, dispatch_service_with_args, report_scm_state};

use crate::ServiceError;

const MAX_SERVICE_NAME_LEN: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScmState {
    StartPending,
    Running,
    StopPending,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScmServiceProbe {
    pub state_code: u32,
    pub pid: Option<u32>,
    pub running: bool,
}

fn validate_service_name(service_name: &str) -> Result<&str, ServiceError> {
    let trimmed = service_name.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SERVICE_NAME_LEN
        || service_name.contains('\0')
        || service_name.contains('\\')
        || service_name.contains('/')
    {
        return Err(ServiceError::NotifyFailed(
            "invalid SCM service name".to_string(),
        ));
    }
    Ok(trimmed)
}

#[cfg(windows)]
fn to_wide_nul(name: &str) -> Vec<u16> {
    name.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
mod win_impl {
    use std::ptr::null;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE,
        GetLastError,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
        SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP,
        SERVICE_PAUSED, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS,
        SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED, StartServiceW,
    };

    use super::{ScmServiceProbe, to_wide_nul, validate_service_name};
    use crate::ServiceError;

    const MAX_DEMAND_START_MS: u64 = 60_000;
    const MAX_SERVICE_START_ARGS: usize = 64;

    struct ScopedScHandle(SC_HANDLE);

    impl Drop for ScopedScHandle {
        #[allow(unsafe_code, reason = "Closes Win32 SC_HANDLE owned by ScopedScHandle")]
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an open non-null handle returned by OpenSCManagerW/OpenServiceW.
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    #[allow(
        unsafe_code,
        reason = "OpenSCManagerW and OpenServiceW require Win32 SCM FFI"
    )]
    pub fn query_service_process(
        service_name: &str,
    ) -> Result<Option<ScmServiceProbe>, ServiceError> {
        let name = validate_service_name(service_name)?;
        // SAFETY: null database and machine strings open local active SCM.
        let scm_raw = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm_raw.is_null() {
            return Err(ServiceError::NotifyFailed(format!(
                "OpenSCManagerW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _scm = ScopedScHandle(scm_raw);
        let wide_name = to_wide_nul(name);
        // SAFETY: `scm_raw` is valid and `wide_name` is NUL-terminated UTF-16.
        let svc_raw = unsafe { OpenServiceW(scm_raw, wide_name.as_ptr(), SERVICE_QUERY_STATUS) };
        if svc_raw.is_null() {
            // SAFETY: GetLastError has no safety preconditions.
            let err = unsafe { GetLastError() };
            if err == ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(None);
            }
            return Err(ServiceError::NotifyFailed(format!(
                "OpenServiceW failed with win32 error {err}"
            )));
        }
        let _svc = ScopedScHandle(svc_raw);
        query_handle_status(svc_raw, name).map(Some)
    }

    #[allow(
        unsafe_code,
        reason = "OpenSCManagerW, OpenServiceW, and StartServiceW require Win32 SCM FFI"
    )]
    pub fn demand_start_service(service_name: &str, timeout_ms: u64) -> Result<u32, ServiceError> {
        demand_start_service_with_args(service_name, &[], timeout_ms)
    }

    #[allow(
        unsafe_code,
        reason = "OpenSCManagerW, OpenServiceW, and StartServiceW with argument vector require Win32 SCM FFI"
    )]
    pub fn demand_start_service_with_args(
        service_name: &str,
        args: &[&str],
        timeout_ms: u64,
    ) -> Result<u32, ServiceError> {
        let name = validate_service_name(service_name)?;
        if args.len() > MAX_SERVICE_START_ARGS {
            return Err(ServiceError::NotifyFailed(
                "too many SCM service startup arguments".to_string(),
            ));
        }
        let mut wide_args = Vec::with_capacity(args.len());
        for arg in args {
            if arg.contains('\0') {
                return Err(ServiceError::NotifyFailed(
                    "SCM service startup argument cannot contain NUL".to_string(),
                ));
            }
            wide_args.push(to_wide_nul(arg));
        }
        let arg_ptrs: Vec<windows_sys::core::PCWSTR> =
            wide_args.iter().map(|buf| buf.as_ptr()).collect();

        // SAFETY: opens local SCM cleanly.
        let scm_raw = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm_raw.is_null() {
            return Err(ServiceError::NotifyFailed(format!(
                "OpenSCManagerW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _scm = ScopedScHandle(scm_raw);
        let wide_name = to_wide_nul(name);
        // SAFETY: `wide_name` is NUL-terminated UTF-16.
        let svc_raw = unsafe {
            OpenServiceW(
                scm_raw,
                wide_name.as_ptr(),
                SERVICE_QUERY_STATUS | SERVICE_START,
            )
        };
        if svc_raw.is_null() {
            return Err(ServiceError::NotifyFailed(format!(
                "OpenServiceW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _svc = ScopedScHandle(svc_raw);

        let initial = query_handle_status(svc_raw, name)?;
        if initial.running
            && let Some(pid) = initial.pid
        {
            return Ok(pid);
        }
        if initial.state_code == SERVICE_STOP_PENDING || initial.state_code == SERVICE_PAUSED {
            return Err(ServiceError::NotifyFailed(
                "SCM service cannot demand-start while stopping or paused".to_string(),
            ));
        }
        if initial.state_code == SERVICE_STOPPED {
            let num_args = u32::try_from(arg_ptrs.len()).unwrap_or(0);
            let args_ptr = if arg_ptrs.is_empty() {
                null()
            } else {
                arg_ptrs.as_ptr()
            };
            // SAFETY: valid handle opened with SERVICE_START; `wide_args` outlives the call.
            let ok = unsafe { StartServiceW(svc_raw, num_args, args_ptr) };
            if ok == 0 {
                // SAFETY: GetLastError has no safety preconditions.
                let err = unsafe { GetLastError() };
                if err != ERROR_SERVICE_ALREADY_RUNNING {
                    return Err(ServiceError::NotifyFailed(format!(
                        "StartServiceW failed with win32 error {err}"
                    )));
                }
            }
        }

        let start = Instant::now();
        let max_wait = Duration::from_millis(timeout_ms.clamp(100, MAX_DEMAND_START_MS));
        loop {
            let status = query_handle_status(svc_raw, name)?;
            if status.running
                && let Some(pid) = status.pid
            {
                return Ok(pid);
            }
            if status.state_code == SERVICE_STOP_PENDING || status.state_code == SERVICE_PAUSED {
                return Err(ServiceError::NotifyFailed(
                    "SCM service entered stop-pending or paused during start".to_string(),
                ));
            }
            if start.elapsed() >= max_wait {
                return Err(ServiceError::NotifyFailed(format!(
                    "timed out waiting {} ms for SCM service",
                    max_wait.as_millis()
                )));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    #[allow(
        unsafe_code,
        reason = "OpenSCManagerW, OpenServiceW, and ControlService require Win32 SCM FFI"
    )]
    pub fn stop_service(service_name: &str, timeout_ms: u64) -> Result<(), ServiceError> {
        let name = validate_service_name(service_name)?;
        // SAFETY: opens local SCM cleanly.
        let scm_raw = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm_raw.is_null() {
            return Err(ServiceError::NotifyFailed(format!(
                "OpenSCManagerW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _scm = ScopedScHandle(scm_raw);
        let wide_name = to_wide_nul(name);
        // SAFETY: `wide_name` is NUL-terminated UTF-16.
        let svc_raw = unsafe {
            OpenServiceW(
                scm_raw,
                wide_name.as_ptr(),
                SERVICE_QUERY_STATUS | SERVICE_STOP,
            )
        };
        if svc_raw.is_null() {
            // SAFETY: GetLastError has no safety preconditions.
            let err = unsafe { GetLastError() };
            if err == ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(());
            }
            return Err(ServiceError::NotifyFailed(format!(
                "OpenServiceW(stop) failed with win32 error {err}"
            )));
        }
        let _svc = ScopedScHandle(svc_raw);

        let initial = query_handle_status(svc_raw, name)?;
        if initial.state_code == SERVICE_STOPPED {
            return Ok(());
        }
        if initial.state_code != SERVICE_STOP_PENDING {
            let mut svc_status = SERVICE_STATUS::default();
            // SAFETY: `svc_raw` was opened with `SERVICE_STOP` and `svc_status` is writable stack storage.
            let ok = unsafe { ControlService(svc_raw, SERVICE_CONTROL_STOP, &mut svc_status) };
            if ok == 0 {
                // SAFETY: GetLastError has no safety preconditions.
                let err = unsafe { GetLastError() };
                if err == ERROR_SERVICE_NOT_ACTIVE {
                    return Ok(());
                }
                return Err(ServiceError::NotifyFailed(format!(
                    "ControlService(STOP) failed with win32 error {err}"
                )));
            }
        }

        let start = Instant::now();
        let max_wait = Duration::from_millis(timeout_ms.clamp(100, MAX_DEMAND_START_MS));
        loop {
            let status = query_handle_status(svc_raw, name)?;
            if status.state_code == SERVICE_STOPPED {
                return Ok(());
            }
            if start.elapsed() >= max_wait {
                return Err(ServiceError::NotifyFailed(format!(
                    "timed out waiting {} ms for SCM service stop",
                    max_wait.as_millis()
                )));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    #[allow(unsafe_code, reason = "QueryServiceStatusEx queries Win32 service PID")]
    fn query_handle_status(
        svc_raw: SC_HANDLE,
        _service_name: &str,
    ) -> Result<ScmServiceProbe, ServiceError> {
        let mut ssp = SERVICE_STATUS_PROCESS {
            dwServiceType: 0,
            dwCurrentState: 0,
            dwControlsAccepted: 0,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
            dwProcessId: 0,
            dwServiceFlags: 0,
        };
        let mut needed: u32 = 0;
        let struct_size = u32::try_from(std::mem::size_of::<SERVICE_STATUS_PROCESS>()).unwrap_or(0);
        // SAFETY: `ssp` is stack-allocated storage sized to `SERVICE_STATUS_PROCESS`.
        let ok = unsafe {
            QueryServiceStatusEx(
                svc_raw,
                SC_STATUS_PROCESS_INFO,
                (&raw mut ssp).cast::<u8>(),
                struct_size,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(ServiceError::NotifyFailed(format!(
                "QueryServiceStatusEx failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        if needed < struct_size {
            return Err(ServiceError::NotifyFailed(
                "QueryServiceStatusEx returned truncated status bytes".to_string(),
            ));
        }
        Ok(ScmServiceProbe {
            state_code: ssp.dwCurrentState,
            pid: (ssp.dwProcessId != 0).then_some(ssp.dwProcessId),
            running: ssp.dwCurrentState == SERVICE_RUNNING,
        })
    }
}

#[cfg(windows)]
pub use win_impl::{
    demand_start_service, demand_start_service_with_args, query_service_process, stop_service,
};

#[cfg(not(windows))]
pub fn query_service_process(service_name: &str) -> Result<Option<ScmServiceProbe>, ServiceError> {
    let _ = validate_service_name(service_name)?;
    Ok(None)
}

#[cfg(not(windows))]
pub fn demand_start_service(service_name: &str, timeout_ms: u64) -> Result<u32, ServiceError> {
    demand_start_service_with_args(service_name, &[], timeout_ms)
}

#[cfg(not(windows))]
pub fn demand_start_service_with_args(
    service_name: &str,
    _args: &[&str],
    _timeout_ms: u64,
) -> Result<u32, ServiceError> {
    let name = validate_service_name(service_name)?;
    Err(ServiceError::NotifyFailed(format!(
        "Win32 SCM demand-start unavailable on non-Windows host for '{name}'"
    )))
}

#[cfg(not(windows))]
pub fn stop_service(service_name: &str, _timeout_ms: u64) -> Result<(), ServiceError> {
    let _ = validate_service_name(service_name)?;
    Ok(())
}

#[cfg(not(windows))]
pub fn report_scm_state(_state: ScmState, _exit_code: u32) -> Result<(), ServiceError> {
    Ok(())
}
