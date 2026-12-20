// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Win32 Service Control Manager (SCM) hosting, status query, and demand-start.

#[path = "win_scm_config.rs"]
mod config;
#[cfg(windows)]
#[path = "win_scm_host.rs"]
mod host;
#[path = "win_scm_state.rs"]
mod state;

pub use config::ExpectedServiceConfig;
#[cfg(windows)]
pub use host::{
    ScmDispatchOutcome, dispatch_service, dispatch_service_with_args, report_scm_state,
    try_dispatch_service_with_args,
};
#[cfg(windows)]
pub(crate) use state::{
    DemandStartStep, InitialStartAction, StopStateAction, evaluate_demand_start_step,
    evaluate_initial_start, evaluate_stop_step,
};
pub(crate) use state::{scm_bounds, validate_service_name, validate_start_args};

#[cfg(not(windows))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScmDispatchOutcome {
    Dispatched,
    NotStartedByScm,
}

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

#[cfg(not(windows))]
use crate::ServiceError;

#[cfg(any(windows, test))]
fn debug_log_wide_nul(message: &str) -> Vec<u16> {
    message
        .encode_utf16()
        .map(|unit| if unit == 0 { u16::from(b' ') } else { unit })
        .chain(std::iter::once(0))
        .collect()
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
        ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL,
        ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE, GetLastError,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
        SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP,
        SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS,
        SERVICE_STATUS_PROCESS, SERVICE_STOP, StartServiceW,
    };

    use super::config::{ExpectedServiceConfig, query_and_verify_service_config};
    use super::state::scm_bounds;
    use super::{
        DemandStartStep, InitialStartAction, ScmServiceProbe, StopStateAction, debug_log_wide_nul,
        evaluate_demand_start_step, evaluate_initial_start, evaluate_stop_step, to_wide_nul,
        validate_service_name, validate_start_args,
    };
    use crate::ServiceError;

    struct RawServiceStatus {
        probe: ScmServiceProbe,
        win32_exit_code: u32,
    }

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
        reason = "OpenSCManagerW, OpenServiceW, and StartServiceW require Win32 SCM FFI"
    )]
    pub fn demand_start_service_with_args(
        service_name: &str,
        args: &[&str],
        timeout_ms: u64,
    ) -> Result<u32, ServiceError> {
        demand_start_service_inner(service_name, args, timeout_ms, None)
    }

    pub fn demand_start_service_with_verified_config(
        service_name: &str,
        args: &[&str],
        timeout_ms: u64,
        expected: ExpectedServiceConfig<'_>,
    ) -> Result<u32, ServiceError> {
        demand_start_service_inner(service_name, args, timeout_ms, Some(expected))
    }

    #[allow(
        unsafe_code,
        reason = "OpenSCManagerW, OpenServiceW, QueryServiceConfigW, and StartServiceW require Win32 SCM FFI"
    )]
    fn demand_start_service_inner(
        service_name: &str,
        args: &[&str],
        timeout_ms: u64,
        expected: Option<ExpectedServiceConfig<'_>>,
    ) -> Result<u32, ServiceError> {
        let name = validate_service_name(service_name)?;
        let bounds = scm_bounds()?;
        let wide_args = validate_start_args(args, bounds)?;
        let arg_ptrs: Vec<*const u16> = wide_args.iter().map(|w| w.as_ptr()).collect();
        let argc = u32::try_from(arg_ptrs.len()).map_err(|_| {
            ServiceError::NotifyFailed("SCM service start argument count overflows u32".into())
        })?;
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
        let desired_access = if expected.is_some() {
            SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START
        } else {
            SERVICE_QUERY_STATUS | SERVICE_START
        };
        // SAFETY: `wide_name` is NUL-terminated UTF-16.
        let svc_raw = unsafe { OpenServiceW(scm_raw, wide_name.as_ptr(), desired_access) };
        if svc_raw.is_null() {
            return Err(ServiceError::NotifyFailed(format!(
                "OpenServiceW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _svc = ScopedScHandle(svc_raw);
        if let Some(expected_cfg) = expected {
            query_and_verify_service_config(svc_raw, name, expected_cfg)?;
        }

        let initial = query_handle_status(svc_raw, name)?;
        match evaluate_initial_start(initial, !args.is_empty()) {
            InitialStartAction::ReturnRunning(pid) => return Ok(pid),
            InitialStartAction::Reject(msg) => return Err(ServiceError::NotifyFailed(msg.into())),
            InitialStartAction::WaitPending => {}
            InitialStartAction::CallStartService => {
                let argv_ptr = if arg_ptrs.is_empty() {
                    null()
                } else {
                    arg_ptrs.as_ptr()
                };
                // SAFETY: valid handle opened with SERVICE_START; `wide_args` stays alive across call.
                let ok = unsafe { StartServiceW(svc_raw, argc, argv_ptr) };
                if ok == 0 {
                    // SAFETY: GetLastError has no safety preconditions.
                    let err = unsafe { GetLastError() };
                    if !(args.is_empty() && err == ERROR_SERVICE_ALREADY_RUNNING) {
                        return Err(ServiceError::NotifyFailed(format!(
                            "StartServiceW failed with win32 error {err}"
                        )));
                    }
                }
            }
        }

        let start = Instant::now();
        let max_wait =
            Duration::from_millis(timeout_ms.clamp(bounds.min_wait_ms, bounds.max_wait_ms));
        let poll = Duration::from_millis(bounds.poll_interval_ms);
        loop {
            let raw = query_raw_status(svc_raw)?;
            match evaluate_demand_start_step(raw.probe) {
                DemandStartStep::Running(pid) => return Ok(pid),
                DemandStartStep::FailedStopped => {
                    return Err(ServiceError::NotifyFailed(format!(
                        "SCM service '{name}' stopped during start (win32_exit={})",
                        raw.win32_exit_code
                    )));
                }
                DemandStartStep::FailedUnexpectedState => {
                    return Err(ServiceError::NotifyFailed(
                        "SCM service entered stop-pending or paused during start".to_string(),
                    ));
                }
                DemandStartStep::Pending => {}
            }
            if start.elapsed() >= max_wait {
                return Err(ServiceError::NotifyFailed(format!(
                    "timed out waiting {} ms for SCM service",
                    max_wait.as_millis()
                )));
            }
            std::thread::sleep(poll);
        }
    }

    #[allow(
        unsafe_code,
        reason = "OpenSCManagerW, OpenServiceW, and ControlService(STOP) require Win32 SCM FFI"
    )]
    pub fn stop_service(service_name: &str, timeout_ms: u64) -> Result<(), ServiceError> {
        let name = validate_service_name(service_name)?;
        let bounds = scm_bounds()?;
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
            return Err(ServiceError::NotifyFailed(format!(
                "OpenServiceW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _svc = ScopedScHandle(svc_raw);

        let start = Instant::now();
        let max_wait =
            Duration::from_millis(timeout_ms.clamp(bounds.min_wait_ms, bounds.max_wait_ms));
        let poll = Duration::from_millis(bounds.poll_interval_ms);
        let mut control_sent = false;
        loop {
            let status = query_handle_status(svc_raw, name)?;
            match evaluate_stop_step(status.state_code, control_sent) {
                StopStateAction::AlreadyStopped => return Ok(()),
                StopStateAction::WaitPending => {}
                StopStateAction::SendStopControl => {
                    let mut svc_status = SERVICE_STATUS {
                        dwServiceType: 0,
                        dwCurrentState: 0,
                        dwControlsAccepted: 0,
                        dwWin32ExitCode: 0,
                        dwServiceSpecificExitCode: 0,
                        dwCheckPoint: 0,
                        dwWaitHint: 0,
                    };
                    let ok = {
                        // SAFETY: `svc_raw` is valid with `SERVICE_STOP` and `svc_status` is stack-allocated.
                        unsafe { ControlService(svc_raw, SERVICE_CONTROL_STOP, &mut svc_status) }
                    };
                    if ok != 0 {
                        control_sent = true;
                    } else {
                        // SAFETY: GetLastError has no safety preconditions.
                        let err = unsafe { GetLastError() };
                        if err == ERROR_SERVICE_NOT_ACTIVE {
                            return Ok(());
                        }
                        if err != ERROR_SERVICE_CANNOT_ACCEPT_CTRL {
                            return Err(ServiceError::NotifyFailed(format!(
                                "ControlService(STOP) failed with win32 error {err}"
                            )));
                        }
                    }
                }
            }
            if start.elapsed() >= max_wait {
                return Err(ServiceError::NotifyFailed(format!(
                    "timed out waiting {} ms for SCM service stop",
                    max_wait.as_millis()
                )));
            }
            std::thread::sleep(poll);
        }
    }

    fn query_handle_status(
        svc_raw: SC_HANDLE,
        _service_name: &str,
    ) -> Result<ScmServiceProbe, ServiceError> {
        query_raw_status(svc_raw).map(|raw| raw.probe)
    }

    #[allow(unsafe_code, reason = "QueryServiceStatusEx queries Win32 service PID")]
    fn query_raw_status(svc_raw: SC_HANDLE) -> Result<RawServiceStatus, ServiceError> {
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
        let struct_size =
            u32::try_from(std::mem::size_of::<SERVICE_STATUS_PROCESS>()).map_err(|_| {
                ServiceError::NotifyFailed("SERVICE_STATUS_PROCESS size overflows u32".into())
            })?;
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
        Ok(RawServiceStatus {
            probe: ScmServiceProbe {
                state_code: ssp.dwCurrentState,
                pid: (ssp.dwProcessId != 0).then_some(ssp.dwProcessId),
                running: ssp.dwCurrentState == SERVICE_RUNNING,
            },
            win32_exit_code: ssp.dwWin32ExitCode,
        })
    }

    /// Emits a non-NUL diagnostic line via Win32 `OutputDebugStringW` for detached SCM services.
    #[allow(
        unsafe_code,
        reason = "Win32 OutputDebugStringW emits UTF-16 debug string"
    )]
    pub fn emit_windows_debug_log(message: &str) {
        let wide = debug_log_wide_nul(message);
        // SAFETY: `wide` is NUL-terminated UTF-16 valid for the call duration.
        unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW(wide.as_ptr())
        };
    }
}

#[cfg(windows)]
pub use win_impl::{
    demand_start_service, demand_start_service_with_args,
    demand_start_service_with_verified_config, emit_windows_debug_log, query_service_process,
    stop_service,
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
    args: &[&str],
    _timeout_ms: u64,
) -> Result<u32, ServiceError> {
    let name = validate_service_name(service_name)?;
    let bounds = scm_bounds()?;
    let _ = validate_start_args(args, bounds)?;
    Err(ServiceError::NotifyFailed(format!(
        "Win32 SCM demand-start unavailable on non-Windows host for '{name}'"
    )))
}

#[cfg(not(windows))]
pub fn demand_start_service_with_verified_config(
    service_name: &str,
    args: &[&str],
    timeout_ms: u64,
    _expected: ExpectedServiceConfig<'_>,
) -> Result<u32, ServiceError> {
    demand_start_service_with_args(service_name, args, timeout_ms)
}

#[cfg(not(windows))]
pub fn stop_service(service_name: &str, _timeout_ms: u64) -> Result<(), ServiceError> {
    let name = validate_service_name(service_name)?;
    Err(ServiceError::NotifyFailed(format!(
        "Win32 SCM stop unavailable on non-Windows host for '{name}'"
    )))
}

#[cfg(not(windows))]
pub fn emit_windows_debug_log(_message: &str) {}

#[cfg(not(windows))]
pub fn report_scm_state(_state: ScmState, _exit_code: u32) -> Result<(), ServiceError> {
    Ok(())
}

#[cfg(not(windows))]
pub fn dispatch_service_with_args(
    service_name: &str,
    _run: impl FnOnce(Vec<String>) -> Result<(), ServiceError> + Send + 'static,
) -> Result<(), ServiceError> {
    let name = validate_service_name(service_name)?;
    Err(ServiceError::NotifyFailed(format!(
        "Win32 SCM dispatch unavailable on non-Windows host for '{name}'"
    )))
}

#[cfg(not(windows))]
pub fn try_dispatch_service_with_args(
    service_name: &str,
    _run: impl FnOnce(Vec<String>) -> Result<(), ServiceError> + Send + 'static,
) -> Result<ScmDispatchOutcome, ServiceError> {
    let _ = validate_service_name(service_name)?;
    Ok(ScmDispatchOutcome::NotStartedByScm)
}

#[cfg(test)]
mod debug_log_tests {
    use super::debug_log_wide_nul;

    #[test]
    fn debug_log_wide_nul_replaces_interior_nuls() {
        let wide = debug_log_wide_nul("alpha\0beta\0");
        assert_eq!(wide.last().copied(), Some(0));
        let inner = &wide[..wide.len().saturating_sub(1)];
        assert!(!inner.contains(&0));
        assert_eq!(String::from_utf16(inner).expect("utf16"), "alpha beta ");
    }
}

#[cfg(test)]
#[cfg(not(windows))]
mod non_windows_tests {
    use super::*;

    #[test]
    fn non_windows_demand_start_validates_args_and_fails_cleanly() {
        let err = demand_start_service_with_args("grdr-engine", &["--ipc-pipe", "ok"], 100)
            .expect_err("non-Windows demand start must fail");
        assert!(err.to_string().contains("unavailable on non-Windows"));

        let bad = demand_start_service_with_args("grdr-engine", &["bad\0arg"], 100)
            .expect_err("NUL arg must fail validation");
        assert!(bad.to_string().contains("NUL"));
    }
}
