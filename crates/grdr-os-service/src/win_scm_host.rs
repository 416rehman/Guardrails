// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::ffi::c_void;
use std::ptr::null;
use std::sync::atomic::AtomicPtr;
use std::sync::mpsc::{self, Sender};
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_GEN_FAILURE, ERROR_SERVICE_CANNOT_ACCEPT_CTRL, NO_ERROR,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_PARAMCHANGE, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PARAMCHANGE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};

use super::{ScmState, to_wide_nul, validate_service_name};
use crate::ServiceError;
use crate::unix_control::{request_reload, request_shutdown};

const PENDING_WAIT_HINT_MS: u32 = 30_000;
const RUNNING_CONTROLS: u32 =
    SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PARAMCHANGE;
const MAX_SERVICE_MAIN_ARGS: usize = 64;
const MAX_SERVICE_MAIN_ARG_UNITS: usize = 4_096;

static DISPATCH: OnceLock<Mutex<Option<Dispatch>>> = OnceLock::new();
static STATUS: Mutex<Option<ActiveService>> = Mutex::new(None);

struct Dispatch {
    name: Vec<u16>,
    run: Box<dyn FnOnce(Vec<String>) -> Result<(), ServiceError> + Send>,
    completion: Sender<Result<(), ServiceError>>,
}

struct ActiveService {
    handle: AtomicPtr<c_void>,
    status: ScmStatus,
}

#[derive(Default)]
struct ScmStatus {
    state: Option<ScmState>,
    checkpoint: u32,
}

#[derive(Debug, PartialEq, Eq)]
enum ControlAction {
    Acknowledge,
    Stop(Result<(), ServiceError>),
    Reload,
    Reject(u32),
}

impl ScmStatus {
    fn report(
        &mut self,
        state: ScmState,
        exit_code: u32,
        publish: impl FnOnce(&SERVICE_STATUS) -> Result<(), ServiceError>,
    ) -> Result<(), ServiceError> {
        use ScmState::{Running, StartPending, StopPending, Stopped};

        let valid = matches!(
            (self.state, state),
            (None, StartPending)
                | (Some(StartPending), StartPending | Running | StopPending)
                | (Some(Running), Running | StopPending)
                | (Some(StopPending), StopPending)
                | (None | Some(StartPending | Running | StopPending), Stopped)
        );
        if !valid {
            return Err(ServiceError::InvalidTransition {
                from: format!("{:?}", self.state),
                to: format!("{state:?}"),
            });
        }
        let pending = matches!(state, StartPending | StopPending);
        let checkpoint = match (pending, self.state == Some(state)) {
            (false, _) => 0,
            (true, false) => 1,
            (true, true) => self.checkpoint.saturating_add(1),
        };
        publish(&SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: match state {
                StartPending => SERVICE_START_PENDING,
                Running => SERVICE_RUNNING,
                StopPending => SERVICE_STOP_PENDING,
                Stopped => SERVICE_STOPPED,
            },
            dwControlsAccepted: if state == Running {
                RUNNING_CONTROLS
            } else {
                0
            },
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: checkpoint,
            dwWaitHint: if pending { PENDING_WAIT_HINT_MS } else { 0 },
        })?;
        self.state = Some(state);
        self.checkpoint = checkpoint;
        Ok(())
    }

    fn control(
        &mut self,
        code: u32,
        publish: impl FnOnce(&SERVICE_STATUS) -> Result<(), ServiceError>,
    ) -> ControlAction {
        match (code, self.state) {
            (SERVICE_CONTROL_INTERROGATE, _)
            | (SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN, Some(ScmState::StopPending)) => {
                ControlAction::Acknowledge
            }
            (SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN, Some(ScmState::Running)) => {
                ControlAction::Stop(self.report(ScmState::StopPending, NO_ERROR, publish))
            }
            (SERVICE_CONTROL_PARAMCHANGE, Some(ScmState::Running)) => ControlAction::Reload,
            (SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN | SERVICE_CONTROL_PARAMCHANGE, _) => {
                ControlAction::Reject(ERROR_SERVICE_CANNOT_ACCEPT_CTRL)
            }
            _ => ControlAction::Reject(ERROR_CALL_NOT_IMPLEMENTED),
        }
    }
}

impl ActiveService {
    fn report(&mut self, state: ScmState, exit_code: u32) -> Result<(), ServiceError> {
        let handle = *self.handle.get_mut();
        self.status.report(state, exit_code, |status| {
            set_service_status(handle, status)
        })
    }
}

/// Run one own-process service. Call on the process's main thread before starting the daemon.
#[allow(
    unsafe_code,
    reason = "Connects the main thread to the Win32 service dispatcher"
)]
pub fn dispatch_service(
    service_name: &str,
    run: impl FnOnce() -> Result<(), ServiceError> + Send + 'static,
) -> Result<(), ServiceError> {
    dispatch_service_with_args(service_name, move |_args| run())
}

#[allow(
    unsafe_code,
    reason = "Registers and runs the Win32 SCM service control dispatcher table"
)]
pub fn dispatch_service_with_args(
    service_name: &str,
    run: impl FnOnce(Vec<String>) -> Result<(), ServiceError> + Send + 'static,
) -> Result<(), ServiceError> {
    let mut name = to_wide_nul(validate_service_name(service_name)?);
    let (completion, result) = mpsc::channel();
    DISPATCH
        .set(Mutex::new(Some(Dispatch {
            name: name.clone(),
            run: Box::new(run),
            completion,
        })))
        .map_err(|_| ServiceError::NotifyFailed("SCM dispatcher already called".into()))?;
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table has a null terminator entry and the UTF-16 name lives through the call.
    let dispatched = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    let dispatch_error = (dispatched == 0).then(std::io::Error::last_os_error);
    if let Some(mut pending) = DISPATCH.get().and_then(|dispatch| dispatch.lock().ok()) {
        pending.take();
    }
    if let Some(error) = dispatch_error {
        return Err(ServiceError::NotifyFailed(format!(
            "StartServiceCtrlDispatcherW failed: {error}"
        )));
    }
    result.recv().map_err(|_| {
        ServiceError::NotifyFailed("SCM service entry point returned no result".into())
    })?
}

#[allow(
    unsafe_code,
    reason = "Reads bounded UTF-16 NUL-terminated SCM ServiceMain arguments"
)]
unsafe fn read_service_main_args(argc: u32, argv: *mut *mut u16) -> Vec<String> {
    if argc == 0 || argv.is_null() {
        return Vec::new();
    }
    let count = usize::try_from(argc)
        .unwrap_or(MAX_SERVICE_MAIN_ARGS)
        .min(MAX_SERVICE_MAIN_ARGS);
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        // SAFETY: `argv` holds `argc` pointers provided by SCM `ServiceMain`.
        let ptr = unsafe { *argv.add(idx) };
        if ptr.is_null() {
            continue;
        }
        let mut units = Vec::new();
        for offset in 0..MAX_SERVICE_MAIN_ARG_UNITS {
            // SAFETY: each non-null SCM argument string is NUL-terminated UTF-16.
            let unit = unsafe { *ptr.add(offset) };
            if unit == 0 {
                break;
            }
            units.push(unit);
        }
        out.push(String::from_utf16_lossy(&units));
    }
    out
}

#[allow(
    unsafe_code,
    reason = "Win32 SCM ServiceMain entry point reading NUL-terminated argv vector"
)]
extern "system" fn service_main(argc: u32, argv: *mut *mut u16) {
    let Some(dispatch) = DISPATCH.get().and_then(|slot| slot.lock().ok()?.take()) else {
        return;
    };
    // SAFETY: `argc`/`argv` are supplied synchronously by the Win32 SCM dispatcher for `service_main`.
    let scm_args = unsafe { read_service_main_args(argc, argv) };
    let result = run_service(&dispatch.name, move || (dispatch.run)(scm_args));
    let _ = dispatch.completion.send(result);
}

fn run_service(
    name: &[u16],
    run: impl FnOnce() -> Result<(), ServiceError>,
) -> Result<(), ServiceError> {
    register_handler(name)?;
    let result = report_scm_state(ScmState::StartPending, NO_ERROR).and_then(|()| run());
    let exit_code = if result.is_ok() {
        NO_ERROR
    } else {
        ERROR_GEN_FAILURE
    };
    let stopped = report_scm_state(ScmState::Stopped, exit_code);
    result.and(stopped)
}

#[allow(unsafe_code, reason = "Registers the Win32 SCM control callback")]
fn register_handler(name: &[u16]) -> Result<(), ServiceError> {
    let mut active = STATUS
        .lock()
        .map_err(|_| ServiceError::NotifyFailed("SCM status lock poisoned".into()))?;
    let handle = {
        // SAFETY: `name` is validated NUL-terminated UTF-16; callback uses process-owned state.
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control_handler), null()) }
    };
    if handle.is_null() {
        return Err(ServiceError::NotifyFailed(format!(
            "RegisterServiceCtrlHandlerExW failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    *active = Some(ActiveService {
        handle: AtomicPtr::new(handle),
        status: ScmStatus::default(),
    });
    Ok(())
}

pub fn report_scm_state(state: ScmState, exit_code: u32) -> Result<(), ServiceError> {
    let mut active = STATUS
        .lock()
        .map_err(|_| ServiceError::NotifyFailed("SCM status lock poisoned".into()))?;
    if state == ScmState::Stopped {
        // SCM closes the status channel on the first STOPPED report.
        return active
            .take()
            .map_or(Ok(()), |mut service| service.report(state, exit_code));
    }
    active
        .as_mut()
        .map_or(Ok(()), |service| service.report(state, exit_code))
}

#[allow(
    unsafe_code,
    reason = "Publishes a status to the registered SCM handle"
)]
fn set_service_status(
    handle: SERVICE_STATUS_HANDLE,
    status: &SERVICE_STATUS,
) -> Result<(), ServiceError> {
    // SAFETY: the handle came from successful handler registration and is used under STATUS.
    // The status references initialized storage that lives for the duration of the call.
    if unsafe { SetServiceStatus(handle, status) } == 0 {
        return Err(ServiceError::NotifyFailed(format!(
            "SetServiceStatus failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

extern "system" fn control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    if control == SERVICE_CONTROL_INTERROGATE {
        return NO_ERROR;
    }
    let Ok(mut active) = STATUS.lock() else {
        return ERROR_GEN_FAILURE;
    };
    let Some(service) = active.as_mut() else {
        return ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
    };
    let handle = *service.handle.get_mut();
    match service
        .status
        .control(control, |status| set_service_status(handle, status))
    {
        ControlAction::Acknowledge => NO_ERROR,
        ControlAction::Reject(code) => code,
        ControlAction::Reload => {
            request_reload();
            NO_ERROR
        }
        ControlAction::Stop(result) => {
            request_shutdown();
            result.map_or(ERROR_GEN_FAILURE, |()| NO_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scm_stop_and_shutdown_publish_the_full_lifecycle() {
        for control in [SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN] {
            let mut status = ScmStatus::default();
            let mut reports = Vec::new();
            let mut publish = |report: &SERVICE_STATUS| {
                reports.push((
                    report.dwCurrentState,
                    report.dwControlsAccepted,
                    report.dwCheckPoint,
                    report.dwWaitHint,
                    report.dwWin32ExitCode,
                ));
                Ok(())
            };
            assert!(
                status
                    .report(ScmState::StartPending, NO_ERROR, &mut publish)
                    .is_ok()
            );
            assert_eq!(
                status.control(control, &mut publish),
                ControlAction::Reject(ERROR_SERVICE_CANNOT_ACCEPT_CTRL)
            );
            assert!(
                status
                    .report(ScmState::StartPending, NO_ERROR, &mut publish)
                    .is_ok()
            );
            assert!(
                status
                    .report(ScmState::Running, NO_ERROR, &mut publish)
                    .is_ok()
            );
            assert_eq!(
                status.control(SERVICE_CONTROL_INTERROGATE, &mut publish),
                ControlAction::Acknowledge
            );
            assert_eq!(
                status.control(SERVICE_CONTROL_PARAMCHANGE, &mut publish),
                ControlAction::Reload
            );
            assert_eq!(
                status.control(u32::MAX, &mut publish),
                ControlAction::Reject(ERROR_CALL_NOT_IMPLEMENTED)
            );
            assert_eq!(
                status.control(control, &mut publish),
                ControlAction::Stop(Ok(()))
            );
            assert_eq!(
                status.control(control, &mut publish),
                ControlAction::Acknowledge
            );
            assert!(matches!(
                status.report(ScmState::Running, NO_ERROR, &mut publish),
                Err(ServiceError::InvalidTransition { .. })
            ));
            assert!(
                status
                    .report(ScmState::Stopped, NO_ERROR, &mut publish)
                    .is_ok()
            );
            assert_eq!(
                reports,
                [
                    (SERVICE_START_PENDING, 0, 1, PENDING_WAIT_HINT_MS, NO_ERROR),
                    (SERVICE_START_PENDING, 0, 2, PENDING_WAIT_HINT_MS, NO_ERROR),
                    (SERVICE_RUNNING, RUNNING_CONTROLS, 0, 0, NO_ERROR),
                    (SERVICE_STOP_PENDING, 0, 1, PENDING_WAIT_HINT_MS, NO_ERROR),
                    (SERVICE_STOPPED, 0, 0, 0, NO_ERROR),
                ]
            );
        }
    }

    #[test]
    fn failed_start_reports_stopped_with_the_failure_code() {
        let mut status = ScmStatus::default();
        assert!(
            status
                .report(ScmState::StartPending, NO_ERROR, |_| {
                    Err(ServiceError::NotifyFailed("report failed".into()))
                })
                .is_err()
        );
        let mut reports = Vec::new();
        let mut publish = |report: &SERVICE_STATUS| {
            reports.push((
                report.dwCurrentState,
                report.dwCheckPoint,
                report.dwWin32ExitCode,
            ));
            Ok(())
        };
        assert!(
            status
                .report(ScmState::StartPending, NO_ERROR, &mut publish)
                .is_ok()
        );
        assert!(
            status
                .report(ScmState::Stopped, ERROR_GEN_FAILURE, &mut publish)
                .is_ok()
        );
        assert_eq!(
            reports,
            [
                (SERVICE_START_PENDING, 1, NO_ERROR),
                (SERVICE_STOPPED, 0, ERROR_GEN_FAILURE)
            ]
        );
        assert!(matches!(
            status.report(ScmState::Stopped, NO_ERROR, |_| Ok(())),
            Err(ServiceError::InvalidTransition { .. })
        ));
    }

    #[test]
    fn reads_service_main_utf16_arguments_with_null_safety() {
        let mut arg0: Vec<u16> = to_wide_nul("grdr-engine");
        let mut arg1: Vec<u16> = to_wide_nul("--pipe");
        let mut arg2: Vec<u16> = to_wide_nul(r"\\.\pipe\grdr-eng-1");
        let mut ptrs = [
            arg0.as_mut_ptr(),
            arg1.as_mut_ptr(),
            std::ptr::null_mut(),
            arg2.as_mut_ptr(),
        ];
        #[allow(
            unsafe_code,
            reason = "Exercises read_service_main_args with stack UTF-16 buffers"
        )]
        // SAFETY: pointers in `ptrs` stay valid NUL-terminated buffers across the call.
        let parsed = unsafe { read_service_main_args(4, ptrs.as_mut_ptr()) };
        assert_eq!(
            parsed,
            vec!["grdr-engine", "--pipe", r"\\.\pipe\grdr-eng-1"]
        );

        #[allow(
            unsafe_code,
            reason = "Exercises null argv handling in read_service_main_args"
        )]
        // SAFETY: explicit null check avoids dereferencing.
        let empty = unsafe { read_service_main_args(3, std::ptr::null_mut()) };
        assert!(empty.is_empty());
    }
}
