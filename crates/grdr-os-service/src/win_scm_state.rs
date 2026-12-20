// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pure SCM start/stop state evaluation and `contracts/limits.toml`-backed parameter bounds.

use crate::ServiceError;
#[cfg(any(windows, test))]
use crate::win_scm::ScmServiceProbe;

pub(crate) const MAX_SERVICE_NAME_LEN: usize = 256;
#[cfg(any(windows, test))]
pub(crate) const SERVICE_STOPPED_RAW: u32 = 1;
#[cfg(any(windows, test))]
pub(crate) const SERVICE_START_PENDING_RAW: u32 = 2;
#[cfg(any(windows, test))]
pub(crate) const SERVICE_STOP_PENDING_RAW: u32 = 3;
#[cfg(any(windows, test))]
pub(crate) const SERVICE_PAUSED_RAW: u32 = 7;

#[derive(Clone, Copy, Debug)]
pub(crate) struct ScmBounds {
    #[cfg(windows)]
    pub(crate) min_wait_ms: u64,
    #[cfg(windows)]
    pub(crate) max_wait_ms: u64,
    #[cfg(windows)]
    pub(crate) poll_interval_ms: u64,
    pub(crate) max_start_args: usize,
    pub(crate) max_arg_utf16: usize,
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InitialStartAction {
    ReturnRunning(u32),
    CallStartService,
    WaitPending,
    Reject(&'static str),
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DemandStartStep {
    Running(u32),
    Pending,
    FailedStopped,
    FailedUnexpectedState,
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StopStateAction {
    AlreadyStopped,
    WaitPending,
    SendStopControl,
}

pub(crate) fn scm_bounds() -> Result<ScmBounds, ServiceError> {
    let limits = grdr_wire::limits::embedded_limits().map_err(|err| {
        ServiceError::NotifyFailed(format!("embedded SCM limits unavailable: {err}"))
    })?;
    Ok(ScmBounds {
        #[cfg(windows)]
        min_wait_ms: limits.scm_min_wait_ms,
        #[cfg(windows)]
        max_wait_ms: limits.scm_max_wait_ms,
        #[cfg(windows)]
        poll_interval_ms: limits.scm_poll_interval_ms,
        max_start_args: limits.scm_max_start_args,
        max_arg_utf16: limits.scm_max_arg_utf16,
    })
}

pub(crate) fn validate_service_name(service_name: &str) -> Result<&str, ServiceError> {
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

pub(crate) fn validate_start_args(
    args: &[&str],
    bounds: ScmBounds,
) -> Result<Vec<Vec<u16>>, ServiceError> {
    if args.len() > bounds.max_start_args {
        return Err(ServiceError::NotifyFailed(format!(
            "SCM service start arg count exceeds bound {}",
            bounds.max_start_args
        )));
    }
    let mut encoded = Vec::with_capacity(args.len());
    for arg in args {
        if arg.contains('\0') {
            return Err(ServiceError::NotifyFailed(
                "SCM service start argument contains NUL".to_string(),
            ));
        }
        let wide: Vec<u16> = arg.encode_utf16().chain(std::iter::once(0)).collect();
        if wide.len() > bounds.max_arg_utf16 {
            return Err(ServiceError::NotifyFailed(
                "SCM service start argument exceeds UTF-16 limit".to_string(),
            ));
        }
        encoded.push(wide);
    }
    Ok(encoded)
}

#[cfg(any(windows, test))]
pub(crate) const fn evaluate_initial_start(
    probe: ScmServiceProbe,
    has_args: bool,
) -> InitialStartAction {
    if probe.state_code == SERVICE_STOPPED_RAW {
        return InitialStartAction::CallStartService;
    }
    if has_args {
        return InitialStartAction::Reject(
            "SCM service is not stopped; stop before restarting with start arguments",
        );
    }
    if probe.running
        && let Some(pid) = probe.pid
    {
        return InitialStartAction::ReturnRunning(pid);
    }
    match probe.state_code {
        SERVICE_STOP_PENDING_RAW | SERVICE_PAUSED_RAW => {
            InitialStartAction::Reject("SCM service cannot demand-start while stopping or paused")
        }
        _ => InitialStartAction::WaitPending,
    }
}

#[cfg(any(windows, test))]
pub(crate) const fn evaluate_demand_start_step(probe: ScmServiceProbe) -> DemandStartStep {
    if probe.running
        && let Some(pid) = probe.pid
    {
        return DemandStartStep::Running(pid);
    }
    match probe.state_code {
        SERVICE_STOPPED_RAW => DemandStartStep::FailedStopped,
        SERVICE_STOP_PENDING_RAW | SERVICE_PAUSED_RAW => DemandStartStep::FailedUnexpectedState,
        _ => DemandStartStep::Pending,
    }
}

#[cfg(any(windows, test))]
pub(crate) const fn evaluate_stop_step(state_code: u32, control_sent: bool) -> StopStateAction {
    match state_code {
        SERVICE_STOPPED_RAW => StopStateAction::AlreadyStopped,
        SERVICE_START_PENDING_RAW | SERVICE_STOP_PENDING_RAW => StopStateAction::WaitPending,
        _ if control_sent => StopStateAction::WaitPending,
        _ => StopStateAction::SendStopControl,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_arg_validation_rejects_nul_overlong_and_excessive_counts() {
        let bounds = scm_bounds().expect("embedded SCM bounds");
        assert!(validate_start_args(&["--ipc-pipe", r"\\.\pipe\grdr-svc-1"], bounds).is_ok());
        assert!(validate_start_args(&["ok\0bad"], bounds).is_err());
        let too_many: Vec<&str> = vec!["--flag"; bounds.max_start_args.saturating_add(1)];
        assert!(validate_start_args(&too_many, bounds).is_err());
        let huge = "a".repeat(bounds.max_arg_utf16);
        assert!(validate_start_args(&[huge.as_str()], bounds).is_err());
    }

    #[test]
    fn demand_start_step_fails_fast_on_service_stopped_and_waits_on_start_pending() {
        assert_eq!(
            evaluate_demand_start_step(ScmServiceProbe {
                state_code: 4,
                pid: Some(4242),
                running: true,
            }),
            DemandStartStep::Running(4242)
        );
        assert_eq!(
            evaluate_demand_start_step(ScmServiceProbe {
                state_code: SERVICE_START_PENDING_RAW,
                pid: Some(4242),
                running: false,
            }),
            DemandStartStep::Pending
        );
        assert_eq!(
            evaluate_demand_start_step(ScmServiceProbe {
                state_code: SERVICE_STOPPED_RAW,
                pid: None,
                running: false,
            }),
            DemandStartStep::FailedStopped
        );
        assert_eq!(
            evaluate_demand_start_step(ScmServiceProbe {
                state_code: SERVICE_STOP_PENDING_RAW,
                pid: Some(4242),
                running: false,
            }),
            DemandStartStep::FailedUnexpectedState
        );
    }

    #[test]
    fn initial_start_rejects_args_whenever_service_is_not_stopped() {
        let start_pending = ScmServiceProbe {
            state_code: SERVICE_START_PENDING_RAW,
            pid: Some(4242),
            running: false,
        };
        let running = ScmServiceProbe {
            state_code: 4,
            pid: Some(4242),
            running: true,
        };
        let stopped = ScmServiceProbe {
            state_code: SERVICE_STOPPED_RAW,
            pid: None,
            running: false,
        };
        let stop_pending = ScmServiceProbe {
            state_code: SERVICE_STOP_PENDING_RAW,
            pid: Some(4242),
            running: false,
        };
        let paused = ScmServiceProbe {
            state_code: SERVICE_PAUSED_RAW,
            pid: Some(4242),
            running: false,
        };

        assert_eq!(
            evaluate_initial_start(stopped, true),
            InitialStartAction::CallStartService
        );
        assert_eq!(
            evaluate_initial_start(stopped, false),
            InitialStartAction::CallStartService
        );
        assert!(matches!(
            evaluate_initial_start(start_pending, true),
            InitialStartAction::Reject(_)
        ));
        assert_eq!(
            evaluate_initial_start(start_pending, false),
            InitialStartAction::WaitPending
        );
        assert!(matches!(
            evaluate_initial_start(running, true),
            InitialStartAction::Reject(_)
        ));
        assert_eq!(
            evaluate_initial_start(running, false),
            InitialStartAction::ReturnRunning(4242)
        );
        assert!(matches!(
            evaluate_initial_start(stop_pending, false),
            InitialStartAction::Reject(_)
        ));
        assert!(matches!(
            evaluate_initial_start(paused, false),
            InitialStartAction::Reject(_)
        ));
    }

    #[test]
    fn stop_step_waits_out_start_pending_before_issuing_control_stop() {
        assert_eq!(
            evaluate_stop_step(SERVICE_STOPPED_RAW, false),
            StopStateAction::AlreadyStopped
        );
        assert_eq!(
            evaluate_stop_step(SERVICE_START_PENDING_RAW, false),
            StopStateAction::WaitPending
        );
        assert_eq!(
            evaluate_stop_step(SERVICE_STOP_PENDING_RAW, false),
            StopStateAction::WaitPending
        );
        assert_eq!(
            evaluate_stop_step(4, false),
            StopStateAction::SendStopControl
        );
        assert_eq!(evaluate_stop_step(4, true), StopStateAction::WaitPending);
    }
}
