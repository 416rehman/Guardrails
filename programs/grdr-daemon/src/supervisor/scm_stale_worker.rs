// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Stopping a worker service left running by an earlier daemon before a new one is started.

use std::os::windows::io::{AsHandle as _, OwnedHandle};
use std::time::{Duration, Instant};

use grdr_os_service::win_scm::{ScmServiceProbe, query_service_process, stop_service};
use grdr_peer_os::win_worker_containment::{
    open_worker_process_for_job, terminate_process_handle, verify_worker_process_sid,
};

use super::worker_process::FORCE_TERMINATE_WAIT_MS;

const SERVICE_STOPPED_RAW: u32 = 1;

/// The service control calls a stale stop makes, so a test can stand in for the SCM.
pub(crate) trait StaleServiceControl {
    fn probe(&self) -> Result<Option<ScmServiceProbe>, String>;
    fn stop(&self, timeout_ms: u64) -> Result<(), String>;
    /// Opens the process behind `pid`; the handle keeps that process object, and so its pid,
    /// from being reused while it is held.
    fn pin(&self, pid: u32) -> Result<OwnedHandle, String>;
}

/// The real service control manager for one service.
pub(crate) struct ScmServiceControl<'a> {
    pub(crate) service_name: &'a str,
    pub(crate) expected_account_sid: &'a str,
}

impl StaleServiceControl for ScmServiceControl<'_> {
    fn probe(&self) -> Result<Option<ScmServiceProbe>, String> {
        query_service_process(self.service_name).map_err(|err| err.to_string())
    }

    fn stop(&self, timeout_ms: u64) -> Result<(), String> {
        stop_service(self.service_name, timeout_ms).map_err(|err| err.to_string())
    }

    fn pin(&self, pid: u32) -> Result<OwnedHandle, String> {
        let handle = open_worker_process_for_job(pid, None).map_err(|err| err.to_string())?;
        verify_worker_process_sid(handle.as_handle(), self.expected_account_sid)
            .map_err(|err| err.to_string())?;
        Ok(handle)
    }
}

/// How long a stale stop waits, and how often it looks, for the service to reach stopped.
#[derive(Clone, Copy)]
pub(crate) struct StaleStopWait {
    pub(crate) stop_timeout_ms: u64,
    pub(crate) settle: Duration,
    pub(crate) poll: Duration,
}

impl StaleStopWait {
    pub(crate) fn from_limits(stop_timeout_ms: u64, scm_poll_interval_ms: u64) -> Self {
        Self {
            stop_timeout_ms,
            settle: Duration::from_millis(stop_timeout_ms.min(u64::from(FORCE_TERMINATE_WAIT_MS))),
            poll: Duration::from_millis(scm_poll_interval_ms.max(1)),
        }
    }
}

/// Brings a service that is not stopped to stopped, so the next demand start cannot hit
/// "cannot start while stopping".
///
/// The process handle is opened before the stop is asked for. If the service ignores the stop,
/// that same handle is terminated, so a pid that was reused while the stop waited can never be
/// the process that dies.
pub(crate) fn stop_stale_worker<C: StaleServiceControl>(
    control: &C,
    wait: StaleStopWait,
) -> Result<(), String> {
    let Some(probe) = control.probe()? else {
        return Ok(());
    };
    if probe.state_code == SERVICE_STOPPED_RAW {
        return Ok(());
    }
    let pinned = match probe.pid {
        Some(pid) => match control.pin(pid) {
            Ok(handle) => match control.probe()? {
                None => return Ok(()),
                Some(after) if after.state_code == SERVICE_STOPPED_RAW => return Ok(()),
                Some(after) if after.pid == Some(pid) => Some(Ok(handle)),
                Some(after) => Some(Err(format!(
                    "service pid changed while pinning (before={pid}, after={:?})",
                    after.pid
                ))),
            },
            Err(open_err) => Some(Err(open_err)),
        },
        None => None,
    };
    let Err(stop_err) = control.stop(wait.stop_timeout_ms) else {
        return Ok(());
    };
    tracing::warn!(%stop_err, "stale worker ignored SCM stop; terminating");
    let handle = match pinned {
        Some(Ok(handle)) => handle,
        Some(Err(open_err)) => {
            return Err(format!(
                "stop stale worker: {stop_err}; open process: {open_err}"
            ));
        }
        None => {
            return Err(format!(
                "stop stale worker: {stop_err}; service reports no process id"
            ));
        }
    };
    terminate_process_handle(handle.as_handle(), 1, FORCE_TERMINATE_WAIT_MS)
        .map_err(|err| format!("stop stale worker: {stop_err}; terminate: {err}"))?
        .ok_or_else(|| {
            format!("stop stale worker: {stop_err}; process still running after TerminateProcess")
        })?;
    wait_until_stopped(control, wait)
}

fn wait_until_stopped<C: StaleServiceControl>(
    control: &C,
    wait: StaleStopWait,
) -> Result<(), String> {
    let deadline = Instant::now()
        .checked_add(wait.settle)
        .unwrap_or_else(Instant::now);
    loop {
        match control.probe()? {
            None => return Ok(()),
            Some(probe) if probe.state_code == SERVICE_STOPPED_RAW => return Ok(()),
            Some(_) => {}
        }
        if Instant::now() >= deadline {
            return Err("terminated stale worker did not reach SERVICE_STOPPED".to_owned());
        }
        std::thread::sleep(wait.poll);
    }
}

#[cfg(test)]
#[path = "scm_stale_worker_tests.rs"]
mod tests;
