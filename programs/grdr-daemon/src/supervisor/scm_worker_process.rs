// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Live Windows SCM-backed worker service handle with idempotent stop and observed exit status.

use std::io;
use std::process::ExitStatus;

#[cfg(windows)]
use grdr_os_service::rss::handle_rss_bytes;
#[cfg(windows)]
use grdr_os_service::win_scm::{query_service_process, stop_service};
#[cfg(windows)]
use grdr_peer_os::win_job::KillOnCloseJob;
#[cfg(windows)]
use grdr_peer_os::win_worker_containment::{
    process_handle_has_exited, terminate_process_handle, wait_process_handle_exit,
};

#[cfg(windows)]
const SERVICE_STOPPED_RAW: u32 = 1;

/// Longest wait for exit after `TerminateProcess`, kept short so a forced stop bounds the time a
/// restart thread holds a slot.
#[cfg(windows)]
pub(crate) const FORCE_TERMINATE_WAIT_MS: u32 = 2_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkerLivenessProbe {
    ScmService,
    #[cfg(all(test, windows))]
    ProcessHandleOnly,
}

/// Live Windows SCM-backed worker service handle tracked by `grdr-daemon`.
pub(crate) struct ScmWorkerProcess {
    pub(crate) service_name: String,
    pub(crate) pid: u32,
    pub(crate) started_at_100ns: u64,
    pub(crate) stop_timeout_ms: u64,
    pub(crate) liveness: WorkerLivenessProbe,
    pub(crate) cached_exit: Option<ExitStatus>,
    #[cfg(windows)]
    pub(crate) process_handle: Option<std::os::windows::io::OwnedHandle>,
    #[cfg(windows)]
    pub(crate) job: Option<KillOnCloseJob>,
}

#[cfg(windows)]
pub(crate) struct StopServiceOnErr {
    pub(crate) service_name: String,
    pub(crate) timeout_ms: u64,
    pub(crate) armed: bool,
    pub(crate) on_rollback: Option<Box<dyn FnOnce()>>,
}

#[cfg(windows)]
impl Drop for StopServiceOnErr {
    fn drop(&mut self) {
        if self.armed {
            if let Some(cb) = self.on_rollback.take() {
                cb();
            }
            let _ = stop_service(&self.service_name, self.timeout_ms);
        }
    }
}

impl Drop for ScmWorkerProcess {
    fn drop(&mut self) {
        let _ = self.stop_and_wait();
    }
}

impl ScmWorkerProcess {
    #[cfg(all(test, windows))]
    pub(crate) fn new_for_test(
        service_name: &str,
        pid: u32,
        started_at_100ns: u64,
        stop_timeout_ms: u64,
        process_handle: Option<std::os::windows::io::OwnedHandle>,
    ) -> Self {
        Self {
            service_name: service_name.to_owned(),
            pid,
            started_at_100ns,
            stop_timeout_ms,
            liveness: WorkerLivenessProbe::ProcessHandleOnly,
            cached_exit: None,
            process_handle,
            job: None,
        }
    }

    #[must_use]
    pub(crate) const fn pid(&self) -> u32 {
        self.pid
    }

    #[must_use]
    pub(crate) const fn started_at_100ns(&self) -> u64 {
        self.started_at_100ns
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.cached_exit {
            return Ok(Some(status));
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsHandle as _;
            use std::os::windows::process::ExitStatusExt as _;

            if let Some(ref handle) = self.process_handle
                && let Some(code) = process_handle_has_exited(handle.as_handle())
            {
                let status = ExitStatus::from_raw(code.cast_unsigned());
                self.cached_exit = Some(status);
                return Ok(Some(status));
            }
            if self.liveness == WorkerLivenessProbe::ScmService
                && let Ok(probe) = query_service_process(&self.service_name)
            {
                match probe {
                    None => {
                        let status = ExitStatus::from_raw(1);
                        self.cached_exit = Some(status);
                        return Ok(Some(status));
                    }
                    Some(info) if info.state_code == SERVICE_STOPPED_RAW => {
                        let status = ExitStatus::from_raw(0);
                        self.cached_exit = Some(status);
                        return Ok(Some(status));
                    }
                    Some(info) if info.pid != Some(self.pid) => {
                        let status = ExitStatus::from_raw(1);
                        self.cached_exit = Some(status);
                        return Ok(Some(status));
                    }
                    Some(_) => {}
                }
            }
            Ok(None)
        }
        #[cfg(not(windows))]
        {
            Ok(None)
        }
    }

    #[must_use]
    pub(crate) fn rss_bytes(&self) -> Option<u64> {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsHandle as _;
            self.process_handle
                .as_ref()
                .and_then(|handle| handle_rss_bytes(handle.as_handle()))
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    /// Kills the worker through its job, or through the start-time-verified process handle when
    /// it has no job, so a service that ignores the stop control cannot outlive the daemon's view.
    #[cfg(windows)]
    fn force_terminate(&self) -> io::Result<()> {
        use std::os::windows::io::AsHandle as _;
        use std::time::{Duration, Instant};

        let wait_ms = u32::try_from(self.stop_timeout_ms)
            .unwrap_or(u32::MAX)
            .min(FORCE_TERMINATE_WAIT_MS);
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(u64::from(wait_ms)))
            .unwrap_or_else(Instant::now);
        if let Some(ref job) = self.job
            && job.terminate(1).is_ok()
        {
            if let Some(ref handle) = self.process_handle
                && wait_process_handle_exit(handle.as_handle(), wait_ms).is_none()
            {
                return Err(io::Error::other(format!(
                    "{}: worker still running after job terminate",
                    self.service_name
                )));
            }
            return self.confirm_service_stopped(deadline);
        }
        let handle = self.process_handle.as_ref().ok_or_else(|| {
            io::Error::other(format!(
                "{}: no process handle to terminate after failed SCM stop",
                self.service_name
            ))
        })?;
        match terminate_process_handle(handle.as_handle(), 1, wait_ms)? {
            Some(_) => self.confirm_service_stopped(deadline),
            None => Err(io::Error::other(format!(
                "{}: worker still running after TerminateProcess",
                self.service_name
            ))),
        }
    }

    #[cfg(windows)]
    fn confirm_service_stopped(&self, deadline: std::time::Instant) -> io::Result<()> {
        use std::time::{Duration, Instant};

        if self.liveness != WorkerLivenessProbe::ScmService {
            return Ok(());
        }
        loop {
            match query_service_process(&self.service_name) {
                Ok(None) => return Ok(()),
                Ok(Some(info)) if info.state_code == SERVICE_STOPPED_RAW => return Ok(()),
                Ok(Some(_)) => {}
                Err(err) => {
                    return Err(io::Error::other(format!(
                        "{}: query service after terminate: {err}",
                        self.service_name
                    )));
                }
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other(format!(
                    "{}: service did not reach SERVICE_STOPPED after terminate",
                    self.service_name
                )));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    pub(crate) fn stop_and_wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.cached_exit {
            return Ok(status);
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsHandle as _;
            use std::os::windows::process::ExitStatusExt as _;

            if let Some(ref handle) = self.process_handle
                && let Some(code) = process_handle_has_exited(handle.as_handle())
            {
                let status = ExitStatus::from_raw(code.cast_unsigned());
                self.cached_exit = Some(status);
                return Ok(status);
            }
            let mut stop_err: Option<io::Error> = None;
            if self.liveness == WorkerLivenessProbe::ScmService
                && let Err(err) = stop_service(&self.service_name, self.stop_timeout_ms)
            {
                tracing::warn!(
                    service = %self.service_name,
                    %err,
                    "SCM stop failed; force-terminating worker"
                );
                stop_err = self.force_terminate().err();
            }
            if let Some(ref handle) = self.process_handle {
                if let Some(code) = process_handle_has_exited(handle.as_handle()) {
                    let status = ExitStatus::from_raw(code.cast_unsigned());
                    self.cached_exit = Some(status);
                    return Ok(status);
                }
                if let Some(err) = stop_err {
                    return Err(err);
                }
                let wait_ms = u32::try_from(self.stop_timeout_ms)
                    .unwrap_or(u32::MAX)
                    .min(FORCE_TERMINATE_WAIT_MS);
                if let Some(code) = wait_process_handle_exit(handle.as_handle(), wait_ms) {
                    let status = ExitStatus::from_raw(code.cast_unsigned());
                    self.cached_exit = Some(status);
                    return Ok(status);
                }
                return Err(io::Error::other(format!(
                    "{}: worker process handle still active after stop",
                    self.service_name
                )));
            }
            if let Some(err) = stop_err {
                return Err(err);
            }
            let status = ExitStatus::from_raw(0);
            self.cached_exit = Some(status);
            Ok(status)
        }
        #[cfg(not(windows))]
        {
            let _ = (
                &self.service_name,
                self.pid,
                self.started_at_100ns,
                self.stop_timeout_ms,
            );
            Ok(ExitStatus::default())
        }
    }
}
