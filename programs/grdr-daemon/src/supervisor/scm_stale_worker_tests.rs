// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::cell::RefCell;
use std::process::{Child, Command, Stdio};

use super::*;

const RUNNING_RAW: u32 = 4;

/// A service backed by a real `ping` process that ignores the stop control.
struct FakeService {
    child: RefCell<Child>,
    ignores_stop: bool,
    never_reports_stopped: bool,
    calls: RefCell<Vec<&'static str>>,
}

impl FakeService {
    fn new(ignores_stop: bool, never_reports_stopped: bool) -> Self {
        let root = std::env::var_os("SystemRoot")
            .map_or_else(|| "C:\\Windows".into(), std::path::PathBuf::from);
        let child = Command::new(root.join(r"System32\ping.exe"))
            .args(["-n", "60", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn ping");
        Self {
            child: RefCell::new(child),
            ignores_stop,
            never_reports_stopped,
            calls: RefCell::new(Vec::new()),
        }
    }

    fn exited(&self) -> bool {
        self.child.borrow_mut().try_wait().expect("poll").is_some()
    }

    fn wait(settle_ms: u64) -> StaleStopWait {
        StaleStopWait {
            stop_timeout_ms: 100,
            settle: Duration::from_millis(settle_ms),
            poll: Duration::from_millis(10),
        }
    }
}

impl Drop for FakeService {
    fn drop(&mut self) {
        let mut child = self.child.borrow_mut();
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl StaleServiceControl for FakeService {
    fn probe(&self) -> Result<Option<ScmServiceProbe>, String> {
        self.calls.borrow_mut().push("probe");
        let stopped = self.exited() && !self.never_reports_stopped;
        Ok(Some(ScmServiceProbe {
            state_code: if stopped {
                SERVICE_STOPPED_RAW
            } else {
                RUNNING_RAW
            },
            pid: Some(self.child.borrow().id()),
            running: !stopped,
        }))
    }

    fn stop(&self, _timeout_ms: u64) -> Result<(), String> {
        self.calls.borrow_mut().push("stop");
        if self.ignores_stop {
            Err("stop timed out".to_owned())
        } else {
            let mut child = self.child.borrow_mut();
            let _ = child.kill();
            let _ = child.wait();
            Ok(())
        }
    }

    fn pin(&self, pid: u32) -> Result<OwnedHandle, String> {
        self.calls.borrow_mut().push("pin");
        open_worker_process_for_job(pid, None).map_err(|err| err.to_string())
    }
}

#[test]
fn a_service_that_ignores_stop_is_terminated_through_the_handle_pinned_before_the_stop() {
    let service = FakeService::new(true, false);
    stop_stale_worker(&service, FakeService::wait(2_000)).expect("stale worker stopped");
    assert!(service.exited(), "the ignored stop must end in a terminate");
    let calls = service.calls.borrow();
    let pin = calls.iter().position(|c| *c == "pin").expect("pinned");
    let stop = calls.iter().position(|c| *c == "stop").expect("stop asked");
    assert!(
        pin < stop,
        "the pid must be pinned before the stop wait: {calls:?}"
    );
}

#[test]
fn a_forced_stop_waits_for_the_service_to_report_stopped() {
    let service = FakeService::new(true, false);
    stop_stale_worker(&service, FakeService::wait(2_000)).expect("stale worker stopped");
    let calls = service.calls.borrow();
    let last_probe = calls.iter().rposition(|c| *c == "probe").expect("probed");
    let stop = calls.iter().position(|c| *c == "stop").expect("stop asked");
    assert!(
        last_probe > stop,
        "the service state must be read again after the terminate: {calls:?}"
    );
}

#[test]
fn a_service_stuck_stopping_after_the_terminate_fails_within_the_settle_bound() {
    let service = FakeService::new(true, true);
    let started = Instant::now();
    let err = stop_stale_worker(&service, FakeService::wait(200)).expect_err("never stopped");
    assert!(err.contains("SERVICE_STOPPED"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn a_service_that_honours_stop_is_not_terminated_again() {
    let service = FakeService::new(false, false);
    stop_stale_worker(&service, FakeService::wait(2_000)).expect("stopped");
    assert!(service.exited());
}

struct PostPinProbeService {
    child: RefCell<Child>,
    second_probe: Option<ScmServiceProbe>,
    probes: RefCell<usize>,
    calls: RefCell<Vec<&'static str>>,
}

impl PostPinProbeService {
    fn new(second_probe: Option<ScmServiceProbe>) -> Self {
        let root = std::env::var_os("SystemRoot")
            .map_or_else(|| "C:\\Windows".into(), std::path::PathBuf::from);
        let child = Command::new(root.join(r"System32\ping.exe"))
            .args(["-n", "60", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn ping");
        Self {
            child: RefCell::new(child),
            second_probe,
            probes: RefCell::new(0),
            calls: RefCell::new(Vec::new()),
        }
    }

    fn exited(&self) -> bool {
        self.child.borrow_mut().try_wait().expect("poll").is_some()
    }
}

impl Drop for PostPinProbeService {
    fn drop(&mut self) {
        let mut child = self.child.borrow_mut();
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl StaleServiceControl for PostPinProbeService {
    fn probe(&self) -> Result<Option<ScmServiceProbe>, String> {
        self.calls.borrow_mut().push("probe");
        let mut count = self.probes.borrow_mut();
        let current = *count;
        *count = count.saturating_add(1);
        if current == 0 {
            return Ok(Some(ScmServiceProbe {
                state_code: RUNNING_RAW,
                pid: Some(self.child.borrow().id()),
                running: true,
            }));
        }
        Ok(self.second_probe)
    }

    fn stop(&self, _timeout_ms: u64) -> Result<(), String> {
        self.calls.borrow_mut().push("stop");
        Err("stop timed out".to_owned())
    }

    fn pin(&self, pid: u32) -> Result<OwnedHandle, String> {
        self.calls.borrow_mut().push("pin");
        open_worker_process_for_job(pid, None).map_err(|err| err.to_string())
    }
}

#[test]
fn post_pin_reprobe_stopped_or_changed_pid_never_terminates_pinned_handle() {
    let stopped_svc = PostPinProbeService::new(Some(ScmServiceProbe {
        state_code: SERVICE_STOPPED_RAW,
        pid: None,
        running: false,
    }));
    stop_stale_worker(&stopped_svc, FakeService::wait(200)).expect("already stopped after pin");
    assert!(
        !stopped_svc.exited(),
        "stopped re-probe must not terminate the pinned process"
    );
    assert!(!stopped_svc.calls.borrow().contains(&"stop"));

    let changed_svc = PostPinProbeService::new(Some(ScmServiceProbe {
        state_code: RUNNING_RAW,
        pid: Some(u32::MAX),
        running: true,
    }));
    let err = stop_stale_worker(&changed_svc, FakeService::wait(200))
        .expect_err("changed pid after pin must refuse force-terminate");
    assert!(err.contains("service pid changed while pinning"), "{err}");
    assert!(
        !changed_svc.exited(),
        "changed-pid re-probe must not terminate the pinned process"
    );
}
