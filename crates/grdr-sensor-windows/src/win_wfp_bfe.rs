// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The live filtering engine behind `WfpFenceRegistry` and the watch that reports Base
//! Filtering Engine restarts.
//!
//! `FwpmBfeStateSubscribeChanges0` exists only for kernel callout drivers (`fwpkclnt.sys`),
//! so user mode follows the BFE service through the service control manager's
//! `NotifyServiceStatusChangeW`, which delivers an APC to the thread that registered it.

use std::collections::BTreeSet;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{ERROR_SERVICE_NOTIFY_CLIENT_LAGGING, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_FILTER0, FwpmFilterCreateEnumHandle0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0,
    FwpmFreeMemory0,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, NotifyServiceStatusChangeW, OpenSCManagerW, OpenServiceW, SC_HANDLE,
    SC_MANAGER_CONNECT, SERVICE_NOTIFY_2W, SERVICE_NOTIFY_RUNNING, SERVICE_NOTIFY_STATUS_CHANGE,
    SERVICE_NOTIFY_STOPPED, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
};
use windows_sys::Win32::System::Threading::SleepEx;

use crate::WindowsSensorError;
use crate::sensor_limits::windows_sensor_limits;
use crate::wfp::WfpSublayerPlan;
use crate::wfp_fences::{BfeTransition, BfeWatchPhase, WfpFenceEngine};
use crate::win_wfp::{AppliedWfpRules, apply_wfp_sublayer_plan, remove_applied_wfp_filters};
use crate::win_wfp_sys::{WfpCallError, WfpEngineGuard};
use crate::win_wfp_tier::{GRDR_WFP_PROVIDER_DYNAMIC_GUID, GRDR_WFP_SUBLAYER_DYNAMIC_GUID};

const BFE_SERVICE_NAME: &str = "BFE";
const FILTER_ENUM_PAGE: u32 = 256;

/// The Base Filtering Engine of this machine.
pub struct BfeWfpEngine;

/// Reports Base Filtering Engine stops and restarts to the thread that opened it.
///
/// The notification arrives as an APC, so `wait` must run on the opening thread; the type
/// holds raw pointers and is therefore neither `Send` nor `Sync`.
pub struct WfpBfeWatch {
    core: BfeWatchCore<Win32BfeChannel>,
}

struct BfeWatchCore<C: BfeStatusChannel> {
    // Drop link (and its open handles, draining APCs) before channel teardown.
    link: WatchConnection<C::Registration>,
    phase: BfeWatchPhase,
    max_lag_rearm_attempts: u32,
    channel: C,
}

enum WatchConnection<R> {
    Closed,
    Open { reg: R, status: ArmStatus },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArmStatus {
    Unarmed,
    Armed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BfeNotifyOutcome {
    Status { running: bool },
    ClientLagging,
    Error(u32),
}

trait BfeStatusChannel {
    type Registration;

    fn open(&mut self) -> Result<Self::Registration, WindowsSensorError>;

    fn arm(&mut self, reg: &mut Self::Registration, mask: u32) -> u32;

    fn poll_status(
        &mut self,
        reg: &mut Self::Registration,
        timeout_ms: u32,
    ) -> Option<BfeNotifyOutcome>;
}

struct Win32BfeChannel;

struct Win32BfeHandles {
    // Declared first so handles close and drain APCs before notify and fired drop.
    scm: SC_HANDLE,
    service: SC_HANDLE,
    notify: Box<SERVICE_NOTIFY_2W>,
    fired: Box<AtomicBool>,
}

struct FilterEnumGuard {
    engine_handle: HANDLE,
    handle: HANDLE,
}

impl Drop for FilterEnumGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            #[allow(unsafe_code, reason = "Destroy the WFP filter enumeration cursor.")]
            // SAFETY: handle came from FwpmFilterCreateEnumHandle0 on self.engine_handle.
            unsafe {
                let _ = FwpmFilterDestroyEnumHandle0(self.engine_handle, self.handle);
            }
        }
    }
}

impl WfpFenceEngine for BfeWfpEngine {
    fn session_filter_ids(&self) -> Result<BTreeSet<u64>, WindowsSensorError> {
        session_filter_ids().map_err(WindowsSensorError::from)
    }

    fn apply(&self, plan: &WfpSublayerPlan) -> Result<AppliedWfpRules, WindowsSensorError> {
        apply_wfp_sublayer_plan(plan)
    }

    fn remove(&self, filter_ids: &[u64]) -> Result<usize, WindowsSensorError> {
        remove_applied_wfp_filters(&AppliedWfpRules {
            applied: true,
            filter_ids: filter_ids.to_vec(),
            detail: String::new(),
        })
    }
}

impl Drop for Win32BfeHandles {
    fn drop(&mut self) {
        #[allow(unsafe_code, reason = "Close the BFE service and SCM handles.")]
        // SAFETY: both handles came from OpenServiceW / OpenSCManagerW and close once here.
        unsafe {
            let _ = CloseServiceHandle(self.service);
            let _ = CloseServiceHandle(self.scm);
            // Closing the service handle cancels the registration; run any APC already
            // queued now, while notify and fired are still alive.
            SleepEx(0, 1);
        }
    }
}

impl BfeStatusChannel for Win32BfeChannel {
    type Registration = Win32BfeHandles;

    fn open(&mut self) -> Result<Self::Registration, WindowsSensorError> {
        open_bfe_service()
    }

    fn arm(&mut self, reg: &mut Self::Registration, mask: u32) -> u32 {
        reg.fired.store(false, Ordering::Release);
        *reg.notify = SERVICE_NOTIFY_2W {
            dwVersion: SERVICE_NOTIFY_STATUS_CHANGE,
            pfnNotifyCallback: Some(on_bfe_status),
            pContext: std::ptr::addr_of!(*reg.fired).cast_mut().cast(),
            ..SERVICE_NOTIFY_2W::default()
        };
        #[allow(unsafe_code, reason = "Register for the next BFE status change.")]
        // SAFETY: reg.service is an open handle with SERVICE_QUERY_STATUS and reg.notify is
        // boxed inside Win32BfeHandles, whose address stays put until handles close in Drop.
        unsafe {
            NotifyServiceStatusChangeW(reg.service, mask, std::ptr::addr_of_mut!(*reg.notify))
        }
    }

    fn poll_status(
        &mut self,
        reg: &mut Self::Registration,
        timeout_ms: u32,
    ) -> Option<BfeNotifyOutcome> {
        #[allow(unsafe_code, reason = "Alertable wait so the status APC can run.")]
        // SAFETY: SleepEx has no pointer arguments.
        unsafe {
            SleepEx(timeout_ms, 1);
        }
        if !reg.fired.swap(false, Ordering::AcqRel) {
            return None;
        }
        let status = reg.notify.dwNotificationStatus;
        if status == ERROR_SERVICE_NOTIFY_CLIENT_LAGGING {
            return Some(BfeNotifyOutcome::ClientLagging);
        }
        if status != 0 {
            return Some(BfeNotifyOutcome::Error(status));
        }
        Some(BfeNotifyOutcome::Status {
            running: reg.notify.ServiceStatus.dwCurrentState == SERVICE_RUNNING,
        })
    }
}

impl<C: BfeStatusChannel> BfeWatchCore<C> {
    fn open(mut channel: C, max_lag_rearm_attempts: u32) -> Result<Self, WindowsSensorError> {
        let reg = channel.open()?;
        Ok(Self {
            link: WatchConnection::Open {
                reg,
                status: ArmStatus::Unarmed,
            },
            phase: BfeWatchPhase::Unknown,
            max_lag_rearm_attempts,
            channel,
        })
    }

    fn wait(&mut self, timeout_ms: u32) -> Result<Option<BfeTransition>, WindowsSensorError> {
        for attempt in 0..self.max_lag_rearm_attempts {
            self.arm()?;
            let poll_timeout = if attempt == 0 { timeout_ms } else { 0 };
            let outcome = {
                let WatchConnection::Open { reg, status } = &mut self.link else {
                    return Err(WindowsSensorError::Wfp(
                        "BFE watch handles unavailable".to_string(),
                    ));
                };
                let outcome = self.channel.poll_status(reg, poll_timeout);
                if outcome.is_some() {
                    *status = ArmStatus::Unarmed;
                }
                outcome
            };
            let Some(outcome) = outcome else {
                return Ok(None);
            };
            match outcome {
                BfeNotifyOutcome::Status { running } => {
                    let (next_phase, transition) = self.phase.advance(running);
                    self.phase = next_phase;
                    return Ok(transition);
                }
                BfeNotifyOutcome::ClientLagging => {
                    self.phase = self.phase.on_client_lag();
                    self.link = WatchConnection::Closed;
                    if attempt.saturating_add(1) >= self.max_lag_rearm_attempts {
                        return Err(WindowsSensorError::Wfp(format!(
                            "BFE notification callback reported client lag after {} attempts",
                            self.max_lag_rearm_attempts
                        )));
                    }
                }
                BfeNotifyOutcome::Error(code) => {
                    self.link = WatchConnection::Closed;
                    return Err(WindowsSensorError::Wfp(format!(
                        "BFE status notification failed (win32={code})"
                    )));
                }
            }
        }
        Ok(None)
    }

    fn arm(&mut self) -> Result<(), WindowsSensorError> {
        for attempt in 0..self.max_lag_rearm_attempts {
            if matches!(self.link, WatchConnection::Closed) {
                let reg = self.channel.open()?;
                self.link = WatchConnection::Open {
                    reg,
                    status: ArmStatus::Unarmed,
                };
            }
            let WatchConnection::Open { reg, status } = &mut self.link else {
                return Err(WindowsSensorError::Wfp(
                    "BFE watch handles unavailable".to_string(),
                ));
            };
            if matches!(status, ArmStatus::Armed) {
                return Ok(());
            }
            let mask = notify_mask(self.phase);
            let rc = self.channel.arm(reg, mask);
            if rc == 0 {
                *status = ArmStatus::Armed;
                return Ok(());
            }
            if rc == ERROR_SERVICE_NOTIFY_CLIENT_LAGGING {
                self.phase = self.phase.on_client_lag();
                self.link = WatchConnection::Closed;
                if attempt.saturating_add(1) < self.max_lag_rearm_attempts {
                    continue;
                }
                return Err(WindowsSensorError::Wfp(format!(
                    "NotifyServiceStatusChangeW on {BFE_SERVICE_NAME} kept lagging after {} attempts (win32={rc})",
                    self.max_lag_rearm_attempts
                )));
            }
            return Err(WindowsSensorError::Wfp(format!(
                "NotifyServiceStatusChangeW on {BFE_SERVICE_NAME} failed (win32={rc})"
            )));
        }
        Err(WindowsSensorError::Wfp(format!(
            "NotifyServiceStatusChangeW on {BFE_SERVICE_NAME} did not arm"
        )))
    }
}

impl WfpBfeWatch {
    pub fn open() -> Result<Self, WindowsSensorError> {
        let max_lag_rearm_attempts = windows_sensor_limits()?.wfp_bfe_lag_rearm_max_attempts;
        Ok(Self {
            core: BfeWatchCore::open(Win32BfeChannel, max_lag_rearm_attempts)?,
        })
    }

    /// Waits up to `timeout_ms` for the next BFE state change. The first notification only
    /// records the current state; later ones report a stop or a restart.
    pub fn wait(&mut self, timeout_ms: u32) -> Result<Option<BfeTransition>, WindowsSensorError> {
        self.core.wait(timeout_ms)
    }
}

/// Ids of every filter BFE holds under the dynamic Guardrails provider and sublayer, read with
/// `FwpmFilterEnum0` page by page.
fn session_filter_ids() -> Result<BTreeSet<u64>, WfpCallError> {
    let engine =
        WfpEngineGuard::open().map_err(|rc| WfpCallError::from_status("FwpmEngineOpen0", rc))?;
    provider_filter_ids(
        engine.handle,
        &GRDR_WFP_PROVIDER_DYNAMIC_GUID,
        Some(&GRDR_WFP_SUBLAYER_DYNAMIC_GUID),
    )
}

/// Ids of every filter BFE holds under `provider_guid` (and optionally `sublayer_guid`) on an
/// open engine handle.
pub(crate) fn provider_filter_ids(
    engine_handle: HANDLE,
    provider_guid: &windows_sys::core::GUID,
    sublayer_guid: Option<&windows_sys::core::GUID>,
) -> Result<BTreeSet<u64>, WfpCallError> {
    let mut raw: HANDLE = null_mut();
    #[allow(unsafe_code, reason = "Open a WFP filter enumeration cursor.")]
    // SAFETY: engine_handle is open; a null template enumerates every filter.
    let rc = unsafe { FwpmFilterCreateEnumHandle0(engine_handle, null(), &mut raw) };
    let cursor = FilterEnumGuard {
        engine_handle,
        handle: raw,
    };
    if rc != 0 {
        return Err(WfpCallError::from_status("FwpmFilterCreateEnumHandle0", rc));
    }
    enumerate_provider_filter_ids(engine_handle, cursor.handle, provider_guid, sublayer_guid)
}

fn enumerate_provider_filter_ids(
    engine_handle: HANDLE,
    cursor_handle: HANDLE,
    provider_guid: &windows_sys::core::GUID,
    sublayer_guid: Option<&windows_sys::core::GUID>,
) -> Result<BTreeSet<u64>, WfpCallError> {
    let mut ids = BTreeSet::new();
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
        let mut count: u32 = 0;
        #[allow(unsafe_code, reason = "Read one page of WFP filters.")]
        // SAFETY: the cursor is live and entries/count receive a BFE allocation freed below.
        let rc = unsafe {
            FwpmFilterEnum0(
                engine_handle,
                cursor_handle,
                FILTER_ENUM_PAGE,
                &mut entries,
                &mut count,
            )
        };
        if rc == 0 && !entries.is_null() {
            let len = usize::try_from(count).unwrap_or(0);
            #[allow(unsafe_code, reason = "Read the provider key and id of each filter.")]
            // SAFETY: BFE returned `count` filter pointers in `entries`.
            let page = unsafe { std::slice::from_raw_parts(entries, len) };
            for &filter in page {
                #[allow(unsafe_code, reason = "Dereference a filter BFE returned.")]
                // SAFETY: filter is a non-null entry of the page, read before it is freed.
                let ours = !filter.is_null()
                    && unsafe {
                        matches_provider_and_sublayer(&*filter, provider_guid, sublayer_guid)
                    };
                if ours {
                    #[allow(unsafe_code, reason = "Read the id of our filter.")]
                    // SAFETY: filter was checked non-null above.
                    ids.insert(unsafe { (*filter).filterId });
                }
            }
        }
        if !entries.is_null() {
            #[allow(unsafe_code, reason = "Free the page BFE allocated.")]
            // SAFETY: entries came from FwpmFilterEnum0 and is freed once.
            unsafe {
                let mut target = entries.cast::<core::ffi::c_void>();
                FwpmFreeMemory0(&mut target);
            }
        }
        if rc != 0 {
            return Err(WfpCallError::from_status("FwpmFilterEnum0", rc));
        }
        if count < FILTER_ENUM_PAGE {
            return Ok(ids);
        }
    }
}

fn matches_provider_and_sublayer(
    filter: &FWPM_FILTER0,
    expected_provider: &windows_sys::core::GUID,
    expected_sublayer: Option<&windows_sys::core::GUID>,
) -> bool {
    if filter.providerKey.is_null() {
        return false;
    }
    #[allow(unsafe_code, reason = "Read the provider key of a BFE filter.")]
    // SAFETY: providerKey was checked non-null and points into the live BFE page.
    let key = unsafe { *filter.providerKey };
    let provider_ok = guid_eq(&key, expected_provider);
    let sublayer_ok = expected_sublayer.is_none_or(|sub| guid_eq(&filter.subLayerKey, sub));
    provider_ok && sublayer_ok
}

const fn guid_eq(a: &windows_sys::core::GUID, b: &windows_sys::core::GUID) -> bool {
    a.data1 == b.data1
        && a.data2 == b.data2
        && a.data3 == b.data3
        && a.data4[0] == b.data4[0]
        && a.data4[1] == b.data4[1]
        && a.data4[2] == b.data4[2]
        && a.data4[3] == b.data4[3]
        && a.data4[4] == b.data4[4]
        && a.data4[5] == b.data4[5]
        && a.data4[6] == b.data4[6]
        && a.data4[7] == b.data4[7]
}

#[allow(
    unsafe_code,
    reason = "Service control manager status callback delivered as an APC."
)]
// SAFETY: the parameter is the SERVICE_NOTIFY_2W registered in Win32BfeChannel::arm, whose
// pContext is the registration's boxed AtomicBool; both outlive any pending notification.
unsafe extern "system" fn on_bfe_status(parameter: *const core::ffi::c_void) {
    if parameter.is_null() {
        return;
    }
    // SAFETY: see the function-level comment.
    let notify = unsafe { &*parameter.cast::<SERVICE_NOTIFY_2W>() };
    if !notify.pContext.is_null() {
        // SAFETY: pContext is the registration's boxed AtomicBool.
        let fired = unsafe { &*notify.pContext.cast::<AtomicBool>() };
        fired.store(true, Ordering::Release);
    }
}

const fn notify_mask(phase: BfeWatchPhase) -> u32 {
    match phase {
        BfeWatchPhase::Unknown | BfeWatchPhase::LagAfterRunning => {
            SERVICE_NOTIFY_RUNNING | SERVICE_NOTIFY_STOPPED
        }
        BfeWatchPhase::Running => SERVICE_NOTIFY_STOPPED,
        BfeWatchPhase::Stopped => SERVICE_NOTIFY_RUNNING,
    }
}

fn open_bfe_service() -> Result<Win32BfeHandles, WindowsSensorError> {
    let name: Vec<u16> = BFE_SERVICE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    #[allow(unsafe_code, reason = "Connect to the local service control manager.")]
    // SAFETY: null machine and database names select the local active database.
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(WindowsSensorError::Wfp(format!(
            "OpenSCManagerW failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    #[allow(unsafe_code, reason = "Open the BFE service for status queries.")]
    // SAFETY: scm is open and name is NUL-terminated UTF-16.
    let service = unsafe { OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS) };
    if service.is_null() {
        let err = std::io::Error::last_os_error();
        #[allow(unsafe_code, reason = "Close the SCM handle on failure.")]
        // SAFETY: scm is open and closed once.
        unsafe {
            let _ = CloseServiceHandle(scm);
        }
        return Err(WindowsSensorError::Wfp(format!(
            "OpenServiceW({BFE_SERVICE_NAME}) failed ({err})"
        )));
    }
    Ok(Win32BfeHandles {
        scm,
        service,
        notify: Box::default(),
        fired: Box::new(AtomicBool::new(false)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    #[derive(Clone, Default)]
    struct FakeChannelState {
        next_handle: u32,
        open_results: VecDeque<Result<(), &'static str>>,
        arm_results: VecDeque<u32>,
        poll_outcomes: VecDeque<Option<BfeNotifyOutcome>>,
        opened_handles: Vec<u32>,
        closed_handles: Vec<u32>,
        arm_calls: Vec<(u32, u32)>,
        poll_timeouts: Vec<u32>,
    }

    struct FakeReg {
        id: u32,
        state: Rc<RefCell<FakeChannelState>>,
    }

    impl Drop for FakeReg {
        fn drop(&mut self) {
            self.state.borrow_mut().closed_handles.push(self.id);
        }
    }

    #[derive(Clone)]
    struct FakeBfeChannel {
        state: Rc<RefCell<FakeChannelState>>,
    }

    impl FakeBfeChannel {
        fn new() -> Self {
            Self {
                state: Rc::new(RefCell::new(FakeChannelState::default())),
            }
        }

        fn push_open_ok(&self) {
            self.state.borrow_mut().open_results.push_back(Ok(()));
        }

        fn push_open_err(&self, msg: &'static str) {
            self.state.borrow_mut().open_results.push_back(Err(msg));
        }

        fn push_arm(&self, rc: u32) {
            self.state.borrow_mut().arm_results.push_back(rc);
        }

        fn push_poll(&self, outcome: Option<BfeNotifyOutcome>) {
            self.state.borrow_mut().poll_outcomes.push_back(outcome);
        }
    }

    impl BfeStatusChannel for FakeBfeChannel {
        type Registration = FakeReg;

        fn open(&mut self) -> Result<Self::Registration, WindowsSensorError> {
            let mut s = self.state.borrow_mut();
            match s.open_results.pop_front().unwrap_or(Ok(())) {
                Ok(()) => {
                    s.next_handle = s.next_handle.saturating_add(1);
                    let id = s.next_handle;
                    s.opened_handles.push(id);
                    Ok(FakeReg {
                        id,
                        state: Rc::clone(&self.state),
                    })
                }
                Err(msg) => Err(WindowsSensorError::Wfp(msg.to_string())),
            }
        }

        fn arm(&mut self, reg: &mut Self::Registration, mask: u32) -> u32 {
            let mut s = self.state.borrow_mut();
            s.arm_calls.push((reg.id, mask));
            s.arm_results.pop_front().unwrap_or(0)
        }

        fn poll_status(
            &mut self,
            _reg: &mut Self::Registration,
            timeout_ms: u32,
        ) -> Option<BfeNotifyOutcome> {
            let mut s = self.state.borrow_mut();
            s.poll_timeouts.push(timeout_ms);
            s.poll_outcomes.pop_front().unwrap_or(None)
        }
    }

    #[test]
    fn bfe_watch_learns_the_running_state_without_reporting_a_transition() {
        let mut watch = WfpBfeWatch::open().expect("BFE status is readable without elevation");
        let mut first = None;
        for _ in 0..20 {
            first = watch.wait(50).expect("wait");
            if watch.core.phase != BfeWatchPhase::Unknown {
                break;
            }
        }
        assert_eq!(first, None, "the first notification only records state");
        assert_eq!(
            watch.core.phase,
            BfeWatchPhase::Running,
            "BFE runs on every supported host"
        );
        assert_eq!(watch.wait(20).expect("quiet wait"), None);
    }

    #[test]
    fn lag_while_stopped_reopens_rearms_and_emits_restarted() {
        let channel = FakeBfeChannel::new();
        channel.push_open_ok();
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: true }));
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: false }));
        channel.push_arm(ERROR_SERVICE_NOTIFY_CLIENT_LAGGING);
        channel.push_open_ok();
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: true }));

        let max_attempts = windows_sensor_limits()
            .expect("limits")
            .wfp_bfe_lag_rearm_max_attempts;
        let mut watch = BfeWatchCore::open(channel.clone(), max_attempts).expect("open");
        assert_eq!(watch.wait(50).expect("initial"), None);
        assert_eq!(
            watch.wait(50).expect("stopped"),
            Some(BfeTransition::Stopped)
        );
        assert_eq!(
            watch.wait(50).expect("restarted after lag"),
            Some(BfeTransition::Restarted)
        );

        let state = channel.state.borrow();
        assert_eq!(state.opened_handles, vec![1, 2]);
        assert_eq!(state.closed_handles, vec![1]);
        assert_eq!(
            state.arm_calls,
            vec![
                (1, SERVICE_NOTIFY_RUNNING | SERVICE_NOTIFY_STOPPED),
                (1, SERVICE_NOTIFY_STOPPED),
                (1, SERVICE_NOTIFY_RUNNING),
                (2, SERVICE_NOTIFY_RUNNING),
            ]
        );
    }

    #[test]
    fn lag_while_stopped_before_restart_stays_armed_and_emits_restarted_later() {
        let channel = FakeBfeChannel::new();
        channel.push_open_ok();
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: true }));
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: false }));
        channel.push_arm(ERROR_SERVICE_NOTIFY_CLIENT_LAGGING);
        channel.push_open_ok();
        channel.push_arm(0);
        channel.push_poll(None);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: true }));

        let max_attempts = windows_sensor_limits()
            .expect("limits")
            .wfp_bfe_lag_rearm_max_attempts;
        let mut watch = BfeWatchCore::open(channel.clone(), max_attempts).expect("open");
        assert_eq!(watch.wait(50).expect("initial"), None);
        assert_eq!(
            watch.wait(50).expect("stopped"),
            Some(BfeTransition::Stopped)
        );
        assert_eq!(watch.wait(50).expect("still stopped after re-arm"), None);
        assert!(matches!(
            watch.link,
            WatchConnection::Open {
                status: ArmStatus::Armed,
                ..
            }
        ));
        assert_eq!(
            watch.wait(50).expect("restarted on later wait"),
            Some(BfeTransition::Restarted)
        );

        let state = channel.state.borrow();
        assert_eq!(state.arm_calls.len(), 4);
        assert_eq!(state.arm_calls[3], (2, SERVICE_NOTIFY_RUNNING));
    }

    #[test]
    fn lag_after_running_detects_missed_bounce_and_stop() {
        let channel = FakeBfeChannel::new();
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: true }));
        channel.push_arm(ERROR_SERVICE_NOTIFY_CLIENT_LAGGING);
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: true }));
        channel.push_arm(ERROR_SERVICE_NOTIFY_CLIENT_LAGGING);
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: false }));
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: true }));

        let max_attempts = windows_sensor_limits()
            .expect("limits")
            .wfp_bfe_lag_rearm_max_attempts;
        let mut watch = BfeWatchCore::open(channel.clone(), max_attempts).expect("open");
        assert_eq!(watch.wait(50).expect("initial"), None);
        assert_eq!(
            watch.wait(50).expect("missed stop+start emits restarted"),
            Some(BfeTransition::Restarted)
        );
        assert_eq!(
            watch.wait(50).expect("stopped during lag"),
            Some(BfeTransition::Stopped)
        );
        assert_eq!(
            watch.wait(50).expect("restarted after stop"),
            Some(BfeTransition::Restarted)
        );
    }

    #[test]
    fn async_callback_lag_reopens_rearms_and_emits_restarted() {
        let channel = FakeBfeChannel::new();
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: true }));
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: false }));
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::ClientLagging));
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: true }));

        let max_attempts = windows_sensor_limits()
            .expect("limits")
            .wfp_bfe_lag_rearm_max_attempts;
        let mut watch = BfeWatchCore::open(channel.clone(), max_attempts).expect("open");
        assert_eq!(watch.wait(50).expect("initial"), None);
        assert_eq!(
            watch.wait(50).expect("stopped"),
            Some(BfeTransition::Stopped)
        );
        assert_eq!(
            watch.wait(50).expect("async callback lag recovers"),
            Some(BfeTransition::Restarted)
        );

        let state = channel.state.borrow();
        assert_eq!(state.opened_handles, vec![1, 2]);
        assert_eq!(state.closed_handles, vec![1]);
        assert_eq!(state.poll_timeouts, vec![50, 50, 50, 0]);
    }

    #[test]
    fn repeated_client_lag_stops_at_configured_limit_and_recovers_later() {
        let max_attempts = windows_sensor_limits()
            .expect("limits")
            .wfp_bfe_lag_rearm_max_attempts;
        assert!(max_attempts >= 2);
        let channel = FakeBfeChannel::new();
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: true }));
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: false }));
        for _ in 0..max_attempts {
            channel.push_arm(ERROR_SERVICE_NOTIFY_CLIENT_LAGGING);
        }
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: true }));

        let mut watch = BfeWatchCore::open(channel.clone(), max_attempts).expect("open");
        assert_eq!(watch.wait(50).expect("initial"), None);
        assert_eq!(
            watch.wait(50).expect("stopped"),
            Some(BfeTransition::Stopped)
        );
        let err = watch
            .wait(50)
            .expect_err("persistent lag must return a bounded error");
        assert!(err.to_string().contains("lagging"));
        assert!(matches!(watch.link, WatchConnection::Closed));
        assert_eq!(
            watch
                .wait(50)
                .expect("subsequent wait reopens and recovers"),
            Some(BfeTransition::Restarted)
        );

        let expected_opens: Vec<u32> = (1..=max_attempts.saturating_add(1)).collect();
        let expected_closes: Vec<u32> = (1..=max_attempts).collect();
        drop(watch);
        let state = channel.state.borrow();
        assert_eq!(state.opened_handles, expected_opens);
        assert_eq!(
            state.closed_handles,
            [expected_closes, vec![max_attempts.saturating_add(1)]].concat()
        );
    }

    #[test]
    fn lag_on_initial_unknown_state_learns_without_spurious_transition() {
        let channel = FakeBfeChannel::new();
        channel.push_arm(ERROR_SERVICE_NOTIFY_CLIENT_LAGGING);
        channel.push_arm(0);
        channel.push_poll(Some(BfeNotifyOutcome::Status { running: true }));

        let max_attempts = windows_sensor_limits()
            .expect("limits")
            .wfp_bfe_lag_rearm_max_attempts;
        let mut watch = BfeWatchCore::open(channel.clone(), max_attempts).expect("open");
        assert_eq!(watch.wait(50).expect("initial after lag"), None);
        assert_eq!(watch.phase, BfeWatchPhase::Running);
        let state = channel.state.borrow();
        assert_eq!(state.opened_handles, vec![1, 2]);
        assert_eq!(state.closed_handles, vec![1]);
        assert_eq!(
            state.arm_calls,
            vec![
                (1, SERVICE_NOTIFY_RUNNING | SERVICE_NOTIFY_STOPPED),
                (2, SERVICE_NOTIFY_RUNNING | SERVICE_NOTIFY_STOPPED),
            ]
        );
    }

    #[test]
    fn non_lag_error_and_reopen_failure_do_not_double_close_handles() {
        let channel = FakeBfeChannel::new();
        channel.push_open_ok();
        channel.push_arm(5);
        channel.push_arm(ERROR_SERVICE_NOTIFY_CLIENT_LAGGING);
        channel.push_open_err("OpenServiceW failed");

        let max_attempts = windows_sensor_limits()
            .expect("limits")
            .wfp_bfe_lag_rearm_max_attempts;
        let mut watch = BfeWatchCore::open(channel.clone(), max_attempts).expect("open");
        assert!(watch.wait(50).is_err());
        assert_eq!(channel.state.borrow().opened_handles, vec![1]);
        assert!(channel.state.borrow().closed_handles.is_empty());

        assert!(watch.wait(50).is_err());
        assert!(matches!(watch.link, WatchConnection::Closed));
        drop(watch);
        assert_eq!(channel.state.borrow().closed_handles, vec![1]);
    }

    #[test]
    fn session_filter_enumeration_needs_no_more_than_read_access() {
        match BfeWfpEngine.session_filter_ids() {
            Ok(ids) => assert!(ids.iter().all(|id| *id != 0)),
            Err(err) => assert!(err.to_string().contains("denied"), "{err}"),
        }
    }

    #[test]
    fn elevated_reconcile_re_creates_fence_filters_bfe_lost() {
        let elevated = crate::win_wfp_sys::tests::current_process_is_elevated_admin()
            .expect("token elevation check");
        if !elevated {
            return;
        }
        let plan = crate::wfp::plan_session_wfp_filters(
            crate::wfp::WfpPrincipalKey::SandboxSid {
                sid: "S-1-5-21-1000-2000-3000-1667".into(),
            },
            18_667,
            Some(18_668),
        )
        .expect("plan");
        let mut registry = crate::wfp_fences::WfpFenceRegistry::new(BfeWfpEngine);
        let applied = registry.install("sess-667", plan).expect("install");
        assert!(applied.applied, "{}", applied.detail);
        let lost = applied.filter_ids.first().copied().expect("one filter");
        assert_eq!(BfeWfpEngine.remove(&[lost]).expect("drop one"), 1);
        assert!(
            !BfeWfpEngine
                .session_filter_ids()
                .expect("ids")
                .contains(&lost)
        );

        let report = registry.reconcile().expect("reconcile");
        assert_eq!(report.reapplied, vec!["sess-667".to_string()]);
        assert!(report.failed.is_empty());
        assert_eq!(
            report.removed_filters,
            applied.filter_ids.len().saturating_sub(1)
        );
        assert_eq!(
            registry.release("sess-667").expect("release"),
            applied.filter_ids.len()
        );
    }
}
