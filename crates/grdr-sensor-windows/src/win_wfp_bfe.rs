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
use crate::wfp::WfpSublayerPlan;
use crate::wfp_fences::{BfeTransition, WfpFenceEngine, bfe_transition};
use crate::win_wfp::{AppliedWfpRules, apply_wfp_sublayer_plan, remove_applied_wfp_filters};
use crate::win_wfp_sys::{GRDR_WFP_PROVIDER_DYNAMIC_GUID, WfpCallError, WfpEngineGuard};

const BFE_SERVICE_NAME: &str = "BFE";
const FILTER_ENUM_PAGE: u32 = 256;

/// The Base Filtering Engine of this machine.
pub struct BfeWfpEngine;

/// Reports Base Filtering Engine stops and restarts to the thread that opened it.
///
/// The notification arrives as an APC, so `wait` must run on the opening thread; the type
/// holds raw pointers and is therefore neither `Send` nor `Sync`.
pub struct WfpBfeWatch {
    scm: SC_HANDLE,
    service: SC_HANDLE,
    notify: Box<SERVICE_NOTIFY_2W>,
    fired: Box<AtomicBool>,
    armed: bool,
    was_running: Option<bool>,
}

struct FilterEnumGuard<'a> {
    engine: &'a WfpEngineGuard,
    handle: HANDLE,
}

impl Drop for FilterEnumGuard<'_> {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            #[allow(unsafe_code, reason = "Destroy the WFP filter enumeration cursor.")]
            // SAFETY: handle came from FwpmFilterCreateEnumHandle0 on this engine.
            unsafe {
                let _ = FwpmFilterDestroyEnumHandle0(self.engine.handle, self.handle);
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

/// Ids of every filter BFE holds under the dynamic Guardrails provider, read with
/// `FwpmFilterEnum0` page by page.
fn session_filter_ids() -> Result<BTreeSet<u64>, WfpCallError> {
    let engine =
        WfpEngineGuard::open().map_err(|rc| WfpCallError::from_status("FwpmEngineOpen0", rc))?;
    let mut raw: HANDLE = null_mut();
    #[allow(unsafe_code, reason = "Open a WFP filter enumeration cursor.")]
    // SAFETY: engine.handle is open; a null template enumerates every filter.
    let rc = unsafe { FwpmFilterCreateEnumHandle0(engine.handle, null(), &mut raw) };
    let cursor = FilterEnumGuard {
        engine: &engine,
        handle: raw,
    };
    if rc != 0 {
        return Err(WfpCallError::from_status("FwpmFilterCreateEnumHandle0", rc));
    }
    let mut ids = BTreeSet::new();
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
        let mut count: u32 = 0;
        #[allow(unsafe_code, reason = "Read one page of WFP filters.")]
        // SAFETY: the cursor is live and entries/count receive a BFE allocation freed below.
        let rc = unsafe {
            FwpmFilterEnum0(
                engine.handle,
                cursor.handle,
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
                let ours = !filter.is_null() && unsafe { is_ours(&*filter) };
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

fn is_ours(filter: &FWPM_FILTER0) -> bool {
    if filter.providerKey.is_null() {
        return false;
    }
    #[allow(unsafe_code, reason = "Read the provider key of a BFE filter.")]
    // SAFETY: providerKey was checked non-null and points into the live BFE page.
    let key = unsafe { *filter.providerKey };
    key.data1 == GRDR_WFP_PROVIDER_DYNAMIC_GUID.data1
        && key.data2 == GRDR_WFP_PROVIDER_DYNAMIC_GUID.data2
        && key.data3 == GRDR_WFP_PROVIDER_DYNAMIC_GUID.data3
        && key.data4 == GRDR_WFP_PROVIDER_DYNAMIC_GUID.data4
}

#[allow(
    unsafe_code,
    reason = "Service control manager status callback delivered as an APC."
)]
// SAFETY: the parameter is the SERVICE_NOTIFY_2W registered in WfpBfeWatch::arm, whose
// pContext is the watch's boxed AtomicBool; both outlive any pending notification.
unsafe extern "system" fn on_bfe_status(parameter: *const core::ffi::c_void) {
    if parameter.is_null() {
        return;
    }
    // SAFETY: see the function-level comment.
    let notify = unsafe { &*parameter.cast::<SERVICE_NOTIFY_2W>() };
    if !notify.pContext.is_null() {
        // SAFETY: pContext is the watch's boxed AtomicBool.
        let fired = unsafe { &*notify.pContext.cast::<AtomicBool>() };
        fired.store(true, Ordering::Release);
    }
}

impl WfpBfeWatch {
    pub fn open() -> Result<Self, WindowsSensorError> {
        let (scm, service) = open_bfe_service()?;
        Ok(Self {
            scm,
            service,
            notify: Box::default(),
            fired: Box::new(AtomicBool::new(false)),
            armed: false,
            was_running: None,
        })
    }

    /// Waits up to `timeout_ms` for the next BFE state change. The first notification only
    /// records the current state; later ones report a stop or a restart.
    pub fn wait(&mut self, timeout_ms: u32) -> Result<Option<BfeTransition>, WindowsSensorError> {
        if !self.armed {
            self.arm()?;
        }
        #[allow(unsafe_code, reason = "Alertable wait so the status APC can run.")]
        // SAFETY: SleepEx has no pointer arguments.
        unsafe {
            SleepEx(timeout_ms, 1);
        }
        if !self.fired.swap(false, Ordering::AcqRel) {
            return Ok(None);
        }
        self.armed = false;
        let running = self.notify.ServiceStatus.dwCurrentState == SERVICE_RUNNING;
        let transition = bfe_transition(self.was_running, running);
        self.was_running = Some(running);
        Ok(transition)
    }

    fn arm(&mut self) -> Result<(), WindowsSensorError> {
        let mask = match self.was_running {
            Some(true) => SERVICE_NOTIFY_STOPPED,
            Some(false) => SERVICE_NOTIFY_RUNNING,
            None => SERVICE_NOTIFY_RUNNING | SERVICE_NOTIFY_STOPPED,
        };
        *self.notify = SERVICE_NOTIFY_2W {
            dwVersion: SERVICE_NOTIFY_STATUS_CHANGE,
            pfnNotifyCallback: Some(on_bfe_status),
            pContext: std::ptr::addr_of!(*self.fired).cast_mut().cast(),
            ..SERVICE_NOTIFY_2W::default()
        };
        #[allow(unsafe_code, reason = "Register for the next BFE status change.")]
        // SAFETY: service is an open handle with SERVICE_QUERY_STATUS and notify is boxed,
        // so it stays put until the callback runs or the handle closes in Drop.
        let rc = unsafe {
            NotifyServiceStatusChangeW(self.service, mask, std::ptr::addr_of_mut!(*self.notify))
        };
        if rc == ERROR_SERVICE_NOTIFY_CLIENT_LAGGING {
            self.close_handles();
            let (scm, service) = open_bfe_service()?;
            self.scm = scm;
            self.service = service;
            self.was_running = None;
            return Ok(());
        }
        if rc != 0 {
            return Err(WindowsSensorError::Wfp(format!(
                "NotifyServiceStatusChangeW on {BFE_SERVICE_NAME} failed (win32={rc})"
            )));
        }
        self.armed = true;
        Ok(())
    }

    fn close_handles(&mut self) {
        #[allow(unsafe_code, reason = "Close the BFE service and SCM handles.")]
        // SAFETY: both handles came from OpenServiceW / OpenSCManagerW and close once here.
        unsafe {
            let _ = CloseServiceHandle(self.service);
            let _ = CloseServiceHandle(self.scm);
            // Closing the service handle cancels the registration; run any APC already
            // queued now, while notify and fired are still alive.
            SleepEx(0, 1);
        }
        self.armed = false;
    }
}

impl Drop for WfpBfeWatch {
    fn drop(&mut self) {
        self.close_handles();
    }
}

fn open_bfe_service() -> Result<(SC_HANDLE, SC_HANDLE), WindowsSensorError> {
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
    Ok((scm, service))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bfe_watch_learns_the_running_state_without_reporting_a_transition() {
        let mut watch = WfpBfeWatch::open().expect("BFE status is readable without elevation");
        let mut first = None;
        for _ in 0..20 {
            first = watch.wait(50).expect("wait");
            if watch.was_running.is_some() {
                break;
            }
        }
        assert_eq!(first, None, "the first notification only records state");
        assert_eq!(
            watch.was_running,
            Some(true),
            "BFE runs on every supported host"
        );
        assert_eq!(watch.wait(20).expect("quiet wait"), None);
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
