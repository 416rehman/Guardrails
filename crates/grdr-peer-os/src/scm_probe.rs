// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Read-only Windows Service Control Manager (SCM) process probe for server peer authentication
//! (`ADR-0051`, without pulling `grdr-os-service` into `grdr-peer-os` / `grdr-hook`).

#[cfg(windows)]
use grdr_wire::peer_types::ScmServiceState;

#[cfg(windows)]
pub(crate) const SERVICE_RUNNING_STATE: u32 = 4;
pub const SERVICE_START_PENDING_STATE: u32 = 2;
const MAX_SERVICE_NAME_LEN: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScmServiceProbe {
    pub state_code: u32,
    pub pid: Option<u32>,
    pub running: bool,
}

impl ScmServiceProbe {
    /// True when the service holds a live PID in `SERVICE_RUNNING` or `SERVICE_START_PENDING`.
    #[must_use]
    pub const fn is_active_server(self) -> bool {
        self.running || self.state_code == SERVICE_START_PENDING_STATE
    }
}

pub(crate) fn validate_windows_sid(raw_sid: &str) -> Result<&str, ()> {
    crate::tcp_peer::parse_windows_sid(raw_sid).map(|(sid, _)| sid)
}

fn validate_service_name(service_name: &str) -> Option<&str> {
    let trimmed = service_name.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SERVICE_NAME_LEN
        || service_name.contains('\0')
        || service_name.contains('\\')
        || service_name.contains('/')
    {
        return None;
    }
    Some(trimmed)
}

#[cfg(windows)]
mod win_scm_probe {
    use std::ptr::null;

    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
        SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_STATUS_PROCESS,
    };

    use super::{SERVICE_RUNNING_STATE, ScmServiceProbe, validate_service_name};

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
        reason = "OpenSCManagerW, OpenServiceW, and QueryServiceStatusEx query SCM service PID"
    )]
    pub(crate) fn query_service_process(service_name: &str) -> Option<ScmServiceProbe> {
        let name = validate_service_name(service_name)?;
        // SAFETY: null database and machine strings open local active SCM with connect access.
        let scm_raw = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm_raw.is_null() {
            return None;
        }
        let _scm = ScopedScHandle(scm_raw);
        let mut wide_name: Vec<u16> = name.encode_utf16().collect();
        wide_name.push(0);
        // SAFETY: `scm_raw` is valid and `wide_name` is NUL-terminated UTF-16.
        let svc_raw = unsafe { OpenServiceW(scm_raw, wide_name.as_ptr(), SERVICE_QUERY_STATUS) };
        if svc_raw.is_null() {
            return None;
        }
        let _svc = ScopedScHandle(svc_raw);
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
        let struct_size = u32::try_from(std::mem::size_of::<SERVICE_STATUS_PROCESS>()).ok()?;
        // SAFETY: `ssp` is stack storage sized to `SERVICE_STATUS_PROCESS`.
        let ok = unsafe {
            QueryServiceStatusEx(
                svc_raw,
                SC_STATUS_PROCESS_INFO,
                (&raw mut ssp).cast::<u8>(),
                struct_size,
                &mut needed,
            )
        };
        if ok == 0 || needed < struct_size {
            return None;
        }
        Some(ScmServiceProbe {
            state_code: ssp.dwCurrentState,
            pid: (ssp.dwProcessId != 0).then_some(ssp.dwProcessId),
            running: ssp.dwCurrentState == SERVICE_RUNNING
                && SERVICE_RUNNING == SERVICE_RUNNING_STATE,
        })
    }
}

#[cfg(windows)]
pub fn probe_scm_services(service_names: &[&str]) -> Vec<Option<ScmServiceProbe>> {
    service_names
        .iter()
        .map(|&svc| win_scm_probe::query_service_process(svc))
        .collect()
}

#[cfg(not(windows))]
pub fn probe_scm_services(service_names: &[&str]) -> Vec<Option<ScmServiceProbe>> {
    let _ = service_names
        .iter()
        .all(|s| validate_service_name(s).is_some());
    Vec::new()
}

#[cfg(windows)]
pub(crate) fn pair_scm_service_pids(
    service_names: &[&str],
    pre_scm: &[Option<ScmServiceProbe>],
    post_scm: &[Option<ScmServiceProbe>],
    server_pid: u32,
) -> (Vec<u32>, Vec<u32>, ScmServiceState) {
    if service_names.is_empty() {
        return (Vec::new(), Vec::new(), ScmServiceState::Unknown);
    }
    if pre_scm.len() != service_names.len() || post_scm.len() != service_names.len() {
        return (Vec::new(), Vec::new(), ScmServiceState::Stopped);
    }
    for (pre, post) in pre_scm.iter().zip(post_scm.iter()) {
        let Some(p_pre) = pre else { continue };
        let Some(p_post) = post else { continue };
        if !p_post.is_active_server() {
            continue;
        }
        let state = if p_post.running {
            ScmServiceState::Running
        } else {
            ScmServiceState::StartPending
        };
        if p_pre.is_active_server()
            && p_pre.pid == Some(server_pid)
            && p_post.pid == Some(server_pid)
        {
            return (vec![server_pid], vec![server_pid], state);
        }
        if p_post.pid == Some(server_pid)
            && let Some(old_pid) = p_pre.pid
        {
            return (vec![old_pid], vec![server_pid], state);
        }
    }
    let pre_pids: Vec<u32> = pre_scm.iter().flatten().filter_map(|p| p.pid).collect();
    let post_pids: Vec<u32> = post_scm.iter().flatten().filter_map(|p| p.pid).collect();
    let state = if post_scm.iter().flatten().any(|p| p.running) {
        ScmServiceState::Running
    } else if post_scm.iter().flatten().any(|p| p.is_active_server()) {
        ScmServiceState::StartPending
    } else {
        ScmServiceState::Stopped
    };
    (pre_pids, post_pids, state)
}
