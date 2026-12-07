// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::null_mut;
use std::time::Instant;

use grdr_wire::windows_identity::DeclaredWindowsIdentities;
use windows_sys::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_STATUS_PROCESS,
};

use crate::win_pipe_io::{
    OverlappedEvent, create_overlapped_event, deadline_after_ms, read_pipe_overlapped,
    write_all_pipe_overlapped,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeAccess {
    ReadOnly,
    ReadWrite,
}

/// Why a client could not use the daemon pipe. Neither case is a fault of the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeClientError {
    Unavailable,
    ServerNotTrusted,
}

/// Client end of a daemon pipe whose server has been proven to be the daemon service.
pub struct VerifiedPipeClient {
    pipe: OwnedHandle,
    event: OverlappedEvent,
    deadline: Instant,
}

impl VerifiedPipeClient {
    /// Opens `pipe_name` and refuses any server that is not the running `daemon_service`
    /// under LocalSystem. `timeout_ms` bounds the connect and every later call in total.
    pub fn connect(
        pipe_name: &str,
        daemon_service: &str,
        access: PipeAccess,
        timeout_ms: u32,
    ) -> Result<Self, PipeClientError> {
        let deadline = deadline_after_ms(timeout_ms);
        let name_w = wide_nul(pipe_name);
        #[allow(unsafe_code, reason = "Wait for a pipe instance to become available.")]
        // SAFETY: name_w is NUL-terminated UTF-16.
        if unsafe { WaitNamedPipeW(name_w.as_ptr(), timeout_ms) } == 0 {
            return Err(PipeClientError::Unavailable);
        }
        let rights = match access {
            PipeAccess::ReadOnly => GENERIC_READ,
            PipeAccess::ReadWrite => GENERIC_READ | GENERIC_WRITE,
        };
        #[allow(
            unsafe_code,
            reason = "Open the daemon pipe with identification-only impersonation."
        )]
        // SAFETY: name_w is NUL-terminated UTF-16; all other pointers are null.
        let raw = unsafe {
            CreateFileW(
                name_w.as_ptr(),
                rights,
                0,
                null_mut(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | FILE_FLAG_OVERLAPPED,
                null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(PipeClientError::Unavailable);
        }
        #[allow(unsafe_code, reason = "Wrap the pipe HANDLE in an RAII OwnedHandle.")]
        // SAFETY: raw was verified valid immediately above.
        let pipe = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };
        if !server_is_declared_daemon(pipe.as_raw_handle() as HANDLE, daemon_service) {
            return Err(PipeClientError::ServerNotTrusted);
        }
        let event = create_overlapped_event().map_err(|_| PipeClientError::Unavailable)?;
        Ok(Self {
            pipe,
            event,
            deadline,
        })
    }

    pub fn write_all(&self, data: &[u8]) -> bool {
        write_all_pipe_overlapped(
            self.pipe.as_raw_handle() as HANDLE,
            data,
            self.event.0,
            self.deadline,
        )
    }

    pub fn read_exact(&self, buf: &mut [u8]) -> bool {
        let want = buf.len();
        self.read_up_to(buf) == Some(want)
    }

    /// Reads until `buf` is full or the server closes the pipe; `None` means a timeout.
    pub fn read_up_to(&self, buf: &mut [u8]) -> Option<usize> {
        read_pipe_overlapped(
            self.pipe.as_raw_handle() as HANDLE,
            buf,
            self.event.0,
            self.deadline,
        )
    }
}

fn server_is_declared_daemon(pipe: HANDLE, daemon_service: &str) -> bool {
    let Ok(identities) = DeclaredWindowsIdentities::embedded() else {
        return false;
    };
    let mut server_pid: u32 = 0;
    #[allow(unsafe_code, reason = "Read the process id of the pipe server.")]
    // SAFETY: pipe is a connected pipe handle and server_pid is a stack u32.
    let got = unsafe { GetNamedPipeServerProcessId(pipe, &mut server_pid) };
    if got == 0 || server_pid == 0 {
        return false;
    }
    pipe_owner_matches_declared_daemon(pipe, identities)
        && service_runs_as_pid(daemon_service, server_pid)
}

fn pipe_owner_matches_declared_daemon(
    pipe: HANDLE,
    identities: &DeclaredWindowsIdentities,
) -> bool {
    read_pipe_owner_sid(pipe).is_some_and(|sid| is_declared_daemon_pipe_owner(&sid, identities))
}

fn is_declared_daemon_pipe_owner(owner_sid: &str, identities: &DeclaredWindowsIdentities) -> bool {
    identities.daemon_token_matches(owner_sid)
}

fn read_pipe_owner_sid(pipe: HANDLE) -> Option<String> {
    let mut owner: PSID = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    #[allow(unsafe_code, reason = "Read the owner SID of the pipe object.")]
    // SAFETY: pipe is a live handle; owner points into sd, which is freed below.
    let rc = unsafe {
        GetSecurityInfo(
            pipe,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    let sid_opt = if rc == 0 && !owner.is_null() {
        psid_to_string(owner)
    } else {
        None
    };
    if !sd.is_null() {
        #[allow(
            unsafe_code,
            reason = "Free the descriptor allocated by GetSecurityInfo."
        )]
        // SAFETY: sd was allocated by GetSecurityInfo and is freed once.
        unsafe {
            let _ = LocalFree(sd);
        }
    }
    sid_opt
}

fn psid_to_string(psid: PSID) -> Option<String> {
    const MAX_SID_UTF16: usize = 256;
    let mut wide_ptr: *mut u16 = null_mut();
    #[allow(
        unsafe_code,
        reason = "Format a validated Win32 PSID into an S-1-* string."
    )]
    // SAFETY: `psid` is a valid PSID obtained from `GetSecurityInfo`; `wide_ptr` is freed once.
    let ok = unsafe { ConvertSidToStringSidW(psid, &mut wide_ptr) };
    if ok == 0 || wide_ptr.is_null() {
        return None;
    }
    let mut units = Vec::new();
    for offset in 0..MAX_SID_UTF16 {
        #[allow(unsafe_code, reason = "Read bounded NUL-terminated UTF-16 SID string.")]
        // SAFETY: `ConvertSidToStringSidW` allocates a NUL-terminated buffer; bounded by MAX_SID_UTF16.
        let ch = unsafe { *wide_ptr.add(offset) };
        if ch == 0 {
            break;
        }
        units.push(ch);
    }
    #[allow(
        unsafe_code,
        reason = "Free buffer allocated by ConvertSidToStringSidW."
    )]
    // SAFETY: `wide_ptr` came from `ConvertSidToStringSidW` and is freed once.
    unsafe {
        let _ = LocalFree(wide_ptr.cast());
    }
    String::from_utf16(&units).ok()
}

/// True only when the named service is running and owns `pid`. An SCM that cannot be
/// opened, a missing service and a stopped service all answer false.
fn service_runs_as_pid(service_name: &str, pid: u32) -> bool {
    #[allow(
        unsafe_code,
        reason = "Open the service control manager for status queries."
    )]
    // SAFETY: null machine and database names select the local active database.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return false;
    }
    let name_w = wide_nul(service_name);
    #[allow(unsafe_code, reason = "Open the daemon service for status queries.")]
    // SAFETY: scm is a live SCM handle and name_w is NUL-terminated UTF-16.
    let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_STATUS) };
    let matched = !svc.is_null() && service_status_matches(svc, pid);
    close_service_handle(svc);
    close_service_handle(scm);
    matched
}

fn service_status_matches(svc: SC_HANDLE, pid: u32) -> bool {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed: u32 = 0;
    let size = u32::try_from(std::mem::size_of::<SERVICE_STATUS_PROCESS>()).unwrap_or(0);
    #[allow(unsafe_code, reason = "Query the process id of the running service.")]
    // SAFETY: svc is a live service handle and status is a correctly sized stack struct.
    let ok = unsafe {
        QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            size,
            &mut needed,
        )
    };
    ok != 0 && status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId == pid
}

fn close_service_handle(handle: SC_HANDLE) {
    if !handle.is_null() {
        #[allow(unsafe_code, reason = "Close a service control handle once.")]
        // SAFETY: handle came from OpenSCManagerW or OpenServiceW and is closed once.
        unsafe {
            let _ = CloseServiceHandle(handle);
        }
    }
}

fn wide_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_service_never_matches_a_pid() {
        assert!(!service_runs_as_pid(
            "grdr-test-service-that-does-not-exist",
            4
        ));
    }

    #[test]
    fn connecting_to_a_missing_pipe_is_unavailable_not_untrusted() {
        let result = VerifiedPipeClient::connect(
            r"\\.\pipe\grdr-no-such-pipe-for-test",
            "grdr-test-service-that-does-not-exist",
            PipeAccess::ReadWrite,
            50,
        );
        assert!(matches!(result, Err(PipeClientError::Unavailable)));
    }

    #[test]
    fn a_user_owned_pipe_server_is_not_trusted() {
        use crate::win_amsi_lineage::current_process_owner_sid;
        use crate::win_amsi_sys::AmsiPipeServer;

        let pipe_name = format!(r"\\.\pipe\grdr-untrusted-{}", std::process::id());
        let owner = current_process_owner_sid().expect("owner sid");
        let server = AmsiPipeServer::bind_user_pipe(&pipe_name, &owner).expect("bind");
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let _ = server.accept(1_000);
            });
            let result = VerifiedPipeClient::connect(
                &pipe_name,
                "grdr-test-service-that-does-not-exist",
                PipeAccess::ReadWrite,
                1_000,
            );
            assert!(matches!(result, Err(PipeClientError::ServerNotTrusted)));
        });
    }

    #[test]
    fn declared_daemon_owner_check_refuses_undeclared_or_foreign_sids() {
        let embedded = DeclaredWindowsIdentities::embedded().expect("embedded identities");
        let daemon_svc_sid =
            grdr_wire::windows_identity::derive_windows_service_sid("grdr-daemon").unwrap();
        let engine_svc_sid =
            grdr_wire::windows_identity::derive_windows_service_sid("grdr-engine").unwrap();
        let spooler_sid =
            grdr_wire::windows_identity::derive_windows_service_sid("Spooler").unwrap();

        assert!(is_declared_daemon_pipe_owner("S-1-5-18", embedded));
        for refused in [
            "S-1-5-19",
            "S-1-5-20",
            daemon_svc_sid.as_str(),
            engine_svc_sid.as_str(),
            spooler_sid.as_str(),
            "S-1-5-21-100-200-300-1001",
        ] {
            assert!(
                !is_declared_daemon_pipe_owner(refused, embedded),
                "unexpectedly accepted `{refused}` as declared daemon pipe owner"
            );
        }

        let brand = include_str!("../../../contracts/interface/brand/brand.toml");
        let virtual_daemon = r#"{
          "schema": "grdr.windows.services.v1alpha1",
          "services": [
            {
              "role": "daemon",
              "brand_key": "windows_daemon_service",
              "account_kind": "virtual_service",
              "start_type": "auto",
              "sid_type": "restricted",
              "network": "none",
              "outbound_network": false
            }
          ]
        }"#;
        let ids = DeclaredWindowsIdentities::from_manifests(brand, virtual_daemon).unwrap();
        assert!(is_declared_daemon_pipe_owner(&daemon_svc_sid, &ids));
        assert!(!is_declared_daemon_pipe_owner("S-1-5-18", &ids));
    }
}
