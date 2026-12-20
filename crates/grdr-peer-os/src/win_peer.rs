// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Windows named pipe kernel peer credential checks (`GetNamedPipeClientProcessId`,
//! `GetSecurityInfo`, deferred `OpenThreadToken(..., OpenAsSelf = TRUE)`, and dual SCM validation).

pub use crate::scm_probe::{ScmServiceProbe, probe_scm_services};
use grdr_wire::peer_auth::WindowsPeerClaims;

#[cfg(windows)]
mod win_impl {
    use std::ffi::c_void;
    use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
    use std::ptr::null_mut;

    use grdr_wire::peer_auth::{Profile, ScmServiceState};
    use windows_sys::Win32::Foundation::{FILETIME, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        OWNER_SECURITY_INFORMATION, PSID, RevertToSelf, SecurityIdentification, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, GetProcessTimes, OpenProcess, OpenProcessToken,
        OpenThreadToken, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };

    use super::{ScmServiceProbe, WindowsPeerClaims, probe_scm_services};
    use crate::PeerError;
    use crate::win_token::{
        LocalAllocGuard, ScopedWinHandle, psid_to_string, read_token_impersonation_level,
        read_token_integrity_rid, read_token_is_app_container, read_token_is_elevated_admin,
        read_token_session_id, read_token_user_sid,
    };

    const SYSTEM_INTEGRITY_RID: u32 = 0x4000;
    const BROAD_SIDS: &[&str] = &["S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-32-545"];

    struct ImpersonateGuard {
        active: bool,
    }

    impl ImpersonateGuard {
        #[allow(
            unsafe_code,
            reason = "Restores Win32 thread security context via RevertToSelf"
        )]
        fn revert(mut self) -> Result<(), PeerError> {
            self.active = false;
            // SAFETY: caller previously succeeded in `ImpersonateNamedPipeClient`.
            let ok = unsafe { RevertToSelf() };
            if ok == 0 {
                return Err(PeerError::Unverifiable(format!(
                    "RevertToSelf failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            Ok(())
        }
    }

    impl Drop for ImpersonateGuard {
        #[allow(
            unsafe_code,
            reason = "Drop fallback RevertToSelf prevents leaked impersonation"
        )]
        fn drop(&mut self) {
            if self.active {
                // SAFETY: restores thread security context on early return or panic.
                unsafe {
                    let _ = RevertToSelf();
                }
            }
        }
    }

    #[allow(unsafe_code, reason = "Win32 GetSystemTimeAsFileTime stack write")]
    pub fn current_filetime_100ns() -> u64 {
        let mut ft = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        // SAFETY: `GetSystemTimeAsFileTime` populates stack `FILETIME`.
        unsafe {
            GetSystemTimeAsFileTime(&mut ft);
        }
        (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
    }

    #[allow(
        unsafe_code,
        reason = "Win32 GetNamedPipeClientProcessId and OpenProcess pre-frame client lookup"
    )]
    pub fn read_windows_pipe_client_pre(
        pipe_handle: BorrowedHandle<'_>,
    ) -> Result<(WindowsPeerClaims, OwnedHandle), PeerError> {
        let handle = pipe_handle.as_raw_handle() as HANDLE;
        let mut client_pid: u32 = 0;
        // SAFETY: `pipe_handle` is a live `BorrowedHandle` for an open named pipe instance.
        let ok = unsafe { GetNamedPipeClientProcessId(handle, &mut client_pid) };
        if ok == 0 || client_pid == 0 {
            return Err(PeerError::Unverifiable(format!(
                "GetNamedPipeClientProcessId failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let (started_100ns, peer_sid, integrity_rid, is_app_container, proc_handle) =
            read_process_claims_held(client_pid)?;

        Ok((
            WindowsPeerClaims {
                pid: client_pid,
                peer_sid,
                integrity_rid,
                is_app_container,
                logon_session: None,
                thread_token_open_as_self: false,
                peer_started_at_100ns: Some(started_100ns),
                server_pid_from_pipe: None,
                pipe_owner_sid: None,
                scm_pre_pids: Vec::new(),
                scm_post_pids: Vec::new(),
                scm_state: ScmServiceState::Unknown,
                scm_expected_sid: None,
            },
            proc_handle,
        ))
    }

    #[allow(
        unsafe_code,
        reason = "Win32 post-first-frame ImpersonateNamedPipeClient and OpenThreadToken(OpenAsSelf=TRUE)"
    )]
    pub fn verify_windows_pipe_client_post_read(
        pipe_handle: BorrowedHandle<'_>,
        client_proc: &OwnedHandle,
        expected_pid: u32,
        expected_proc_sid: &str,
    ) -> Result<WindowsPeerClaims, PeerError> {
        let handle = pipe_handle.as_raw_handle() as HANDLE;
        let mut live_pid: u32 = 0;
        // SAFETY: `pipe_handle` is live and `live_pid` is stack storage.
        let ok = unsafe { GetNamedPipeClientProcessId(handle, &mut live_pid) };
        if ok == 0 || live_pid != expected_pid {
            return Err(PeerError::PidReuse);
        }

        let started_100ns = read_process_start_time(client_proc.as_raw_handle() as HANDLE)?;

        // SAFETY: called post-first-frame on live server pipe handle; `ImpersonateGuard` enforces revert.
        let imp_ok = unsafe { ImpersonateNamedPipeClient(handle) };
        if imp_ok == 0 {
            return Err(PeerError::Unverifiable(format!(
                "ImpersonateNamedPipeClient failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let guard = ImpersonateGuard { active: true };
        let read_res = read_impersonated_thread_token();
        // Always surface explicit RevertToSelf failure ahead of any token inspection failure.
        guard.revert()?;
        let (imp_level, thread_sid, thread_il, thread_ac, session_id) = read_res?;
        if imp_level < SecurityIdentification {
            return Err(PeerError::Unverifiable(
                "pipe impersonation level below SecurityIdentification".to_string(),
            ));
        }

        if thread_sid != expected_proc_sid {
            return Err(PeerError::Unverifiable(
                "pipe OpenAsSelf thread SID disagrees with client process SID".to_string(),
            ));
        }

        Ok(WindowsPeerClaims {
            pid: expected_pid,
            peer_sid: thread_sid,
            integrity_rid: thread_il,
            is_app_container: thread_ac,
            logon_session: Some(session_id),
            thread_token_open_as_self: true,
            peer_started_at_100ns: Some(started_100ns),
            server_pid_from_pipe: None,
            pipe_owner_sid: None,
            scm_pre_pids: Vec::new(),
            scm_post_pids: Vec::new(),
            scm_state: ScmServiceState::Unknown,
            scm_expected_sid: None,
        })
    }

    #[allow(
        unsafe_code,
        reason = "Win32 OpenThreadToken(OpenAsSelf=TRUE) while pipe impersonation guard is active"
    )]
    fn read_impersonated_thread_token() -> Result<(i32, String, u32, bool, u32), PeerError> {
        let mut thread_tok: HANDLE = null_mut();
        let tok_ok;
        // SAFETY: `OpenAsSelf = 1 (TRUE)` validates against daemon self context while impersonating.
        unsafe {
            tok_ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut thread_tok);
        }
        if tok_ok == 0 || thread_tok.is_null() {
            return Err(PeerError::Unverifiable(format!(
                "OpenThreadToken(OpenAsSelf=TRUE) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _tok_guard = ScopedWinHandle(thread_tok);
        let imp_level = read_token_impersonation_level(thread_tok)?;
        let thread_sid = read_token_user_sid(thread_tok)?;
        let thread_il = read_token_integrity_rid(thread_tok)?;
        let thread_ac = read_token_is_app_container(thread_tok)?;
        let session_id = read_token_session_id(thread_tok)?;
        Ok((imp_level, thread_sid, thread_il, thread_ac, session_id))
    }

    fn protected_scm_server_claims(
        server_pid: u32,
        pipe_owner_sid: String,
        service_names: &[&str],
        pre_scm: &[Option<ScmServiceProbe>],
        post_scm: &[Option<ScmServiceProbe>],
        identities: Option<&grdr_wire::windows_identity::DeclaredWindowsIdentities>,
    ) -> WindowsPeerClaims {
        let (scm_pre_pids, scm_post_pids, scm_state) =
            crate::scm_probe::pair_scm_service_pids(service_names, pre_scm, post_scm, server_pid);
        let state_active = matches!(
            scm_state,
            ScmServiceState::Running | ScmServiceState::StartPending
        );
        let pid_matched = state_active
            && !scm_pre_pids.is_empty()
            && scm_pre_pids == scm_post_pids
            && scm_post_pids.contains(&server_pid);
        let integrity_rid = match (pid_matched, identities) {
            (true, Some(ids)) => service_account_integrity_rid_for(&pipe_owner_sid, ids),
            _ => 0,
        };
        let scm_expected_sid = identities.and_then(|ids| expected_scm_daemon_sid(pid_matched, ids));
        WindowsPeerClaims {
            pid: server_pid,
            peer_sid: pipe_owner_sid.clone(),
            integrity_rid,
            is_app_container: false,
            logon_session: None,
            thread_token_open_as_self: false,
            peer_started_at_100ns: None,
            server_pid_from_pipe: Some(server_pid),
            pipe_owner_sid: Some(pipe_owner_sid),
            scm_pre_pids,
            scm_post_pids,
            scm_state,
            scm_expected_sid,
        }
    }

    fn service_account_integrity_rid_for(
        sid: &str,
        identities: &grdr_wire::windows_identity::DeclaredWindowsIdentities,
    ) -> u32 {
        if BROAD_SIDS.contains(&sid) || !sid.starts_with("S-1-") {
            return 0;
        }
        if identities.is_trusted_service_sid(sid) {
            SYSTEM_INTEGRITY_RID
        } else {
            0
        }
    }

    fn expected_scm_daemon_sid(
        pid_matched: bool,
        identities: &grdr_wire::windows_identity::DeclaredWindowsIdentities,
    ) -> Option<String> {
        pid_matched
            .then(|| identities.daemon().map(|daemon| daemon.account_sid.clone()))
            .flatten()
    }

    #[allow(
        unsafe_code,
        reason = "Win32 GetNamedPipeServerProcessId and GetSecurityInfo pipe owner verification"
    )]
    pub fn read_windows_pipe_server(
        pipe_handle: BorrowedHandle<'_>,
        profile: Profile,
        service_names: &[&str],
        pre_scm: &[Option<ScmServiceProbe>],
    ) -> Result<WindowsPeerClaims, PeerError> {
        let handle = pipe_handle.as_raw_handle() as HANDLE;
        let mut server_pid: u32 = 0;
        // SAFETY: `pipe_handle` is open client pipe handle and `server_pid` is stack storage.
        let ok = unsafe { GetNamedPipeServerProcessId(handle, &mut server_pid) };
        if ok == 0 || server_pid == 0 {
            return Err(PeerError::Unverifiable(format!(
                "GetNamedPipeServerProcessId failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut owner_psid: PSID = null_mut();
        let mut sec_desc: *mut c_void = null_mut();
        // SAFETY: `GetSecurityInfo` writes `owner_psid` into `sec_desc`, freed by `LocalAllocGuard`.
        let sec_err = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_psid,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sec_desc,
            )
        };
        let _sd_guard = LocalAllocGuard(sec_desc);
        if sec_err != 0 || owner_psid.is_null() {
            return Err(PeerError::Unverifiable(format!(
                "GetSecurityInfo(OWNER_SECURITY_INFORMATION) failed with win32 error {sec_err}"
            )));
        }
        let pipe_owner_sid = psid_to_string(owner_psid)?;

        let post_scm = probe_scm_services(service_names);
        if profile == Profile::Protected {
            let identities =
                grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded().ok();
            return Ok(protected_scm_server_claims(
                server_pid,
                pipe_owner_sid,
                service_names,
                pre_scm,
                &post_scm,
                identities,
            ));
        }
        let (scm_pre_pids, scm_post_pids, scm_state) =
            crate::scm_probe::pair_scm_service_pids(service_names, pre_scm, &post_scm, server_pid);

        let (started_100ns, proc_sid, integrity_rid, is_app_container, _proc_hold) =
            read_process_claims_held(server_pid)?;
        if proc_sid != pipe_owner_sid {
            return Err(PeerError::ServerForeign);
        }
        Ok(WindowsPeerClaims {
            pid: server_pid,
            peer_sid: proc_sid,
            integrity_rid,
            is_app_container,
            logon_session: None,
            thread_token_open_as_self: false,
            peer_started_at_100ns: Some(started_100ns),
            server_pid_from_pipe: Some(server_pid),
            pipe_owner_sid: Some(pipe_owner_sid),
            scm_pre_pids,
            scm_post_pids,
            scm_state,
            scm_expected_sid: None,
        })
    }

    #[allow(
        unsafe_code,
        reason = "Win32 OpenProcess and OpenProcessToken inspection"
    )]
    fn read_process_claims_held(
        pid: u32,
    ) -> Result<(u64, String, u32, bool, OwnedHandle), PeerError> {
        let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
        // SAFETY: opens target PID with limited query/sync rights, wrapped immediately in OwnedHandle.
        let proc_raw = unsafe { OpenProcess(access, 0, pid) };
        if proc_raw.is_null() || proc_raw == INVALID_HANDLE_VALUE {
            return Err(PeerError::Unverifiable(format!(
                "OpenProcess({pid}) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: `proc_raw` validated non-null and not INVALID_HANDLE_VALUE.
        let proc_owned = unsafe { OwnedHandle::from_raw_handle(proc_raw) };
        let started_100ns = read_process_start_time(proc_raw)?;

        let mut tok_raw: HANDLE = null_mut();
        // SAFETY: `proc_raw` is open for PROCESS_QUERY_LIMITED_INFORMATION.
        let tok_ok = unsafe { OpenProcessToken(proc_raw, TOKEN_QUERY, &mut tok_raw) };
        if tok_ok == 0 || tok_raw.is_null() {
            return Err(PeerError::Unverifiable(format!(
                "OpenProcessToken({pid}) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _tok_guard = ScopedWinHandle(tok_raw);
        let sid = read_token_user_sid(tok_raw)?;
        let integrity_rid = read_token_integrity_rid(tok_raw)?;
        let app_container = read_token_is_app_container(tok_raw)?;
        Ok((started_100ns, sid, integrity_rid, app_container, proc_owned))
    }

    #[allow(unsafe_code, reason = "Win32 GetProcessTimes on held process handle")]
    fn read_process_start_time(proc_raw: HANDLE) -> Result<u64, PeerError> {
        let mut created = zero_ft();
        let mut exited = zero_ft();
        let mut kernel = zero_ft();
        let mut user = zero_ft();
        let times_ok;
        // SAFETY: `proc_raw` is valid open process handle and four FILETIME pointers are stack-local.
        unsafe {
            times_ok = GetProcessTimes(proc_raw, &mut created, &mut exited, &mut kernel, &mut user);
        }
        if times_ok == 0 {
            return Err(PeerError::Unverifiable(format!(
                "GetProcessTimes failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    }

    #[allow(
        unsafe_code,
        reason = "Queries current process token SID via GetCurrentProcess"
    )]
    pub fn current_process_sid() -> Result<String, PeerError> {
        let process = {
            // SAFETY: GetCurrentProcess returns a pseudo-handle valid for the caller.
            unsafe { GetCurrentProcess() }
        };
        let (sid, _) = crate::win_token::read_process_token_sid_and_integrity(process)?;
        Ok(sid)
    }

    #[allow(
        unsafe_code,
        reason = "Opens token of held Windows process handle for elevation and admin group check"
    )]
    pub fn windows_handle_is_elevated_admin(
        proc_handle: BorrowedHandle<'_>,
    ) -> Result<bool, PeerError> {
        let mut tok_raw: HANDLE = null_mut();
        // SAFETY: `proc_handle` is a live `PROCESS_QUERY_LIMITED_INFORMATION` handle.
        let tok_ok = unsafe {
            OpenProcessToken(
                proc_handle.as_raw_handle() as HANDLE,
                TOKEN_QUERY,
                &mut tok_raw,
            )
        };
        if tok_ok == 0 || tok_raw.is_null() {
            return Err(PeerError::Unverifiable(format!(
                "OpenProcessToken failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _tok_guard = ScopedWinHandle(tok_raw);
        read_token_is_elevated_admin(tok_raw)
    }

    #[allow(
        unsafe_code,
        reason = "Opens limited-information handle and token for Windows PID elevation check"
    )]
    pub fn windows_pid_is_elevated_admin(pid: u32) -> Result<bool, PeerError> {
        if pid == 0 {
            return Ok(false);
        }
        // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` inspects target token.
        let proc_raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_raw.is_null() {
            return Err(PeerError::Unverifiable(format!(
                "OpenProcess({pid}) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _proc_guard = ScopedWinHandle(proc_raw);
        // SAFETY: `_proc_guard` keeps `proc_raw` valid for the scope of `BorrowedHandle`.
        let borrowed = unsafe { BorrowedHandle::borrow_raw(proc_raw as _) };
        windows_handle_is_elevated_admin(borrowed)
    }

    const fn zero_ft() -> FILETIME {
        FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        }
    }

    #[cfg(test)]
    mod tests {
        use grdr_wire::peer_auth::{
            ClientIdentityPolicy, OsPeerClaims, Profile, Refusal, RefusalCategory, ScmServiceState,
        };
        use grdr_wire::peer_policy::verify_server_peer;

        use crate::scm_probe::{
            SERVICE_RUNNING_STATE, SERVICE_START_PENDING_STATE, ScmServiceProbe,
        };

        use super::{
            SYSTEM_INTEGRITY_RID, expected_scm_daemon_sid, protected_scm_server_claims,
            service_account_integrity_rid_for,
        };

        fn service_account_integrity_rid(sid: &str) -> u32 {
            let Ok(identities) = grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded()
            else {
                return 0;
            };
            service_account_integrity_rid_for(sid, identities)
        }

        #[test]
        fn service_account_integrity_rid_accepts_only_declared_guardrails_identities() {
            assert_eq!(
                service_account_integrity_rid("S-1-5-18"),
                SYSTEM_INTEGRITY_RID
            );
            for svc in ["grdr-daemon", "grdr-engine", "grdr-uplink", "grdr-proxy"] {
                let sid = grdr_wire::windows_identity::derive_windows_service_sid(svc)
                    .expect("service sid");
                assert_eq!(
                    service_account_integrity_rid(&sid),
                    SYSTEM_INTEGRITY_RID,
                    "{svc}"
                );
            }
            let spooler = grdr_wire::windows_identity::derive_windows_service_sid("Spooler")
                .expect("spooler sid");
            for denied in [
                spooler.as_str(),
                "S-1-5-19",
                "S-1-5-20",
                "S-1-1-0",
                "S-1-5-32-544",
                "S-1-5-21-1-2-3-1001",
                grdr_wire::windows_identity::SID_TRUSTED_INSTALLER,
            ] {
                assert_eq!(service_account_integrity_rid(denied), 0, "{denied}");
            }
        }

        #[test]
        fn declared_local_service_and_network_service_daemons_bind_integrity_and_expected_sid() {
            let brand = include_str!("../../../contracts/interface/brand/brand.toml");
            for (kind, expected_sid, other_sid) in [
                (
                    "local_service",
                    grdr_wire::windows_identity::SID_LOCAL_SERVICE,
                    grdr_wire::windows_identity::SID_NETWORK_SERVICE,
                ),
                (
                    "network_service",
                    grdr_wire::windows_identity::SID_NETWORK_SERVICE,
                    grdr_wire::windows_identity::SID_LOCAL_SERVICE,
                ),
            ] {
                let custom = format!(
                    r#"{{
                      "schema": "grdr.windows.services.v1alpha1",
                      "services": [
                        {{
                          "role": "daemon",
                          "brand_key": "windows_daemon_service",
                          "account_kind": "{kind}",
                          "start_type": "auto",
                          "sid_type": "unrestricted",
                          "network": "none",
                          "outbound_network": false
                        }}
                      ]
                    }}"#
                );
                let ids = grdr_wire::windows_identity::DeclaredWindowsIdentities::from_manifests(
                    brand, &custom,
                )
                .expect("custom manifest");
                let daemon_svc_sid = &ids.daemon().expect("daemon").service_sid;
                assert_eq!(
                    service_account_integrity_rid_for(expected_sid, &ids),
                    SYSTEM_INTEGRITY_RID
                );
                assert_eq!(
                    service_account_integrity_rid_for(daemon_svc_sid, &ids),
                    SYSTEM_INTEGRITY_RID
                );
                assert_eq!(
                    service_account_integrity_rid_for(
                        grdr_wire::windows_identity::SID_LOCAL_SYSTEM,
                        &ids
                    ),
                    0
                );
                assert_eq!(service_account_integrity_rid_for(other_sid, &ids), 0);
                assert_eq!(
                    expected_scm_daemon_sid(true, &ids),
                    Some(expected_sid.to_owned())
                );
                assert_eq!(expected_scm_daemon_sid(false, &ids), None);
            }
        }

        #[test]
        fn protected_scm_probe_pairing_authenticates_start_pending_and_running_only() {
            let ids = grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded()
                .expect("embedded");
            let policy = ClientIdentityPolicy {
                profile: Profile::Protected,
                allowed_server_uids: vec![],
                expected_windows_sids: vec!["S-1-5-18".to_owned()],
                minimum_integrity_rid: SYSTEM_INTEGRITY_RID,
                require_start_time_before_connect: true,
                require_kernel_peer_token: true,
            };
            let probe = |state_code: u32, pid: Option<u32>| {
                Some(ScmServiceProbe {
                    state_code,
                    pid,
                    running: state_code == SERVICE_RUNNING_STATE,
                })
            };

            // SERVICE_START_PENDING and StartPending -> Running with stable PID succeed.
            for (pre_state, post_state, expected_state) in [
                (
                    SERVICE_START_PENDING_STATE,
                    SERVICE_START_PENDING_STATE,
                    ScmServiceState::StartPending,
                ),
                (
                    SERVICE_START_PENDING_STATE,
                    SERVICE_RUNNING_STATE,
                    ScmServiceState::Running,
                ),
                (
                    SERVICE_RUNNING_STATE,
                    SERVICE_RUNNING_STATE,
                    ScmServiceState::Running,
                ),
            ] {
                let claims = protected_scm_server_claims(
                    4242,
                    "S-1-5-18".to_owned(),
                    &["grdr-daemon"],
                    &[probe(pre_state, Some(4242))],
                    &[probe(post_state, Some(4242))],
                    Some(ids),
                );
                assert_eq!(claims.scm_state, expected_state);
                assert_eq!(claims.integrity_rid, SYSTEM_INTEGRITY_RID);
                assert!(verify_server_peer(&OsPeerClaims::Windows(claims), 100, &policy).is_ok());
            }

            // Stopped (code 1) and StopPending (code 3) fail closed.
            for inactive in [1u32, 3u32] {
                let claims = protected_scm_server_claims(
                    4242,
                    "S-1-5-18".to_owned(),
                    &["grdr-daemon"],
                    &[probe(inactive, Some(4242))],
                    &[probe(inactive, Some(4242))],
                    Some(ids),
                );
                assert_eq!(claims.scm_state, ScmServiceState::Stopped);
                assert!(matches!(
                    verify_server_peer(&OsPeerClaims::Windows(claims), 100, &policy),
                    Err(Refusal::UntrustedServerIdentity(_))
                ));
            }

            // PID rotation across pre -> post returns TransientServerRestart.
            let rotated = protected_scm_server_claims(
                4242,
                "S-1-5-18".to_owned(),
                &["grdr-daemon"],
                &[probe(SERVICE_START_PENDING_STATE, Some(4000))],
                &[probe(SERVICE_START_PENDING_STATE, Some(4242))],
                Some(ids),
            );
            assert!(matches!(
                verify_server_peer(&OsPeerClaims::Windows(rotated), 100, &policy),
                Err(ref r) if r.category() == RefusalCategory::Transient
            ));
        }
    }
}

#[cfg(windows)]
pub use crate::win_acl::{
    restrict_windows_dir_handle_dacl, restrict_windows_file_handle_dacl,
    verify_windows_path_security,
};
#[cfg(windows)]
pub use crate::win_service_acl::{
    apply_service_readable_dacl_to_handle, ensure_protected_shared_dir,
    ensure_service_readable_private_file, ensure_service_writable_private_dir,
};
#[cfg(windows)]
pub use win_impl::{
    current_filetime_100ns, current_process_sid, read_windows_pipe_client_pre,
    read_windows_pipe_server, verify_windows_pipe_client_post_read,
    windows_handle_is_elevated_admin, windows_pid_is_elevated_admin,
};

#[cfg(not(windows))]
pub fn current_filetime_100ns() -> u64 {
    0
}

#[cfg(not(windows))]
pub fn current_process_sid() -> Result<String, crate::PeerError> {
    Err(crate::PeerError::Unverifiable(
        "Windows SID unavailable on non-Windows host".to_string(),
    ))
}

#[cfg(not(windows))]
pub fn windows_pid_is_elevated_admin(_pid: u32) -> Result<bool, crate::PeerError> {
    Ok(false)
}

#[cfg(not(windows))]
pub fn read_windows_pipe_server(
    _profile: grdr_wire::peer_auth::Profile,
    _service_names: &[&str],
    _pre_scm: &[Option<ScmServiceProbe>],
) -> Result<WindowsPeerClaims, crate::PeerError> {
    Err(crate::PeerError::Unverifiable(
        "Windows pipe peer checks unavailable on non-Windows host".to_string(),
    ))
}
