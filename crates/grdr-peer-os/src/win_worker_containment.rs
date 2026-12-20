// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Windows worker process self-containment (`WinLowLabelSid` + `SetProcessMitigationPolicy`),
//! SCM service process handles, and inherited-pipe detection.

/// Result of applying headless worker mitigations and Low IL confinement.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EngineContainmentReport {
    pub partial_reasons: Vec<&'static str>,
}

impl EngineContainmentReport {
    #[must_use]
    pub fn is_partial(&self) -> bool {
        !self.partial_reasons.is_empty()
    }

    #[must_use]
    pub fn joined_reason(&self) -> Option<String> {
        (!self.partial_reasons.is_empty()).then(|| self.partial_reasons.join(";"))
    }
}

#[cfg(windows)]
mod win_impl {
    use std::ffi::c_void;
    use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
    use std::ptr::null_mut;

    use grdr_wire::peer_auth::{ClientIdentityPolicy, Profile, ServerIdentityPolicy};
    use grdr_wire::windows_identity::{DeclaredWindowsIdentities, WindowsServiceRole};
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, FILETIME, GetLastError,
        HANDLE, INVALID_HANDLE_VALUE, STILL_ACTIVE, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, PSID, SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
        TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel, WinLowLabelSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};
    use windows_sys::Win32::System::SystemServices::{
        PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY, PROCESS_MITIGATION_CHILD_PROCESS_POLICY,
        PROCESS_MITIGATION_DYNAMIC_CODE_POLICY, PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY,
        PROCESS_MITIGATION_IMAGE_LOAD_POLICY, PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY,
        SE_GROUP_INTEGRITY, SE_GROUP_INTEGRITY_ENABLED,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
        PROCESS_MITIGATION_POLICY, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, ProcessChildProcessPolicy,
        ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
        ProcessSignaturePolicy, ProcessSystemCallDisablePolicy, SetProcessMitigationPolicy,
        TerminateProcess, WaitForSingleObject,
    };

    use super::EngineContainmentReport;
    use crate::PeerError;
    use crate::win_token::{ScopedWinHandle, read_token_integrity_rid};

    const MAX_WELL_KNOWN_SID_BYTES: usize = 68;
    const LOW_INTEGRITY_RID: u32 = 0x1000;
    const STILL_ACTIVE_CODE: u32 = STILL_ACTIVE as u32;
    const INTEGRITY_SID_ATTRS: u32 = (SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED) as u32;
    const MITIGATION_IMAGE_LOAD_FLAGS: u32 = 0x7;

    /// Returns `true` when `stdin` is attached to an OS pipe (`FILE_TYPE_PIPE`), distinguishing
    /// inherited-stdio worker invocations from Windows SCM service starts.
    #[allow(
        unsafe_code,
        reason = "Inspects stdin handle file type via Win32 GetFileType"
    )]
    #[must_use]
    pub fn stdio_is_inherited_pipe() -> bool {
        let stdin_raw = std::io::stdin().as_raw_handle() as HANDLE;
        if stdin_raw.is_null() || stdin_raw == INVALID_HANDLE_VALUE {
            return false;
        }
        // SAFETY: `stdin_raw` was checked non-null and non-INVALID_HANDLE_VALUE above.
        unsafe { GetFileType(stdin_raw) == FILE_TYPE_PIPE }
    }

    /// Applies headless worker process mitigations (Win32k syscall disable, extension point
    /// disable, dynamic code prohibition, image load hardening with PreferSystem32Images,
    /// child-process disable when no helper binaries are configured, and Microsoft-signed-only
    /// image policy when supported). Must run before reading untrusted frames on `grdr-engine`.
    pub fn apply_engine_mitigations(
        allow_child_processes: bool,
    ) -> Result<EngineContainmentReport, PeerError> {
        let mut partial_reasons = Vec::new();
        apply_mitigation_policies(allow_child_processes, &mut partial_reasons)?;
        Ok(EngineContainmentReport { partial_reasons })
    }

    /// Lowers the current process token integrity level to Low IL.
    pub fn lower_engine_to_low_integrity() -> Result<(), PeerError> {
        lower_current_process_to_low_il()
    }

    /// Applies process mitigations and lowers the current process token integrity level to Low IL.
    #[allow(
        unsafe_code,
        reason = "Win32 SetTokenInformation(WinLowLabelSid) and SetProcessMitigationPolicy confinement"
    )]
    pub fn apply_engine_self_containment(
        allow_child_processes: bool,
    ) -> Result<EngineContainmentReport, PeerError> {
        let report = apply_engine_mitigations(allow_child_processes)?;
        lower_current_process_to_low_il()?;
        Ok(report)
    }

    /// Opens a live worker process handle suitable for job attachment and exit/RSS tracking,
    /// optionally proving process creation time to prevent PID-reuse aliasing.
    #[allow(
        unsafe_code,
        reason = "Win32 OpenProcess and GetProcessTimes verification for SCM worker containment"
    )]
    pub fn open_worker_process_for_job(
        pid: u32,
        expected_start_100ns: Option<u64>,
    ) -> Result<OwnedHandle, PeerError> {
        if pid == 0 {
            return Err(PeerError::Unverifiable(
                "worker PID 0 cannot be opened for containment".to_string(),
            ));
        }
        let access = PROCESS_SET_QUOTA
            | PROCESS_TERMINATE
            | PROCESS_QUERY_LIMITED_INFORMATION
            | PROCESS_SYNCHRONIZE;
        // SAFETY: `OpenProcess` returns a handle wrapped immediately in `OwnedHandle`.
        let raw = unsafe { OpenProcess(access, 0, pid) };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(PeerError::Unverifiable(format!(
                "OpenProcess({pid}) for job/tracking failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: `raw` is a newly opened non-null process handle owned exclusively here.
        let owned = unsafe { OwnedHandle::from_raw_handle(raw as _) };
        if let Some(expected_start) = expected_start_100ns {
            let actual_start = query_process_start_100ns(owned.as_raw_handle() as HANDLE)?;
            if actual_start != expected_start {
                return Err(PeerError::PidReuse);
            }
        }
        Ok(owned)
    }

    /// Returns `true` when the current worker binary should register with Windows SCM (`ServiceMain`)
    /// rather than running on inherited stdio or explicit `--ipc-pipe`.
    #[must_use]
    pub fn should_dispatch_as_scm_worker(
        role: WindowsServiceRole,
        service_flag: bool,
        ipc_pipe: Option<&str>,
    ) -> bool {
        if ipc_pipe.is_some() || stdio_is_inherited_pipe() {
            return false;
        }
        if service_flag {
            return true;
        }
        DeclaredWindowsIdentities::embedded()
            .ok()
            .and_then(|ids| ids.service(role).map(|svc| svc.account_sid.clone()))
            .zip(crate::win_peer::current_process_sid().ok())
            .is_some_and(|(expected, actual)| expected == actual)
    }

    /// Returns `(daemon_scm_probe_names, ClientIdentityPolicy)` for a worker binary verifying
    /// `grdr-daemon` over a private Windows named pipe.
    pub fn daemon_client_identity_policy(
        profile: Profile,
    ) -> Result<(Vec<String>, ClientIdentityPolicy), PeerError> {
        match profile {
            Profile::Protected => {
                let ids = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
                let names = ids.scm_daemon_probe_names();
                let sids = ids.daemon_pipe_owner_sids();
                if sids.is_empty() {
                    return Err(PeerError::Unverifiable(
                        "declared Windows daemon pipe owner SID missing".to_string(),
                    ));
                }
                Ok((
                    names,
                    ClientIdentityPolicy {
                        profile: Profile::Protected,
                        allowed_server_uids: Vec::new(),
                        expected_windows_sids: sids,
                        minimum_integrity_rid: 0x3000,
                        require_start_time_before_connect: true,
                        require_kernel_peer_token: false,
                    },
                ))
            }
            Profile::User | Profile::Inherited => {
                let sid = crate::win_peer::current_process_sid()?;
                Ok((
                    Vec::new(),
                    ClientIdentityPolicy {
                        profile: Profile::User,
                        allowed_server_uids: Vec::new(),
                        expected_windows_sids: vec![sid],
                        minimum_integrity_rid: 0x2000,
                        require_start_time_before_connect: true,
                        require_kernel_peer_token: false,
                    },
                ))
            }
        }
    }

    /// Builds the daemon-side `ServerIdentityPolicy` accepting only `role`'s declared Windows SID
    /// (in `Profile::Protected`) or current user SID (in `Profile::User`).
    pub fn worker_server_identity_policy(
        profile: Profile,
        role: WindowsServiceRole,
    ) -> Result<ServerIdentityPolicy, PeerError> {
        let allowed_windows_sids = match profile {
            Profile::Protected => {
                let ids = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
                let svc = ids.service(role).ok_or_else(|| {
                    PeerError::Unverifiable(format!(
                        "declared Windows identity missing for {role:?}"
                    ))
                })?;
                vec![svc.account_sid.clone()]
            }
            Profile::User | Profile::Inherited => vec![crate::win_peer::current_process_sid()?],
        };
        Ok(ServerIdentityPolicy {
            profile: if profile == Profile::Protected {
                Profile::Protected
            } else {
                Profile::User
            },
            allowed_client_uids: Vec::new(),
            allowed_windows_sids,
            minimum_integrity_rid: if profile == Profile::Protected {
                0x3000
            } else {
                0x2000
            },
            reject_app_container: true,
            require_start_time_before_connect: true,
            require_open_as_self_pipe_check: true,
            require_kernel_peer_token: false,
        })
    }

    /// Force-terminates the process behind a handle opened with `PROCESS_TERMINATE`, then waits up
    /// to `wait_ms` for exit. Returns the exit code once the process is gone.
    #[allow(unsafe_code, reason = "Win32 TerminateProcess on a held worker handle")]
    pub fn terminate_process_handle(
        handle: BorrowedHandle<'_>,
        exit_code: u32,
        wait_ms: u32,
    ) -> std::io::Result<Option<i32>> {
        let raw = handle.as_raw_handle() as HANDLE;
        // SAFETY: `handle` is an open process handle with PROCESS_TERMINATE.
        if unsafe { TerminateProcess(raw, exit_code) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(wait_process_handle_exit(handle, wait_ms))
    }

    /// Waits up to `wait_ms` for the held process handle to exit and returns its exit code.
    #[allow(
        unsafe_code,
        reason = "Win32 WaitForSingleObject on a held worker handle"
    )]
    #[must_use]
    pub fn wait_process_handle_exit(handle: BorrowedHandle<'_>, wait_ms: u32) -> Option<i32> {
        let raw = handle.as_raw_handle() as HANDLE;
        // SAFETY: `raw` is live and carries SYNCHRONIZE.
        unsafe { WaitForSingleObject(raw, wait_ms) };
        process_handle_has_exited(handle)
    }

    /// Confirms the held process handle's token user SID matches `expected_sid`.
    pub fn verify_worker_process_sid(
        handle: BorrowedHandle<'_>,
        expected_sid: &str,
    ) -> Result<(), PeerError> {
        let raw = handle.as_raw_handle() as HANDLE;
        let (actual_sid, _) = crate::win_token::read_process_token_sid_and_integrity(raw)?;
        if !actual_sid.eq_ignore_ascii_case(expected_sid) {
            return Err(PeerError::Unverifiable(format!(
                "worker process token SID mismatch (expected {expected_sid}, got {actual_sid})"
            )));
        }
        Ok(())
    }

    /// Returns `Some(exit_code)` when the process handle has signaled exit, or `None` if active.
    #[allow(
        unsafe_code,
        reason = "Win32 WaitForSingleObject(0) and GetExitCodeProcess on held worker handle"
    )]
    #[must_use]
    pub fn process_handle_has_exited(handle: BorrowedHandle<'_>) -> Option<i32> {
        let raw = handle.as_raw_handle() as HANDLE;
        // SAFETY: `handle` is an open process handle with SYNCHRONIZE | QUERY_LIMITED_INFORMATION.
        let wait = unsafe { WaitForSingleObject(raw, 0) };
        if wait == WAIT_TIMEOUT {
            return None;
        }
        let mut code: u32 = 0;
        // SAFETY: `code` is stack-allocated storage and `raw` is live.
        let ok = unsafe { GetExitCodeProcess(raw, &mut code) };
        if ok != 0 && code == STILL_ACTIVE_CODE {
            return None;
        }
        #[allow(clippy::cast_possible_wrap)]
        Some(code as i32)
    }

    #[cfg(test)]
    #[allow(
        unsafe_code,
        reason = "Queries GetCurrentProcess pseudo-handle in containment test"
    )]
    pub(crate) fn current_process_il_for_test() -> Result<u32, PeerError> {
        // SAFETY: `GetCurrentProcess` returns the current process pseudo-handle.
        let (_, il) =
            crate::win_token::read_process_token_sid_and_integrity(unsafe { GetCurrentProcess() })?;
        Ok(il)
    }

    #[allow(
        unsafe_code,
        reason = "Win32 OpenProcessToken and SetTokenInformation(TokenIntegrityLevel)"
    )]
    fn lower_current_process_to_low_il() -> Result<(), PeerError> {
        let mut tok: HANDLE = null_mut();
        // SAFETY: `GetCurrentProcess` returns current process pseudo-handle; `tok` is freed via `ScopedWinHandle`.
        let tok_ok = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_DEFAULT | TOKEN_QUERY,
                &mut tok,
            )
        };
        if tok_ok == 0 || tok.is_null() {
            return Err(PeerError::Unverifiable(format!(
                "OpenProcessToken(ADJUST_DEFAULT) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _tok_guard = ScopedWinHandle(tok);
        if let Ok(il) = read_token_integrity_rid(tok)
            && il <= LOW_INTEGRITY_RID
        {
            return Ok(());
        }
        let mut sid_buf = [0u8; MAX_WELL_KNOWN_SID_BYTES];
        let mut sid_len = u32::try_from(sid_buf.len()).map_err(|_| {
            PeerError::Unverifiable("well-known SID buffer length exceeds u32".to_string())
        })?;
        // SAFETY: `sid_buf` has `MAX_WELL_KNOWN_SID_BYTES` writable bytes matching `sid_len`.
        let sid_ok = unsafe {
            CreateWellKnownSid(
                WinLowLabelSid,
                null_mut(),
                sid_buf.as_mut_ptr().cast::<c_void>() as PSID,
                &mut sid_len,
            )
        };
        if sid_ok == 0 {
            return Err(PeerError::Unverifiable(format!(
                "CreateWellKnownSid(WinLowLabelSid) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let tml = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: sid_buf.as_mut_ptr().cast::<c_void>() as PSID,
                Attributes: INTEGRITY_SID_ATTRS,
            },
        };
        let tml_len =
            u32::try_from(std::mem::size_of::<TOKEN_MANDATORY_LABEL>()).map_err(|_| {
                PeerError::Unverifiable("TOKEN_MANDATORY_LABEL size exceeds u32".to_string())
            })?;
        // SAFETY: `tok` is opened with TOKEN_ADJUST_DEFAULT and `tml` stays alive during the call.
        let set_ok = unsafe {
            SetTokenInformation(
                tok,
                TokenIntegrityLevel,
                std::ptr::from_ref(&tml).cast::<c_void>(),
                tml_len,
            )
        };
        if set_ok == 0 {
            return Err(PeerError::Unverifiable(format!(
                "SetTokenInformation(WinLowLabelSid) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    fn apply_mitigation_policies(
        allow_child_processes: bool,
        partial_reasons: &mut Vec<&'static str>,
    ) -> Result<(), PeerError> {
        let mut win32k = PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY::default();
        win32k.Anonymous.Flags = 0x1;
        set_policy(ProcessSystemCallDisablePolicy, &win32k, "Win32kDisable")?;

        let mut ext = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY::default();
        ext.Anonymous.Flags = 0x1;
        set_policy(
            ProcessExtensionPointDisablePolicy,
            &ext,
            "ExtensionPointDisable",
        )?;

        let mut dyn_code = PROCESS_MITIGATION_DYNAMIC_CODE_POLICY::default();
        dyn_code.Anonymous.Flags = 0x1;
        set_policy(ProcessDynamicCodePolicy, &dyn_code, "DynamicCodeDisable")?;

        let mut img_load = PROCESS_MITIGATION_IMAGE_LOAD_POLICY::default();
        img_load.Anonymous.Flags = MITIGATION_IMAGE_LOAD_FLAGS;
        set_policy(ProcessImageLoadPolicy, &img_load, "ImageLoadHardening")?;

        if allow_child_processes {
            partial_reasons.push("child-process-mitigation-relaxed-for-helpers");
        } else {
            let mut child_proc = PROCESS_MITIGATION_CHILD_PROCESS_POLICY::default();
            child_proc.Anonymous.Flags = 0x1;
            set_policy(
                ProcessChildProcessPolicy,
                &child_proc,
                "ChildProcessDisable",
            )?;
        }

        let mut sig_policy = PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY::default();
        sig_policy.Anonymous.Flags = 0x1;
        match set_policy_raw(ProcessSignaturePolicy, &sig_policy, "BinarySignature") {
            Ok(()) => {}
            Err((ERROR_ACCESS_DENIED | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER, _)) => {
                partial_reasons.push("microsoft-signed-only-inactive");
            }
            Err((_, msg)) => return Err(PeerError::Unverifiable(msg)),
        }

        Ok(())
    }

    fn set_policy<T>(
        policy: PROCESS_MITIGATION_POLICY,
        value: &T,
        label: &str,
    ) -> Result<(), PeerError> {
        set_policy_raw(policy, value, label).map_err(|(_, msg)| PeerError::Unverifiable(msg))
    }

    #[allow(unsafe_code, reason = "Win32 SetProcessMitigationPolicy kernel call")]
    fn set_policy_raw<T>(
        policy: PROCESS_MITIGATION_POLICY,
        value: &T,
        label: &str,
    ) -> Result<(), (u32, String)> {
        // SAFETY: `value` points to an initialized Win32 mitigation policy struct matching `policy`.
        let ok = unsafe {
            SetProcessMitigationPolicy(
                policy,
                std::ptr::from_ref(value).cast::<c_void>(),
                std::mem::size_of::<T>(),
            )
        };
        if ok != 0 {
            return Ok(());
        }
        // SAFETY: GetLastError has no safety preconditions.
        let err = unsafe { GetLastError() };
        Err((
            err,
            format!("SetProcessMitigationPolicy({label}) failed with win32 error {err}"),
        ))
    }

    #[cfg(test)]
    #[allow(
        unsafe_code,
        reason = "Win32 GetProcessMitigationPolicy kernel query in tests"
    )]
    pub(crate) fn query_policy_flags_for_test(
        policy: PROCESS_MITIGATION_POLICY,
        label: &str,
    ) -> Result<u32, PeerError> {
        use windows_sys::Win32::System::Threading::GetProcessMitigationPolicy;
        let mut flags: u32 = 0;
        let ok = {
            // SAFETY: all queried mitigation policy structs begin with a single u32 Flags word (size 4 bytes).
            unsafe {
                GetProcessMitigationPolicy(
                    GetCurrentProcess(),
                    policy,
                    (&raw mut flags).cast::<c_void>(),
                    std::mem::size_of::<u32>(),
                )
            }
        };
        if ok == 0 {
            return Err(PeerError::Unverifiable(format!(
                "GetProcessMitigationPolicy({label}) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(flags)
    }

    #[allow(
        unsafe_code,
        reason = "Win32 GetProcessTimes on held worker process handle"
    )]
    fn query_process_start_100ns(proc_raw: HANDLE) -> Result<u64, PeerError> {
        let mut created = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exited = created;
        let mut kernel = created;
        let mut user = created;
        let ok = {
            // SAFETY: `proc_raw` is valid open handle and four FILETIME buffers are stack-local.
            unsafe { GetProcessTimes(proc_raw, &mut created, &mut exited, &mut kernel, &mut user) }
        };
        if ok == 0 {
            return Err(PeerError::Unverifiable(format!(
                "GetProcessTimes failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    }
}

#[cfg(windows)]
pub use win_impl::{
    apply_engine_mitigations, apply_engine_self_containment, daemon_client_identity_policy,
    lower_engine_to_low_integrity, open_worker_process_for_job, process_handle_has_exited,
    should_dispatch_as_scm_worker, stdio_is_inherited_pipe, terminate_process_handle,
    verify_worker_process_sid, wait_process_handle_exit, worker_server_identity_policy,
};

#[cfg(not(windows))]
#[must_use]
pub fn stdio_is_inherited_pipe() -> bool {
    true
}

#[cfg(not(windows))]
pub fn apply_engine_mitigations(
    _allow_child_processes: bool,
) -> Result<EngineContainmentReport, crate::PeerError> {
    Ok(EngineContainmentReport::default())
}

#[cfg(not(windows))]
pub fn lower_engine_to_low_integrity() -> Result<(), crate::PeerError> {
    Ok(())
}

#[cfg(not(windows))]
pub fn apply_engine_self_containment(
    _allow_child_processes: bool,
) -> Result<EngineContainmentReport, crate::PeerError> {
    Ok(EngineContainmentReport::default())
}

#[cfg(test)]
mod tests {
    use super::EngineContainmentReport;
    #[cfg(windows)]
    use super::*;
    #[cfg(windows)]
    use std::process::Command;

    #[test]
    fn containment_report_joined_reason_matches_is_partial() {
        let empty = EngineContainmentReport::default();
        assert!(!empty.is_partial());
        assert_eq!(empty.joined_reason(), None);

        let partial = EngineContainmentReport {
            partial_reasons: vec!["a", "b"],
        };
        assert!(partial.is_partial());
        assert_eq!(partial.joined_reason().as_deref(), Some("a;b"));
    }

    #[cfg(windows)]
    const SUBPROC_ENV: &str = "GRDR_TEST_ENGINE_SELF_CONTAINMENT";

    #[cfg(windows)]
    #[test]
    fn engine_self_containment_lowers_to_low_il_and_applies_mitigations() {
        use windows_sys::Win32::System::Threading::{
            ProcessChildProcessPolicy, ProcessDynamicCodePolicy,
            ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, ProcessSignaturePolicy,
            ProcessSystemCallDisablePolicy,
        };

        if std::env::var_os(SUBPROC_ENV).is_some() {
            let report =
                apply_engine_self_containment(false).expect("apply self containment in child");
            let sid = crate::win_peer::current_process_sid().expect("read own sid at Low IL");
            assert!(!sid.is_empty());
            let il = win_impl::current_process_il_for_test().expect("read own IL");
            assert!(il <= 0x1000, "expected Low IL (<= 0x1000), got {il:#x}");

            let win32k = win_impl::query_policy_flags_for_test(
                ProcessSystemCallDisablePolicy,
                "Win32kDisable",
            )
            .expect("query Win32kDisable");
            assert_ne!(win32k & 0x1, 0);

            let ext = win_impl::query_policy_flags_for_test(
                ProcessExtensionPointDisablePolicy,
                "ExtensionPointDisable",
            )
            .expect("query ExtensionPointDisable");
            assert_ne!(ext & 0x1, 0);

            let dyn_code = win_impl::query_policy_flags_for_test(
                ProcessDynamicCodePolicy,
                "DynamicCodeDisable",
            )
            .expect("query DynamicCodeDisable");
            assert_ne!(dyn_code & 0x1, 0);

            let img_load =
                win_impl::query_policy_flags_for_test(ProcessImageLoadPolicy, "ImageLoadHardening")
                    .expect("query ImageLoadHardening");
            assert_eq!(img_load & 0x7, 0x7);

            let child_proc = win_impl::query_policy_flags_for_test(
                ProcessChildProcessPolicy,
                "ChildProcessDisable",
            )
            .expect("query ChildProcessDisable");
            assert_ne!(child_proc & 0x1, 0);

            let sig =
                win_impl::query_policy_flags_for_test(ProcessSignaturePolicy, "BinarySignature")
                    .expect("query BinarySignature");
            if sig & 0x1 == 0 {
                assert!(
                    report
                        .partial_reasons
                        .contains(&"microsoft-signed-only-inactive"),
                    "unsigned fallback must record partial reason, got {report:?}"
                );
            }
            return;
        }
        let exe = std::env::current_exe().expect("test exe");
        let status = Command::new(exe)
            .args([
                "--exact",
                "win_worker_containment::tests::engine_self_containment_lowers_to_low_il_and_applies_mitigations",
                "--nocapture",
            ])
            .env(SUBPROC_ENV, "1")
            .status()
            .expect("spawn containment child");
        assert!(status.success(), "containment child exited {status}");
    }

    #[cfg(windows)]
    #[test]
    fn identity_policy_binds_service_sids_only_in_protected_profile() {
        use grdr_wire::peer_auth::Profile;
        use grdr_wire::windows_identity::WindowsServiceRole;

        let (names, daemon_protected) =
            daemon_client_identity_policy(Profile::Protected).expect("protected daemon policy");
        assert!(!names.is_empty());
        assert_eq!(daemon_protected.profile, Profile::Protected);
        assert_eq!(daemon_protected.minimum_integrity_rid, 0x3000);
        assert!(
            daemon_protected
                .expected_windows_sids
                .iter()
                .any(|sid| sid == "S-1-5-18"),
            "expected LocalSystem SID in daemon owner list: {:?}",
            daemon_protected.expected_windows_sids
        );

        let (user_names, daemon_user) =
            daemon_client_identity_policy(Profile::User).expect("user daemon policy");
        assert!(user_names.is_empty());
        assert_eq!(daemon_user.profile, Profile::User);
        assert_eq!(daemon_user.minimum_integrity_rid, 0x2000);
        assert_eq!(daemon_user.expected_windows_sids.len(), 1);

        for role in [
            WindowsServiceRole::Engine,
            WindowsServiceRole::Uplink,
            WindowsServiceRole::Proxy,
        ] {
            let worker_protected = worker_server_identity_policy(Profile::Protected, role)
                .expect("protected worker policy");
            assert_eq!(worker_protected.profile, Profile::Protected);
            assert_eq!(worker_protected.minimum_integrity_rid, 0x3000);
            assert_eq!(worker_protected.allowed_windows_sids.len(), 1);
            assert!(
                worker_protected.allowed_windows_sids[0].starts_with("S-1-5-80-"),
                "{:?}",
                worker_protected.allowed_windows_sids
            );
        }
    }
}
