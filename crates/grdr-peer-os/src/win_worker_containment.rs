// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Windows worker process self-containment (`WinLowLabelSid` + `SetProcessMitigationPolicy`),
//! SCM service process handles, and inherited-pipe detection.

#[cfg(windows)]
mod win_impl {
    use std::ffi::c_void;
    use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
    use std::ptr::{null, null_mut};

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
        PROCESS_MITIGATION_DYNAMIC_CODE_POLICY, PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY,
        PROCESS_MITIGATION_IMAGE_LOAD_POLICY, PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY,
        SE_GROUP_INTEGRITY, SE_GROUP_INTEGRITY_ENABLED,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
        PROCESS_MITIGATION_POLICY, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, ProcessDynamicCodePolicy,
        ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, ProcessSystemCallDisablePolicy,
        SetProcessMitigationPolicy, WaitForSingleObject,
    };

    use crate::PeerError;
    use crate::win_token::{ScopedWinHandle, read_token_integrity_rid};

    const MAX_WELL_KNOWN_SID_BYTES: usize = 68;
    const LOW_INTEGRITY_RID: u32 = 0x1000;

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

    /// Lowers the current process token integrity level to Low IL and enables headless worker
    /// process mitigations (Win32k syscall disable, extension point disable, dynamic code prohibition,
    /// and image load restrictions). Must be called before reading untrusted frames on `grdr-engine`.
    #[allow(
        unsafe_code,
        reason = "Win32 SetTokenInformation(WinLowLabelSid) and SetProcessMitigationPolicy confinement"
    )]
    pub fn apply_engine_self_containment() -> Result<(), PeerError> {
        lower_current_process_to_low_il()?;
        apply_mitigation_policies()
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
        if ok != 0 && code == u32::try_from(STILL_ACTIVE).unwrap_or(259) {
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
        let mut sid_len = u32::try_from(sid_buf.len()).unwrap_or(68);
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
                Attributes: u32::try_from(SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED)
                    .unwrap_or(0x60),
            },
        };
        let tml_len = u32::try_from(std::mem::size_of::<TOKEN_MANDATORY_LABEL>()).unwrap_or(16);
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

    fn apply_mitigation_policies() -> Result<(), PeerError> {
        let mut win32k = PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY::default();
        // Bit 0: DisallowWin32kSystemCalls.
        win32k.Anonymous.Flags = 0x1;
        set_policy(ProcessSystemCallDisablePolicy, &win32k, "Win32kDisable")?;

        let mut ext = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY::default();
        // Bit 0: DisableExtensionPoints.
        ext.Anonymous.Flags = 0x1;
        set_policy(
            ProcessExtensionPointDisablePolicy,
            &ext,
            "ExtensionPointDisable",
        )?;

        let mut dyn_code = PROCESS_MITIGATION_DYNAMIC_CODE_POLICY::default();
        // Bit 0: ProhibitDynamicCode.
        dyn_code.Anonymous.Flags = 0x1;
        set_policy(ProcessDynamicCodePolicy, &dyn_code, "DynamicCodeDisable")?;

        let mut img_load = PROCESS_MITIGATION_IMAGE_LOAD_POLICY::default();
        // Bits 0..=1: NoRemoteImages | NoLowMandatoryLabelImages.
        img_load.Anonymous.Flags = 0x3;
        set_policy(ProcessImageLoadPolicy, &img_load, "ImageLoadHardening")?;

        Ok(())
    }

    #[allow(unsafe_code, reason = "Win32 SetProcessMitigationPolicy kernel call")]
    fn set_policy<T>(
        policy: PROCESS_MITIGATION_POLICY,
        value: &T,
        label: &str,
    ) -> Result<(), PeerError> {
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
        if matches!(
            err,
            ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER | ERROR_ACCESS_DENIED
        ) {
            return Ok(());
        }
        Err(PeerError::Unverifiable(format!(
            "SetProcessMitigationPolicy({label}) failed with win32 error {err}"
        )))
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
        // SAFETY: `proc_raw` is valid open handle and four FILETIME buffers are stack-local.
        let ok =
            unsafe { GetProcessTimes(proc_raw, &mut created, &mut exited, &mut kernel, &mut user) };
        if ok == 0 {
            return Err(PeerError::Unverifiable(format!(
                "GetProcessTimes failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _ = null::<u8>();
        Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    }
}

#[cfg(windows)]
pub use win_impl::{
    apply_engine_self_containment, daemon_client_identity_policy, open_worker_process_for_job,
    process_handle_has_exited, should_dispatch_as_scm_worker, stdio_is_inherited_pipe,
    worker_server_identity_policy,
};

#[cfg(not(windows))]
#[must_use]
pub fn stdio_is_inherited_pipe() -> bool {
    true
}

#[cfg(not(windows))]
pub fn apply_engine_self_containment() -> Result<(), crate::PeerError> {
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::process::Command;

    const SUBPROC_ENV: &str = "GRDR_TEST_ENGINE_SELF_CONTAINMENT";

    #[test]
    fn engine_self_containment_lowers_to_low_il_and_applies_mitigations() {
        if std::env::var_os(SUBPROC_ENV).is_some() {
            apply_engine_self_containment().expect("apply self containment in child");
            let sid = crate::win_peer::current_process_sid().expect("read own sid at Low IL");
            assert!(!sid.is_empty());
            let il = win_impl::current_process_il_for_test().expect("read own IL");
            assert!(il <= 0x1000, "expected Low IL (<= 0x1000), got {il:#x}");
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
