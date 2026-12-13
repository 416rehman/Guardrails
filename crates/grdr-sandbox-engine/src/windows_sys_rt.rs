// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::mem::size_of;
#[cfg(windows)]
use std::ptr::{null, null_mut};
#[cfg(windows)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(windows)]
use grdr_sensor_windows::{
    JobObjectPlan, SandboxPrincipalKind, WinJobObjectHandle, WinRestrictedTokenHandle,
    WinSecurityCapabilitiesHandle, WriteRestrictedTokenPlan,
};
#[cfg(windows)]
use windows_sys::Win32::Foundation::{
    CloseHandle, FALSE, GetHandleInformation, GetLastError, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, STILL_ACTIVE, TRUE, WAIT_OBJECT_0,
};
#[cfg(windows)]
use windows_sys::Win32::Security::SECURITY_CAPABILITIES;
#[cfg(windows)]
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
#[cfg(windows)]
use windows_sys::Win32::System::WindowsProgramming::{
    PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
    PROCESS_CREATION_MITIGATION_POLICY_DEP_ATL_THUNK_ENABLE,
    PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE, PROCESS_CREATION_MITIGATION_POLICY_SEHOP_ENABLE,
};

#[cfg(windows)]
use crate::SandboxError;
#[cfg(windows)]
use crate::policy::{EnforcedMechanism, PrivilegePolicy, WindowsTokenMode};

#[cfg(windows)]
pub(crate) const MITIGATION_WIN32K_SYSCALL_DISABLE: u64 = 1u64 << 28;
#[cfg(windows)]
pub(crate) const MITIGATION_EXTENSION_POINT_DISABLE: u64 = 1u64 << 32;
#[cfg(windows)]
pub(crate) const MITIGATION_PROHIBIT_DYNAMIC_CODE: u64 = 1u64 << 36;
#[cfg(windows)]
pub(crate) const MITIGATION_IMAGE_LOAD_NO_REMOTE: u64 = 1u64 << 52;
#[cfg(windows)]
pub(crate) const MITIGATION_IMAGE_LOAD_NO_LOW_LABEL: u64 = 1u64 << 56;
#[cfg(windows)]
pub(crate) const MITIGATION_IMAGE_LOAD_PREFER_SYSTEM32: u64 = 1u64 << 60;

#[cfg(windows)]
static JOB_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WinIntegrityTarget {
    Standard,
    Low,
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WinMitigationProfile {
    Baseline,
    StrictEngineChild,
}

#[cfg(windows)]
pub(crate) struct WinLaunchRequest {
    pub(crate) app_utf16: Vec<u16>,
    pub(crate) cmd_utf16: Vec<u16>,
    pub(crate) env_utf16: Vec<u16>,
    pub(crate) workdir_utf16: Option<Vec<u16>>,
    pub(crate) memory_limit_bytes: u64,
    pub(crate) active_process_limit: u32,
    pub(crate) token_mode: WindowsTokenMode,
    pub(crate) sandbox_sid: Option<String>,
    pub(crate) privilege: PrivilegePolicy,
    pub(crate) integrity: WinIntegrityTarget,
    pub(crate) mitigations: WinMitigationProfile,
}

#[cfg(windows)]
pub(crate) struct ScopedWinHandle(pub(crate) HANDLE);

#[cfg(windows)]
pub(crate) struct ScopedAttrList(Vec<u64>);

#[cfg(windows)]
impl ScopedWinHandle {
    pub(crate) fn into_owned_handle(self) -> std::os::windows::io::OwnedHandle {
        use std::mem::ManuallyDrop;
        use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
        let mut this = ManuallyDrop::new(self);
        let raw = this.0;
        this.0 = std::ptr::null_mut();
        #[allow(
            unsafe_code,
            reason = "Transfers validated owned Win32 handle into std OwnedHandle without double-close"
        )]
        // SAFETY: `raw` is a unique owned valid HANDLE transferred out of ManuallyDrop.
        unsafe {
            OwnedHandle::from_raw_handle(raw as RawHandle)
        }
    }
}

#[cfg(windows)]
impl Drop for ScopedWinHandle {
    #[allow(unsafe_code, reason = "close owned Win32 HANDLE on drop")]
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: self.0 is a valid Win32 handle owned exclusively by this guard.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
impl Drop for ScopedAttrList {
    #[allow(
        unsafe_code,
        reason = "release initialized Win32 proc thread attribute list"
    )]
    fn drop(&mut self) {
        if !self.0.is_empty() {
            // SAFETY: buffer was initialized via InitializeProcThreadAttributeList.
            unsafe {
                DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast());
            }
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "read thread-local Win32 last error code")]
pub(crate) fn last_win32_error() -> u32 {
    // SAFETY: GetLastError has no pointer arguments or aliasing constraints.
    unsafe { GetLastError() }
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "update single PROC_THREAD_ATTRIBUTE_LIST entry")]
// SAFETY: list_ptr must be initialized and value_ptr must outlive CreateProcess*.
unsafe fn update_attr(
    list_ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
    attr_id: u32,
    value_ptr: *mut c_void,
    byte_len: usize,
    label: &str,
) -> Result<(), SandboxError> {
    // SAFETY: Caller guarantees value_ptr remains valid across CreateProcess*.
    let ok = unsafe {
        UpdateProcThreadAttribute(
            list_ptr,
            0,
            attr_id as usize,
            value_ptr,
            byte_len,
            null_mut(),
            null(),
        )
    };
    if ok == FALSE {
        return Err(SandboxError::ContainmentSetup(format!(
            "UpdateProcThreadAttribute({label}) failed: win32 error {}",
            last_win32_error()
        )));
    }
    Ok(())
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "initialize PROC_THREAD_ATTRIBUTE_LIST with mitigations and optional isolation attributes"
)]
pub(crate) fn create_process_attr_list(
    mitigation_flags: &mut u64,
    handle_list: &mut [HANDLE],
    sec_caps: Option<&mut SECURITY_CAPABILITIES>,
    child_policy: Option<&mut u32>,
) -> Result<(ScopedAttrList, LPPROC_THREAD_ATTRIBUTE_LIST), SandboxError> {
    let count = 1u32
        .saturating_add(u32::from(!handle_list.is_empty()))
        .saturating_add(u32::from(sec_caps.is_some()))
        .saturating_add(u32::from(child_policy.is_some()));

    let mut size: usize = 0;
    // SAFETY: queries required attribute list size with null pointer.
    unsafe {
        InitializeProcThreadAttributeList(null_mut(), count, 0, &raw mut size);
    }
    if size == 0 {
        return Err(SandboxError::ContainmentSetup(
            "InitializeProcThreadAttributeList returned zero size".into(),
        ));
    }
    let mut buffer = vec![0u64; size.div_ceil(size_of::<u64>()).max(1)];
    // SAFETY: buffer matches queried byte capacity with 8-byte alignment.
    let ok_init = unsafe {
        InitializeProcThreadAttributeList(buffer.as_mut_ptr().cast(), count, 0, &raw mut size)
    };
    if ok_init == FALSE {
        return Err(SandboxError::ContainmentSetup(format!(
            "InitializeProcThreadAttributeList failed: win32 error {}",
            last_win32_error()
        )));
    }
    let mut guard = ScopedAttrList(buffer);
    let list_ptr: LPPROC_THREAD_ATTRIBUTE_LIST = guard.0.as_mut_ptr().cast();

    // SAFETY: pointed values stay live on caller stack until CreateProcess* finishes.
    unsafe {
        update_attr(
            list_ptr,
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            (mitigation_flags as *mut u64).cast::<c_void>(),
            size_of::<u64>(),
            "MITIGATION",
        )?;
        if let Some(policy_val) = child_policy {
            update_attr(
                list_ptr,
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                (policy_val as *mut u32).cast::<c_void>(),
                size_of::<u32>(),
                "CHILD_PROCESS_POLICY",
            )?;
        }
        if let Some(caps) = sec_caps {
            update_attr(
                list_ptr,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                (caps as *mut SECURITY_CAPABILITIES).cast::<c_void>(),
                size_of::<SECURITY_CAPABILITIES>(),
                "SECURITY_CAPABILITIES",
            )?;
        }
        if !handle_list.is_empty() {
            update_attr(
                list_ptr,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handle_list.as_mut_ptr().cast::<c_void>(),
                handle_list.len().saturating_mul(size_of::<HANDLE>()),
                "HANDLE_LIST",
            )?;
        }
    }
    Ok((guard, list_ptr))
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "collect inheritable console stdio handles")]
fn collect_inheritable_stdio() -> (HANDLE, HANDLE, HANDLE, Vec<HANDLE>) {
    // SAFETY: GetStdHandle returns non-owning standard handle identifiers.
    let (h_in, h_out, h_err) = unsafe {
        (
            GetStdHandle(STD_INPUT_HANDLE),
            GetStdHandle(STD_OUTPUT_HANDLE),
            GetStdHandle(STD_ERROR_HANDLE),
        )
    };
    let mut list = Vec::with_capacity(3);
    for h in [h_in, h_out, h_err] {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            continue;
        }
        let mut h_flags: u32 = 0;
        // SAFETY: GetHandleInformation checks HANDLE_FLAG_INHERIT on open handle.
        if unsafe { GetHandleInformation(h, &raw mut h_flags) } != FALSE
            && (h_flags & HANDLE_FLAG_INHERIT) != 0
            && !list.contains(&h)
        {
            list.push(h);
        }
    }
    let all_three = [h_in, h_out, h_err]
        .iter()
        .all(|h| !h.is_null() && *h != INVALID_HANDLE_VALUE && list.contains(h));
    if !all_three {
        list.clear();
    }
    (h_in, h_out, h_err, list)
}

#[cfg(windows)]
pub(crate) fn launch_and_wait_windows_contained(
    mut req: WinLaunchRequest,
) -> Result<(i32, Vec<EnforcedMechanism>), SandboxError> {
    if req.cmd_utf16.len() <= 1 || req.cmd_utf16.last() != Some(&0) {
        return Err(SandboxError::EmptyProgram);
    }
    if req.env_utf16.len() < 2
        || !req.env_utf16.ends_with(&[0, 0])
        || req.app_utf16.len() <= 1
        || req.app_utf16.last() != Some(&0)
        || req
            .workdir_utf16
            .as_ref()
            .is_some_and(|d| d.len() <= 1 || d.last() != Some(&0))
    {
        return Err(SandboxError::InvalidPolicy(
            "invalid NUL-terminated UTF-16 Windows launch buffer".into(),
        ));
    }

    let seq = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let job = WinJobObjectHandle::from_plan(&JobObjectPlan {
        job_name: format!("grdr-sbx-{}-{seq}", std::process::id()),
        kill_on_close: true,
        no_breakaway: true,
        active_process_limit: (req.active_process_limit > 0).then_some(req.active_process_limit),
        memory_limit_bytes: req.memory_limit_bytes,
    })
    .map_err(|e| SandboxError::ContainmentSetup(e.to_string()))?;
    job.apply_ui_restrictions()
        .map_err(|e| SandboxError::ContainmentSetup(e.to_string()))?;

    let is_ac = req
        .sandbox_sid
        .as_deref()
        .is_some_and(|s| s.starts_with("S-1-15-"));
    let ac_caps = if let Some(sid) = req.sandbox_sid.as_deref()
        && is_ac
    {
        Some(
            WinSecurityCapabilitiesHandle::from_package_sid(sid)
                .map_err(|e| SandboxError::ContainmentSetup(e.to_string()))?,
        )
    } else {
        None
    };

    let deny_elevate = req.privilege == PrivilegePolicy::DropAll;
    let low_il = req.integrity == WinIntegrityTarget::Low;
    let restricted_token = if is_ac || req.token_mode != WindowsTokenMode::Restricted {
        None
    } else if let Some(sid) = req.sandbox_sid.as_deref() {
        let tok = WinRestrictedTokenHandle::from_plan(&WriteRestrictedTokenPlan {
            principal_kind: SandboxPrincipalKind::LocalSandboxUser,
            sandbox_sid: sid.to_string(),
            granted_write_paths: Vec::new(),
            deny_elevate,
        })
        .map_err(|e| SandboxError::ContainmentSetup(e.to_string()))?;
        if low_il {
            tok.apply_low_integrity_label()
                .map_err(|e| SandboxError::ContainmentSetup(e.to_string()))?;
        }
        Some(tok)
    } else {
        Some(
            WinRestrictedTokenHandle::from_current_lua(deny_elevate, low_il)
                .map_err(|e| SandboxError::ContainmentSetup(e.to_string()))?,
        )
    };

    let (h_in, h_out, h_err, mut handle_list) = if ac_caps.is_some() {
        (null_mut(), null_mut(), null_mut(), Vec::new())
    } else {
        collect_inheritable_stdio()
    };

    let mut mitigation_flags = u64::from(
        PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE
            | PROCESS_CREATION_MITIGATION_POLICY_DEP_ATL_THUNK_ENABLE
            | PROCESS_CREATION_MITIGATION_POLICY_SEHOP_ENABLE,
    );
    let mut child_policy_val = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    let child_policy_opt = match req.mitigations {
        WinMitigationProfile::StrictEngineChild => {
            mitigation_flags |= MITIGATION_WIN32K_SYSCALL_DISABLE
                | MITIGATION_EXTENSION_POINT_DISABLE
                | MITIGATION_PROHIBIT_DYNAMIC_CODE
                | MITIGATION_IMAGE_LOAD_NO_REMOTE
                | MITIGATION_IMAGE_LOAD_NO_LOW_LABEL
                | MITIGATION_IMAGE_LOAD_PREFER_SYSTEM32;
            (!is_ac).then_some(&mut child_policy_val)
        }
        WinMitigationProfile::Baseline => None,
    };

    let mut win_caps_storage = ac_caps.as_ref().map(|c| SECURITY_CAPABILITIES {
        AppContainerSid: c.raw_app_container_sid(),
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    });
    let (_attr_guard, attr_list) = create_process_attr_list(
        &mut mitigation_flags,
        &mut handle_list,
        win_caps_storage.as_mut(),
        child_policy_opt,
    )?;

    let (proc_guard, thread_guard) = spawn_suspended_process(
        &req.app_utf16,
        &mut req.cmd_utf16,
        &req.env_utf16,
        req.workdir_utf16.as_deref(),
        attr_list,
        &handle_list,
        (h_in, h_out, h_err),
        restricted_token.as_ref(),
    )?;

    if let Err(err) = job.assign_process_handle(proc_guard.0) {
        #[allow(unsafe_code, reason = "terminate suspended child after Job error")]
        // SAFETY: proc_guard owns suspended child exclusively.
        unsafe {
            TerminateProcess(proc_guard.0, 1);
        }
        let _ = job.terminate(1);
        return Err(SandboxError::ContainmentSetup(err.to_string()));
    }

    let code = match resume_and_wait_child(&proc_guard, &thread_guard) {
        Ok(code) => code,
        Err(err) => {
            let _ = job.terminate(1);
            return Err(err);
        }
    };
    let _ = job.terminate(1);
    let mut mechs = vec![
        EnforcedMechanism::WindowsJobObject,
        EnforcedMechanism::WindowsMitigationPolicy,
    ];
    if restricted_token.is_some() || ac_caps.is_some() {
        mechs.push(EnforcedMechanism::WindowsRestrictedToken);
    }
    Ok((code, mechs))
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "spawn suspended Win32 child with extended attributes"
)]
#[allow(clippy::too_many_arguments)]
fn spawn_suspended_process(
    app_utf16: &[u16],
    cmd_utf16: &mut [u16],
    env_utf16: &[u16],
    workdir_utf16: Option<&[u16]>,
    attr_list: LPPROC_THREAD_ATTRIBUTE_LIST,
    handle_list: &[HANDLE],
    stdio: (HANDLE, HANDLE, HANDLE),
    restricted_token: Option<&WinRestrictedTokenHandle>,
) -> Result<(ScopedWinHandle, ScopedWinHandle), SandboxError> {
    spawn_suspended_process_with_pid(
        app_utf16,
        cmd_utf16,
        env_utf16,
        workdir_utf16,
        attr_list,
        handle_list,
        stdio,
        restricted_token,
        0,
    )
    .map(|(handles, _pid)| handles)
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "spawn suspended Win32 child with extended attributes and return PID"
)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_suspended_process_with_pid(
    app_utf16: &[u16],
    cmd_utf16: &mut [u16],
    env_utf16: &[u16],
    workdir_utf16: Option<&[u16]>,
    attr_list: LPPROC_THREAD_ATTRIBUTE_LIST,
    handle_list: &[HANDLE],
    stdio: (HANDLE, HANDLE, HANDLE),
    restricted_token: Option<&WinRestrictedTokenHandle>,
    extra_creation_flags: u32,
) -> Result<((ScopedWinHandle, ScopedWinHandle), u32), SandboxError> {
    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
    si.lpAttributeList = attr_list;
    let inherit = if handle_list.is_empty() {
        FALSE
    } else {
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = stdio.0;
        si.StartupInfo.hStdOutput = stdio.1;
        si.StartupInfo.hStdError = stdio.2;
        TRUE
    };
    let mut pi = PROCESS_INFORMATION::default();
    let flags = CREATE_SUSPENDED
        | EXTENDED_STARTUPINFO_PRESENT
        | CREATE_UNICODE_ENVIRONMENT
        | extra_creation_flags;
    let cwd = workdir_utf16.map_or(null(), |w| w.as_ptr());
    // SAFETY: buffers are NUL-terminated UTF-16 and si.lpAttributeList points to live ScopedAttrList.
    let ok = unsafe {
        if let Some(tok) = restricted_token {
            CreateProcessAsUserW(
                tok.raw_token_handle() as HANDLE,
                app_utf16.as_ptr(),
                cmd_utf16.as_mut_ptr(),
                null(),
                null(),
                inherit,
                flags,
                env_utf16.as_ptr().cast::<c_void>(),
                cwd,
                &raw const si.StartupInfo,
                &raw mut pi,
            )
        } else {
            CreateProcessW(
                app_utf16.as_ptr(),
                cmd_utf16.as_mut_ptr(),
                null(),
                null(),
                inherit,
                flags,
                env_utf16.as_ptr().cast::<c_void>(),
                cwd,
                &raw const si.StartupInfo,
                &raw mut pi,
            )
        }
    };
    if ok == FALSE {
        return Err(SandboxError::ProcessLaunch(format!(
            "Win32 CreateProcess failed: win32 error {}",
            last_win32_error()
        )));
    }
    Ok((
        (ScopedWinHandle(pi.hProcess), ScopedWinHandle(pi.hThread)),
        pi.dwProcessId,
    ))
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "resume child thread, wait exit, query exit code"
)]
fn resume_and_wait_child(
    proc_guard: &ScopedWinHandle,
    thread_guard: &ScopedWinHandle,
) -> Result<i32, SandboxError> {
    // SAFETY: thread_guard.0 is suspended primary thread of job-assigned process.
    if unsafe { ResumeThread(thread_guard.0) } == u32::MAX {
        let code = last_win32_error();
        // SAFETY: terminate unresumed child immediately.
        unsafe {
            TerminateProcess(proc_guard.0, 1);
        }
        return Err(SandboxError::ProcessLaunch(format!(
            "ResumeThread failed: win32 error {code}"
        )));
    }
    // SAFETY: proc_guard.0 is owned live process handle.
    let wait_rc = unsafe { WaitForSingleObject(proc_guard.0, INFINITE) };
    if wait_rc != WAIT_OBJECT_0 {
        let code = last_win32_error();
        // SAFETY: terminate unresponsive child after WaitForSingleObject error.
        unsafe {
            TerminateProcess(proc_guard.0, 1);
        }
        return Err(SandboxError::ProcessLaunch(format!(
            "WaitForSingleObject returned {wait_rc}: win32 error {code}"
        )));
    }
    let mut exit_code: u32 = 1;
    // SAFETY: exited process handle and stack u32 pointer.
    let got = unsafe { GetExitCodeProcess(proc_guard.0, &raw mut exit_code) };
    if got == FALSE || exit_code == u32::try_from(STILL_ACTIVE).unwrap_or(259) {
        return Err(SandboxError::ProcessLaunch(format!(
            "GetExitCodeProcess invalid after wait (ok={got}, code={exit_code}): win32 error {}",
            last_win32_error()
        )));
    }
    Ok(i32::try_from(exit_code).unwrap_or(1))
}
