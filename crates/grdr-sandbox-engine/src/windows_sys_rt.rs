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
    FALSE, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, STILL_ACTIVE,
    TRUE, WAIT_OBJECT_0,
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
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    WaitForSingleObject,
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
pub(crate) use crate::windows_proc_attr::{
    ScopedWinHandle, create_process_attr_list, last_win32_error,
};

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
