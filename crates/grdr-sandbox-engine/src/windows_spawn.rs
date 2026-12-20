// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Windows worker process launch with AppContainer isolation, Low IL + ACLs, Job Object,
//! exploit mitigations, and explicit `HANDLE_LIST` anonymous stdio pipes.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsHandle, AsRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::process::{ChildStdin, ChildStdout, ExitStatus};
use std::ptr::null_mut;
use std::sync::atomic::Ordering;

use grdr_sensor_windows::{
    AclJournalEntry, DenyAcePlan, JobObjectPlan, WfpPrincipalKey, WinJobObjectHandle,
    WinRestrictedTokenHandle, WinSecurityCapabilitiesHandle, apply_deny_aces,
    apply_wfp_sublayer_plan, apply_worker_dir_acls, load_windows_brand_config,
    plan_session_wfp_filters_from_runtime, provision_app_container, restore_worker_dir_acls,
};
use windows_sys::Win32::Foundation::{FALSE, HANDLE, STILL_ACTIVE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::SECURITY_CAPABILITIES;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, GetExitCodeProcess, INFINITE, ResumeThread, TerminateProcess,
    WaitForSingleObject,
};
use windows_sys::Win32::System::WindowsProgramming::{
    PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
    PROCESS_CREATION_MITIGATION_POLICY_DEP_ATL_THUNK_ENABLE,
    PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE, PROCESS_CREATION_MITIGATION_POLICY_SEHOP_ENABLE,
};

use crate::policy::{OsContainmentSpec, PrivilegePolicy, WindowsTokenMode};
use crate::spawn::ContainedStdio;
use crate::windows::{
    AC_SEQ, AclJournalGuard, EphemeralAppContainerGuard, WfpFilterGuard,
    append_appcontainer_sys_env, build_unicode_env_block_utf16, build_windows_command_line_utf16,
    is_strict_engine_child, resolve_windows_app_path,
};
use crate::windows_pipes::create_piped_stdio;
use crate::windows_sys_rt::{
    MITIGATION_EXTENSION_POINT_DISABLE, MITIGATION_IMAGE_LOAD_NO_LOW_LABEL,
    MITIGATION_IMAGE_LOAD_NO_REMOTE, MITIGATION_IMAGE_LOAD_PREFER_SYSTEM32,
    MITIGATION_PROHIBIT_DYNAMIC_CODE, MITIGATION_WIN32K_SYSCALL_DISABLE, create_process_attr_list,
    last_win32_error, spawn_suspended_process_with_pid,
};
use crate::{ContainmentMode, SandboxError};

const WIN_STILL_ACTIVE: u32 = STILL_ACTIVE as u32;

#[derive(Debug)]
pub(crate) struct WorkerAclGuard(Vec<AclJournalEntry>);

/// Drops the job object first (`kill_on_close`), then cleans up ACLs, WFP, and AppContainer.
#[derive(Debug, Default)]
pub(crate) struct WinSpawnKeep {
    pub(crate) job: Option<WinJobObjectHandle>,
    pub(crate) worker_acls: Option<WorkerAclGuard>,
    pub(crate) deny_acls: Option<AclJournalGuard>,
    pub(crate) wfp_filters: Option<WfpFilterGuard>,
    pub(crate) app_container: Option<EphemeralAppContainerGuard>,
}

#[derive(Debug)]
pub(crate) struct WinSpawnPlan {
    pub(crate) program: String,
    pub(crate) args: Vec<String>,
    pub(crate) spec: OsContainmentSpec,
    pub(crate) env_pairs: Vec<(String, String)>,
}

#[derive(Debug)]
pub(crate) struct Win32ContainedProcess {
    proc_handle: OwnedHandle,
    pid: u32,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    cached_status: Option<ExitStatus>,
}

impl Drop for WorkerAclGuard {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            let _ = restore_worker_dir_acls(&self.0);
        }
    }
}

impl Win32ContainedProcess {
    #[must_use]
    pub(crate) const fn id(&self) -> u32 {
        self.pid
    }

    #[must_use]
    pub(crate) fn borrowed_process_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.proc_handle.as_handle()
    }

    pub(crate) fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }

    pub(crate) fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.stdout.take()
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.cached_status {
            return Ok(Some(status));
        }
        #[allow(unsafe_code, reason = "Polls live Win32 process handle non-blocking")]
        // SAFETY: `self.proc_handle` is an owned live process HANDLE.
        let wait_rc = unsafe { WaitForSingleObject(self.proc_handle.as_raw_handle() as HANDLE, 0) };
        if wait_rc == WAIT_TIMEOUT {
            return Ok(None);
        }
        if wait_rc != WAIT_OBJECT_0 {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(last_win32_error()).unwrap_or(1),
            ));
        }
        self.read_exit_status()
    }

    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.cached_status {
            return Ok(status);
        }
        #[allow(unsafe_code, reason = "Waits for owned Win32 process handle exit")]
        let wait_rc = {
            // SAFETY: `self.proc_handle` is an owned live process HANDLE.
            unsafe { WaitForSingleObject(self.proc_handle.as_raw_handle() as HANDLE, INFINITE) }
        };
        if wait_rc != WAIT_OBJECT_0 {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(last_win32_error()).unwrap_or(1),
            ));
        }
        self.read_exit_status()?
            .ok_or_else(|| io::Error::other("process signaled exit while STILL_ACTIVE"))
    }

    pub(crate) fn kill(&mut self) -> io::Result<()> {
        if self.try_wait()?.is_some() {
            return Ok(());
        }
        #[allow(unsafe_code, reason = "Terminates owned Win32 contained worker")]
        // SAFETY: `self.proc_handle` is an owned Win32 process handle.
        let ok = unsafe { TerminateProcess(self.proc_handle.as_raw_handle() as HANDLE, 1) };
        if ok == FALSE {
            if self.try_wait()?.is_some() {
                return Ok(());
            }
            return Err(io::Error::from_raw_os_error(
                i32::try_from(last_win32_error()).unwrap_or(1),
            ));
        }
        Ok(())
    }

    fn read_exit_status(&mut self) -> io::Result<Option<ExitStatus>> {
        let mut exit_code: u32 = 1;
        #[allow(
            unsafe_code,
            reason = "Queries exit code from exited Win32 process handle"
        )]
        // SAFETY: `self.proc_handle` is valid and `exit_code` is stack storage.
        let got = unsafe {
            GetExitCodeProcess(
                self.proc_handle.as_raw_handle() as HANDLE,
                &raw mut exit_code,
            )
        };
        if got == FALSE {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(last_win32_error()).unwrap_or(1),
            ));
        }
        if exit_code == WIN_STILL_ACTIVE {
            return Ok(None);
        }
        let status = ExitStatus::from_raw(exit_code);
        self.cached_status = Some(status);
        Ok(Some(status))
    }
}

pub(crate) fn uses_app_container(spec: &OsContainmentSpec) -> bool {
    spec.mode == ContainmentMode::WorkspaceContained || spec.unshare_network
}

pub(crate) fn spawn_windows_contained_worker(
    plan: WinSpawnPlan,
    stdio: ContainedStdio,
    keep: &mut WinSpawnKeep,
) -> Result<Win32ContainedProcess, SandboxError> {
    let app_path = resolve_windows_app_path(&plan.program)?;
    let mut app_utf16: Vec<u16> = app_path.as_os_str().encode_wide().collect();
    app_utf16.push(0);
    let mut cmd_utf16 = build_windows_command_line_utf16(&plan.program, &plan.args)?;
    let workdir_utf16 = plan.spec.workdir.as_deref().map(|dir| {
        let mut w: Vec<u16> = OsStr::new(dir).encode_wide().collect();
        w.push(0);
        w
    });

    let use_ac = uses_app_container(&plan.spec);
    let mut env_pairs = plan.env_pairs;
    if use_ac {
        append_appcontainer_sys_env(&mut env_pairs);
    }
    let env_utf16 = build_unicode_env_block_utf16(&env_pairs)?;

    let job = WinJobObjectHandle::from_plan(&JobObjectPlan {
        job_name: String::new(),
        kill_on_close: true,
        no_breakaway: true,
        active_process_limit: (plan.spec.active_process_limit > 0)
            .then_some(plan.spec.active_process_limit),
        memory_limit_bytes: plan.spec.memory_limit_bytes,
    })
    .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;
    job.apply_ui_restrictions()
        .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;
    keep.job = Some(job);

    let is_strict = is_strict_engine_child(&plan.program, &plan.spec);
    let mut ac_caps: Option<WinSecurityCapabilitiesHandle> = None;
    let mut restricted_token: Option<WinRestrictedTokenHandle> = None;

    if use_ac {
        let brand = load_windows_brand_config()
            .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;
        let seq = AC_SEQ.fetch_add(1, Ordering::Relaxed);
        let profile_name = format!("{}.wrk.{}.{}", brand.namespace, std::process::id(), seq);
        let disp = format!("{} Worker", brand.short_name);
        let ac = provision_app_container(&profile_name, &disp, "Scoped AppContainer worker")
            .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;
        keep.app_container = Some(EphemeralAppContainerGuard(Some(profile_name)));

        let mut ro_dirs = plan.spec.read_only_paths.clone();
        if let Some(parent) = app_path.parent()
            && !ro_dirs.iter().any(|dir| dir == parent)
        {
            ro_dirs.push(parent.to_path_buf());
        }
        let allow_entries = apply_worker_dir_acls(
            plan.spec.workdir.as_deref(),
            &plan.spec.writable_paths,
            &ro_dirs,
            &ac.sid_string,
        )
        .map_err(|err| SandboxError::ContainmentSetup(format!("worker ACLs: {err}")))?;
        if !allow_entries.is_empty() {
            keep.worker_acls = Some(WorkerAclGuard(allow_entries));
        }

        if !plan.spec.deny_paths.is_empty() {
            let deny_plans: Vec<DenyAcePlan> = plan
                .spec
                .deny_paths
                .iter()
                .map(|p| DenyAcePlan {
                    target_path: p.to_string_lossy().into_owned(),
                    sandbox_sid: ac.sid_string.clone(),
                    deny_read_write: true,
                    deny_execute: true,
                })
                .collect();
            let deny_entries = apply_deny_aces(&deny_plans)
                .map_err(|err| SandboxError::ContainmentSetup(format!("deny ACEs: {err}")))?;
            if !deny_entries.is_empty() {
                keep.deny_acls = Some(AclJournalGuard(deny_entries));
            }
        }

        if plan.spec.unshare_network {
            match plan_session_wfp_filters_from_runtime(
                WfpPrincipalKey::AppContainerPackageSid {
                    package_sid: ac.sid_string.clone(),
                },
                None,
            )
            .and_then(|wfp_plan| apply_wfp_sublayer_plan(&wfp_plan))
            {
                Ok(applied) if applied.applied => {
                    keep.wfp_filters = Some(WfpFilterGuard(Some(applied)));
                }
                Ok(applied) => {
                    tracing::warn!(
                        detail = %applied.detail,
                        "AppContainer WFP network filter not applied; relying on zero-capability AppContainer"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "AppContainer WFP network filter planning/apply failed; relying on zero-capability AppContainer"
                    );
                }
            }
        }

        ac_caps = Some(
            WinSecurityCapabilitiesHandle::from_package_sid(&ac.sid_string)
                .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?,
        );
    } else if plan.spec.windows_token == WindowsTokenMode::Restricted {
        let deny_elevate = plan.spec.privilege == PrivilegePolicy::DropAll;
        restricted_token = Some(
            WinRestrictedTokenHandle::from_current_lua(deny_elevate, false)
                .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?,
        );
    }

    let mut mitigation_flags = u64::from(
        PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE
            | PROCESS_CREATION_MITIGATION_POLICY_DEP_ATL_THUNK_ENABLE
            | PROCESS_CREATION_MITIGATION_POLICY_SEHOP_ENABLE,
    );
    if is_strict {
        mitigation_flags |= MITIGATION_WIN32K_SYSCALL_DISABLE
            | MITIGATION_EXTENSION_POINT_DISABLE
            | MITIGATION_PROHIBIT_DYNAMIC_CODE
            | MITIGATION_IMAGE_LOAD_NO_REMOTE
            | MITIGATION_IMAGE_LOAD_NO_LOW_LABEL
            | MITIGATION_IMAGE_LOAD_PREFER_SYSTEM32;
    }

    // AppContainer initialization fails (0xC0000142) when combined with CHILD_PROCESS_RESTRICTED.
    let restrict_children = !use_ac
        && (plan.spec.active_process_limit == 1
            || (is_strict && plan.spec.read_only_paths.len() <= 1));
    let mut child_policy_val = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    let child_policy_opt = restrict_children.then_some(&mut child_policy_val);

    let mut win_caps_storage = ac_caps.as_ref().map(|c| SECURITY_CAPABILITIES {
        AppContainerSid: c.raw_app_container_sid(),
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    });
    let mut pipes = create_piped_stdio(stdio)?;
    let (_attr_guard, attr_list) = create_process_attr_list(
        &mut mitigation_flags,
        &mut pipes.handle_list,
        win_caps_storage.as_mut(),
        child_policy_opt,
    )?;

    let extra_flags = if stdio.stdin_piped() || stdio.stdout_piped() {
        CREATE_NO_WINDOW
    } else {
        0
    };
    let ((proc_guard, thread_guard), pid) = spawn_suspended_process_with_pid(
        &app_utf16,
        &mut cmd_utf16,
        &env_utf16,
        workdir_utf16.as_deref(),
        attr_list,
        &pipes.handle_list,
        pipes.stdio_raw,
        restricted_token.as_ref(),
        extra_flags,
    )?;
    // Close child ends of stdio pipes in parent immediately once duplicated to child.
    drop(pipes.child_owned);

    if let Some(job_ref) = keep.job.as_ref()
        && let Err(err) = job_ref.assign_process_handle(proc_guard.0)
    {
        #[allow(
            unsafe_code,
            reason = "Terminate suspended child on Job attach failure"
        )]
        // SAFETY: `proc_guard.0` is exclusively owned suspended child handle.
        unsafe {
            TerminateProcess(proc_guard.0, 1);
        }
        return Err(SandboxError::ContainmentSetup(err.to_string()));
    }

    #[allow(
        unsafe_code,
        reason = "Resume primary thread after Job and AppContainer attachment"
    )]
    // SAFETY: `thread_guard.0` is valid suspended primary thread handle.
    if unsafe { ResumeThread(thread_guard.0) } == u32::MAX {
        let code = last_win32_error();
        #[allow(
            unsafe_code,
            reason = "Terminate unresumed child on ResumeThread error"
        )]
        // SAFETY: `proc_guard.0` is valid owned process handle.
        unsafe {
            TerminateProcess(proc_guard.0, 1);
        }
        return Err(SandboxError::ProcessLaunch(format!(
            "ResumeThread failed: win32 error {code}"
        )));
    }
    drop(thread_guard);

    Ok(Win32ContainedProcess {
        proc_handle: proc_guard.into_owned_handle(),
        pid,
        stdin: pipes.parent_stdin,
        stdout: pipes.parent_stdout,
        cached_status: None,
    })
}
