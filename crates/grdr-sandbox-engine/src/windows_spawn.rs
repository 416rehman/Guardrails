// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Native Windows confined child spawner using `CreateProcessAsUserW`, `STARTUPINFOEXW`,
//! restricted/low-or-medium integrity tokens, mitigation policies, child-process restriction,
//! explicit stdio-only handle inheritance, and anonymous Job Objects.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::os::windows::process::ExitStatusExt;
use std::process::ExitStatus;
use std::ptr::{null, null_mut};

use grdr_schema::WindowsChildIntegrity;
use grdr_sensor_windows::{
    JobObjectPlan, TokenIntegrityLevel, WinJobObjectHandle, WinRestrictedTokenHandle,
};
use windows_sys::Win32::Foundation::{
    FALSE, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, STILL_ACTIVE,
    SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, INFINITE, ResumeThread, TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::System::WindowsProgramming::PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;

use crate::SandboxError;
use crate::policy::{EnforcedMechanism, OsContainmentSpec, PrivilegePolicy, WindowsTokenMode};
use crate::windows::{
    build_unicode_env_block_utf16, build_windows_command_line_utf16, resolve_windows_app_utf16,
};
use crate::windows_sys_rt::{
    ScopedWinHandle, create_process_attr_list, last_win32_error, spawn_suspended_process,
};

#[derive(Debug)]
pub(crate) struct WinContainedProcess {
    pid: u32,
    process: OwnedHandle,
    exit_code: Option<u32>,
}

pub(crate) struct WinPipedSpawnResult {
    pub(crate) process: WinContainedProcess,
    pub(crate) stdin: Option<File>,
    pub(crate) stdout: Option<File>,
    pub(crate) job: WinJobObjectHandle,
    pub(crate) mechanisms: Vec<EnforcedMechanism>,
    pub(crate) restricted_token_applied: bool,
}

impl WinContainedProcess {
    pub(crate) const fn id(&self) -> u32 {
        self.pid
    }

    pub(crate) fn process_handle(&self) -> BorrowedHandle<'_> {
        use std::os::windows::io::AsHandle;
        self.process.as_handle()
    }

    #[allow(unsafe_code, reason = "poll Win32 process handle and read exit code")]
    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(code) = self.exit_code {
            return Ok(Some(ExitStatus::from_raw(code)));
        }
        // SAFETY: self.process is a live owned process handle.
        let rc = unsafe { WaitForSingleObject(self.process.as_raw_handle() as HANDLE, 0) };
        if rc == WAIT_TIMEOUT {
            return Ok(None);
        }
        if rc != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let code = read_exit_code(&self.process)?;
        self.exit_code = Some(code);
        Ok(Some(ExitStatus::from_raw(code)))
    }

    #[allow(unsafe_code, reason = "terminate owned Win32 child process handle")]
    pub(crate) fn kill(&mut self) -> io::Result<()> {
        if self.exit_code.is_some() {
            return Ok(());
        }
        // SAFETY: self.process is an owned process handle with terminate rights.
        let ok = unsafe { TerminateProcess(self.process.as_raw_handle() as HANDLE, 1) };
        if ok == FALSE {
            if let Ok(Some(_)) = self.try_wait() {
                return Ok(());
            }
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code, reason = "wait on owned Win32 child process handle")]
    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(code) = self.exit_code {
            return Ok(ExitStatus::from_raw(code));
        }
        // SAFETY: self.process is a live owned process handle.
        let rc = unsafe { WaitForSingleObject(self.process.as_raw_handle() as HANDLE, INFINITE) };
        if rc != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let code = read_exit_code(&self.process)?;
        self.exit_code = Some(code);
        Ok(ExitStatus::from_raw(code))
    }
}

#[allow(
    unsafe_code,
    reason = "read exit code of signaled Win32 process handle"
)]
fn read_exit_code(process: &OwnedHandle) -> io::Result<u32> {
    let mut code: u32 = 1;
    // SAFETY: process is signaled and code is a valid stack u32 pointer.
    let ok = unsafe { GetExitCodeProcess(process.as_raw_handle() as HANDLE, &raw mut code) };
    if ok == FALSE {
        return Err(io::Error::last_os_error());
    }
    if code == u32::try_from(STILL_ACTIVE).unwrap_or(259) {
        return Err(io::Error::other(
            "process reported STILL_ACTIVE after signaling exit",
        ));
    }
    Ok(code)
}

#[allow(
    unsafe_code,
    reason = "create non-inheritable anonymous pipe pair and mark only child end inheritable"
)]
fn create_child_pipe(child_reads: bool) -> Result<(OwnedHandle, OwnedHandle), SandboxError> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: FALSE,
    };
    let mut read_raw: HANDLE = null_mut();
    let mut write_raw: HANDLE = null_mut();
    // SAFETY: sa is valid and CreatePipe initializes both handle pointers on success.
    let ok = unsafe { CreatePipe(&raw mut read_raw, &raw mut write_raw, &sa, 0) };
    if ok == FALSE || read_raw.is_null() || write_raw.is_null() {
        return Err(SandboxError::ProcessLaunch(format!(
            "CreatePipe failed: win32 error {}",
            last_win32_error()
        )));
    }
    // SAFETY: both handles are freshly returned non-null pipe handles owned exclusively here.
    let (read_h, write_h) = unsafe {
        (
            OwnedHandle::from_raw_handle(read_raw as RawHandle),
            OwnedHandle::from_raw_handle(write_raw as RawHandle),
        )
    };
    let (child_h, parent_h) = if child_reads {
        (read_h, write_h)
    } else {
        (write_h, read_h)
    };
    // SAFETY: child_h is an owned valid handle marked inheritable solely for HANDLE_LIST.
    let set_ok = unsafe {
        SetHandleInformation(
            child_h.as_raw_handle() as HANDLE,
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    };
    if set_ok == FALSE {
        return Err(SandboxError::ProcessLaunch(format!(
            "SetHandleInformation(HANDLE_FLAG_INHERIT) failed: win32 error {}",
            last_win32_error()
        )));
    }
    Ok((child_h, parent_h))
}

#[allow(unsafe_code, reason = "open inheritable NUL handle for child stdio")]
fn open_inheritable_nul(for_write: bool) -> Result<OwnedHandle, SandboxError> {
    let mut wide: Vec<u16> = OsStr::new(r"\\.\NUL").encode_wide().collect();
    wide.push(0);
    let access = if for_write {
        GENERIC_WRITE
    } else {
        windows_sys::Win32::Foundation::GENERIC_READ
    };
    // SAFETY: wide is NUL-terminated UTF-16 device path; result is checked before wrapping.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(SandboxError::ProcessLaunch(format!(
            "CreateFileW(NUL) failed: win32 error {}",
            last_win32_error()
        )));
    }
    // SAFETY: raw is a live handle distinct from null/INVALID_HANDLE_VALUE.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };
    // SAFETY: handle is valid and marked inheritable solely for PROC_THREAD_ATTRIBUTE_HANDLE_LIST.
    let set_ok = unsafe {
        SetHandleInformation(
            handle.as_raw_handle() as HANDLE,
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    };
    if set_ok == FALSE {
        return Err(SandboxError::ProcessLaunch(format!(
            "SetHandleInformation(NUL) failed: win32 error {}",
            last_win32_error()
        )));
    }
    Ok(handle)
}

fn token_integrity(integrity: WindowsChildIntegrity) -> TokenIntegrityLevel {
    match integrity {
        WindowsChildIntegrity::Low => TokenIntegrityLevel::Low,
        WindowsChildIntegrity::Medium => TokenIntegrityLevel::Medium,
        WindowsChildIntegrity::Inherit => TokenIntegrityLevel::Inherit,
    }
}

pub(crate) fn spawn_windows_contained_piped(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    env_pairs: &[(String, String)],
    win_opts: crate::spawn_os::WindowsChildLaunchOptions,
    mut mitigation_flags: u64,
) -> Result<WinPipedSpawnResult, SandboxError> {
    let integrity = win_opts.integrity;
    let disable_child_processes = win_opts.disable_child_processes;
    let disable_admins = win_opts.disable_admins;
    let app_utf16 = resolve_windows_app_utf16(program)?;
    let mut cmd_utf16 = build_windows_command_line_utf16(program, args)?;
    let env_utf16 = build_unicode_env_block_utf16(env_pairs)?;
    let workdir_utf16 = spec.workdir.as_deref().map(|dir| {
        let mut wide: Vec<u16> = OsStr::new(dir).encode_wide().collect();
        wide.push(0);
        wide
    });

    let job = WinJobObjectHandle::from_plan(&JobObjectPlan {
        job_name: String::new(),
        kill_on_close: true,
        no_breakaway: true,
        active_process_limit: (spec.active_process_limit > 0).then_some(spec.active_process_limit),
        memory_limit_bytes: spec.memory_limit_bytes,
    })
    .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;
    job.apply_ui_restrictions()
        .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;

    let derive_restricted = spec.windows_token == WindowsTokenMode::Restricted
        && (spec.privilege == PrivilegePolicy::DropAll
            || integrity != WindowsChildIntegrity::Inherit);
    let restricted_token = if derive_restricted {
        Some(
            WinRestrictedTokenHandle::for_child_process(
                spec.privilege == PrivilegePolicy::DropAll,
                token_integrity(integrity),
                disable_admins,
            )
            .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?,
        )
    } else {
        None
    };

    let (child_stdin, parent_stdin) = create_child_pipe(true)?;
    let (child_stdout, parent_stdout) = create_child_pipe(false)?;
    let child_stderr = open_inheritable_nul(true)?;
    let mut handle_list: Vec<HANDLE> = vec![
        child_stdin.as_raw_handle() as HANDLE,
        child_stdout.as_raw_handle() as HANDLE,
        child_stderr.as_raw_handle() as HANDLE,
    ];
    let mut child_policy_val = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    let child_policy_opt = disable_child_processes.then_some(&mut child_policy_val);
    let (_attr_guard, attr_list) = create_process_attr_list(
        &mut mitigation_flags,
        &mut handle_list,
        None,
        child_policy_opt,
    )?;

    let (proc_guard, thread_guard, pid) = spawn_suspended_process(
        &app_utf16,
        &mut cmd_utf16,
        &env_utf16,
        workdir_utf16.as_deref(),
        attr_list,
        &handle_list,
        (
            child_stdin.as_raw_handle() as HANDLE,
            child_stdout.as_raw_handle() as HANDLE,
            child_stderr.as_raw_handle() as HANDLE,
        ),
        restricted_token.as_ref(),
    )?;
    drop(child_stdin);
    drop(child_stdout);
    drop(child_stderr);

    if let Err(err) = job.assign_process_handle(proc_guard.0) {
        terminate_handle(&proc_guard);
        let _ = job.terminate(1);
        return Err(SandboxError::ContainmentSetup(err.to_string()));
    }
    if let Err(err) = resume_thread(&thread_guard) {
        terminate_handle(&proc_guard);
        let _ = job.terminate(1);
        return Err(err);
    }
    drop(thread_guard);

    let process_owned = take_owned_handle(proc_guard);
    let mut mechanisms = vec![
        EnforcedMechanism::WindowsJobObject,
        EnforcedMechanism::WindowsMitigationPolicy,
    ];
    if restricted_token.is_some() {
        mechanisms.push(EnforcedMechanism::WindowsRestrictedToken);
    }
    Ok(WinPipedSpawnResult {
        process: WinContainedProcess {
            pid,
            process: process_owned,
            exit_code: None,
        },
        stdin: Some(File::from(parent_stdin)),
        stdout: Some(File::from(parent_stdout)),
        job,
        mechanisms,
        restricted_token_applied: restricted_token.is_some(),
    })
}

#[allow(unsafe_code, reason = "terminate suspended child after setup failure")]
fn terminate_handle(guard: &ScopedWinHandle) {
    // SAFETY: guard exclusively owns the suspended process handle.
    unsafe {
        TerminateProcess(guard.0, 1);
    }
}

#[allow(unsafe_code, reason = "resume primary thread of job-assigned child")]
fn resume_thread(guard: &ScopedWinHandle) -> Result<(), SandboxError> {
    // SAFETY: guard exclusively owns the suspended primary thread handle.
    if unsafe { ResumeThread(guard.0) } == u32::MAX {
        return Err(SandboxError::ProcessLaunch(format!(
            "ResumeThread failed: win32 error {}",
            last_win32_error()
        )));
    }
    Ok(())
}

#[allow(
    unsafe_code,
    reason = "transfer ScopedWinHandle ownership into OwnedHandle"
)]
fn take_owned_handle(guard: ScopedWinHandle) -> OwnedHandle {
    let raw = std::mem::ManuallyDrop::new(guard).0;
    // SAFETY: raw is a valid process handle whose ownership was just released from guard.
    unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) }
}
