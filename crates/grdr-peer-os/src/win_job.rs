// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Win32 Job Object that ends every process inside it when the last handle closes, so a client
//! program can contain a child it launches together with the descendants it starts.

use std::io;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::null;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

#[derive(Debug)]
pub struct KillOnCloseJob {
    handle: OwnedHandle,
}

impl KillOnCloseJob {
    /// Creates an anonymous job whose processes are killed when its last handle closes.
    pub fn create() -> io::Result<Self> {
        Self::create_with_limits(0, 0)
    }

    /// Creates an anonymous kill-on-close job enforcing optional memory and active-process caps.
    pub fn create_with_limits(
        memory_limit_bytes: u64,
        active_process_limit: u32,
    ) -> io::Result<Self> {
        #[allow(unsafe_code, reason = "Win32 CreateJobObjectW for an anonymous job")]
        // SAFETY: null security attributes and a null name create a fresh unnamed job object.
        let raw = unsafe { CreateJobObjectW(null(), null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        #[allow(unsafe_code, reason = "Take ownership of the new job HANDLE")]
        // SAFETY: `raw` is non-null, was just returned by CreateJobObjectW and has no other owner.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if memory_limit_bytes > 0 {
            let cap = usize::try_from(memory_limit_bytes).unwrap_or(usize::MAX);
            info.BasicLimitInformation.LimitFlags |=
                JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
            info.ProcessMemoryLimit = cap;
            info.JobMemoryLimit = cap;
        }
        if active_process_limit > 0 {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            info.BasicLimitInformation.ActiveProcessLimit = active_process_limit;
        }
        let info_size = u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            .map_err(|_| io::Error::other("job limit structure size exceeds u32"))?;
        #[allow(
            unsafe_code,
            reason = "Win32 SetInformationJobObject kill-on-close limit"
        )]
        // SAFETY: `handle` is a live job object and `info` is an initialised structure of
        // `info_size` bytes that outlives the call.
        let ok = unsafe {
            SetInformationJobObject(
                handle.as_raw_handle() as HANDLE,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&info).cast(),
                info_size,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { handle })
    }

    /// Adds a process to the job. `process` must carry `PROCESS_SET_QUOTA` and `PROCESS_TERMINATE`,
    /// which the handle `std::process::Child` keeps does.
    pub fn assign(&self, process: BorrowedHandle<'_>) -> io::Result<()> {
        #[allow(unsafe_code, reason = "Win32 AssignProcessToJobObject")]
        // SAFETY: both handles are live for the duration of the call.
        let ok = unsafe {
            AssignProcessToJobObject(
                self.handle.as_raw_handle() as HANDLE,
                process.as_raw_handle() as HANDLE,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Ends every process currently in the job.
    pub fn terminate(&self, exit_code: u32) -> io::Result<()> {
        #[allow(unsafe_code, reason = "Win32 TerminateJobObject")]
        // SAFETY: `self.handle` is a live job object.
        let ok = unsafe { TerminateJobObject(self.handle.as_raw_handle() as HANDLE, exit_code) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Resumes threads belonging to a child spawned with `CREATE_SUSPENDED` after job assignment.
pub fn resume_suspended_process_main_thread(pid: u32) -> io::Result<()> {
    #[allow(
        unsafe_code,
        reason = "Win32 Toolhelp32 thread snapshot for CREATE_SUSPENDED resume"
    )]
    // SAFETY: TH32CS_SNAPTHREAD enumerates threads system-wide and ignores the pid argument.
    let raw_snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if raw_snap.is_null() || raw_snap == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    #[allow(unsafe_code, reason = "Take ownership of Toolhelp32 snapshot HANDLE")]
    // SAFETY: `raw_snap` is a fresh valid snapshot handle returned by CreateToolhelp32Snapshot.
    let snap = unsafe { OwnedHandle::from_raw_handle(raw_snap as RawHandle) };

    let mut entry = THREADENTRY32 {
        dwSize: u32::try_from(std::mem::size_of::<THREADENTRY32>())
            .map_err(|_| io::Error::other("THREADENTRY32 size exceeds u32"))?,
        ..THREADENTRY32::default()
    };
    #[allow(unsafe_code, reason = "Win32 Thread32First on live snapshot")]
    // SAFETY: `snap` is live and `entry` has `dwSize` initialized to its exact struct size.
    let mut has_entry = unsafe { Thread32First(snap.as_raw_handle() as HANDLE, &raw mut entry) };
    let mut resumed = false;
    while has_entry != 0 {
        if entry.th32OwnerProcessID == pid {
            #[allow(unsafe_code, reason = "Win32 OpenThread with THREAD_SUSPEND_RESUME")]
            // SAFETY: opens the thread owned by `pid` solely to resume its initial suspend count.
            let raw_thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
            if raw_thread.is_null() {
                return Err(io::Error::last_os_error());
            }
            #[allow(unsafe_code, reason = "Take ownership of thread HANDLE")]
            // SAFETY: `raw_thread` is non-null and uniquely owned here.
            let thread = unsafe { OwnedHandle::from_raw_handle(raw_thread as RawHandle) };
            #[allow(unsafe_code, reason = "Win32 ResumeThread on suspended child thread")]
            // SAFETY: `thread` is a valid handle opened with THREAD_SUSPEND_RESUME.
            let prev = unsafe { ResumeThread(thread.as_raw_handle() as HANDLE) };
            if prev == u32::MAX {
                return Err(io::Error::last_os_error());
            }
            resumed = true;
        }
        #[allow(unsafe_code, reason = "Win32 Thread32Next on live snapshot")]
        // SAFETY: `snap` is live and `entry` remains initialized.
        let next_entry = unsafe { Thread32Next(snap.as_raw_handle() as HANDLE, &raw mut entry) };
        has_entry = next_entry;
    }
    if !resumed {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "suspended child process has no resumable threads",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::windows::io::AsHandle;
    use std::process::{Command, Stdio};

    use super::KillOnCloseJob;

    #[test]
    fn terminate_ends_a_process_assigned_to_the_job() {
        let root = std::env::var_os("SystemRoot")
            .map_or_else(|| "C:\\Windows".into(), std::path::PathBuf::from);
        let ping = root.join(r"System32\ping.exe");
        let job = KillOnCloseJob::create().unwrap();
        let mut child = Command::new(ping)
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        job.assign(child.as_handle()).unwrap();
        assert!(child.try_wait().unwrap().is_none());
        job.terminate(1).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(1));
    }

    #[test]
    fn closing_the_job_kills_its_processes() {
        let root = std::env::var_os("SystemRoot")
            .map_or_else(|| "C:\\Windows".into(), std::path::PathBuf::from);
        let ping = root.join(r"System32\ping.exe");
        let job = KillOnCloseJob::create().unwrap();
        let mut child = Command::new(ping)
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        job.assign(child.as_handle()).unwrap();
        drop(job);
        assert!(child.wait().unwrap().code().is_some());
    }
}
