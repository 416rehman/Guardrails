// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Win32 Job Object that ends every process inside it when the last handle closes, so a client
//! program can contain a child it launches together with the descendants it starts.

use std::io;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::null;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};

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
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            info.ProcessMemoryLimit = usize::try_from(memory_limit_bytes).unwrap_or(usize::MAX);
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
