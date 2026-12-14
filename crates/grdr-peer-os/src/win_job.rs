// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Win32 Job Object that ends every process inside it when the last handle closes, so a client
//! program can contain a child it launches together with the descendants it starts.

use std::io;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::null;

use windows_sys::Win32::Foundation::HANDLE;
#[cfg(test)]
use windows_sys::Win32::System::JobObjects::QueryInformationJobObject;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject,
};

#[derive(Debug)]
pub struct KillOnCloseJob {
    handle: OwnedHandle,
}

impl KillOnCloseJob {
    /// Creates an anonymous job whose processes are killed when its last handle closes.
    pub fn create() -> io::Result<Self> {
        Self::create_worker_job(None, false, None)
    }

    /// Creates an anonymous job with optional memory limit, UI handle/desktop restrictions,
    /// and active-process cap, killing all assigned processes when the last handle closes.
    pub fn create_worker_job(
        memory_limit_bytes: Option<u64>,
        ui_restricted: bool,
        active_process_limit: Option<u32>,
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
        if let Some(bytes) = memory_limit_bytes.filter(|b| *b > 0) {
            let mem = usize::try_from(bytes).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "worker job memory limit exceeds platform usize",
                )
            })?;
            info.BasicLimitInformation.LimitFlags |=
                JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
            info.ProcessMemoryLimit = mem;
            info.JobMemoryLimit = mem;
        }
        if let Some(limit) = active_process_limit.filter(|l| *l > 0) {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            info.BasicLimitInformation.ActiveProcessLimit = limit;
        }
        let info_size = u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            .map_err(|_| io::Error::other("job limit structure size exceeds u32"))?;
        #[allow(unsafe_code, reason = "Win32 SetInformationJobObject extended limits")]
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

        if ui_restricted {
            let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                    | JOB_OBJECT_UILIMIT_EXITWINDOWS
                    | JOB_OBJECT_UILIMIT_GLOBALATOMS
                    | JOB_OBJECT_UILIMIT_HANDLES
                    | JOB_OBJECT_UILIMIT_READCLIPBOARD
                    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
            };
            let ui_size = u32::try_from(std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>())
                .map_err(|_| io::Error::other("job UI restriction size exceeds u32"))?;
            #[allow(
                unsafe_code,
                reason = "Win32 SetInformationJobObject basic UI restrictions"
            )]
            // SAFETY: `handle` is a live job object and `ui` outlives the call.
            let ui_ok = unsafe {
                SetInformationJobObject(
                    handle.as_raw_handle() as HANDLE,
                    JobObjectBasicUIRestrictions,
                    std::ptr::from_ref(&ui).cast(),
                    ui_size,
                )
            };
            if ui_ok == 0 {
                return Err(io::Error::last_os_error());
            }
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
    use std::os::windows::io::{AsHandle, AsRawHandle};
    use std::process::{Command, Stdio};

    use super::*;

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

    #[allow(
        unsafe_code,
        reason = "Verify Win32 Job Object extended and UI limits via QueryInformationJobObject"
    )]
    #[test]
    fn worker_job_applies_memory_ui_and_active_process_limits() {
        let job = KillOnCloseJob::create_worker_job(Some(64 * 1024 * 1024), true, Some(1))
            .expect("create worker job");
        let mut queried_ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let ext_size = u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            .expect("ext size");
        let mut returned: u32 = 0;
        #[allow(
            unsafe_code,
            reason = "Verify extended limits via QueryInformationJobObject"
        )]
        let ok_ext = {
            // SAFETY: `job.handle` is an open Win32 job handle and `queried_ext` is stack-allocated with exact `ext_size`.
            unsafe {
                QueryInformationJobObject(
                    job.handle.as_raw_handle() as HANDLE,
                    JobObjectExtendedLimitInformation,
                    (&raw mut queried_ext).cast(),
                    ext_size,
                    &mut returned,
                )
            }
        };
        assert_ne!(ok_ext, 0);
        let flags = queried_ext.BasicLimitInformation.LimitFlags;
        assert_ne!(flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0);
        assert_ne!(flags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS, 0);
        assert_ne!(flags & JOB_OBJECT_LIMIT_PROCESS_MEMORY, 0);
        assert_ne!(flags & JOB_OBJECT_LIMIT_JOB_MEMORY, 0);
        assert_eq!(queried_ext.BasicLimitInformation.ActiveProcessLimit, 1);

        let mut queried_ui = JOBOBJECT_BASIC_UI_RESTRICTIONS::default();
        let ui_size =
            u32::try_from(std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>()).expect("ui size");
        #[allow(
            unsafe_code,
            reason = "Verify UI restrictions via QueryInformationJobObject"
        )]
        let ok_ui = {
            // SAFETY: `job.handle` is an open Win32 job handle and `queried_ui` is stack-allocated with exact `ui_size`.
            unsafe {
                QueryInformationJobObject(
                    job.handle.as_raw_handle() as HANDLE,
                    JobObjectBasicUIRestrictions,
                    (&raw mut queried_ui).cast(),
                    ui_size,
                    &mut returned,
                )
            }
        };
        assert_ne!(ok_ui, 0);
        assert_ne!(
            queried_ui.UIRestrictionsClass & JOB_OBJECT_UILIMIT_DESKTOP,
            0
        );
        assert_ne!(
            queried_ui.UIRestrictionsClass & JOB_OBJECT_UILIMIT_HANDLES,
            0
        );
    }
}
