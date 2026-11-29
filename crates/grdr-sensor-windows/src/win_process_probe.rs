// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use crate::win_process::{WindowsProcessKey, read_process_creation_100ns};

/// What the process itself says about a key. `Absent` is only `ERROR_INVALID_PARAMETER`
/// (no such pid); `OtherCreation` is a live pid that started at the given other time; `Unreadable`
/// is access denied or any other failure, which proves nothing.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcessProbe {
    Absent,
    OtherCreation(u64),
    Running,
    Exited,
    Unreadable,
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyLiveness {
    Running,
    Gone,
}

#[cfg(windows)]
impl ProcessProbe {
    /// Whether a stop or replacing start for this key may be believed. Only a process proven
    /// absent, started at another time, or signalled is gone.
    pub(crate) const fn liveness(self) -> KeyLiveness {
        match self {
            Self::Absent | Self::OtherCreation(_) | Self::Exited => KeyLiveness::Gone,
            Self::Running | Self::Unreadable => KeyLiveness::Running,
        }
    }
}

#[cfg(windows)]
pub(crate) fn key_liveness(key: WindowsProcessKey) -> KeyLiveness {
    probe_process(key).liveness()
}

/// Asks the process itself, by handle, about the process a key names.
#[cfg(windows)]
pub(crate) fn probe_process(key: WindowsProcessKey) -> ProcessProbe {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_PARAMETER, GetLastError, HANDLE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };

    if key.pid == 0 {
        return ProcessProbe::Absent;
    }
    #[allow(
        unsafe_code,
        reason = "Open the process a lineage event names, by handle."
    )]
    // SAFETY: OpenProcess takes no pointers and returns null on failure.
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            key.pid,
        )
    };
    if raw.is_null() {
        #[allow(unsafe_code, reason = "Read the error of the failed OpenProcess call.")]
        // SAFETY: GetLastError reads the calling thread's last error and takes no pointers.
        let error = unsafe { GetLastError() };
        return if error == ERROR_INVALID_PARAMETER {
            ProcessProbe::Absent
        } else {
            ProcessProbe::Unreadable
        };
    }
    #[allow(
        unsafe_code,
        reason = "Wrap the opened process HANDLE so it is closed on drop."
    )]
    // SAFETY: raw was verified non-null immediately above.
    let process = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };
    let handle = process.as_raw_handle() as HANDLE;
    let created = read_process_creation_100ns(handle);
    if created == 0 {
        return ProcessProbe::Unreadable;
    }
    if created != key.creation_time_100ns {
        return ProcessProbe::OtherCreation(created);
    }
    #[allow(unsafe_code, reason = "Poll the process object for termination.")]
    // SAFETY: handle is a live process handle opened with SYNCHRONIZE access.
    let wait = unsafe { WaitForSingleObject(handle, 0) };
    if wait == WAIT_OBJECT_0 {
        ProcessProbe::Exited
    } else {
        ProcessProbe::Running
    }
}
