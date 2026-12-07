// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Resumes a process started with `CREATE_SUSPENDED` by a caller that holds no thread handle,
//! such as `std::process::Command`.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};

use windows_sys::Win32::Foundation::{FALSE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

use crate::WindowsSensorError;

/// Resumes every thread of `pid` and returns how many it resumed.
pub(crate) fn resume_process_threads(pid: u32) -> Result<usize, WindowsSensorError> {
    #[allow(unsafe_code, reason = "Capture a Win32 ToolHelp thread snapshot.")]
    // SAFETY: CreateToolhelp32Snapshot with TH32CS_SNAPTHREAD takes no pointers.
    let raw_snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if raw_snap == INVALID_HANDLE_VALUE || raw_snap.is_null() {
        return Err(WindowsSensorError::Containment(format!(
            "thread snapshot failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    #[allow(unsafe_code, reason = "Wrap snapshot HANDLE in RAII OwnedHandle.")]
    // SAFETY: raw_snap was checked to be a live handle immediately above.
    let snap = unsafe { OwnedHandle::from_raw_handle(raw_snap as RawHandle) };
    let snap_handle = snap.as_raw_handle() as HANDLE;
    let mut entry = THREADENTRY32 {
        dwSize: u32::try_from(std::mem::size_of::<THREADENTRY32>()).unwrap_or(0),
        ..Default::default()
    };
    let mut resumed = 0usize;
    #[allow(unsafe_code, reason = "Read the first ToolHelp thread entry.")]
    // SAFETY: snap_handle is live and entry.dwSize holds size_of::<THREADENTRY32>().
    let mut has_next = unsafe { Thread32First(snap_handle, &mut entry) } != 0;
    while has_next {
        if entry.th32OwnerProcessID == pid {
            resume_thread(entry.th32ThreadID)?;
            resumed = resumed.saturating_add(1);
        }
        #[allow(unsafe_code, reason = "Advance the ToolHelp thread cursor.")]
        // SAFETY: snap_handle stays open and entry.dwSize stays initialized.
        let next = unsafe { Thread32Next(snap_handle, &mut entry) } != 0;
        has_next = next;
    }
    if resumed == 0 {
        return Err(WindowsSensorError::Containment(format!(
            "process {pid} has no thread to resume"
        )));
    }
    Ok(resumed)
}

fn resume_thread(tid: u32) -> Result<(), WindowsSensorError> {
    #[allow(unsafe_code, reason = "Open a thread handle to resume it.")]
    // SAFETY: OpenThread takes integer arguments and returns null on failure.
    let raw = unsafe { OpenThread(THREAD_SUSPEND_RESUME, FALSE, tid) };
    if raw.is_null() {
        return Err(WindowsSensorError::Containment(format!(
            "OpenThread failed for thread {tid} ({})",
            std::io::Error::last_os_error()
        )));
    }
    #[allow(unsafe_code, reason = "Wrap thread HANDLE in RAII OwnedHandle.")]
    // SAFETY: raw was checked non-null immediately above.
    let thread = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };
    #[allow(unsafe_code, reason = "Resume a suspended thread.")]
    // SAFETY: thread holds a live handle opened with THREAD_SUSPEND_RESUME.
    let previous = unsafe { ResumeThread(thread.as_raw_handle() as HANDLE) };
    if previous == u32::MAX {
        return Err(WindowsSensorError::Containment(format!(
            "ResumeThread failed for thread {tid} ({})",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}
