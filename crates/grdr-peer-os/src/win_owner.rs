// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The owner of a process the caller may not query, read from the process object's security
//! descriptor. A process the caller owns can always be opened for `READ_CONTROL`, so an owner
//! that cannot be read is never taken as proof of anything.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSID};
use windows_sys::Win32::System::Threading::OpenProcess;

use crate::win_token::{LocalAllocGuard, psid_to_string};

const READ_CONTROL: u32 = 0x0002_0000;

/// The owner SID of `pid` as a string, or `None` when the process cannot be opened for
/// `READ_CONTROL` or its owner cannot be read.
#[allow(
    unsafe_code,
    reason = "Win32 OpenProcess(READ_CONTROL) and GetSecurityInfo(OWNER) on the process object"
)]
pub(crate) fn read_process_owner_sid(pid: u32) -> Option<String> {
    // SAFETY: opens `pid` for `READ_CONTROL` only; the result is checked before it is wrapped.
    let raw = unsafe { OpenProcess(READ_CONTROL, 0, pid) };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: `raw` is non-null and not `INVALID_HANDLE_VALUE`, and nothing else owns it.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut owner: PSID = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: `process` is open; `GetSecurityInfo` writes `owner` into `descriptor`, which the
    // guard below frees.
    let status = unsafe {
        GetSecurityInfo(
            process.as_raw_handle() as HANDLE,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    let _descriptor_guard = LocalAllocGuard(descriptor);
    if status != 0 || owner.is_null() {
        return None;
    }
    psid_to_string(owner).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_owner_of_this_process_is_readable() {
        let sid = read_process_owner_sid(std::process::id()).expect("own owner SID");
        assert!(sid.starts_with("S-1-"), "{sid}");
    }

    #[test]
    fn a_pid_that_is_not_running_has_no_owner() {
        assert_eq!(read_process_owner_sid(u32::MAX), None);
    }
}
