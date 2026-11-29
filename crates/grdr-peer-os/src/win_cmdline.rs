// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The command line of another process, read in-process with `NtQueryInformationProcess`. The
//! kernel hands back the text itself, so there is no helper program, no deadline to miss and no
//! text from a child that a command line could forge a line into.

use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::io::AsRawHandle;

use windows_sys::Win32::Foundation::HANDLE;

use crate::win_proc::{open_limited_query, read_process_id};

const PROCESS_COMMAND_LINE_INFORMATION_CLASS: u32 = 60;
/// A command line holds at most 32,767 UTF-16 units; the rest is the `UNICODE_STRING` header.
const COMMAND_LINE_BUFFER_BYTES: usize = 70_000;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[allow(unsafe_code, reason = "Win32 ntdll process query ABI binding")]
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process: HANDLE,
        information_class: u32,
        information: *mut c_void,
        information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

/// The command line of `pid`, or `None` when the process cannot be opened, has gone, or has an
/// empty or oversized command line.
pub(crate) fn read_command_line(pid: u32) -> Option<String> {
    let process = open_limited_query(pid).ok()?;
    let handle = process.as_raw_handle() as HANDLE;
    if read_process_id(handle).ok()? != pid {
        return None;
    }
    let line = query_command_line(handle)?;
    (!line.trim().is_empty()).then_some(line)
}

#[allow(
    unsafe_code,
    reason = "Win32 NtQueryInformationProcess(ProcessCommandLineInformation) into a bounded heap buffer"
)]
fn query_command_line(handle: HANDLE) -> Option<String> {
    let mut buf = vec![0u8; COMMAND_LINE_BUFFER_BYTES];
    let capacity = u32::try_from(buf.len()).ok()?;
    let mut returned = 0u32;
    // SAFETY: `handle` is an open process handle and `buf` is writable for `capacity` bytes.
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION_CLASS,
            buf.as_mut_ptr().cast(),
            capacity,
            &mut returned,
        )
    };
    if status < 0 {
        return None;
    }
    // SAFETY: a successful query wrote a `UNICODE_STRING` header at the start of `buf`, which holds
    // more than `size_of::<UnicodeString>()` bytes; `read_unaligned` makes no alignment claim.
    let header = unsafe { buf.as_ptr().cast::<UnicodeString>().read_unaligned() };
    let start = (header.buffer as usize).checked_sub(buf.as_ptr() as usize)?;
    if start < size_of::<UnicodeString>() {
        return None;
    }
    let end = start.checked_add(usize::from(header.length))?;
    let (pairs, _) = buf.get(start..end)?.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
    Some(String::from_utf16_lossy(&units))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_command_line_of_a_running_process() {
        let own = read_command_line(std::process::id()).expect("own command line");
        assert!(own.to_ascii_lowercase().contains("grdr_peer_os"), "{own}");
    }

    #[test]
    fn a_pid_that_is_not_running_has_no_command_line() {
        assert_eq!(read_command_line(u32::MAX), None);
    }
}
