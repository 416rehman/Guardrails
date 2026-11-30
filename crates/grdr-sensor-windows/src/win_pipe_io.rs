// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, GetLastError, HANDLE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

use crate::WindowsSensorError;

pub(crate) struct OverlappedEvent(pub(crate) HANDLE);

impl Drop for OverlappedEvent {
    fn drop(&mut self) {
        if !self.0.is_null() {
            #[allow(unsafe_code, reason = "Close Win32 CreateEventW handle on Drop.")]
            // SAFETY: self.0 came from CreateEventW and is closed once on Drop.
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = null_mut();
        }
    }
}

pub(crate) fn create_overlapped_event() -> Result<OverlappedEvent, WindowsSensorError> {
    #[allow(
        unsafe_code,
        reason = "Create manual-reset event for overlapped pipe I/O."
    )]
    // SAFETY: All pointers null, creates unnamed manual-reset event.
    let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
    if ev.is_null() {
        return Err(WindowsSensorError::Containment(
            "CreateEventW failed for overlapped pipe I/O".to_string(),
        ));
    }
    Ok(OverlappedEvent(ev))
}

pub(crate) fn deadline_after_ms(timeout_ms: u32) -> Instant {
    Instant::now()
        .checked_add(Duration::from_millis(u64::from(timeout_ms)))
        .unwrap_or_else(Instant::now)
}

fn remaining_ms(deadline: Instant) -> u32 {
    let left = deadline.saturating_duration_since(Instant::now());
    u32::try_from(left.as_millis()).unwrap_or(u32::MAX)
}

pub(crate) fn wait_overlapped(
    h: HANDLE,
    ov: &mut OVERLAPPED,
    timeout_ms: u32,
    transferred: &mut u32,
) -> bool {
    #[allow(
        unsafe_code,
        reason = "Wait with bounded timeout on overlapped pipe event."
    )]
    // SAFETY: ov.hEvent is valid event HANDLE created by CreateEventW.
    let rc = unsafe { WaitForSingleObject(ov.hEvent, timeout_ms) };
    if rc != WAIT_OBJECT_0 {
        #[allow(
            unsafe_code,
            reason = "Cancel timed-out overlapped I/O before returning."
        )]
        // SAFETY: h and ov remain valid until GetOverlappedResult completes below.
        unsafe {
            let _ = CancelIoEx(h, ov);
            let mut dummy: u32 = 0;
            let _ = GetOverlappedResult(h, ov, &mut dummy, 1);
        }
        return false;
    }
    #[allow(
        unsafe_code,
        reason = "Fetch overlapped byte count after WAIT_OBJECT_0."
    )]
    // SAFETY: ov completed cleanly on HANDLE h.
    unsafe {
        GetOverlappedResult(h, ov, transferred, 0) != 0
    }
}

/// Reads up to `buf.len()` bytes, stopping early only when the peer closes the pipe.
pub(crate) fn read_pipe_overlapped(
    h: HANDLE,
    buf: &mut [u8],
    ev: HANDLE,
    deadline: Instant,
) -> Option<usize> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let slice = buf.get_mut(offset..)?;
        let budget_ms = remaining_ms(deadline);
        if budget_ms == 0 {
            return None;
        }
        #[allow(unsafe_code, reason = "Reset overlapped manual event before ReadFile.")]
        // SAFETY: ev is valid manual-reset event handle.
        unsafe {
            let _ = ResetEvent(ev);
        }
        let mut ov = OVERLAPPED {
            hEvent: ev,
            ..Default::default()
        };
        let to_read = u32::try_from(slice.len()).unwrap_or(u32::MAX);
        let mut read_bytes: u32 = 0;
        #[allow(unsafe_code, reason = "Read overlapped chunk from pipe.")]
        // SAFETY: h is overlapped connected pipe and slice points to writable bytes.
        let ok = unsafe { ReadFile(h, slice.as_mut_ptr(), to_read, &mut read_bytes, &mut ov) };
        if ok == 0 {
            #[allow(unsafe_code, reason = "Check ERROR_IO_PENDING on overlapped ReadFile.")]
            // SAFETY: Immediate same-thread GetLastError inspection.
            if unsafe { GetLastError() } != ERROR_IO_PENDING {
                return Some(offset);
            }
            if !wait_overlapped(h, &mut ov, budget_ms, &mut read_bytes) {
                return None;
            }
        }
        if read_bytes == 0 {
            return Some(offset);
        }
        offset = offset.saturating_add(usize::try_from(read_bytes).unwrap_or(0));
    }
    Some(offset)
}

pub(crate) fn read_exact_pipe_overlapped(
    h: HANDLE,
    buf: &mut [u8],
    ev: HANDLE,
    deadline: Instant,
) -> bool {
    let want = buf.len();
    read_pipe_overlapped(h, buf, ev, deadline) == Some(want)
}

pub(crate) fn write_all_pipe_overlapped(
    h: HANDLE,
    buf: &[u8],
    ev: HANDLE,
    deadline: Instant,
) -> bool {
    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(slice) = buf.get(offset..) else {
            return false;
        };
        let budget_ms = remaining_ms(deadline);
        if budget_ms == 0 {
            return false;
        }
        #[allow(
            unsafe_code,
            reason = "Reset overlapped manual event before WriteFile."
        )]
        // SAFETY: ev is valid manual-reset event handle.
        unsafe {
            let _ = ResetEvent(ev);
        }
        let mut ov = OVERLAPPED {
            hEvent: ev,
            ..Default::default()
        };
        let to_write = u32::try_from(slice.len()).unwrap_or(u32::MAX);
        let mut written: u32 = 0;
        #[allow(unsafe_code, reason = "Write overlapped bytes to pipe.")]
        // SAFETY: h is connected pipe and slice holds initialized bytes.
        let ok = unsafe { WriteFile(h, slice.as_ptr(), to_write, &mut written, &mut ov) };
        if ok == 0 {
            #[allow(
                unsafe_code,
                reason = "Check ERROR_IO_PENDING on overlapped WriteFile."
            )]
            // SAFETY: Immediate same-thread GetLastError inspection.
            if unsafe { GetLastError() } != ERROR_IO_PENDING {
                return false;
            }
            if !wait_overlapped(h, &mut ov, budget_ms, &mut written) {
                return false;
            }
        }
        if written == 0 {
            return false;
        }
        offset = offset.saturating_add(usize::try_from(written).unwrap_or(0));
    }
    true
}
