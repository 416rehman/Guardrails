// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::{null, null_mut};

use grdr_os_service::{
    NamedPipeAccessRight, NamedPipeDaclSpec, PipeMandatoryLabel, PipeSecurityProfile,
    build_named_pipe_dacl,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FlushFileBuffers, PIPE_ACCESS_DUPLEX,
    ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

use crate::WindowsSensorError;
use crate::brand_config::load_windows_brand_config;
use crate::win_amsi_bitmap::{encode_utf16_nul, parse_sddl_descriptor};
use crate::win_amsi_host::{
    AMSI_HEADER_BYTES, AMSI_MAX_PAYLOAD_BYTES, AMSI_VERDICT_ALLOW, AMSI_VERDICT_DETECTED,
    AmsiForwardRequest, parse_amsi_header,
};

const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
const AMSI_IO_TIMEOUT_MS: u32 = 500;

pub struct AmsiPipeServer {
    dacl_spec: NamedPipeDaclSpec,
    pipe: OwnedHandle,
}

struct OverlappedEvent(HANDLE);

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

impl AmsiPipeServer {
    pub fn bind_default_system_pipe() -> Result<Self, WindowsSensorError> {
        let brand = load_windows_brand_config()?;
        let mut spec = build_named_pipe_dacl(
            &brand.amsi_pipe_name,
            &PipeSecurityProfile::ProtectedService {
                service_sid: LOCAL_SYSTEM_SID.to_string(),
                mandatory_label: PipeMandatoryLabel::Low,
            },
            &[
                NamedPipeAccessRight::FileReadData,
                NamedPipeAccessRight::FileWriteData,
                NamedPipeAccessRight::Synchronize,
            ],
        )
        .map_err(|e| WindowsSensorError::Containment(e.to_string()))?;
        spec.sddl = spec
            .sddl
            .replace("S:(ML;;NW;;;", "(A;;0x00100003;;;AC)S:(ML;;NW;;;");
        Self::bind_with_spec(spec)
    }

    pub fn bind_user_pipe(pipe_name: &str, owner_sid: &str) -> Result<Self, WindowsSensorError> {
        let mut spec = build_named_pipe_dacl(
            pipe_name,
            &PipeSecurityProfile::UserSession {
                user_sid: owner_sid.to_string(),
            },
            &[
                NamedPipeAccessRight::FileReadData,
                NamedPipeAccessRight::FileWriteData,
                NamedPipeAccessRight::Synchronize,
            ],
        )
        .map_err(|e| WindowsSensorError::Containment(e.to_string()))?;
        let owner = &spec.owner_sid;
        spec.sddl = format!(
            "O:{owner}D:P(A;;GA;;;SY)(A;;GA;;;{owner})(A;;0x00100003;;;{owner})(A;;0x00100003;;;AC)S:(ML;;NW;;;{})",
            PipeMandatoryLabel::Low.sddl_code()
        );
        Self::bind_with_spec(spec)
    }

    pub fn bind_with_spec(dacl_spec: NamedPipeDaclSpec) -> Result<Self, WindowsSensorError> {
        Self::create_instance(dacl_spec, true)
    }

    pub fn spawn_instance(&self) -> Result<Self, WindowsSensorError> {
        Self::create_instance(self.dacl_spec.clone(), false)
    }

    fn create_instance(
        dacl_spec: NamedPipeDaclSpec,
        first_instance: bool,
    ) -> Result<Self, WindowsSensorError> {
        let name_w = encode_utf16_nul(&dacl_spec.pipe_name)?;
        let sd_guard = parse_sddl_descriptor(&dacl_spec.sddl, &dacl_spec.pipe_name)?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: sd_guard.0,
            bInheritHandle: 0,
        };
        let buf_sz = u32::try_from(AMSI_MAX_PAYLOAD_BYTES.saturating_add(AMSI_HEADER_BYTES))
            .unwrap_or(262_144);
        let open_mode = PIPE_ACCESS_DUPLEX
            | FILE_FLAG_OVERLAPPED
            | if first_instance {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
        #[allow(
            unsafe_code,
            reason = "Create multi-instance overlapped Win32 named pipe for AMSI evaluation."
        )]
        // SAFETY: name_w is NUL-terminated UTF-16 and sa references live descriptor sd_guard.0.
        let raw_pipe = unsafe {
            CreateNamedPipeW(
                name_w.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64,
                buf_sz,
                50,
                &sa,
            )
        };
        if raw_pipe.is_null() || raw_pipe == INVALID_HANDLE_VALUE {
            return Err(WindowsSensorError::Containment(format!(
                "CreateNamedPipeW failed for `{}` ({})",
                dacl_spec.pipe_name,
                std::io::Error::last_os_error()
            )));
        }
        #[allow(unsafe_code, reason = "Wrap named pipe HANDLE in RAII OwnedHandle.")]
        // SAFETY: raw_pipe was verified valid immediately above.
        let pipe = unsafe { OwnedHandle::from_raw_handle(raw_pipe as RawHandle) };
        Ok(Self { dacl_spec, pipe })
    }

    pub fn dacl_spec(&self) -> &NamedPipeDaclSpec {
        &self.dacl_spec
    }

    pub fn accept_and_eval_one<F>(&self, eval_fn: F) -> Result<bool, WindowsSensorError>
    where
        F: FnMut(&AmsiForwardRequest) -> bool,
    {
        self.accept_and_eval_one_timeout(AMSI_IO_TIMEOUT_MS, eval_fn)
    }

    pub fn accept_and_eval_one_timeout<F>(
        &self,
        timeout_ms: u32,
        mut eval_fn: F,
    ) -> Result<bool, WindowsSensorError>
    where
        F: FnMut(&AmsiForwardRequest) -> bool,
    {
        let h = self.pipe.as_raw_handle() as HANDLE;
        let ev = create_overlapped_event()?;
        let mut conn_ov = OVERLAPPED {
            hEvent: ev.0,
            ..Default::default()
        };
        #[allow(unsafe_code, reason = "Accept AMSI pipe client using overlapped I/O.")]
        // SAFETY: h is overlapped named pipe server HANDLE and conn_ov references ev.0.
        let conn_ok = unsafe { ConnectNamedPipe(h, &mut conn_ov) };
        if conn_ok == 0 {
            #[allow(unsafe_code, reason = "Inspect GetLastError after ConnectNamedPipe.")]
            // SAFETY: Immediate same-thread error inspection.
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                let mut dummy: u32 = 0;
                if !wait_overlapped(h, &mut conn_ov, timeout_ms, &mut dummy) {
                    return Err(WindowsSensorError::Containment(format!(
                        "ConnectNamedPipe timed out after {timeout_ms}ms on `{}`",
                        self.dacl_spec.pipe_name
                    )));
                }
            } else if err != ERROR_PIPE_CONNECTED {
                return Err(WindowsSensorError::Containment(format!(
                    "ConnectNamedPipe failed on `{}` ({err})",
                    self.dacl_spec.pipe_name
                )));
            }
        }

        let mut verdict = AMSI_VERDICT_ALLOW;
        let mut client_pid: u32 = 0;
        #[allow(unsafe_code, reason = "Authenticate AMSI pipe client PID via Win32.")]
        // SAFETY: h is connected pipe handle and client_pid points to stack u32.
        let pid_ok = unsafe { GetNamedPipeClientProcessId(h, &mut client_pid) };
        let mut header_buf = [0u8; AMSI_HEADER_BYTES];
        if pid_ok != 0
            && client_pid != 0
            && read_exact_pipe_overlapped(h, &mut header_buf, ev.0, timeout_ms)
            && let Ok((wire_pid, payload_len)) = parse_amsi_header(&header_buf)
            && wire_pid == client_pid
        {
            let mut payload = vec![0u8; payload_len];
            if read_exact_pipe_overlapped(h, &mut payload, ev.0, timeout_ms) {
                let req = AmsiForwardRequest {
                    pid: client_pid,
                    payload,
                };
                if eval_fn(&req) {
                    verdict = AMSI_VERDICT_DETECTED;
                }
            }
        }

        let reply_bytes = verdict.to_le_bytes();
        let _ = write_all_pipe_overlapped(h, &reply_bytes, ev.0, timeout_ms);
        #[allow(unsafe_code, reason = "Flush and disconnect AMSI pipe client.")]
        // SAFETY: h is connected pipe HANDLE owned by self.
        unsafe {
            let _ = FlushFileBuffers(h);
            let _ = DisconnectNamedPipe(h);
        }
        Ok(verdict == AMSI_VERDICT_DETECTED)
    }
}

fn create_overlapped_event() -> Result<OverlappedEvent, WindowsSensorError> {
    #[allow(
        unsafe_code,
        reason = "Create manual-reset event for overlapped pipe I/O."
    )]
    // SAFETY: All pointers null, creates unnamed manual-reset event.
    let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
    if ev.is_null() {
        return Err(WindowsSensorError::Containment(
            "CreateEventW failed for AMSI overlapped pipe".to_string(),
        ));
    }
    Ok(OverlappedEvent(ev))
}

fn wait_overlapped(h: HANDLE, ov: &mut OVERLAPPED, timeout_ms: u32, transferred: &mut u32) -> bool {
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

fn read_exact_pipe_overlapped(h: HANDLE, buf: &mut [u8], ev: HANDLE, timeout_ms: u32) -> bool {
    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(slice) = buf.get_mut(offset..) else {
            return false;
        };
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
        #[allow(unsafe_code, reason = "Read exact overlapped AMSI chunk from pipe.")]
        // SAFETY: h is overlapped connected pipe and slice points to writable bytes.
        let ok = unsafe { ReadFile(h, slice.as_mut_ptr(), to_read, &mut read_bytes, &mut ov) };
        if ok == 0 {
            #[allow(unsafe_code, reason = "Check ERROR_IO_PENDING on overlapped ReadFile.")]
            // SAFETY: Immediate same-thread GetLastError inspection.
            if unsafe { GetLastError() } != ERROR_IO_PENDING {
                return false;
            }
            if !wait_overlapped(h, &mut ov, timeout_ms, &mut read_bytes) {
                return false;
            }
        }
        if read_bytes == 0 {
            return false;
        }
        offset = offset.saturating_add(usize::try_from(read_bytes).unwrap_or(0));
    }
    true
}

fn write_all_pipe_overlapped(h: HANDLE, buf: &[u8], ev: HANDLE, timeout_ms: u32) -> bool {
    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(slice) = buf.get(offset..) else {
            return false;
        };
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
        #[allow(unsafe_code, reason = "Write overlapped AMSI verdict reply to pipe.")]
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
            if !wait_overlapped(h, &mut ov, timeout_ms, &mut written) {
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
