// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use grdr_os_service::{
    NamedPipeAccessRight, NamedPipeDaclSpec, PipeMandatoryLabel, PipeSecurityProfile,
    build_named_pipe_dacl,
};
use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FlushFileBuffers, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};

use crate::WindowsSensorError;
use crate::brand_config::load_windows_brand_config;
use crate::sensor_limits::windows_sensor_limits;
use crate::win_amsi_bitmap::{encode_utf16_nul, parse_sddl_descriptor};
use crate::win_amsi_host::{
    AMSI_HEADER_BYTES, AMSI_MAX_PAYLOAD_BYTES, AMSI_VERDICT_ALLOW, AMSI_VERDICT_DETECTED,
    AmsiForwardRequest, AmsiFrameHeader, parse_amsi_header,
};
use crate::win_pipe_io::{
    create_overlapped_event, deadline_after_ms, read_exact_pipe_overlapped, wait_overlapped,
    write_all_pipe_overlapped,
};

const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
const PIPE_INBOUND_BUFFER_BYTES: u32 = 64;
const PIPE_DEFAULT_WAIT_MS: u32 = 50;

pub struct AmsiPipeServer {
    dacl_spec: NamedPipeDaclSpec,
    pipe: OwnedHandle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmsiAccept {
    Connected,
    TimedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmsiClientOutcome {
    Scanned { pid: u32, detected: bool },
    FaultReported { pid: u32 },
    Malformed,
}

impl AmsiPipeServer {
    pub fn bind_default_system_pipe() -> Result<Self, WindowsSensorError> {
        let brand = load_windows_brand_config()?;
        let mut spec = build_named_pipe_dacl(
            &brand.amsi_pipe_name,
            &PipeSecurityProfile::ProtectedService {
                service_sid: LOCAL_SYSTEM_SID.to_string(),
                mandatory_label: PipeMandatoryLabel::Low,
                app_container_clients: grdr_os_service::pipe_dacl::AppContainerClients::Refused,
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
            .map_err(|_| WindowsSensorError::Containment("AMSI pipe buffer exceeds u32".into()))?;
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
                PIPE_INBOUND_BUFFER_BYTES,
                buf_sz,
                PIPE_DEFAULT_WAIT_MS,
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

    /// Waits up to `timeout_ms` for one client to connect to this pipe instance.
    pub fn accept(&self, timeout_ms: u32) -> Result<AmsiAccept, WindowsSensorError> {
        let h = self.pipe.as_raw_handle() as HANDLE;
        let ev = create_overlapped_event()?;
        let mut conn_ov = OVERLAPPED {
            hEvent: ev.0,
            ..Default::default()
        };
        #[allow(unsafe_code, reason = "Accept AMSI pipe client using overlapped I/O.")]
        // SAFETY: h is overlapped named pipe server HANDLE and conn_ov references ev.0.
        let conn_ok = unsafe { ConnectNamedPipe(h, &mut conn_ov) };
        if conn_ok != 0 {
            return Ok(AmsiAccept::Connected);
        }
        #[allow(unsafe_code, reason = "Inspect GetLastError after ConnectNamedPipe.")]
        // SAFETY: Immediate same-thread error inspection.
        let err = unsafe { GetLastError() };
        match err {
            ERROR_PIPE_CONNECTED => Ok(AmsiAccept::Connected),
            ERROR_IO_PENDING => {
                let mut transferred = 0u32;
                if wait_overlapped(h, &mut conn_ov, timeout_ms, &mut transferred) {
                    Ok(AmsiAccept::Connected)
                } else {
                    Ok(AmsiAccept::TimedOut)
                }
            }
            other => Err(WindowsSensorError::Containment(format!(
                "ConnectNamedPipe failed on `{}` ({other})",
                self.dacl_spec.pipe_name
            ))),
        }
    }

    /// Serves one connected client within `timeout_ms` in total, then disconnects it.
    pub fn exchange<E, F>(
        &self,
        timeout_ms: u32,
        eval_fn: E,
        fault_fn: F,
    ) -> Result<AmsiClientOutcome, WindowsSensorError>
    where
        E: Fn(&AmsiForwardRequest) -> bool,
        F: Fn(u32),
    {
        let h = self.pipe.as_raw_handle() as HANDLE;
        let ev = create_overlapped_event()?;
        let deadline = deadline_after_ms(timeout_ms);
        let mut client_pid: u32 = 0;
        #[allow(unsafe_code, reason = "Authenticate AMSI pipe client PID via Win32.")]
        // SAFETY: h is connected pipe handle and client_pid points to stack u32.
        let pid_ok = unsafe { GetNamedPipeClientProcessId(h, &mut client_pid) };

        let mut outcome = AmsiClientOutcome::Malformed;
        let mut verdict = AMSI_VERDICT_ALLOW;
        let mut header_buf = [0u8; AMSI_HEADER_BYTES];
        if pid_ok != 0
            && client_pid != 0
            && read_exact_pipe_overlapped(h, &mut header_buf, ev.0, deadline)
        {
            match parse_amsi_header(&header_buf) {
                Ok(AmsiFrameHeader::Scan { pid, content_bytes }) if pid == client_pid => {
                    let mut payload = vec![0u8; content_bytes];
                    if read_exact_pipe_overlapped(h, &mut payload, ev.0, deadline) {
                        let detected = eval_fn(&AmsiForwardRequest { pid, payload });
                        if detected {
                            verdict = AMSI_VERDICT_DETECTED;
                        }
                        outcome = AmsiClientOutcome::Scanned { pid, detected };
                    }
                }
                Ok(AmsiFrameHeader::Fault { pid }) if pid == client_pid => {
                    fault_fn(pid);
                    outcome = AmsiClientOutcome::FaultReported { pid };
                }
                _ => {}
            }
        }

        let _written = write_all_pipe_overlapped(h, &verdict.to_le_bytes(), ev.0, deadline);
        #[allow(unsafe_code, reason = "Flush and disconnect AMSI pipe client.")]
        // SAFETY: h is connected pipe HANDLE owned by self.
        unsafe {
            let _ = FlushFileBuffers(h);
            let _ = DisconnectNamedPipe(h);
        }
        Ok(outcome)
    }

    /// Accepts one client and serves it on the calling thread.
    pub fn accept_and_eval_one<E, F>(
        &self,
        timeout_ms: u32,
        eval_fn: E,
        fault_fn: F,
    ) -> Result<Option<AmsiClientOutcome>, WindowsSensorError>
    where
        E: Fn(&AmsiForwardRequest) -> bool,
        F: Fn(u32),
    {
        match self.accept(timeout_ms)? {
            AmsiAccept::TimedOut => Ok(None),
            AmsiAccept::Connected => self.exchange(timeout_ms, eval_fn, fault_fn).map(Some),
        }
    }

    /// Serves clients concurrently until `stop` is set.
    ///
    /// Each connected client moves to its own worker thread and the next pipe instance is
    /// created before the worker starts, so a silent client cannot hold up other callers.
    /// Beyond `amsi_server_max_clients` busy workers a new client is answered "allow" and
    /// dropped at once.
    pub fn serve<E, F>(
        self,
        stop: &AtomicBool,
        eval_fn: E,
        fault_fn: F,
    ) -> Result<(), WindowsSensorError>
    where
        E: Fn(&AmsiForwardRequest) -> bool + Sync,
        F: Fn(u32) + Sync,
    {
        let limits = windows_sensor_limits()?;
        let max_clients = usize::try_from(limits.amsi_server_max_clients).map_err(|_| {
            WindowsSensorError::Limits("amsi_server_max_clients exceeds usize".into())
        })?;
        let io_timeout_ms = limits.amsi_server_io_timeout_ms;
        let busy = AtomicUsize::new(0);
        let mut pending = self;
        std::thread::scope(|scope| {
            while !stop.load(Ordering::Relaxed) {
                if pending.accept(io_timeout_ms)? == AmsiAccept::TimedOut {
                    continue;
                }
                let next = pending.spawn_instance()?;
                let connected = std::mem::replace(&mut pending, next);
                if busy.load(Ordering::Relaxed) >= max_clients {
                    connected.turn_away(io_timeout_ms);
                    continue;
                }
                busy.fetch_add(1, Ordering::Relaxed);
                let (eval_ref, fault_ref, busy_ref) = (&eval_fn, &fault_fn, &busy);
                scope.spawn(move || {
                    let _outcome = connected.exchange(io_timeout_ms, eval_ref, fault_ref);
                    busy_ref.fetch_sub(1, Ordering::Relaxed);
                });
            }
            Ok(())
        })
    }

    fn turn_away(&self, timeout_ms: u32) {
        let h = self.pipe.as_raw_handle() as HANDLE;
        if let Ok(ev) = create_overlapped_event() {
            let deadline = deadline_after_ms(timeout_ms);
            let _written =
                write_all_pipe_overlapped(h, &AMSI_VERDICT_ALLOW.to_le_bytes(), ev.0, deadline);
        }
        #[allow(
            unsafe_code,
            reason = "Disconnect an AMSI client turned away at capacity."
        )]
        // SAFETY: h is a connected pipe HANDLE owned by self.
        unsafe {
            let _ = DisconnectNamedPipe(h);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win_amsi_bitmap::current_process_owner_sid;
    use grdr_windows_wire::amsi_frame::{encode_fault_header, encode_scan_header};
    use std::io::{Read, Write};
    use std::sync::Mutex;
    use std::time::Duration;
    use std::time::Instant;

    fn open_client(pipe_name: &str) -> std::fs::File {
        for _ in 0..50 {
            if let Ok(file) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(pipe_name)
            {
                return file;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("pipe client could not connect to {pipe_name}");
    }

    fn scan(pipe_name: &str, payload: &[u8]) -> u32 {
        let mut client = open_client(pipe_name);
        let len = u32::try_from(payload.len()).expect("payload len");
        client
            .write_all(&encode_scan_header(std::process::id(), len))
            .expect("header");
        client.write_all(payload).expect("payload");
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).expect("verdict");
        u32::from_le_bytes(reply)
    }

    #[test]
    fn concurrent_clients_are_served_while_a_silent_client_holds_a_connection() {
        let pipe_name = format!(r"\\.\pipe\grdr-amsi-test-{}", std::process::id());
        let owner = current_process_owner_sid().expect("owner sid");
        let server = AmsiPipeServer::bind_user_pipe(&pipe_name, &owner).expect("bind");
        let stop = AtomicBool::new(false);
        let faults = Mutex::new(Vec::new());
        let io_timeout_ms = windows_sensor_limits()
            .expect("limits")
            .amsi_server_io_timeout_ms;

        std::thread::scope(|scope| {
            scope.spawn(|| {
                server
                    .serve(
                        &stop,
                        |req| req.payload.starts_with(b"evil"),
                        |pid| faults.lock().expect("faults lock").push(pid),
                    )
                    .expect("serve");
            });

            let silent = open_client(&pipe_name);
            let started = Instant::now();
            assert_eq!(scan(&pipe_name, b"evil payload"), AMSI_VERDICT_DETECTED);
            assert_eq!(scan(&pipe_name, b"benign"), AMSI_VERDICT_ALLOW);

            let mut reporter = open_client(&pipe_name);
            reporter
                .write_all(&encode_fault_header(std::process::id()))
                .expect("fault header");
            let mut reply = [0u8; 4];
            reporter.read_exact(&mut reply).expect("fault reply");
            assert_eq!(u32::from_le_bytes(reply), AMSI_VERDICT_ALLOW);

            assert!(
                started.elapsed() < Duration::from_millis(u64::from(io_timeout_ms) / 2),
                "silent client must not delay other callers"
            );
            drop(silent);
            stop.store(true, Ordering::Relaxed);
        });

        assert_eq!(
            faults.lock().expect("faults lock").as_slice(),
            &[std::process::id()]
        );
    }

    #[test]
    fn spoofed_wire_pid_is_not_evaluated() {
        let pipe_name = format!(r"\\.\pipe\grdr-amsi-spoof-{}", std::process::id());
        let owner = current_process_owner_sid().expect("owner sid");
        let server = AmsiPipeServer::bind_user_pipe(&pipe_name, &owner).expect("bind");
        let seen = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let client = scope.spawn(|| {
                let mut file = open_client(&pipe_name);
                let other_pid = std::process::id().wrapping_add(1);
                file.write_all(&encode_scan_header(other_pid, 4))
                    .expect("header");
                file.write_all(b"evil").expect("payload");
                let mut reply = [0u8; 4];
                file.read_exact(&mut reply).expect("reply");
                u32::from_le_bytes(reply)
            });
            let outcome = server
                .accept_and_eval_one(
                    2_000,
                    |_| {
                        seen.fetch_add(1, Ordering::Relaxed);
                        true
                    },
                    |_| {},
                )
                .expect("exchange");
            assert_eq!(outcome, Some(AmsiClientOutcome::Malformed));
            assert_eq!(client.join().expect("client"), AMSI_VERDICT_ALLOW);
        });
        assert_eq!(seen.load(Ordering::Relaxed), 0);
    }
}
