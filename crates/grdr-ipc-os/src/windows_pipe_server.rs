// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Windows named pipe server acceptor enforcing `FILE_FLAG_FIRST_PIPE_INSTANCE`,
//! `PIPE_REJECT_REMOTE_CLIENTS`, explicit SDDL DACL, and non-inheritable overlapped handles.

#[cfg(windows)]
mod win_srv {
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::windows::io::{
        AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle,
    };
    use std::ptr::null_mut;
    use std::time::Duration;

    use grdr_wire::endpoint::validate_windows_pipe_name;
    use jiff::Timestamp;
    use windows_sys::Win32::Foundation::{
        ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, FILETIME, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

    use crate::IpcError;
    use crate::endpoint::LocalEndpointAddress;
    use crate::transport::{Acceptor, IpcDeadline, Link, TimestampSource};
    use crate::windows_pipe::WindowsNamedPipeLink;

    const PIPE_BUF_BYTES: u32 = 64 * 1024;
    const FILETIME_UNIX_EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;

    struct LocalSdGuard(PSECURITY_DESCRIPTOR);

    impl Drop for LocalSdGuard {
        #[allow(
            unsafe_code,
            reason = "Frees Win32 SDDL security descriptor via LocalFree"
        )]
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    #[derive(Debug)]
    pub struct WindowsServerPipeStream {
        link: WindowsNamedPipeLink,
        connected_at_100ns: u64,
    }

    #[derive(Debug)]
    pub struct WindowsNamedPipeAcceptor {
        address: LocalEndpointAddress,
        wide_name: Vec<u16>,
        sddl: String,
        pending_instance: Option<OwnedHandle>,
        stopped: bool,
    }

    #[derive(Debug)]
    pub struct WindowsSingleInstancePipe {
        address: LocalEndpointAddress,
        instance: OwnedHandle,
    }

    enum WaitConnectError {
        // Keep the handle intact so a client racing past CancelIoEx is accepted on the next call.
        KeepInstance(IpcError),
        // The client closed before ConnectNamedPipe ran (ERROR_NO_DATA); reset before reuse.
        ResetInstance(IpcError),
    }

    impl WindowsServerPipeStream {
        #[must_use]
        pub const fn connected_at_100ns(&self) -> u64 {
            self.connected_at_100ns
        }

        #[must_use]
        pub const fn link(&self) -> &WindowsNamedPipeLink {
            &self.link
        }

        pub fn link_mut(&mut self) -> &mut WindowsNamedPipeLink {
            &mut self.link
        }

        #[must_use]
        pub fn borrowed_handle(&self) -> BorrowedHandle<'_> {
            self.link.borrowed_handle()
        }
    }

    impl AsHandle for WindowsServerPipeStream {
        fn as_handle(&self) -> BorrowedHandle<'_> {
            self.link.borrowed_handle()
        }
    }

    impl AsRawHandle for WindowsServerPipeStream {
        fn as_raw_handle(&self) -> RawHandle {
            self.link.raw_handle()
        }
    }

    impl Read for WindowsServerPipeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.link.read(buf)
        }
    }

    impl Write for WindowsServerPipeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.link.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.link.flush()
        }
    }

    impl Link for WindowsServerPipeStream {
        fn send_bytes(&mut self, frame_bytes: &[u8]) -> Result<(), IpcError> {
            self.link.send_bytes(frame_bytes)
        }

        fn recv_bytes(&mut self) -> Result<Vec<u8>, IpcError> {
            self.link.recv_bytes()
        }

        fn set_deadlines(&mut self, read: IpcDeadline, write: IpcDeadline) -> Result<(), IpcError> {
            self.link.set_deadlines(read, write)
        }

        fn connected_at(&self) -> Timestamp {
            self.link.connected_at()
        }
    }

    impl WindowsNamedPipeAcceptor {
        pub fn bind(pipe_name: &str, sddl: &str) -> Result<Self, IpcError> {
            validate_windows_pipe_name(pipe_name)
                .map_err(|e| IpcError::InvalidAddress(e.to_string()))?;
            if sddl.trim().is_empty() || sddl.contains('\0') {
                return Err(IpcError::InvalidAddress(
                    "named pipe server SDDL cannot be empty or contain NUL".to_string(),
                ));
            }
            let mut wide_name: Vec<u16> = pipe_name.encode_utf16().collect();
            wide_name.push(0);
            let first = create_pipe_instance(&wide_name, sddl, true, PIPE_UNLIMITED_INSTANCES)?;
            Ok(Self {
                address: LocalEndpointAddress::WindowsPipe {
                    pipe_name: pipe_name.to_string(),
                },
                wide_name,
                sddl: sddl.to_string(),
                pending_instance: Some(first),
                stopped: false,
            })
        }

        #[must_use]
        pub fn pipe_name(&self) -> &str {
            match &self.address {
                LocalEndpointAddress::WindowsPipe { pipe_name } => pipe_name,
                LocalEndpointAddress::UnixSocket { .. } => "",
            }
        }

        pub fn accept(&mut self, timeout: Duration) -> Result<WindowsServerPipeStream, IpcError> {
            self.accept_inner(timeout, None)
        }

        pub fn accept_with_clock(
            &mut self,
            timeout: Duration,
            clock: &dyn TimestampSource,
        ) -> Result<WindowsServerPipeStream, IpcError> {
            self.accept_inner(timeout, Some(clock))
        }

        fn accept_inner(
            &mut self,
            timeout: Duration,
            clock: Option<&dyn TimestampSource>,
        ) -> Result<WindowsServerPipeStream, IpcError> {
            if self.stopped {
                return Err(IpcError::Stopped);
            }
            let Some(instance) = self.pending_instance.take() else {
                return Err(IpcError::Stopped);
            };

            let connected_at_100ns = match wait_connect(&instance, timeout) {
                Ok(ts) => ts,
                Err(WaitConnectError::KeepInstance(err)) => {
                    self.pending_instance = Some(instance);
                    return Err(err);
                }
                Err(WaitConnectError::ResetInstance(err)) => {
                    disconnect_handle(&instance);
                    self.pending_instance = Some(instance);
                    return Err(err);
                }
            };

            // Pre-create standby server handle BEFORE releasing connected `instance` so the pipe
            // always keeps >= 1 open kernel server handle (zero pipe-squatting gap).
            let next = match create_pipe_instance(
                &self.wide_name,
                &self.sddl,
                false,
                PIPE_UNLIMITED_INSTANCES,
            ) {
                Ok(h) => h,
                Err(err) => {
                    disconnect_handle(&instance);
                    self.pending_instance = Some(instance);
                    return Err(err);
                }
            };
            self.pending_instance = Some(next);

            let connected_ts = clock
                .map(TimestampSource::now_utc)
                .unwrap_or_else(|| filetime_to_timestamp(connected_at_100ns));
            let file = File::from(instance);
            let link = WindowsNamedPipeLink::from_overlapped_file(file, connected_ts);
            Ok(WindowsServerPipeStream {
                link,
                connected_at_100ns,
            })
        }
    }

    impl WindowsSingleInstancePipe {
        pub fn bind(pipe_name: &str, sddl: &str) -> Result<Self, IpcError> {
            validate_windows_pipe_name(pipe_name)
                .map_err(|e| IpcError::InvalidAddress(e.to_string()))?;
            if sddl.trim().is_empty() || sddl.contains('\0') {
                return Err(IpcError::InvalidAddress(
                    "named pipe server SDDL cannot be empty or contain NUL".to_string(),
                ));
            }
            let mut wide_name: Vec<u16> = pipe_name.encode_utf16().collect();
            wide_name.push(0);
            let instance = create_pipe_instance(&wide_name, sddl, true, 1)?;
            Ok(Self {
                address: LocalEndpointAddress::WindowsPipe {
                    pipe_name: pipe_name.to_string(),
                },
                instance,
            })
        }

        #[must_use]
        pub fn pipe_name(&self) -> &str {
            match &self.address {
                LocalEndpointAddress::WindowsPipe { pipe_name } => pipe_name,
                LocalEndpointAddress::UnixSocket { .. } => "",
            }
        }

        pub fn accept(self, timeout: Duration) -> Result<WindowsServerPipeStream, IpcError> {
            let connected_at_100ns = match wait_connect(&self.instance, timeout) {
                Ok(ts) => ts,
                Err(WaitConnectError::KeepInstance(err) | WaitConnectError::ResetInstance(err)) => {
                    disconnect_handle(&self.instance);
                    return Err(err);
                }
            };
            let connected_ts = filetime_to_timestamp(connected_at_100ns);
            let file = File::from(self.instance);
            let link = WindowsNamedPipeLink::from_overlapped_file(file, connected_ts);
            Ok(WindowsServerPipeStream {
                link,
                connected_at_100ns,
            })
        }
    }

    impl Acceptor for WindowsNamedPipeAcceptor {
        type AcceptedLink = WindowsServerPipeStream;

        fn accept(
            &mut self,
            deadline: IpcDeadline,
            clock: &dyn TimestampSource,
        ) -> Result<Self::AcceptedLink, IpcError> {
            self.accept_with_clock(deadline.as_duration(), clock)
        }

        fn stop(&mut self) {
            self.stopped = true;
            self.pending_instance.take();
        }

        fn address(&self) -> &LocalEndpointAddress {
            &self.address
        }
    }

    #[allow(unsafe_code, reason = "Win32 DisconnectNamedPipe on rollback recovery")]
    fn disconnect_handle(handle: &OwnedHandle) {
        // SAFETY: `handle` is an open server pipe instance owned by `WindowsNamedPipeAcceptor`.
        unsafe {
            let _ = DisconnectNamedPipe(handle.as_raw_handle() as HANDLE);
        }
    }

    #[allow(
        unsafe_code,
        reason = "Win32 SDDL parse and CreateNamedPipeW with non-inheritable handle"
    )]
    fn create_pipe_instance(
        wide_name: &[u16],
        sddl: &str,
        first: bool,
        max_instances: u32,
    ) -> Result<OwnedHandle, IpcError> {
        let mut wide_sddl: Vec<u16> = sddl.encode_utf16().collect();
        wide_sddl.push(0);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `wide_sddl` is NUL-terminated UTF-16 and `sd` is freed on all paths by `LocalSdGuard`.
        let conv_ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        let _sd_guard = LocalSdGuard(sd);
        if conv_ok == 0 || sd.is_null() {
            return Err(IpcError::InvalidAddress(format!(
                "invalid SDDL security descriptor: {}",
                io::Error::last_os_error()
            )));
        }

        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let pipe_mode =
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

        // SAFETY: `wide_name` and `sa` stay valid across synchronous pipe creation.
        let raw = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                open_mode,
                pipe_mode,
                max_instances,
                PIPE_BUF_BYTES,
                PIPE_BUF_BYTES,
                0,
                &sa,
            )
        };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(IpcError::Io(format!(
                "CreateNamedPipeW failed: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: validated non-null, non-INVALID_HANDLE_VALUE handle owned exclusively here.
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }

    #[allow(
        unsafe_code,
        reason = "Win32 overlapped ConnectNamedPipe and safe cancellation drain"
    )]
    fn wait_connect(handle: &OwnedHandle, timeout: Duration) -> Result<u64, WaitConnectError> {
        let raw_h = handle.as_raw_handle() as HANDLE;
        // SAFETY: creates an unnamed manual-reset Win32 event handle wrapped immediately in `OwnedHandle`.
        let event_raw = unsafe { CreateEventW(null_mut(), 1, 0, null_mut()) };
        if event_raw.is_null() || event_raw == INVALID_HANDLE_VALUE {
            return Err(WaitConnectError::KeepInstance(IpcError::Io(format!(
                "CreateEventW failed: {}",
                io::Error::last_os_error()
            ))));
        }
        // SAFETY: validated handle wrapped cleanly in `OwnedHandle`.
        let event = unsafe { OwnedHandle::from_raw_handle(event_raw) };

        // SAFETY: `OVERLAPPED` is valid all-zero C POD struct.
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = event.as_raw_handle() as HANDLE;

        // SAFETY: `raw_h` is valid overlapped pipe handle and `overlapped` stays pinned until drained.
        let rc = unsafe { ConnectNamedPipe(raw_h, &mut overlapped) };
        if rc != 0 {
            return Ok(current_filetime_100ns());
        }
        // SAFETY: no safety preconditions.
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_CONNECTED {
            return Ok(current_filetime_100ns());
        }
        if err != ERROR_IO_PENDING {
            let ipc_err = IpcError::Io(format!("ConnectNamedPipe failed with win32 error {err}"));
            return Err(if err == ERROR_NO_DATA {
                WaitConnectError::ResetInstance(ipc_err)
            } else {
                WaitConnectError::KeepInstance(ipc_err)
            });
        }

        let bounded_ms = timeout.as_millis().clamp(1, u128::from(u32::MAX - 1));
        let wait_ms = u32::try_from(bounded_ms).unwrap_or(1);
        // SAFETY: valid event handle and strictly non-INFINITE wait_ms.
        let wait_rc = unsafe { WaitForSingleObject(overlapped.hEvent, wait_ms) };
        if wait_rc == WAIT_OBJECT_0 {
            let mut transferred: u32 = 0;
            // SAFETY: overlapped wait succeeded; query result synchronously before returning.
            let done = unsafe { GetOverlappedResult(raw_h, &overlapped, &mut transferred, 1) };
            if done == 0 {
                // SAFETY: reading thread-local Win32 last error requires no preconditions.
                let last_err = unsafe { GetLastError() };
                let os_err = io::Error::from_raw_os_error(i32::try_from(last_err).unwrap_or(-1));
                let ipc_err = IpcError::Io(format!(
                    "GetOverlappedResult(ConnectNamedPipe) failed: {os_err}"
                ));
                return Err(if last_err == ERROR_NO_DATA {
                    WaitConnectError::ResetInstance(ipc_err)
                } else {
                    WaitConnectError::KeepInstance(ipc_err)
                });
            }
            return Ok(current_filetime_100ns());
        }

        // SAFETY: cancel pending overlapped connect and check whether completion won the race.
        let completed_during_cancel = unsafe {
            let _ = CancelIoEx(raw_h, &overlapped);
            let mut transferred: u32 = 0;
            GetOverlappedResult(raw_h, &overlapped, &mut transferred, 1) != 0
        };
        if completed_during_cancel {
            return Ok(current_filetime_100ns());
        }
        if wait_rc == WAIT_TIMEOUT {
            return Err(WaitConnectError::KeepInstance(IpcError::DeadlineExceeded {
                timeout_ms: u64::try_from(bounded_ms).unwrap_or(u64::MAX),
            }));
        }
        Err(WaitConnectError::KeepInstance(IpcError::Io(format!(
            "WaitForSingleObject(ConnectNamedPipe) failed with status {wait_rc}"
        ))))
    }

    #[allow(unsafe_code, reason = "Win32 GetSystemTimeAsFileTime stack write")]
    fn current_filetime_100ns() -> u64 {
        let mut ft = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        // SAFETY: stack `FILETIME` passed cleanly.
        unsafe {
            GetSystemTimeAsFileTime(&mut ft);
        }
        (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
    }

    fn filetime_to_timestamp(ft_100ns: u64) -> Timestamp {
        let since_unix_100ns = ft_100ns.saturating_sub(FILETIME_UNIX_EPOCH_DIFF_100NS);
        let secs = i64::try_from(since_unix_100ns / 10_000_000).unwrap_or(0);
        Timestamp::from_second(secs).unwrap_or(Timestamp::UNIX_EPOCH)
    }

    #[cfg(test)]
    mod tests {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicU64, Ordering};

        use super::*;
        use crate::transport::{Connector, FixedTimestampSource, IpcDeadline};
        use crate::windows_pipe::WindowsNamedPipeConnector;

        static SINGLE_PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

        #[test]
        fn single_instance_pipe_enforces_one_instance_and_connects_cleanly() {
            let seq = SINGLE_PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
            let pipe_name = format!(
                r"\\.\pipe\grdr-single-pipe-test-{}-{seq}",
                std::process::id()
            );
            let sddl = "D:P(A;;GA;;;OW)";
            let server = WindowsSingleInstancePipe::bind(&pipe_name, sddl)
                .expect("bind single-instance pipe");
            assert!(
                WindowsSingleInstancePipe::bind(&pipe_name, sddl).is_err(),
                "second bind on active single-instance pipe must fail closed"
            );

            let client_addr = LocalEndpointAddress::WindowsPipe {
                pipe_name: pipe_name.clone(),
            };
            let accept_thread = std::thread::spawn(move || server.accept(Duration::from_secs(5)));
            let ts = FixedTimestampSource::new(Timestamp::UNIX_EPOCH);
            let mut client = WindowsNamedPipeConnector::default()
                .connect(
                    &client_addr,
                    IpcDeadline::from_millis_capped(2_000, 2_000),
                    &ts,
                )
                .expect("connect client to single-instance pipe");
            assert!(
                WindowsNamedPipeConnector::default()
                    .connect(&client_addr, IpcDeadline::from_millis_capped(200, 500), &ts)
                    .is_err(),
                "nMaxInstances=1 must refuse a second concurrent client connection"
            );
            let mut srv_stream = accept_thread
                .join()
                .expect("accept thread join")
                .expect("accept single client");
            client.write_all(b"ping").expect("client write");
            client.flush().expect("client flush");
            let mut buf = [0u8; 4];
            srv_stream.read_exact(&mut buf).expect("server read");
            assert_eq!(&buf, b"ping");
        }
    }
}

#[cfg(windows)]
pub use win_srv::{WindowsNamedPipeAcceptor, WindowsServerPipeStream, WindowsSingleInstancePipe};

#[cfg(all(test, windows))]
mod tests {
    use std::io::{Read, Write};
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use jiff::Timestamp;
    use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSID};
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

    use super::WindowsNamedPipeAcceptor;
    use crate::endpoint::LocalEndpointAddress;
    use crate::transport::{Connector, FixedTimestampSource, IpcDeadline};
    use crate::windows_pipe::WindowsNamedPipeConnector;

    #[test]
    #[allow(
        unsafe_code,
        reason = "Test calls GetNamedPipeServerProcessId and GetSecurityInfo to reproduce pipe timeout race"
    )]
    fn accept_timeout_does_not_disconnect_concurrent_client() {
        let pipe_name = format!(r"\\.\pipe\grdr-accept-race-{}", std::process::id());
        let sddl = "D:(A;;GA;;;OW)(A;;0x00120083;;;AU)S:(ML;;NW;;;ME)";
        let mut acceptor = WindowsNamedPipeAcceptor::bind(&pipe_name, sddl).expect("bind pipe");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);

        let srv = std::thread::spawn(move || {
            let mut io_errors = Vec::new();
            while !stop_srv.load(Ordering::Acquire) {
                match acceptor.accept(Duration::from_millis(1)) {
                    Ok(mut stream) => {
                        let _ = stream.write_all(b"k");
                        let _ = stream.flush();
                    }
                    Err(crate::IpcError::DeadlineExceeded { .. }) => {}
                    Err(crate::IpcError::Stopped) => break,
                    Err(err) => io_errors.push(err.to_string()),
                }
            }
            io_errors
        });

        let addr = LocalEndpointAddress::WindowsPipe { pipe_name };
        let connector = WindowsNamedPipeConnector::default();
        let clock = FixedTimestampSource::new(Timestamp::UNIX_EPOCH);
        let mut failures = Vec::new();
        for iter in 0..2_000 {
            if iter % 8 == 0 {
                std::thread::sleep(Duration::from_millis(2));
            }
            let mut link = connector
                .connect(&addr, IpcDeadline::from_millis_capped(2_000, 2_000), &clock)
                .expect("connect pipe");
            let handle = link.as_raw_handle() as HANDLE;
            let mut server_pid: u32 = 0;
            // SAFETY: `link` is an open client pipe handle and `server_pid` is stack storage.
            let pid_ok = unsafe { GetNamedPipeServerProcessId(handle, &mut server_pid) };
            let mut owner: PSID = null_mut();
            let mut sd = null_mut();
            // SAFETY: `link` is open; `sd` is freed below with `LocalFree` when non-null.
            let sec_err = unsafe {
                GetSecurityInfo(
                    handle,
                    SE_KERNEL_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    &mut owner,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    &mut sd,
                )
            };
            if !sd.is_null() {
                // SAFETY: `sd` was allocated by `GetSecurityInfo`.
                unsafe {
                    LocalFree(sd);
                }
            }
            let mut ack = [0u8; 1];
            let read_res = link.read(&mut ack);
            drop(link);
            if pid_ok == 0 || sec_err != 0 || owner.is_null() || !matches!(read_res, Ok(1)) {
                failures.push((iter, pid_ok, server_pid, sec_err, format!("{read_res:?}")));
                break;
            }
        }

        stop.store(true, Ordering::Release);
        let io_errors = srv.join().expect("join server");
        assert!(
            failures.is_empty(),
            "concurrent client saw pipe error after accept timeout: {failures:?}; srv={io_errors:?}"
        );
        assert!(
            io_errors.is_empty(),
            "server saw accept io errors: {io_errors:?}"
        );
    }
}
