// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::ffi::CString;
use std::path::PathBuf;

use grdr_sensor_windows::{
    PipeAccess, VerifiedPipeClient, WindowsBrandConfig, windows_sensor_limits,
};
use grdr_windows_wire::wsl_frame::{MAX_WSL_ENROLL_TOKEN_BYTES, WSL_GUEST_ENROLLED};
use windows_sys::Win32::Foundation::{HMODULE, MAX_PATH};
use windows_sys::Win32::Networking::WinSock::{
    SO_RCVTIMEO, SOCKET, SOL_SOCKET, closesocket, recv, send, setsockopt,
};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleFileNameW, GetModuleHandleExW,
};
use zeroize::Zeroizing;

use crate::abi::{ExecuteBinaryFn, MountFolderFn, PluginErrorFn};
use crate::enroll::{Enroller, EnrollmentPlan, GuestHost, GuestStdin, TokenSource};

const MOUNT_READ_ONLY: i32 = 1;

pub(crate) struct WslApiHost {
    mount_folder: MountFolderFn,
    execute_binary: ExecuteBinaryFn,
    plugin_error: Option<PluginErrorFn>,
}

pub(crate) struct PipeTokenSource {
    pipe_name: String,
    daemon_service: String,
    timeout_ms: u32,
}

struct SocketStdin(SOCKET);

pub(crate) fn build_enroller(
    mount_folder: MountFolderFn,
    execute_binary: ExecuteBinaryFn,
    plugin_error: Option<PluginErrorFn>,
) -> Option<Enroller<WslApiHost, PipeTokenSource>> {
    let brand = WindowsBrandConfig::from_manifest_defaults().ok()?;
    let io_timeout_ms = windows_sensor_limits().ok()?.wsl_guest_io_timeout_ms;
    let plan = EnrollmentPlan {
        windows_guest_dir: guest_dir_next_to_this_module(&brand.wsl_guest_install_dir)?,
        linux_mount_dir: brand.wsl_guest_layout.mount_dir,
        mount_name: brand.wsl_guest_layout.mount_name,
        guest_file: brand.wsl_guest_layout.file_name,
        vsock_port: brand.wsl_vsock_port,
        io_timeout_ms,
    };
    Some(Enroller::new(
        WslApiHost {
            mount_folder,
            execute_binary,
            plugin_error,
        },
        PipeTokenSource {
            pipe_name: brand.wsl_enroll_pipe_name,
            daemon_service: brand.daemon_service_name,
            timeout_ms: io_timeout_ms,
        },
        plan,
    ))
}

fn guest_dir_next_to_this_module(install_dir: &str) -> Option<String> {
    let mut module: HMODULE = std::ptr::null_mut();
    #[allow(unsafe_code, reason = "Find the module that contains this function.")]
    // SAFETY: the address is a function in this module and module receives the handle without
    // changing its reference count.
    let found = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            guest_dir_next_to_this_module as *const u16,
            &mut module,
        )
    };
    if found == 0 || module.is_null() {
        return None;
    }
    let mut buf = vec![0u16; usize::try_from(MAX_PATH).ok()?];
    let capacity = u32::try_from(buf.len()).ok()?;
    #[allow(unsafe_code, reason = "Read the file name of this module.")]
    // SAFETY: buf has capacity UTF-16 units and module is a live module handle.
    let written = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), capacity) };
    let len = usize::try_from(written).ok()?;
    if len == 0 || len >= buf.len() {
        return None;
    }
    let path = PathBuf::from(String::from_utf16(buf.get(..len)?).ok()?);
    Some(
        path.parent()?
            .join(install_dir)
            .to_string_lossy()
            .into_owned(),
    )
}

fn wide_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

impl WslApiHost {
    fn report(&self, message: &str) {
        if let Some(plugin_error) = self.plugin_error {
            let wide = wide_nul(message);
            #[allow(
                unsafe_code,
                reason = "Show a short status message through the WSL host."
            )]
            // SAFETY: wide is NUL-terminated UTF-16 and outlives the call.
            unsafe {
                let _ = plugin_error(wide.as_ptr());
            }
        }
    }
}

impl GuestHost for WslApiHost {
    fn mount_guest_dir(&self, session: u32, plan: &EnrollmentPlan) -> bool {
        let windows = wide_nul(&plan.windows_guest_dir);
        let linux = wide_nul(&plan.linux_mount_dir);
        let name = wide_nul(&plan.mount_name);
        #[allow(
            unsafe_code,
            reason = "Mount the packaged guest folder read-only in the VM."
        )]
        // SAFETY: all strings are NUL-terminated UTF-16 that outlive the call.
        let hr = unsafe {
            (self.mount_folder)(
                session,
                windows.as_ptr(),
                linux.as_ptr(),
                MOUNT_READ_ONLY,
                name.as_ptr(),
            )
        };
        if hr < 0 {
            self.report("Guest sensor folder could not be mounted");
        }
        hr >= 0
    }

    fn start_guest(&self, session: u32, argv: &[String]) -> Option<Box<dyn GuestStdin>> {
        let c_args: Vec<CString> = argv
            .iter()
            .map(|arg| CString::new(arg.as_str()))
            .collect::<Result<_, _>>()
            .ok()?;
        let path = c_args.first()?;
        let mut pointers: Vec<*const u8> = c_args.iter().map(|arg| arg.as_ptr().cast()).collect();
        pointers.push(std::ptr::null());
        let mut socket: SOCKET = 0;
        #[allow(unsafe_code, reason = "Start the guest helper inside the VM.")]
        // SAFETY: path and pointers are NUL-terminated strings and a null-terminated array that
        // outlive the call; socket receives the stdio socket.
        let hr = unsafe {
            (self.execute_binary)(
                session,
                path.as_ptr().cast(),
                pointers.as_ptr(),
                &mut socket,
            )
        };
        if hr < 0 {
            self.report("Guest sensor could not be started");
            return None;
        }
        Some(Box::new(SocketStdin(socket)))
    }
}

impl GuestStdin for SocketStdin {
    fn send_all(&mut self, bytes: &[u8]) -> bool {
        let mut offset = 0usize;
        while offset < bytes.len() {
            let Some(rest) = bytes.get(offset..) else {
                return false;
            };
            let len = i32::try_from(rest.len()).unwrap_or(i32::MAX);
            #[allow(
                unsafe_code,
                reason = "Write the enrollment token to the guest stdin socket."
            )]
            // SAFETY: self.0 is the live socket returned by ExecuteBinary and rest holds len bytes.
            let sent = unsafe { send(self.0, rest.as_ptr(), len, 0) };
            let Ok(sent) = usize::try_from(sent) else {
                return false;
            };
            if sent == 0 {
                return false;
            }
            offset = offset.saturating_add(sent);
        }
        true
    }

    fn await_enrolled(&mut self, timeout_ms: u32) -> bool {
        #[allow(
            unsafe_code,
            reason = "Bound the wait for the guest helper's enrolment status byte."
        )]
        // SAFETY: self.0 is the live socket returned by ExecuteBinary and timeout_ms is a DWORD.
        let set = unsafe {
            setsockopt(
                self.0,
                SOL_SOCKET,
                SO_RCVTIMEO,
                (&timeout_ms as *const u32).cast(),
                i32::try_from(std::mem::size_of::<u32>()).unwrap_or(4),
            )
        };
        if set != 0 {
            return false;
        }
        let mut status = [0u8; 1];
        #[allow(unsafe_code, reason = "Read the guest helper's enrolment status byte.")]
        // SAFETY: self.0 is the live socket and status holds one byte.
        let received = unsafe { recv(self.0, status.as_mut_ptr(), 1, 0) };
        received == 1 && status == [WSL_GUEST_ENROLLED]
    }
}

impl Drop for SocketStdin {
    fn drop(&mut self) {
        #[allow(unsafe_code, reason = "Close the guest stdin socket once.")]
        // SAFETY: self.0 is the socket returned by ExecuteBinary and is closed only here.
        unsafe {
            let _ = closesocket(self.0);
        }
    }
}

impl TokenSource for PipeTokenSource {
    fn fetch_token(&self, session: u32) -> Option<Zeroizing<Vec<u8>>> {
        let client = VerifiedPipeClient::connect(
            &self.pipe_name,
            &self.daemon_service,
            PipeAccess::ReadWrite,
            self.timeout_ms,
        )
        .ok()?;
        if !client.write_all(&session.to_le_bytes()) {
            return None;
        }
        let mut buf = Zeroizing::new(vec![0u8; MAX_WSL_ENROLL_TOKEN_BYTES]);
        let read = client.read_up_to(&mut buf)?;
        if read == 0 || read >= MAX_WSL_ENROLL_TOKEN_BYTES {
            return None;
        }
        buf.truncate(read);
        Some(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::os::windows::io::IntoRawSocket;

    #[test]
    fn socket_stdin_delivers_every_byte_and_closes() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (mut server, _) = listener.accept().expect("accept");
        let mut stdin = SocketStdin(client.into_raw_socket() as SOCKET);
        assert!(stdin.send_all(b"single-use-token"));
        drop(stdin);
        let mut received = Vec::new();
        server.read_to_end(&mut received).expect("read");
        assert_eq!(received, b"single-use-token");
    }

    #[test]
    fn only_the_guest_enrolled_byte_counts_as_accepted() {
        use std::io::Write;

        for (status, expected) in [(&[WSL_GUEST_ENROLLED][..], true), (&b"G"[..], false)] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let client = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
            let (mut server, _) = listener.accept().expect("accept");
            server.write_all(status).expect("status");
            let mut stdin = SocketStdin(client.into_raw_socket() as SOCKET);
            assert_eq!(stdin.await_enrolled(1_000), expected);
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let client = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (_silent, _) = listener.accept().expect("accept");
        let mut stdin = SocketStdin(client.into_raw_socket() as SOCKET);
        assert!(
            !stdin.await_enrolled(200),
            "a guest that says nothing is not enrolled"
        );
    }

    #[test]
    fn guest_directory_sits_next_to_the_module() {
        let dir = guest_dir_next_to_this_module("guest-folder").expect("module path");
        assert!(dir.ends_with("guest-folder"), "{dir}");
    }

    #[test]
    fn enroller_builds_from_the_brand_manifest() {
        extern "C" fn no_mount(
            _s: u32,
            _w: *const u16,
            _l: *const u16,
            _r: i32,
            _n: *const u16,
        ) -> i32 {
            -1
        }
        extern "C" fn no_exec(
            _s: u32,
            _p: *const u8,
            _a: *const *const u8,
            _sock: *mut SOCKET,
        ) -> i32 {
            -1
        }
        let enroller = build_enroller(no_mount, no_exec, None).expect("enroller");
        assert_eq!(
            enroller.enroll(11),
            crate::enroll::EnrollOutcome::GuestUnavailable
        );
    }
}
