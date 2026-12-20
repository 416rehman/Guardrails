// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::net::TcpStream;
use std::os::windows::io::{FromRawSocket, OwnedSocket};
use std::sync::OnceLock;
use std::time::Duration;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::Networking::WinSock::{
    AF_HYPERV, INVALID_SOCKET, POLLRDNORM, SOCK_STREAM, SOCKADDR, SOCKET, SOCKET_ERROR, WSADATA,
    WSAPOLLFD, WSAPoll, WSAStartup, accept, bind, closesocket, listen, socket,
};
use windows_sys::Win32::System::Hypervisor::SOCKADDR_HV;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegSetValueExW,
};
use windows_sys::core::GUID;

use crate::WindowsSensorError;
use crate::wsl_guest_host::GuestAcceptor;
use crate::wsl_guest_session::GuestConnection;

const HV_PROTOCOL_RAW: i32 = 1;
const WINSOCK_VERSION_2_2: u16 = 0x0202;
const VSOCK_SERVICE_TEMPLATE_DATA2: u16 = 0xfacb;
const VSOCK_SERVICE_TEMPLATE_DATA3: u16 = 0x11e6;
const VSOCK_SERVICE_TEMPLATE_DATA4: [u8; 8] = [0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3];
const GUEST_SERVICES_KEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices";
const LISTEN_BACKLOG: i32 = 8;

/// Listener for WSL2 guests. A guest `AF_VSOCK` connection to the host on `port` arrives as a
/// Hyper-V socket on the service id the host derives from that port.
pub struct WslGuestListener {
    socket: SOCKET,
    service_id: GUID,
}

static WINSOCK: OnceLock<i32> = OnceLock::new();

/// Hyper-V socket service id the guest reaches when it connects to vsock port `port`.
pub fn vsock_service_guid(port: u32) -> GUID {
    GUID {
        data1: port,
        data2: VSOCK_SERVICE_TEMPLATE_DATA2,
        data3: VSOCK_SERVICE_TEMPLATE_DATA3,
        data4: VSOCK_SERVICE_TEMPLATE_DATA4,
    }
}

fn guid_text(guid: &GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7]
    )
}

fn start_winsock() -> Result<(), WindowsSensorError> {
    let code = *WINSOCK.get_or_init(|| {
        let mut data = WSADATA::default();
        #[allow(unsafe_code, reason = "Initialise Winsock once for the process.")]
        // SAFETY: data is a valid WSADATA the call fills in.
        unsafe {
            WSAStartup(WINSOCK_VERSION_2_2, &mut data)
        }
    });
    if code == 0 {
        Ok(())
    } else {
        Err(WindowsSensorError::Enroll(format!(
            "WSAStartup failed ({code})"
        )))
    }
}

/// Whether this host offers Hyper-V sockets, the only way a WSL2 guest can reach it.
pub fn hyperv_sockets_available() -> bool {
    if start_winsock().is_err() {
        return false;
    }
    #[allow(unsafe_code, reason = "Probe for the Hyper-V socket provider.")]
    // SAFETY: socket takes no pointers.
    let sock = unsafe { socket(i32::from(AF_HYPERV), SOCK_STREAM, HV_PROTOCOL_RAW) };
    if sock == INVALID_SOCKET {
        return false;
    }
    #[allow(unsafe_code, reason = "Close the probe socket once.")]
    // SAFETY: sock is the socket created above and is closed once.
    unsafe {
        let _ = closesocket(sock);
    }
    true
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Registers the service id under `GuestCommunicationServices` so Hyper-V routes guest
/// connections for `port` to this host. Needs an elevated caller; the daemon runs it as
/// LocalSystem at startup.
pub fn register_guest_service(port: u32, element_name: &str) -> Result<(), WindowsSensorError> {
    let key_path = format!(
        r"{GUEST_SERVICES_KEY}\{{{}}}",
        guid_text(&vsock_service_guid(port))
    );
    let key_w = wide(&key_path);
    let mut key: HKEY = std::ptr::null_mut();
    #[allow(
        unsafe_code,
        reason = "Create the Hyper-V guest service registration key."
    )]
    // SAFETY: key_w is NUL-terminated UTF-16 and key receives the opened handle.
    let created = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            key_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        )
    };
    if created != ERROR_SUCCESS {
        return Err(WindowsSensorError::Enroll(format!(
            "cannot create the guest service key (win32={created})"
        )));
    }
    let name_w = wide("ElementName");
    let value_bytes: Vec<u8> = wide(element_name)
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect();
    let value_len = u32::try_from(value_bytes.len()).map_err(|_| {
        WindowsSensorError::Enroll("guest service element name is too long".to_string())
    })?;
    #[allow(unsafe_code, reason = "Write the service element name.")]
    // SAFETY: key is open for writing, name_w is NUL-terminated UTF-16 and value_bytes holds value_len bytes.
    let written = unsafe {
        RegSetValueExW(
            key,
            name_w.as_ptr(),
            0,
            REG_SZ,
            value_bytes.as_ptr(),
            value_len,
        )
    };
    #[allow(unsafe_code, reason = "Close the registration key once.")]
    // SAFETY: key came from RegCreateKeyExW above and is closed once.
    unsafe {
        let _ = RegCloseKey(key);
    }
    if written == ERROR_SUCCESS || written == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(WindowsSensorError::Enroll(format!(
            "cannot write the guest service name (win32={written})"
        )))
    }
}

impl WslGuestListener {
    /// Binds a Hyper-V socket on the service id of `port`, open to any VM; the single-use
    /// token in each frame is what authorises a guest.
    pub fn bind(port: u32) -> Result<Self, WindowsSensorError> {
        start_winsock()?;
        let service_id = vsock_service_guid(port);
        #[allow(unsafe_code, reason = "Create the Hyper-V stream socket.")]
        // SAFETY: socket takes no pointers.
        let sock = unsafe { socket(i32::from(AF_HYPERV), SOCK_STREAM, HV_PROTOCOL_RAW) };
        if sock == INVALID_SOCKET {
            return Err(WindowsSensorError::Enroll(
                "Hyper-V sockets are unavailable on this host".to_string(),
            ));
        }
        let addr = SOCKADDR_HV {
            Family: AF_HYPERV,
            Reserved: 0,
            VmId: GUID::from_u128(0),
            ServiceId: service_id,
        };
        let addr_len = i32::try_from(std::mem::size_of::<SOCKADDR_HV>())
            .map_err(|_| WindowsSensorError::Enroll("SOCKADDR_HV size".to_string()))?;
        #[allow(unsafe_code, reason = "Bind and listen on the guest service id.")]
        // SAFETY: sock is the socket created above and addr is a fully initialised SOCKADDR_HV.
        let ready = unsafe {
            bind(
                sock,
                (&addr as *const SOCKADDR_HV).cast::<SOCKADDR>(),
                addr_len,
            ) != SOCKET_ERROR
                && listen(sock, LISTEN_BACKLOG) != SOCKET_ERROR
        };
        if !ready {
            #[allow(unsafe_code, reason = "Close the socket that could not be bound.")]
            // SAFETY: sock is the socket created above and is closed once.
            unsafe {
                let _ = closesocket(sock);
            }
            return Err(WindowsSensorError::Enroll(
                "cannot bind the Hyper-V guest service socket".to_string(),
            ));
        }
        Ok(Self {
            socket: sock,
            service_id,
        })
    }

    pub fn service_guid_text(&self) -> String {
        guid_text(&self.service_id)
    }

    fn wait_for_guest(&self, timeout: Duration) -> bool {
        let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        let mut poll = WSAPOLLFD {
            fd: self.socket,
            events: POLLRDNORM,
            revents: 0,
        };
        #[allow(unsafe_code, reason = "Wait for a pending guest connection.")]
        // SAFETY: poll is a valid WSAPOLLFD array of one entry.
        let ready = unsafe { WSAPoll(&mut poll, 1, timeout_ms) };
        ready > 0
    }

    fn accept_guest(&self) -> Option<GuestConnection> {
        let mut peer = SOCKADDR_HV {
            Family: AF_HYPERV,
            Reserved: 0,
            VmId: GUID::from_u128(0),
            ServiceId: GUID::from_u128(0),
        };
        let expected_len = i32::try_from(std::mem::size_of::<SOCKADDR_HV>()).ok()?;
        let mut peer_len = expected_len;
        #[allow(unsafe_code, reason = "Accept one pending guest connection.")]
        // SAFETY: self.socket is a listening socket; peer is a SOCKADDR_HV of peer_len bytes.
        let raw = unsafe {
            accept(
                self.socket,
                (&mut peer as *mut SOCKADDR_HV).cast::<SOCKADDR>(),
                &mut peer_len,
            )
        };
        if raw == INVALID_SOCKET {
            return None;
        }
        #[allow(
            unsafe_code,
            reason = "Own the accepted socket so it is closed on drop."
        )]
        // SAFETY: raw is a fresh socket returned by accept and is owned only here.
        let socket = unsafe { OwnedSocket::from_raw_socket(raw as u64 as _) };
        if peer_len < expected_len || peer.Family != AF_HYPERV {
            drop(socket);
            return None;
        }
        Some(GuestConnection {
            stream: TcpStream::from(socket),
            vm_id: guid_text(&peer.VmId),
        })
    }
}

impl GuestAcceptor for WslGuestListener {
    fn accept(&self, wait: Duration) -> Option<GuestConnection> {
        if self.wait_for_guest(wait) {
            self.accept_guest()
        } else {
            None
        }
    }
}

impl Drop for WslGuestListener {
    fn drop(&mut self) {
        #[allow(unsafe_code, reason = "Close the listening socket once.")]
        // SAFETY: self.socket was created by bind and is closed only here.
        unsafe {
            let _ = closesocket(self.socket);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_guid_follows_the_hyperv_vsock_template() {
        let guid = vsock_service_guid(1_196_573_778);
        assert_eq!(guid_text(&guid), "47524452-facb-11e6-bd58-64006a7986d3");
    }

    #[test]
    fn hyperv_listener_binds_or_reports_a_clean_error_and_accepts_nothing_when_idle() {
        match WslGuestListener::bind(1_196_573_779) {
            Err(err) => assert!(err.to_string().contains("GRDR-WINSENS-0008"), "{err}"),
            Ok(listener) => assert!(listener.accept(Duration::from_millis(50)).is_none()),
        }
    }
}
