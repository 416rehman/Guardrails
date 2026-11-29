// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::windows::io::{FromRawSocket, OwnedSocket};
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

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

use grdr_windows_wire::wsl_frame::{WSL_ACK_ACCEPTED, WSL_ACK_REFUSED};

use crate::WindowsSensorError;
use crate::sensor_limits::windows_sensor_limits;
use crate::win_wsl_host::WslGuestStreamRecord;
use crate::wsl_enroll::accept_enrollment;
use crate::wsl_tokens::WslEnrollmentTokenStore;

const HV_PROTOCOL_RAW: i32 = 1;
const WINSOCK_VERSION_2_2: u16 = 0x0202;
const VSOCK_SERVICE_TEMPLATE_DATA2: u16 = 0xfacb;
const VSOCK_SERVICE_TEMPLATE_DATA3: u16 = 0x11e6;
const VSOCK_SERVICE_TEMPLATE_DATA4: [u8; 8] = [0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3];
const GUEST_SERVICES_KEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices";
const LISTEN_BACKLOG: i32 = 8;

/// Outcome of one guest connection, reported to the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WslEnrollmentEvent {
    Enrolled(WslGuestStreamRecord),
    Refused(String),
}

/// Listener for WSL2 guests. A guest `AF_VSOCK` connection to the host on `port` arrives as a
/// Hyper-V socket on the service id the host derives from that port.
pub struct WslGuestListener {
    socket: SOCKET,
    service_id: GUID,
}

struct GuestConnection {
    socket: OwnedSocket,
    vm_id: String,
}

/// Reads from a guest socket under one deadline for the whole frame, so a guest that sends a
/// byte at a time cannot hold a connection slot past it.
struct DeadlineReader {
    stream: TcpStream,
    deadline: Instant,
}

/// Open guest connections, in total and per Hyper-V VM, so one VM cannot use every slot.
struct ConnectionBudget {
    open: Mutex<BTreeMap<String, usize>>,
    max_total: usize,
    max_per_vm: usize,
}

struct ConnectionPermit<'a> {
    budget: &'a ConnectionBudget,
    vm_id: String,
}

enum Admission<'a> {
    Admitted(ConnectionPermit<'a>),
    Refused(&'static str),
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

    /// Accepts guests until `stop` is set. Each connection is served on its own thread,
    /// capped at the token budget, and reported through `on_event`.
    pub fn serve<F>(
        &self,
        stop: &AtomicBool,
        store: &WslEnrollmentTokenStore,
        on_event: F,
    ) -> Result<(), WindowsSensorError>
    where
        F: Fn(WslEnrollmentEvent) + Sync,
    {
        let limits = windows_sensor_limits()?;
        let io_timeout = Duration::from_millis(u64::from(limits.wsl_guest_io_timeout_ms));
        let poll_ms = i32::try_from(limits.wsl_guest_io_timeout_ms).unwrap_or(i32::MAX);
        let budget = ConnectionBudget::new(
            limits.wsl_guest_max_connections,
            limits.wsl_guest_max_connections_per_vm,
        );
        std::thread::scope(|scope| {
            while !stop.load(Ordering::Relaxed) {
                if !self.wait_for_guest(poll_ms) {
                    continue;
                }
                let Some(connection) = self.accept_guest() else {
                    continue;
                };
                let permit = match budget.admit(&connection.vm_id) {
                    Admission::Admitted(permit) => permit,
                    Admission::Refused(reason) => {
                        on_event(WslEnrollmentEvent::Refused(reason.to_string()));
                        continue;
                    }
                };
                let on_event = &on_event;
                scope.spawn(move || {
                    let _permit = permit;
                    on_event(serve_guest(connection, io_timeout, store));
                });
            }
        });
        Ok(())
    }

    fn wait_for_guest(&self, timeout_ms: i32) -> bool {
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
        let mut peer_len = i32::try_from(std::mem::size_of::<SOCKADDR_HV>()).ok()?;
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
        Some(GuestConnection {
            socket,
            vm_id: guid_text(&peer.VmId),
        })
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

impl ConnectionBudget {
    fn new(max_total: usize, max_per_vm: usize) -> Self {
        Self {
            open: Mutex::new(BTreeMap::new()),
            max_total,
            max_per_vm,
        }
    }

    fn admit(&self, vm_id: &str) -> Admission<'_> {
        let Ok(mut open) = self.open.lock() else {
            return Admission::Refused("connection budget unavailable");
        };
        let total: usize = open.values().sum();
        if total >= self.max_total {
            return Admission::Refused("too many open guest connections");
        }
        let from_vm = open.entry(vm_id.to_string()).or_insert(0);
        if *from_vm >= self.max_per_vm {
            return Admission::Refused("too many open connections from this virtual machine");
        }
        *from_vm = from_vm.saturating_add(1);
        Admission::Admitted(ConnectionPermit {
            budget: self,
            vm_id: vm_id.to_string(),
        })
    }
}

impl Drop for ConnectionPermit<'_> {
    fn drop(&mut self) {
        if let Ok(mut open) = self.budget.open.lock()
            && let Some(count) = open.get_mut(&self.vm_id)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                open.remove(&self.vm_id);
            }
        }
    }
}

impl Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

fn serve_guest(
    connection: GuestConnection,
    io_timeout: Duration,
    store: &WslEnrollmentTokenStore,
) -> WslEnrollmentEvent {
    let Some(deadline) = Instant::now().checked_add(io_timeout) else {
        return WslEnrollmentEvent::Refused("cannot bound the guest frame time".to_string());
    };
    let mut reader = DeadlineReader {
        stream: TcpStream::from(connection.socket),
        deadline,
    };
    let outcome = accept_enrollment(&mut reader, store, &connection.vm_id);
    let ack = if outcome.is_ok() {
        WSL_ACK_ACCEPTED
    } else {
        WSL_ACK_REFUSED
    };
    let told = reader
        .stream
        .set_write_timeout(Some(io_timeout))
        .and_then(|()| reader.stream.write_all(&[ack]));
    match (outcome, told) {
        (Ok(record), Ok(())) => WslEnrollmentEvent::Enrolled(record),
        (Ok(_), Err(_)) => WslEnrollmentEvent::Refused(
            "enrolment accepted but the guest could not be told, so it will retry".to_string(),
        ),
        (Err(err), _) => WslEnrollmentEvent::Refused(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_windows_wire::wsl_frame::{WslFrame, encode_wsl_frame};
    use std::io::Write;
    use std::net::TcpListener;
    use std::os::windows::io::IntoRawSocket;

    #[test]
    fn service_guid_follows_the_hyperv_vsock_template() {
        let guid = vsock_service_guid(1_196_573_778);
        assert_eq!(guid_text(&guid), "47524452-facb-11e6-bd58-64006a7986d3");
    }

    fn loopback_pair() -> (TcpStream, GuestConnection) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let client = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        #[allow(
            unsafe_code,
            reason = "Hand the accepted socket over as an OwnedSocket."
        )]
        // SAFETY: into_raw_socket releases ownership and OwnedSocket takes it exactly once.
        let socket = unsafe { OwnedSocket::from_raw_socket(server.into_raw_socket()) };
        (
            client,
            GuestConnection {
                socket,
                vm_id: "vm-guid-1".into(),
            },
        )
    }

    fn token_store(token: &[u8]) -> WslEnrollmentTokenStore {
        let store = WslEnrollmentTokenStore::with_budget(Duration::from_secs(60), 4);
        store.register_token(token.to_vec()).expect("register");
        store.dispense_token(7).expect("dispense");
        store
    }

    fn frame(token: &[u8]) -> Vec<u8> {
        encode_wsl_frame(&WslFrame {
            session_id: 7,
            pid_namespace: 1,
            distro: "Ubuntu",
            payload: token,
        })
        .expect("encode")
    }

    #[test]
    fn a_guest_with_an_issued_token_enrols_and_a_replay_is_refused() {
        let store = token_store(b"tok-listener");
        let timeout = Duration::from_secs(2);

        let (mut guest, connection) = loopback_pair();
        guest.write_all(&frame(b"tok-listener")).expect("send");
        assert!(matches!(
            serve_guest(connection, timeout, &store),
            WslEnrollmentEvent::Enrolled(rec)
                if rec.distro_name == "Ubuntu" && rec.session_id == 7 && rec.vm_id == "vm-guid-1"
        ));
        assert_eq!(read_ack(&mut guest), WSL_ACK_ACCEPTED);

        let (mut replay, connection) = loopback_pair();
        replay.write_all(&frame(b"tok-listener")).expect("send");
        assert!(matches!(
            serve_guest(connection, timeout, &store),
            WslEnrollmentEvent::Refused(_)
        ));
        assert_eq!(read_ack(&mut replay), WSL_ACK_REFUSED);
    }

    fn read_ack(guest: &mut TcpStream) -> u8 {
        guest
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("ack timeout");
        let mut ack = [0u8; 1];
        guest.read_exact(&mut ack).expect("ack byte");
        ack[0]
    }

    #[test]
    fn one_vm_cannot_take_every_connection_slot() {
        let budget = ConnectionBudget::new(3, 2);
        let first = budget.admit("vm-a");
        let second = budget.admit("vm-a");
        assert!(matches!(first, Admission::Admitted(_)));
        assert!(matches!(second, Admission::Admitted(_)));
        assert!(matches!(
            budget.admit("vm-a"),
            Admission::Refused(reason) if reason.contains("virtual machine")
        ));
        let other = budget.admit("vm-b");
        assert!(matches!(other, Admission::Admitted(_)));
        assert!(matches!(
            budget.admit("vm-c"),
            Admission::Refused(reason) if reason.contains("too many open guest")
        ));

        drop(first);
        assert!(matches!(budget.admit("vm-a"), Admission::Admitted(_)));
    }

    #[test]
    fn a_silent_guest_times_out_instead_of_blocking_forever() {
        let store = token_store(b"tok-silent");
        let (_silent, connection) = loopback_pair();
        let started = std::time::Instant::now();
        assert!(matches!(
            serve_guest(connection, Duration::from_millis(200), &store),
            WslEnrollmentEvent::Refused(_)
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_guest_sending_one_byte_at_a_time_is_cut_off_at_the_frame_deadline() {
        let store = token_store(b"tok-drip");
        let (mut guest, connection) = loopback_pair();
        let bytes = frame(b"tok-drip");
        let dripper = std::thread::spawn(move || {
            for byte in bytes {
                if guest.write_all(&[byte]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(60));
            }
        });
        let started = Instant::now();
        assert!(matches!(
            serve_guest(connection, Duration::from_millis(250), &store),
            WslEnrollmentEvent::Refused(_)
        ));
        assert!(
            started.elapsed() < Duration::from_millis(1_500),
            "the deadline covers the whole frame, not each read"
        );
        drop(dripper);
        assert_eq!(store.issued_count(), 1, "the token stays redeemable");
    }

    #[test]
    fn hyperv_listener_binds_or_reports_a_clean_error_and_stops_on_request() {
        match WslGuestListener::bind(1_196_573_779) {
            Err(err) => assert!(err.to_string().contains("GRDR-WINSENS-0008"), "{err}"),
            Ok(listener) => {
                let store = token_store(b"tok-stop");
                let stop = AtomicBool::new(true);
                listener
                    .serve(&stop, &store, |_| {})
                    .expect("serve returns when stopped");
            }
        }
    }
}
