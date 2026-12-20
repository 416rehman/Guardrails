// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::io::Write;
use std::net::TcpStream;
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use grdr_windows_wire::wsl_frame::{WSL_ACK_ACCEPTED, WSL_ACK_REFUSED};

use crate::win_wsl_host::WslGuestStreamRecord;
use crate::wsl_enroll::accept_enrollment;
use crate::wsl_event_queue::WslEventQueue;
use crate::wsl_registry::WslGuestRegistry;
use crate::wsl_stream::{DeadlineReader, DeviceStamp, GuestStreamPolicy, StreamDeps, serve_stream};
use crate::wsl_tokens::WslEnrollmentTokenStore;

/// Outcome of the enrolment of one guest connection, reported to the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WslEnrollmentEvent {
    Enrolled(WslGuestStreamRecord),
    Refused(String),
}

/// A guest connection and the Hyper-V VM id the host read from it.
pub struct GuestConnection {
    pub stream: TcpStream,
    pub vm_id: String,
}

/// What the host keeps for the guests it serves.
pub struct GuestServices<'a> {
    pub store: &'a WslEnrollmentTokenStore,
    pub registry: &'a WslGuestRegistry,
    pub queue: &'a WslEventQueue,
    pub device: &'a DeviceStamp,
    pub policy: &'a GuestStreamPolicy,
    pub stop: &'a AtomicBool,
}

/// Open guest connections, in total and per Hyper-V VM, so one VM cannot use every slot. A
/// slot is held for the whole life of a connection, streaming included.
pub struct ConnectionBudget {
    open: Mutex<BTreeMap<String, usize>>,
    max_total: usize,
    max_per_vm: usize,
}

pub struct ConnectionPermit<'a> {
    budget: &'a ConnectionBudget,
    vm_id: String,
}

impl ConnectionBudget {
    pub fn new(max_total: usize, max_per_vm: usize) -> Self {
        Self {
            open: Mutex::new(BTreeMap::new()),
            max_total,
            max_per_vm,
        }
    }

    pub fn admit(&self, vm_id: &str) -> Result<ConnectionPermit<'_>, &'static str> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let total: usize = open.values().sum();
        if total >= self.max_total {
            return Err("too many open guest connections");
        }
        let from_vm = open.entry(vm_id.to_string()).or_insert(0);
        if *from_vm >= self.max_per_vm {
            return Err("too many open connections from this virtual machine");
        }
        *from_vm = from_vm.saturating_add(1);
        Ok(ConnectionPermit {
            budget: self,
            vm_id: vm_id.to_string(),
        })
    }
}

impl Drop for ConnectionPermit<'_> {
    fn drop(&mut self) {
        let mut open = self
            .budget
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = open.get_mut(&self.vm_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                open.remove(&self.vm_id);
            }
        }
    }
}

/// Enrols the guest on `connection`, tells it the result, and then serves its stream until the
/// connection ends. Enrolment is reported through `on_event` as soon as the guest is accepted.
pub fn serve_connection(
    connection: &GuestConnection,
    services: &GuestServices<'_>,
    on_event: &dyn Fn(WslEnrollmentEvent),
) {
    let record = match enrol(connection, services) {
        Ok(record) => record,
        Err(refusal) => {
            on_event(refusal);
            return;
        }
    };
    services.registry.guest_enrolled(&record, Instant::now());
    on_event(WslEnrollmentEvent::Enrolled(record.clone()));
    let end = serve_stream(
        &connection.stream,
        &record,
        &StreamDeps {
            policy: services.policy,
            registry: services.registry,
            queue: services.queue,
            device: services.device,
            stop: services.stop,
        },
    );
    services
        .registry
        .guest_ended(record.session_id, end, Instant::now());
}

fn enrol(
    connection: &GuestConnection,
    services: &GuestServices<'_>,
) -> Result<WslGuestStreamRecord, WslEnrollmentEvent> {
    let io_timeout = services.policy.frame_deadline;
    let Some(deadline) = Instant::now().checked_add(io_timeout) else {
        return Err(WslEnrollmentEvent::Refused(
            "cannot bound the guest frame time".to_string(),
        ));
    };
    let mut reader = DeadlineReader {
        stream: &connection.stream,
        deadline,
    };
    let outcome = accept_enrollment(&mut reader, services.store, &connection.vm_id);
    let ack = if outcome.is_ok() {
        WSL_ACK_ACCEPTED
    } else {
        WSL_ACK_REFUSED
    };
    let told = tell_guest(&connection.stream, ack, io_timeout);
    match (outcome, told) {
        (Ok(record), Ok(())) => Ok(record),
        (Ok(_), Err(_)) => Err(WslEnrollmentEvent::Refused(
            "enrolment accepted but the guest could not be told, so it will retry".to_string(),
        )),
        (Err(err), _) => Err(WslEnrollmentEvent::Refused(err.to_string())),
    }
}

fn tell_guest(stream: &TcpStream, ack: u8, timeout: Duration) -> std::io::Result<()> {
    stream.set_write_timeout(Some(timeout))?;
    (&*stream).write_all(&[ack])
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::net::TcpListener;

    use grdr_windows_wire::wsl_frame::{WslFrame, encode_wsl_frame};
    use grdr_windows_wire::wsl_stream::{WslStreamKind, encode_stream_frame};

    use super::*;
    use crate::wsl_event_queue::fixtures::attempt;
    use crate::wsl_registry::{RegistryBudget, WslGuestGap, WslGuestHealth};

    const SESSION: u32 = 7;

    struct Host {
        store: WslEnrollmentTokenStore,
        registry: WslGuestRegistry,
        queue: WslEventQueue,
        device: DeviceStamp,
        policy: GuestStreamPolicy,
        stop: AtomicBool,
    }

    impl Host {
        fn new(token: &[u8], frame_deadline: Duration) -> Self {
            let store = WslEnrollmentTokenStore::with_budget(Duration::from_secs(60), 4);
            store.register_token(token.to_vec()).expect("register");
            store.dispense_token(SESSION).expect("dispense");
            let heartbeat_timeout = Duration::from_secs(5);
            Self {
                store,
                registry: WslGuestRegistry::new(RegistryBudget {
                    heartbeat_timeout,
                    retention: Duration::from_secs(60),
                    max_guests: 8,
                }),
                queue: WslEventQueue::new(8),
                device: DeviceStamp {
                    device_id: "host-device".into(),
                    device_name: "host".into(),
                },
                policy: GuestStreamPolicy {
                    max_payload: 4096,
                    max_frames_per_s: 100,
                    heartbeat_timeout,
                    frame_deadline,
                },
                stop: AtomicBool::new(false),
            }
        }

        fn services(&self) -> GuestServices<'_> {
            GuestServices {
                store: &self.store,
                registry: &self.registry,
                queue: &self.queue,
                device: &self.device,
                policy: &self.policy,
                stop: &self.stop,
            }
        }
    }

    fn loopback_pair() -> (TcpStream, GuestConnection) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let guest = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (host, _) = listener.accept().expect("accept");
        (
            guest,
            GuestConnection {
                stream: host,
                vm_id: "vm-guid-1".into(),
            },
        )
    }

    fn enrol_frame(token: &[u8]) -> Vec<u8> {
        encode_wsl_frame(&WslFrame {
            session_id: SESSION,
            pid_namespace: 1,
            distro: "Ubuntu",
            payload: token,
        })
        .expect("encode")
    }

    fn read_ack(guest: &mut TcpStream) -> u8 {
        guest
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("ack timeout");
        let mut ack = [0u8; 1];
        guest.read_exact(&mut ack).expect("ack byte");
        ack[0]
    }

    fn serve_collecting(connection: &GuestConnection, host: &Host) -> Vec<WslEnrollmentEvent> {
        let seen = Mutex::new(Vec::new());
        serve_connection(connection, &host.services(), &|event| {
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(event);
        });
        seen.into_inner().unwrap_or_else(PoisonError::into_inner)
    }

    #[test]
    fn an_enrolled_guest_keeps_its_connection_and_its_events_reach_the_host() {
        let host = Host::new(b"tok-stream", Duration::from_secs(2));
        let (mut guest, connection) = loopback_pair();
        guest.write_all(&enrol_frame(b"tok-stream")).expect("enrol");
        let json = serde_json::to_vec(&attempt("e1")).expect("json");
        let sender = std::thread::spawn(move || {
            assert_eq!(read_ack(&mut guest), WSL_ACK_ACCEPTED);
            let heartbeat = encode_stream_frame(WslStreamKind::Heartbeat, SESSION, b"", 4096)
                .expect("heartbeat");
            let event =
                encode_stream_frame(WslStreamKind::Event, SESSION, &json, 4096).expect("event");
            guest.write_all(&heartbeat).expect("send heartbeat");
            guest.write_all(&event).expect("send event");
        });
        let events = serve_collecting(&connection, &host);
        sender.join().expect("guest");

        assert!(matches!(
            events.as_slice(),
            [WslEnrollmentEvent::Enrolled(rec)]
                if rec.distro_name == "Ubuntu" && rec.session_id == SESSION && rec.vm_id == "vm-guid-1"
        ));
        let queued = host.queue.drain(10);
        assert_eq!(queued.len(), 1);
        assert_eq!(
            queued[0].attributes.get("wsl.vm_id").map(String::as_str),
            Some("vm-guid-1")
        );
        let coverage = host.registry.coverage(Instant::now());
        assert_eq!(coverage[0].guest, "Ubuntu");
        assert!(matches!(
            coverage[0].health,
            WslGuestHealth::Missing(WslGuestGap::Ended(_))
        ));
    }

    #[test]
    fn a_replayed_token_is_refused_and_never_streams() {
        let host = Host::new(b"tok-replay", Duration::from_secs(2));
        let (mut first, connection) = loopback_pair();
        first.write_all(&enrol_frame(b"tok-replay")).expect("send");
        drop(first);
        let _ = serve_collecting(&connection, &host);

        let (mut replay, connection) = loopback_pair();
        replay.write_all(&enrol_frame(b"tok-replay")).expect("send");
        let events = serve_collecting(&connection, &host);
        assert!(matches!(
            events.as_slice(),
            [WslEnrollmentEvent::Refused(_)]
        ));
        assert_eq!(read_ack(&mut replay), WSL_ACK_REFUSED);
    }

    #[test]
    fn a_silent_guest_times_out_instead_of_blocking_forever() {
        let host = Host::new(b"tok-silent", Duration::from_millis(200));
        let (_silent, connection) = loopback_pair();
        let started = Instant::now();
        let events = serve_collecting(&connection, &host);
        assert!(matches!(
            events.as_slice(),
            [WslEnrollmentEvent::Refused(_)]
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_guest_sending_the_enrolment_one_byte_at_a_time_is_cut_off_at_the_frame_deadline() {
        let host = Host::new(b"tok-drip", Duration::from_millis(250));
        let (mut guest, connection) = loopback_pair();
        let bytes = enrol_frame(b"tok-drip");
        let dripper = std::thread::spawn(move || {
            for byte in bytes {
                if guest.write_all(&[byte]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(60));
            }
        });
        let started = Instant::now();
        let events = serve_collecting(&connection, &host);
        assert!(matches!(
            events.as_slice(),
            [WslEnrollmentEvent::Refused(_)]
        ));
        assert!(
            started.elapsed() < Duration::from_millis(1_500),
            "the deadline covers the whole frame, not each read"
        );
        drop(dripper);
        assert_eq!(host.store.issued_count(), 1, "the token stays redeemable");
    }

    #[test]
    fn one_vm_cannot_take_every_connection_slot() {
        let budget = ConnectionBudget::new(3, 2);
        let first = budget.admit("vm-a");
        let second = budget.admit("vm-a");
        assert!(first.is_ok() && second.is_ok());
        assert!(matches!(
            budget.admit("vm-a"),
            Err(reason) if reason.contains("virtual machine")
        ));
        let other = budget.admit("vm-b");
        assert!(other.is_ok());
        assert!(matches!(
            budget.admit("vm-c"),
            Err(reason) if reason.contains("too many open guest")
        ));

        drop(first);
        assert!(budget.admit("vm-a").is_ok());
    }
}
