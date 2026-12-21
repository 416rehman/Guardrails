// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::io::{ErrorKind, Read};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use grdr_model::{ActionAttempt, ControlPoint, ProvenanceSource};
use grdr_windows_wire::wsl_frame::is_valid_distro;
use grdr_windows_wire::wsl_stream::{
    WSL_STREAM_HEADER_BYTES, WslStreamKind, decode_status_payload, decode_stream_header,
};

use crate::win_wsl_host::WslGuestStreamRecord;
use crate::wsl_event_decode::decode_guest_event;
use crate::wsl_event_queue::WslEventQueue;
use crate::wsl_registry::{StreamEnd, WslGuestRegistry};

const ATTRIBUTE_PREFIX: &str = "wsl.";
const ATTRIBUTE_SESSION: &str = "wsl.session_id";
const ATTRIBUTE_VM: &str = "wsl.vm_id";
const ATTRIBUTE_DISTRO: &str = "wsl.distro";
const FALLBACK_DISTRO: &str = "wsl2";
const FRAME_RATE_WINDOW: Duration = Duration::from_secs(1);
const MIN_READ_SLICE: Duration = Duration::from_millis(1);

/// Bounds one guest connection must stay within, from `contracts/limits.toml`.
#[derive(Debug, Clone, Copy)]
pub struct GuestStreamPolicy {
    pub max_payload: usize,
    pub max_frames_per_s: u32,
    pub heartbeat_timeout: Duration,
    /// Time a started frame has to arrive in full, and the longest the host waits between
    /// looking at its stop flag.
    pub frame_deadline: Duration,
}

/// The host device the guest's events are attributed to. The guest never names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceStamp {
    pub device_id: String,
    pub device_name: String,
}

pub(crate) struct StreamDeps<'a> {
    pub policy: &'a GuestStreamPolicy,
    pub registry: &'a WslGuestRegistry,
    pub queue: &'a WslEventQueue,
    pub device: &'a DeviceStamp,
    pub stop: &'a AtomicBool,
}

/// Reads from a guest socket under one deadline for the whole frame, so a guest that sends a
/// byte at a time cannot hold a connection slot past it.
pub(crate) struct DeadlineReader<'a> {
    pub stream: &'a TcpStream,
    pub deadline: Instant,
}

/// Continuous token bucket (nanosecond units) preventing 2x bursts across window boundaries.
struct FrameRate {
    tokens_ns: u128,
    capacity_ns: u128,
    cost_ns: u128,
    last_refill: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

impl FrameRate {
    fn new(limit: u32, now: Instant) -> Self {
        let capacity_ns = FRAME_RATE_WINDOW.as_nanos();
        let divisor = u128::from(limit.max(1));
        let cost_ns = capacity_ns.checked_div(divisor).unwrap_or(capacity_ns);
        Self {
            tokens_ns: capacity_ns,
            capacity_ns,
            cost_ns,
            last_refill: now,
        }
    }

    fn admit(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill).as_nanos();
        self.last_refill = now;
        self.tokens_ns = self.tokens_ns.saturating_add(elapsed).min(self.capacity_ns);
        if self.tokens_ns < self.cost_ns {
            return false;
        }
        self.tokens_ns = self.tokens_ns.saturating_sub(self.cost_ns);
        true
    }
}

fn is_timeout(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::TimedOut | ErrorKind::WouldBlock)
}

/// Serves the frames of one enrolled guest until the connection ends and says why. Every
/// event is attributed from `session`, the record the host made at enrolment.
pub(crate) fn serve_stream(
    stream: &TcpStream,
    session: &WslGuestStreamRecord,
    deps: &StreamDeps<'_>,
) -> StreamEnd {
    let mut rate = FrameRate::new(deps.policy.max_frames_per_s, Instant::now());
    let mut last_frame = Instant::now();
    loop {
        let first = match await_first_byte(stream, last_frame, deps) {
            Ok(byte) => byte,
            Err(end) => return end,
        };
        let now = Instant::now();
        match read_frame(stream, first, now, session, &mut rate, deps) {
            Ok(()) => last_frame = Instant::now(),
            Err(end) => return end,
        }
    }
}

fn await_first_byte(
    stream: &TcpStream,
    last_frame: Instant,
    deps: &StreamDeps<'_>,
) -> Result<u8, StreamEnd> {
    let mut byte = [0u8; 1];
    loop {
        if deps.stop.load(Ordering::Relaxed) {
            return Err(StreamEnd::HostStopped);
        }
        let silent_for = Instant::now().saturating_duration_since(last_frame);
        let Some(left) = deps.policy.heartbeat_timeout.checked_sub(silent_for) else {
            return Err(StreamEnd::Silent);
        };
        let slice = left.min(deps.policy.frame_deadline).max(MIN_READ_SLICE);
        if stream.set_read_timeout(Some(slice)).is_err() {
            return Err(StreamEnd::GuestClosed);
        }
        match (&*stream).read(&mut byte) {
            Ok(0) => return Err(StreamEnd::GuestClosed),
            Ok(_) => return Ok(byte[0]),
            Err(err) if is_timeout(err.kind()) => {}
            Err(_) => return Err(StreamEnd::GuestClosed),
        }
    }
}

fn read_frame(
    stream: &TcpStream,
    first: u8,
    started: Instant,
    session: &WslGuestStreamRecord,
    rate: &mut FrameRate,
    deps: &StreamDeps<'_>,
) -> Result<(), StreamEnd> {
    let Some(deadline) = started.checked_add(deps.policy.frame_deadline) else {
        return Err(StreamEnd::Stalled);
    };
    let mut reader = DeadlineReader { stream, deadline };
    let header_bytes = read_header(&mut reader, first)?;
    let header = decode_stream_header(&header_bytes, deps.policy.max_payload)
        .map_err(StreamEnd::Protocol)?;
    if header.session_id != session.session_id {
        return Err(StreamEnd::WrongSession {
            expected: session.session_id,
            got: header.session_id,
        });
    }
    if !rate.admit(started) {
        return Err(StreamEnd::OverBudget);
    }
    let mut payload = vec![0u8; header.payload_len];
    read_exact_or_end(&mut reader, &mut payload)?;
    let now = Instant::now();
    match header.kind {
        WslStreamKind::Heartbeat => {
            deps.registry.frame_received(session.session_id, now);
            Ok(())
        }
        WslStreamKind::Status => {
            let status = decode_status_payload(&payload).map_err(StreamEnd::Protocol)?;
            deps.registry
                .status_received(session.session_id, status, now);
            Ok(())
        }
        WslStreamKind::Event => {
            deps.registry.frame_received(session.session_id, now);
            deliver_event(&payload, session, deps, now)
        }
    }
}

fn read_header(
    reader: &mut DeadlineReader<'_>,
    first: u8,
) -> Result<[u8; WSL_STREAM_HEADER_BYTES], StreamEnd> {
    let mut header = [0u8; WSL_STREAM_HEADER_BYTES];
    if let Some((head, rest)) = header.split_first_mut() {
        *head = first;
        read_exact_or_end(reader, rest)?;
    }
    Ok(header)
}

fn read_exact_or_end(reader: &mut DeadlineReader<'_>, buf: &mut [u8]) -> Result<(), StreamEnd> {
    reader.read_exact(buf).map_err(|err| match err.kind() {
        ErrorKind::UnexpectedEof => StreamEnd::GuestClosed,
        _ => StreamEnd::Stalled,
    })
}

fn deliver_event(
    payload: &[u8],
    session: &WslGuestStreamRecord,
    deps: &StreamDeps<'_>,
    now: Instant,
) -> Result<(), StreamEnd> {
    let attempt = decode_guest_event(payload).map_err(|()| StreamEnd::MalformedEvent)?;
    let attributed = attribute_event(attempt, session, deps.device);
    if deps.queue.push(session.session_id, attributed).is_err() {
        deps.registry.event_dropped(session.session_id, now);
    }
    Ok(())
}

/// Stamps an event with what the host knows: its own device, and the session, VM and validated
/// distribution of the enrolment record. Anything the guest put under those names is replaced.
pub(crate) fn attribute_event(
    mut attempt: ActionAttempt,
    session: &WslGuestStreamRecord,
    device: &DeviceStamp,
) -> ActionAttempt {
    let distro = if is_valid_distro(&session.distro_name) {
        session.distro_name.as_str()
    } else {
        FALLBACK_DISTRO
    };
    attempt.device_id.clone_from(&device.device_id);
    attempt.device_name.clone_from(&device.device_name);
    attempt.control_point = ControlPoint::Sensor;
    attempt.provenance = ProvenanceSource::Observed;
    attempt.workload = None;
    attempt
        .attributes
        .retain(|key, _| !key.starts_with(ATTRIBUTE_PREFIX));
    attempt.attributes.insert(
        ATTRIBUTE_SESSION.to_string(),
        session.session_id.to_string(),
    );
    attempt
        .attributes
        .insert(ATTRIBUTE_VM.to_string(), session.vm_id.clone());
    attempt
        .attributes
        .insert(ATTRIBUTE_DISTRO.to_string(), distro.to_string());
    attempt
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::TcpListener;

    use grdr_windows_wire::wsl_stream::{
        GuestHealthState, WslGuestStatus, WslStreamError, encode_status_payload,
        encode_stream_frame,
    };
    use zeroize::Zeroizing;

    use super::*;
    use crate::wsl_event_queue::fixtures::attempt;
    use crate::wsl_registry::{RegistryBudget, WslGuestGap, WslGuestHealth};

    const SESSION: u32 = 7;
    const PAYLOAD_MAX: usize = 4096;

    struct Harness {
        policy: GuestStreamPolicy,
        registry: WslGuestRegistry,
        queue: WslEventQueue,
        device: DeviceStamp,
        stop: AtomicBool,
        record: WslGuestStreamRecord,
    }

    fn harness(heartbeat_timeout_ms: u64, frames_per_s: u32, queue_events: usize) -> Harness {
        let heartbeat_timeout = Duration::from_millis(heartbeat_timeout_ms);
        let record = WslGuestStreamRecord {
            session_id: SESSION,
            vm_id: "vm-a".into(),
            pid_namespace: 1,
            distro_name: "Ubuntu".into(),
            payload: Zeroizing::new(Vec::new()),
        };
        let registry = WslGuestRegistry::new(RegistryBudget {
            heartbeat_timeout,
            retention: Duration::from_secs(60),
            max_guests: 8,
        });
        assert!(registry.guest_enrolled(&record, Instant::now()));
        Harness {
            policy: GuestStreamPolicy {
                max_payload: PAYLOAD_MAX,
                max_frames_per_s: frames_per_s,
                heartbeat_timeout,
                frame_deadline: Duration::from_millis(250),
            },
            registry,
            queue: WslEventQueue::new(queue_events),
            device: DeviceStamp {
                device_id: "host-device".into(),
                device_name: "host-name".into(),
            },
            stop: AtomicBool::new(false),
            record,
        }
    }

    impl Harness {
        fn serve(&self, stream: &TcpStream) -> StreamEnd {
            serve_stream(
                stream,
                &self.record,
                &StreamDeps {
                    policy: &self.policy,
                    registry: &self.registry,
                    queue: &self.queue,
                    device: &self.device,
                    stop: &self.stop,
                },
            )
        }
    }

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let guest = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (host, _) = listener.accept().expect("accept");
        (guest, host)
    }

    fn frame(kind: WslStreamKind, session: u32, payload: &[u8]) -> Vec<u8> {
        encode_stream_frame(kind, session, payload, PAYLOAD_MAX).expect("encode")
    }

    fn event_json(id: &str) -> Vec<u8> {
        serde_json::to_vec(&attempt(id)).expect("json")
    }

    #[test]
    fn events_arrive_attributed_to_the_enrolment_not_to_what_the_guest_claims() {
        let h = harness(5_000, 100, 8);
        let (mut guest, host) = pair();
        let mut forged = attempt("e1");
        forged.device_id = "forged-device".into();
        forged
            .attributes
            .insert("wsl.distro".into(), "Other".into());
        forged.attributes.insert("kept".into(), "yes".into());
        let json = serde_json::to_vec(&forged).expect("json");
        guest
            .write_all(&frame(WslStreamKind::Heartbeat, SESSION, b""))
            .expect("heartbeat");
        guest
            .write_all(&frame(WslStreamKind::Event, SESSION, &json))
            .expect("event");
        drop(guest);

        assert_eq!(h.serve(&host), StreamEnd::GuestClosed);
        let events = h.queue.drain(10);
        assert_eq!(events.len(), 1);
        let got = &events[0];
        assert_eq!(
            (got.device_id.as_str(), got.device_name.as_str()),
            ("host-device", "host-name")
        );
        assert_eq!(
            got.attributes.get("wsl.distro").map(String::as_str),
            Some("Ubuntu")
        );
        assert_eq!(
            got.attributes.get("wsl.vm_id").map(String::as_str),
            Some("vm-a")
        );
        assert_eq!(
            got.attributes.get("wsl.session_id").map(String::as_str),
            Some("7")
        );
        assert_eq!(got.attributes.get("kept").map(String::as_str), Some("yes"));
    }

    #[test]
    fn token_bucket_blocks_boundary_double_bursts() {
        let t0 = Instant::now();
        let mut rate = FrameRate::new(2, t0);
        assert!(rate.admit(t0));
        assert!(rate.admit(t0));
        assert!(!rate.admit(t0));
        let half = t0 + Duration::from_millis(500);
        assert!(rate.admit(half));
        assert!(!rate.admit(half));
    }

    #[test]
    fn status_frame_updates_guest_health() {
        let h = harness(5_000, 100, 8);
        let (mut guest, host) = pair();
        let status = encode_status_payload(&WslGuestStatus {
            state: GuestHealthState::Unavailable,
            dropped_events: 5,
            reason: "ebpf failed".into(),
        })
        .expect("status");
        guest
            .write_all(&frame(WslStreamKind::Status, SESSION, &status))
            .expect("send");
        drop(guest);
        assert_eq!(h.serve(&host), StreamEnd::GuestClosed);
        assert_eq!(
            h.registry.coverage(Instant::now())[0].health,
            WslGuestHealth::Missing(WslGuestGap::GuestSensorUnavailable("ebpf failed".into()))
        );
    }

    #[test]
    fn a_frame_from_another_session_ends_the_connection_before_its_payload_is_read() {
        let h = harness(5_000, 100, 8);
        let (mut guest, host) = pair();
        guest
            .write_all(&frame(WslStreamKind::Event, SESSION + 1, &event_json("x")))
            .expect("send");
        assert_eq!(
            h.serve(&host),
            StreamEnd::WrongSession {
                expected: SESSION,
                got: SESSION + 1
            }
        );
        assert!(h.queue.drain(10).is_empty());
    }

    #[test]
    fn an_oversized_frame_is_refused_from_its_header_alone() {
        let h = harness(5_000, 100, 8);
        let (mut guest, host) = pair();
        let mut header = frame(WslStreamKind::Event, SESSION, b"x");
        header[6..8].copy_from_slice(&u16::MAX.to_le_bytes());
        guest
            .write_all(&header[..WSL_STREAM_HEADER_BYTES])
            .expect("send");
        assert!(matches!(
            h.serve(&host),
            StreamEnd::Protocol(WslStreamError::PayloadTooLarge {
                max: PAYLOAD_MAX,
                ..
            })
        ));
    }

    #[test]
    fn a_guest_that_goes_silent_is_cut_off_and_reported_missing() {
        let h = harness(300, 100, 8);
        let (mut guest, host) = pair();
        guest
            .write_all(&frame(WslStreamKind::Heartbeat, SESSION, b""))
            .expect("heartbeat");
        let started = Instant::now();
        assert_eq!(h.serve(&host), StreamEnd::Silent);
        assert!(started.elapsed() < Duration::from_secs(3));
        h.registry
            .guest_ended(SESSION, StreamEnd::Silent, Instant::now());
        assert_eq!(
            h.registry.coverage(Instant::now())[0].health,
            WslGuestHealth::Missing(WslGuestGap::Ended(StreamEnd::Silent))
        );
    }

    #[test]
    fn a_guest_that_stalls_mid_frame_is_cut_off_at_the_frame_deadline() {
        let h = harness(5_000, 100, 8);
        let (mut guest, host) = pair();
        let bytes = frame(WslStreamKind::Event, SESSION, &event_json("slow"));
        let dripper = std::thread::spawn(move || {
            for byte in bytes {
                if guest.write_all(&[byte]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(60));
            }
        });
        let started = Instant::now();
        assert_eq!(h.serve(&host), StreamEnd::Stalled);
        assert!(started.elapsed() < Duration::from_millis(1_500));
        drop(dripper);
    }

    #[test]
    fn a_guest_over_its_frame_budget_is_dropped() {
        let h = harness(5_000, 3, 8);
        let (mut guest, host) = pair();
        for _ in 0..4 {
            guest
                .write_all(&frame(WslStreamKind::Heartbeat, SESSION, b""))
                .expect("heartbeat");
        }
        assert_eq!(h.serve(&host), StreamEnd::OverBudget);
    }

    #[test]
    fn a_full_queue_drops_the_event_and_reports_the_loss() {
        let h = harness(5_000, 100, 1);
        let (mut guest, host) = pair();
        for id in ["a", "b", "c"] {
            guest
                .write_all(&frame(WslStreamKind::Event, SESSION, &event_json(id)))
                .expect("event");
        }
        drop(guest);
        assert_eq!(h.serve(&host), StreamEnd::GuestClosed);
        assert_eq!(h.queue.drain(10).len(), 1);
        assert!(matches!(
            h.registry.coverage(Instant::now())[0].health,
            WslGuestHealth::Degraded {
                host_dropped: 2,
                guest_dropped: 0,
                ..
            }
        ));
    }

    #[test]
    fn an_event_the_host_cannot_read_ends_the_connection() {
        let h = harness(5_000, 100, 8);
        let (mut guest, host) = pair();
        guest
            .write_all(&frame(WslStreamKind::Event, SESSION, b"not json"))
            .expect("send");
        assert_eq!(h.serve(&host), StreamEnd::MalformedEvent);
    }

    #[test]
    fn the_stop_flag_ends_a_quiet_connection_promptly() {
        let h = harness(60_000, 100, 8);
        let (_guest, host) = pair();
        h.stop.store(true, Ordering::Relaxed);
        assert_eq!(h.serve(&host), StreamEnd::HostStopped);
    }
}
