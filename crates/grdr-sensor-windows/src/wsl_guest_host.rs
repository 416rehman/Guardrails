// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use grdr_model::ActionAttempt;
use grdr_schema::limits::EndpointWindowsSensorLimits;

use crate::WindowsSensorError;
use crate::brand_config::load_windows_brand_config;
use crate::sensor_limits::windows_sensor_limits;
use crate::win_wsl_host::WslEnrollPipeServer;
use crate::win_wsl_listener::{WslGuestListener, hyperv_sockets_available, register_guest_service};
use crate::wsl_event_queue::WslEventQueue;
use crate::wsl_guest_session::{
    ConnectionBudget, GuestConnection, GuestServices, HandshakeBackoff, WslEnrollmentEvent,
    serve_connection,
};
use crate::wsl_registry::{RegistryBudget, WslGuestCoverage, WslGuestRegistry};
use crate::wsl_stream::{DeviceStamp, GuestStreamPolicy};
use crate::wsl_tokens::WslEnrollmentTokenStore;

const TOKEN_RANDOM_BYTES: usize = 32;
const REFUSAL_REASON_MAX_BYTES: usize = 128;
const FAILED_AUTH_BASE_DELAY: Duration = Duration::from_millis(50);
const FAILED_AUTH_MAX_DELAY: Duration = Duration::from_millis(250);

/// Where guest connections come from: the Hyper-V socket listener in production.
pub trait GuestAcceptor: Sync {
    /// Waits up to `wait` for one guest connection.
    fn accept(&self, wait: Duration) -> Option<GuestConnection>;
}

/// Whether this host can serve WSL guests.
pub enum WslHostStart {
    Running(WslGuestHost),
    /// The host has no Hyper-V sockets, so no WSL2 guest can reach it and none needs coverage.
    NoGuestsPossible,
}

/// The host side of WSL2 guest telemetry: the enrolment pipe the plug-in asks for tokens, the
/// Hyper-V socket guests connect to, the registry that says which guests are covered and the
/// queue their events wait in for the sensor poll.
pub struct WslGuestHost {
    shared: Arc<HostShared>,
    stop: Arc<AtomicBool>,
    pipe_name: String,
    pipe_thread: Option<JoinHandle<()>>,
    guest_thread: Option<JoinHandle<()>>,
}

struct RefusalState {
    count: u64,
    last_reason: Option<String>,
    last_at: Option<Instant>,
}

struct RefusalRecord {
    state: Mutex<RefusalState>,
    recovery_window: Duration,
}

struct HostShared {
    store: WslEnrollmentTokenStore,
    registry: WslGuestRegistry,
    queue: WslEventQueue,
    refusals: RefusalRecord,
    device: DeviceStamp,
    policy: GuestStreamPolicy,
    max_connections: usize,
    max_connections_per_vm: usize,
    pipe_poll: Duration,
}

impl RefusalRecord {
    fn new(recovery_window: Duration) -> Self {
        Self {
            state: Mutex::new(RefusalState {
                count: 0,
                last_reason: None,
                last_at: None,
            }),
            recovery_window,
        }
    }

    fn record(&self, reason: &str, now: Instant) {
        let mut trimmed = reason.to_owned();
        if trimmed.len() > REFUSAL_REASON_MAX_BYTES {
            let mut cut = REFUSAL_REASON_MAX_BYTES;
            while !trimmed.is_char_boundary(cut) {
                cut = cut.saturating_sub(1);
            }
            trimmed.truncate(cut);
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state
            .last_at
            .is_some_and(|at| now.saturating_duration_since(at) >= self.recovery_window)
        {
            state.count = 0;
        }
        state.count = state.count.saturating_add(1);
        state.last_reason = Some(trimmed);
        state.last_at = Some(now);
    }

    fn snapshot(&self, now: Instant) -> (u64, Option<String>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state
            .last_at
            .is_some_and(|at| now.saturating_duration_since(at) >= self.recovery_window)
        {
            state.count = 0;
            state.last_reason = None;
            state.last_at = None;
        }
        (state.count, state.last_reason.clone())
    }
}

impl WslGuestHost {
    /// Binds the enrolment pipe and the Hyper-V socket of this installation and starts
    /// serving. Needs the privileges of the daemon service.
    pub fn start(device: DeviceStamp) -> Result<WslHostStart, WindowsSensorError> {
        if !hyperv_sockets_available() {
            return Ok(WslHostStart::NoGuestsPossible);
        }
        let brand = load_windows_brand_config()?;
        register_guest_service(brand.wsl_vsock_port, &brand.product_name)?;
        let listener = WslGuestListener::bind(brand.wsl_vsock_port)?;
        let pipe = WslEnrollPipeServer::bind_default_system_pipe()?;
        Self::start_with(pipe, listener, device).map(WslHostStart::Running)
    }

    pub(crate) fn start_with<A>(
        pipe: WslEnrollPipeServer,
        acceptor: A,
        device: DeviceStamp,
    ) -> Result<Self, WindowsSensorError>
    where
        A: GuestAcceptor + Send + 'static,
    {
        let limits = windows_sensor_limits()?;
        let per_session = limits
            .wsl_stream_queue_events
            .checked_div(limits.wsl_guest_max_connections.max(1))
            .unwrap_or(1)
            .max(1);
        let shared = Arc::new(HostShared {
            store: WslEnrollmentTokenStore::new()?,
            registry: WslGuestRegistry::new(RegistryBudget {
                heartbeat_timeout: Duration::from_millis(u64::from(
                    limits.wsl_stream_heartbeat_timeout_ms,
                )),
                retention: Duration::from_secs(limits.wsl_guest_gap_retention_s),
                max_guests: limits
                    .wsl_guest_max_connections
                    .saturating_add(limits.wsl_max_pending_tokens),
            }),
            queue: WslEventQueue::with_per_session(limits.wsl_stream_queue_events, per_session),
            refusals: RefusalRecord::new(
                Duration::from_millis(u64::from(limits.wsl_stream_heartbeat_timeout_ms))
                    .saturating_mul(2),
            ),
            device,
            policy: stream_policy(limits),
            max_connections: limits.wsl_guest_max_connections,
            max_connections_per_vm: limits.wsl_guest_max_connections_per_vm,
            pipe_poll: Duration::from_millis(u64::from(limits.wsl_pipe_poll_ms)),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let pipe_name = pipe.dacl_spec().pipe_name.clone();
        let pipe_thread = spawn_named("grdr-wsl-enrol-pipe", {
            let (shared, stop) = (Arc::clone(&shared), Arc::clone(&stop));
            move || serve_enrolment_pipe(&pipe, &shared, &stop)
        })?;
        let guest_thread = spawn_named("grdr-wsl-guests", {
            let (shared, stop) = (Arc::clone(&shared), Arc::clone(&stop));
            move || serve_guest_streams(&acceptor, &shared, &stop)
        })?;
        Ok(Self {
            shared,
            stop,
            pipe_name,
            pipe_thread: Some(pipe_thread),
            guest_thread: Some(guest_thread),
        })
    }

    /// Takes up to `max` guest events fairly across sessions, ready for the engine.
    pub fn drain_events(&self, max: usize) -> Vec<ActionAttempt> {
        self.shared.queue.drain(max)
    }

    /// Which guests are covered now and which are missing, and why.
    pub fn coverage(&self) -> Vec<WslGuestCoverage> {
        self.shared.registry.coverage(Instant::now())
    }

    /// Refused guest handshakes seen by this host and the latest refusal reason.
    pub fn refusals(&self) -> (u64, Option<String>) {
        self.shared.refusals.snapshot(Instant::now())
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Retry waking ConnectNamedPipe until the pipe thread exits so ERROR_PIPE_BUSY or a
        // loop transition cannot leave stop_and_join blocked indefinitely.
        if let Some(pipe_thread) = self.pipe_thread.take() {
            let deadline = Instant::now()
                .checked_add(self.shared.policy.frame_deadline.saturating_mul(2))
                .unwrap_or_else(Instant::now);
            while !pipe_thread.is_finished() {
                drop(
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(&self.pipe_name),
                );
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(self.shared.pipe_poll);
            }
            if pipe_thread.is_finished() {
                let _ = pipe_thread.join();
            }
        }
        if let Some(guest_thread) = self.guest_thread.take() {
            let _ = guest_thread.join();
        }
    }
}

impl Drop for WslGuestHost {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn stream_policy(limits: &EndpointWindowsSensorLimits) -> GuestStreamPolicy {
    GuestStreamPolicy {
        max_payload: limits.wsl_stream_max_payload_bytes,
        max_frames_per_s: limits.wsl_stream_max_frames_per_s,
        heartbeat_timeout: Duration::from_millis(u64::from(limits.wsl_stream_heartbeat_timeout_ms)),
        frame_deadline: Duration::from_millis(u64::from(limits.wsl_guest_io_timeout_ms)),
    }
}

fn spawn_named(
    name: &str,
    work: impl FnOnce() + Send + 'static,
) -> Result<JoinHandle<()>, WindowsSensorError> {
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(work)
        .map_err(|err| WindowsSensorError::Enroll(format!("cannot start `{name}`: {err}")))
}

fn serve_enrolment_pipe(pipe: &WslEnrollPipeServer, shared: &HostShared, stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        if keep_one_token_ready(&shared.store).is_err() {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(shared.pipe_poll);
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let mut prepared_session = None;
        let outcome = pipe.dispense_one_with_hook(&shared.store, |session| {
            prepared_session = Some(session);
            shared.registry.expect_guest(session, Instant::now());
        });
        match outcome {
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => {
                if let Some(session) = prepared_session {
                    shared.registry.cancel_expected(session);
                }
                if !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(shared.pipe_poll);
                }
            }
        }
    }
}

fn keep_one_token_ready(store: &WslEnrollmentTokenStore) -> Result<(), WindowsSensorError> {
    if store.pending_count() > 0 || store.available_slots() == 0 {
        return Ok(());
    }
    let mut random = zeroize::Zeroizing::new([0u8; TOKEN_RANDOM_BYTES]);
    grdr_crypto::fill_random(&mut *random)
        .map_err(|err| WindowsSensorError::Enroll(format!("token randomness: {err}")))?;
    let mut token =
        zeroize::Zeroizing::new(Vec::with_capacity(TOKEN_RANDOM_BYTES.saturating_mul(2)));
    for byte in random.iter() {
        use std::io::Write;
        let _ = write!(&mut *token, "{byte:02x}");
    }
    store.register_token(std::mem::take(&mut *token))
}

/// Accepts guests until the stop flag is set, keeping pre-auth handshakes separate from
/// authenticated stream slots. Valid tokens sharing a utility VM's `vm_id` are never locked out
/// before reading; repeated failures trigger a bounded post-release delay instead.
fn serve_guests<A, F>(
    acceptor: &A,
    services: &GuestServices<'_>,
    handshake_budget: &ConnectionBudget,
    stream_budget: &ConnectionBudget,
    backoff: &HandshakeBackoff,
    on_event: &F,
) where
    A: GuestAcceptor,
    F: Fn(WslEnrollmentEvent) + Sync,
{
    std::thread::scope(|scope| {
        while !services.stop.load(Ordering::Relaxed) {
            let Some(connection) = acceptor.accept(services.policy.frame_deadline) else {
                continue;
            };
            let handshake_permit = match handshake_budget.admit(&connection.vm_id) {
                Ok(permit) => permit,
                Err(reason) => {
                    on_event(WslEnrollmentEvent::Refused(reason.to_string()));
                    continue;
                }
            };
            scope.spawn(move || {
                serve_connection(
                    &connection,
                    handshake_permit,
                    stream_budget,
                    backoff,
                    services,
                    on_event,
                );
            });
        }
    });
}

fn serve_guest_streams<A: GuestAcceptor>(acceptor: &A, shared: &HostShared, stop: &AtomicBool) {
    let handshake_budget =
        ConnectionBudget::new(shared.max_connections, shared.max_connections_per_vm);
    let stream_budget =
        ConnectionBudget::new(shared.max_connections, shared.max_connections_per_vm);
    let backoff = HandshakeBackoff::new(
        shared.max_connections.saturating_mul(8),
        FAILED_AUTH_BASE_DELAY,
        FAILED_AUTH_MAX_DELAY.min(shared.policy.frame_deadline),
        shared.policy.heartbeat_timeout.saturating_mul(2),
        shared.max_connections,
    );
    let services = GuestServices {
        store: &shared.store,
        registry: &shared.registry,
        queue: &shared.queue,
        device: &shared.device,
        policy: &shared.policy,
        stop,
    };
    serve_guests(
        acceptor,
        &services,
        &handshake_budget,
        &stream_budget,
        &backoff,
        &|event| {
            if let WslEnrollmentEvent::Refused(reason) = event {
                shared.refusals.record(&reason, Instant::now());
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    use grdr_windows_wire::wsl_frame::{WSL_ACK_ACCEPTED, WslFrame, encode_wsl_frame};
    use grdr_windows_wire::wsl_stream::{WslStreamKind, encode_stream_frame};

    use super::*;
    use crate::wsl_event_queue::fixtures::attempt;
    use crate::wsl_registry::{WslGuestGap, WslGuestHealth};

    const SESSION: u32 = 9;
    const PAYLOAD_MAX: usize = 4096;

    struct LoopbackAcceptor(TcpListener);

    impl GuestAcceptor for LoopbackAcceptor {
        fn accept(&self, wait: Duration) -> Option<GuestConnection> {
            let deadline = Instant::now().checked_add(wait)?;
            loop {
                if let Ok((stream, _)) = self.0.accept() {
                    stream.set_nonblocking(false).ok()?;
                    return Some(GuestConnection {
                        stream,
                        vm_id: "loopback-vm".to_string(),
                    });
                }
                if Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    fn started_host(tag: &str) -> (WslGuestHost, String, std::net::SocketAddr) {
        let name = format!(r"\\.\pipe\grdr-wsl-host-test-{tag}-{}", std::process::id());
        let sid = crate::win_amsi_lineage::current_process_owner_sid().expect("owner sid");
        let pipe = WslEnrollPipeServer::bind_user_pipe(&name, &sid).expect("bind pipe");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let device = DeviceStamp {
            device_id: "host-device".into(),
            device_name: "host".into(),
        };
        let host =
            WslGuestHost::start_with(pipe, LoopbackAcceptor(listener), device).expect("start host");
        (host, name, addr)
    }

    fn fetch_token(pipe_name: &str, session: u32) -> Vec<u8> {
        let mut pipe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(pipe_name)
            .expect("open pipe");
        pipe.write_all(&session.to_le_bytes())
            .expect("send session");
        let mut buf = [0u8; 256];
        let read = pipe.read(&mut buf).expect("read token");
        buf[..read].to_vec()
    }

    fn only_coverage(host: &WslGuestHost) -> WslGuestCoverage {
        let mut all = host.coverage();
        assert_eq!(all.len(), 1, "{all:?}");
        all.remove(0)
    }

    fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        let started = Instant::now();
        while !done() {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "timed out waiting for {what}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_guest_heartbeat_clears_the_gap_and_its_events_reach_the_sensor_poll() {
        let (host, pipe_name, addr) = started_host("stream");

        let token = fetch_token(&pipe_name, SESSION);
        let expected = only_coverage(&host);
        assert_eq!(expected.guest, format!("session-{SESSION}"));
        assert_eq!(
            expected.health,
            WslGuestHealth::Missing(WslGuestGap::AwaitingEnrolment)
        );

        let mut guest = TcpStream::connect(addr).expect("connect");
        let enrolment = encode_wsl_frame(&WslFrame {
            session_id: SESSION,
            pid_namespace: 1,
            distro: "Ubuntu",
            payload: &token,
        })
        .expect("encode");
        guest.write_all(&enrolment).expect("enrol");
        let mut ack = [0u8; 1];
        guest.read_exact(&mut ack).expect("ack");
        assert_eq!(ack[0], WSL_ACK_ACCEPTED);
        wait_until("enrolment", || only_coverage(&host).guest == "Ubuntu");
        assert_eq!(
            only_coverage(&host).health,
            WslGuestHealth::Missing(WslGuestGap::AwaitingHeartbeat)
        );

        let json = serde_json::to_vec(&attempt("e1")).expect("json");
        for (kind, payload) in [
            (WslStreamKind::Heartbeat, Vec::new()),
            (WslStreamKind::Event, json),
        ] {
            let frame = encode_stream_frame(kind, SESSION, &payload, PAYLOAD_MAX).expect("frame");
            guest.write_all(&frame).expect("send");
        }
        wait_until("the heartbeat", || {
            only_coverage(&host).health == WslGuestHealth::Streaming
        });
        wait_until("the event", || {
            let events = host.drain_events(10);
            events.first().is_some_and(|event| {
                event.device_id == "host-device"
                    && event.attributes.get("wsl.distro").map(String::as_str) == Some("Ubuntu")
            })
        });

        drop(guest);
        wait_until("the gap after the guest left", || {
            matches!(
                only_coverage(&host).health,
                WslGuestHealth::Missing(WslGuestGap::Ended(_))
            )
        });
    }

    #[test]
    fn a_guest_without_a_token_the_plugin_handed_out_never_streams_and_refusal_is_recorded() {
        let (host, _pipe_name, addr) = started_host("forged");
        let mut guest = TcpStream::connect(addr).expect("connect");
        let enrolment = encode_wsl_frame(&WslFrame {
            session_id: SESSION,
            pid_namespace: 1,
            distro: "Evil",
            payload: b"not-a-token",
        })
        .expect("encode");
        guest.write_all(&enrolment).expect("send");
        let mut ack = [0u8; 1];
        guest.read_exact(&mut ack).expect("ack");
        assert_ne!(ack[0], WSL_ACK_ACCEPTED);
        let frame = encode_stream_frame(WslStreamKind::Heartbeat, SESSION, b"", PAYLOAD_MAX)
            .expect("frame");
        let _ = guest.write_all(&frame);
        wait_until("refusal recorded", || host.refusals().0 >= 1);
        assert!(host.coverage().is_empty());
        assert!(host.drain_events(10).is_empty());
    }

    #[test]
    fn refusal_record_resets_after_clean_recovery_window() {
        let t0 = Instant::now();
        let refusals = RefusalRecord::new(Duration::from_secs(10));
        refusals.record("bad token", t0);
        assert_eq!(refusals.snapshot(t0).0, 1);
        assert_eq!(
            refusals.snapshot(t0 + Duration::from_secs(9)).1.as_deref(),
            Some("bad token")
        );
        assert_eq!(refusals.snapshot(t0 + Duration::from_secs(10)), (0, None));
        refusals.record("again", t0 + Duration::from_secs(11));
        assert_eq!(
            refusals.snapshot(t0 + Duration::from_secs(11)),
            (1, Some("again".into()))
        );
    }
}
