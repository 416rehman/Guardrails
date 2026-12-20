// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! After the host accepted the enrolment the helper keeps its connection and sends what the
//! Linux sensor sees. The helper runs in the root namespace of the WSL2 virtual machine, so
//! procfs shows the processes of every distribution and container in it. A frame carries the
//! WSL session id and nothing else the host could take on the guest's word: the host attaches
//! the virtual machine and the distribution from its own record.

use std::convert::Infallible;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use grdr_agents::AgentCatalogue;
use grdr_model::ActionAttempt;
use grdr_schema::limits::load_embedded_limits;
use grdr_sensor_host::{SensorHost, SensorHostConfig};
use grdr_sensor_linux::catalogue::{HarnessCatalogue, HarnessMatchRule};
use grdr_windows_wire::wsl_stream::{WslStreamKind, encode_stream_frame};

use crate::enroll::EnrolledGuest;

const NULL_DEVICE: &str = "/dev/null";
const FRAME_WINDOW: Duration = Duration::from_secs(1);
/// The host counts frames in windows of its own, which can straddle two of ours. Holding to
/// half its budget keeps any host window under it.
const BUDGET_SHARE_DIVISOR: u32 = 2;
const OVERSIZE_FIELD_SHARE: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamFault {
    Limits,
    Catalogue,
    Stdio,
    Link,
}

#[derive(Debug, Clone, Copy)]
struct StreamConfig {
    max_payload: usize,
    frames_per_window: u32,
    heartbeat: Duration,
    poll: Duration,
}

/// Admits at most `limit` frames per one-second window.
struct Pacer {
    window_start: Instant,
    sent: u32,
    limit: u32,
}

impl StreamFault {
    const fn exit_code(self) -> u8 {
        match self {
            Self::Limits => 8,
            Self::Catalogue => 9,
            Self::Stdio => 10,
            Self::Link => 11,
        }
    }

    const fn detail(self) -> &'static str {
        match self {
            Self::Limits => "stream limits are unavailable",
            Self::Catalogue => "the agent catalogue is unavailable",
            Self::Stdio => "cannot detach from the plug-in's standard streams",
            Self::Link => "the connection to the host daemon ended",
        }
    }
}

impl StreamConfig {
    fn from_embedded() -> Result<Self, StreamFault> {
        let limits = load_embedded_limits()
            .map_err(|_| StreamFault::Limits)?
            .endpoint
            .windows_sensor;
        Ok(Self {
            max_payload: limits.wsl_stream_max_payload_bytes,
            frames_per_window: limits
                .wsl_stream_max_frames_per_s
                .checked_div(BUDGET_SHARE_DIVISOR)
                .unwrap_or(1)
                .max(1),
            heartbeat: Duration::from_millis(u64::from(limits.wsl_stream_heartbeat_ms)),
            poll: Duration::from_millis(u64::from(limits.wsl_guest_poll_ms)),
        })
    }
}

impl Pacer {
    fn new(limit: u32, now: Instant) -> Self {
        Self {
            window_start: now,
            sent: 0,
            limit,
        }
    }

    /// `None` when a frame may go now, otherwise how long to wait for the next window.
    fn admit(&mut self, now: Instant) -> Option<Duration> {
        let elapsed = now.saturating_duration_since(self.window_start);
        if elapsed >= FRAME_WINDOW {
            self.window_start = now;
            self.sent = 0;
        }
        if self.sent < self.limit {
            self.sent = self.sent.saturating_add(1);
            return None;
        }
        Some(FRAME_WINDOW.saturating_sub(elapsed))
    }

    fn wait_for_slot(&mut self) {
        while let Some(wait) = self.admit(Instant::now()) {
            std::thread::sleep(wait);
        }
    }
}

pub(crate) fn run(guest: EnrolledGuest) -> ExitCode {
    match stream(guest) {
        Ok(never) => match never {},
        Err(fault) => {
            eprintln!("GRDR-WINSENS-0008: {}", fault.detail());
            ExitCode::from(fault.exit_code())
        }
    }
}

fn stream(mut guest: EnrolledGuest) -> Result<Infallible, StreamFault> {
    detach_stdio()?;
    let config = StreamConfig::from_embedded()?;
    let mut sensors = start_sensors()?;
    let mut pacer = Pacer::new(config.frames_per_window, Instant::now());
    let mut next_heartbeat = Instant::now();
    loop {
        if Instant::now() >= next_heartbeat {
            send(
                &mut guest,
                WslStreamKind::Heartbeat,
                &[],
                &config,
                &mut pacer,
            )?;
            next_heartbeat = Instant::now()
                .checked_add(config.heartbeat)
                .unwrap_or_else(Instant::now);
        }
        let batch = usize::try_from(config.frames_per_window).unwrap_or(usize::MAX);
        for attempt in sensors.poll(batch) {
            if let Some(payload) = event_payload(attempt, config.max_payload) {
                send(
                    &mut guest,
                    WslStreamKind::Event,
                    &payload,
                    &config,
                    &mut pacer,
                )?;
            }
        }
        std::thread::sleep(config.poll);
    }
}

fn send(
    guest: &mut EnrolledGuest,
    kind: WslStreamKind,
    payload: &[u8],
    config: &StreamConfig,
    pacer: &mut Pacer,
) -> Result<(), StreamFault> {
    let frame = encode_stream_frame(kind, guest.session_id, payload, config.max_payload)
        .map_err(|_| StreamFault::Link)?;
    pacer.wait_for_slot();
    guest
        .stream
        .write_all(&frame)
        .and_then(|()| guest.stream.flush())
        .map_err(|_| StreamFault::Link)
}

fn start_sensors() -> Result<SensorHost, StreamFault> {
    let mut config = SensorHostConfig::observe(String::new(), String::new());
    config.linux.catalogue = harness_catalogue()?;
    Ok(SensorHost::start(config))
}

fn harness_catalogue() -> Result<HarnessCatalogue, StreamFault> {
    let agents = AgentCatalogue::embedded().map_err(|_| StreamFault::Catalogue)?;
    Ok(HarnessCatalogue::from_rules(
        agents
            .agents()
            .iter()
            .map(|agent| {
                HarnessMatchRule::comm_exact(
                    &agent.id,
                    &agent.name,
                    agent
                        .routes
                        .binaries
                        .iter()
                        .chain(&agent.routes.wsl_harnesses)
                        .chain(&agent.aliases)
                        .map(String::as_str),
                )
            })
            .collect(),
    ))
}

/// Serialises an event for the stream. An event over the payload budget keeps its identity and
/// loses the middle of its long fields rather than being lost.
fn event_payload(mut attempt: ActionAttempt, max_payload: usize) -> Option<Vec<u8>> {
    let whole = serde_json::to_vec(&attempt).ok()?;
    if whole.len() <= max_payload {
        return Some(whole);
    }
    let keep = max_payload.checked_div(OVERSIZE_FIELD_SHARE).unwrap_or(0);
    truncate_on_char_boundary(&mut attempt.target, keep);
    truncate_on_char_boundary(&mut attempt.summary, keep);
    attempt.secondary_actions.clear();
    attempt.attributes.clear();
    let shortened = serde_json::to_vec(&attempt).ok()?;
    (shortened.len() <= max_payload).then_some(shortened)
}

fn truncate_on_char_boundary(text: &mut String, max_bytes: usize) {
    let mut cut = max_bytes.min(text.len());
    while !text.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    text.truncate(cut);
}

/// The plug-in closes its end of the helper's standard streams once the host accepted the
/// enrolment; the helper then points them at the null device so nothing it prints can fail.
fn detach_stdio() -> Result<(), StreamFault> {
    let null = OpenOptions::new()
        .read(true)
        .write(true)
        .open(NULL_DEVICE)
        .map_err(|_| StreamFault::Stdio)?;
    for target in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        #[allow(
            unsafe_code,
            reason = "Point a standard descriptor at the null device with dup2."
        )]
        // SAFETY: null is an open descriptor and target is one of the three standard descriptors.
        let rc = unsafe { libc::dup2(null.as_raw_fd(), target) };
        if rc < 0 {
            return Err(StreamFault::Stdio);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use grdr_model::{ActionClass, ControlPoint, ProvenanceSource, SpanKind};
    use grdr_windows_wire::wsl_stream::{WSL_STREAM_HEADER_BYTES, decode_stream_header};

    use super::*;

    fn attempt(target: &str) -> ActionAttempt {
        ActionAttempt {
            id: "id-1".to_string(),
            session_id: "agent".to_string(),
            device_id: String::new(),
            device_name: String::new(),
            agent_name: "claude".to_string(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Sensor,
            target: target.to_string(),
            summary: target.to_string(),
            timestamp: jiff::Timestamp::UNIX_EPOCH,
            user_id: None,
            user_display: None,
            turn_index: 0,
            span_id: None,
            parent_span_id: None,
            span_kind: SpanKind::default(),
            duration_ms: 0,
            provenance: ProvenanceSource::Observed,
            secondary_actions: Vec::new(),
            skill_used: None,
            compaction: false,
            workload: None,
            attributes: Default::default(),
        }
    }

    #[test]
    fn an_event_within_the_budget_is_sent_whole() {
        let payload = event_payload(attempt("ls -la"), 16_384).expect("payload");
        let back: ActionAttempt = serde_json::from_slice(&payload).expect("json");
        assert_eq!(back.target, "ls -la");
    }

    #[test]
    fn an_oversized_event_is_shortened_not_lost_and_never_splits_a_character() {
        let long = "é".repeat(20_000);
        let payload = event_payload(attempt(&long), 4_096).expect("payload");
        assert!(payload.len() <= 4_096);
        let back: ActionAttempt = serde_json::from_slice(&payload).expect("json");
        assert_eq!(back.id, "id-1");
        assert!(back.target.len() < long.len());
        assert!(back.target.chars().all(|c| c == 'é'));
    }

    #[test]
    fn an_event_that_cannot_fit_even_shortened_is_dropped() {
        assert!(event_payload(attempt("x"), 16).is_none());
    }

    #[test]
    fn the_pacer_admits_its_budget_then_names_the_wait_for_the_next_window() {
        let start = Instant::now();
        let mut pacer = Pacer::new(2, start);
        assert_eq!(pacer.admit(start), None);
        assert_eq!(pacer.admit(start), None);
        let wait = pacer
            .admit(start + Duration::from_millis(400))
            .expect("wait");
        assert_eq!(wait, Duration::from_millis(600));
        assert_eq!(pacer.admit(start + FRAME_WINDOW), None);
    }

    #[test]
    fn a_heartbeat_frame_names_the_session_and_nothing_else() {
        let bytes = encode_stream_frame(WslStreamKind::Heartbeat, 7, &[], 1024).expect("frame");
        let mut header = [0u8; WSL_STREAM_HEADER_BYTES];
        header.copy_from_slice(&bytes);
        let parsed = decode_stream_header(&header, 1024).expect("header");
        assert_eq!((parsed.session_id, parsed.payload_len), (7, 0));
    }

    #[test]
    fn the_embedded_limits_and_catalogue_build_the_stream_configuration() {
        let config = StreamConfig::from_embedded().expect("limits");
        assert!(config.frames_per_window >= 1);
        assert!(config.heartbeat > config.poll);
        let catalogue = harness_catalogue().expect("catalogue");
        assert!(!catalogue.rules.is_empty());
    }
}
