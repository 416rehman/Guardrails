// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! After the host accepted the enrolment the helper keeps its connection and sends what the
//! Linux sensor sees. The helper runs in the root namespace of the WSL2 virtual machine, so
//! procfs shows the processes of every distribution and container in it. A frame carries the
//! WSL session id and nothing else the host could take on the guest's word: the host attaches
//! the virtual machine and the validated distribution from its own enrolment record.

use std::convert::Infallible;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use grdr_agents::AgentCatalogue;
use grdr_model::ActionAttempt;
use grdr_schema::limits::load_embedded_limits;
use grdr_sensor_host::{SensorCoverage, SensorHost, SensorHostConfig, SensorReport};
use grdr_sensor_linux::catalogue::{HarnessCatalogue, HarnessMatchRule};
use grdr_windows_wire::wsl_stream::{
    GuestHealthState, WslGuestStatus, WslStreamKind, encode_status_payload, encode_stream_frame,
};

use crate::enroll::EnrolledGuest;

const NULL_DEVICE: &str = "/dev/null";
const FRAME_WINDOW: Duration = Duration::from_secs(1);
/// The host counts frames in windows of its own; holding to half its budget leaves headroom.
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
    let mut detached = false;
    match stream(guest, &mut detached) {
        Ok(never) => match never {},
        Err(fault) => {
            if !detached {
                eprintln!("GRDR-WINSENS-0008: {}", fault.detail());
            }
            ExitCode::from(fault.exit_code())
        }
    }
}

fn stream(mut guest: EnrolledGuest, detached: &mut bool) -> Result<Infallible, StreamFault> {
    let config = StreamConfig::from_embedded()?;
    let mut sensors = start_sensors()?;
    detach_stdio()?;
    *detached = true;
    let mut pacer = Pacer::new(config.frames_per_window, Instant::now());
    let mut next_heartbeat = Instant::now();
    let mut guest_dropped = 0u64;
    let mut last_status: Option<WslGuestStatus> = None;
    loop {
        let status = summarize_reports(&sensors.reports(), guest_dropped);
        let status_changed = last_status.as_ref() != Some(&status);
        if Instant::now() >= next_heartbeat || status_changed {
            send(
                &mut guest,
                WslStreamKind::Heartbeat,
                &[],
                &config,
                &mut pacer,
            )?;
            let status_payload = encode_status_payload(&status).map_err(|_| StreamFault::Link)?;
            send(
                &mut guest,
                WslStreamKind::Status,
                &status_payload,
                &config,
                &mut pacer,
            )?;
            last_status = Some(status);
            guest_dropped = 0;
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
            } else {
                guest_dropped = guest_dropped.saturating_add(1);
            }
        }
        std::thread::sleep(config.poll);
    }
}

fn summarize_reports(reports: &[SensorReport], dropped_events: u64) -> WslGuestStatus {
    if reports.is_empty() {
        return WslGuestStatus {
            state: GuestHealthState::Unavailable,
            dropped_events,
            reason: "no guest sensor reported coverage".to_owned(),
        };
    }
    if let Some(report) = reports
        .iter()
        .find(|r| matches!(r.coverage, SensorCoverage::Unavailable(_)))
        && let SensorCoverage::Unavailable(reason) = &report.coverage
    {
        return WslGuestStatus {
            state: GuestHealthState::Unavailable,
            dropped_events,
            reason: format!("{}:{}", report.source, reason.code.as_str()),
        };
    }
    if let Some(report) = reports
        .iter()
        .find(|r| matches!(r.coverage, SensorCoverage::Reduced(_)))
        && let SensorCoverage::Reduced(reason) = &report.coverage
    {
        return WslGuestStatus {
            state: GuestHealthState::Reduced,
            dropped_events,
            reason: format!("{}:{}", report.source, reason.code.as_str()),
        };
    }
    if dropped_events > 0 {
        return WslGuestStatus {
            state: GuestHealthState::Reduced,
            dropped_events,
            reason: "guest events dropped".to_owned(),
        };
    }
    WslGuestStatus {
        state: GuestHealthState::Full,
        dropped_events: 0,
        reason: String::new(),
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
    let null_fd = null.as_raw_fd();
    for target in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        loop {
            #[allow(
                unsafe_code,
                reason = "Point a standard descriptor at the null device with dup2."
            )]
            // SAFETY: null is an open descriptor and target is one of the three standard descriptors.
            let rc = unsafe { libc::dup2(null_fd, target) };
            if rc >= 0 {
                break;
            }
            if std::io::Error::last_os_error().kind() != ErrorKind::Interrupted {
                return Err(StreamFault::Stdio);
            }
        }
    }
    if null_fd <= libc::STDERR_FILENO {
        // Avoid closing stdin/stdout/stderr when `null` aliases one of those descriptors.
        std::mem::forget(null);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use grdr_model::{ActionClass, ControlPoint, ProvenanceSource, SpanKind};
    use grdr_sensor_host::{SensorReason, SensorReasonCode};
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
    fn summarize_reports_surfaces_unavailable_reduced_and_guest_drops() {
        assert_eq!(
            summarize_reports(&[], 0).state,
            GuestHealthState::Unavailable
        );
        let full = vec![SensorReport::new("linux-procfs", SensorCoverage::Full)];
        assert_eq!(summarize_reports(&full, 0).state, GuestHealthState::Full);
        assert_eq!(summarize_reports(&full, 2).state, GuestHealthState::Reduced);
        assert_eq!(summarize_reports(&full, 2).dropped_events, 2);

        let degraded = vec![SensorReport::new(
            "linux-ebpf",
            SensorCoverage::Unavailable(SensorReason::new(SensorReasonCode::PollFailed)),
        )];
        let status = summarize_reports(&degraded, 0);
        assert_eq!(status.state, GuestHealthState::Unavailable);
        assert!(status.reason.contains("linux-ebpf:poll_failed"));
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
