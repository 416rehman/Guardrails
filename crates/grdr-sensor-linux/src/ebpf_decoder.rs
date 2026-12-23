// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use jiff::Timestamp;

use grdr_model::log_safe::sanitize_log_fragment;
use grdr_model::{ActionAttempt, ActionClass, ControlPoint};
use grdr_ports::{SensorEvent, SensorProcessMetadata};

use crate::SensorError;
use crate::catalogue::HarnessCatalogue;
use crate::ebpf_wire::{
    DecodedPayload, DecodedRingEvent, counter_skipped, decode_raw_frame, split_seq,
};
use crate::kernel_abi::{OPEN_ACCESS_MODE_MASK, RingEventKind, RingbufChannel};

const CGROUP_SESSION_PREFIX: &str = "sess-cg-";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RingbufDecoderStats {
    pub decoded_frames: u64,
    pub rejected_frames: u64,
    pub lost_events_by_channel: BTreeMap<RingbufChannel, u64>,
    pub last_counter_by_source: BTreeMap<(RingbufChannel, u32), u64>,
    pub seq_gaps: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RingbufDecoder {
    stats: RingbufDecoderStats,
    boot_wall_offset_override: Option<i128>,
}

pub trait LinuxEventSource {
    fn poll_raw_frames(&mut self, max_frames: usize) -> Result<Vec<Vec<u8>>, SensorError>;
}

impl RingbufDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub const fn with_boot_wall_offset_ns(mut self, offset_ns: i128) -> Self {
        self.boot_wall_offset_override = Some(offset_ns);
        self
    }

    pub fn event_timestamp(&self, monotonic_ns: u64) -> Timestamp {
        let offset = self
            .boot_wall_offset_override
            .or_else(current_boot_wall_offset_ns);
        kernel_monotonic_to_wall(monotonic_ns, offset)
    }

    pub fn stats(&self) -> &RingbufDecoderStats {
        &self.stats
    }

    pub fn decode_frame(&mut self, frame: &[u8]) -> Result<DecodedRingEvent, SensorError> {
        let decoded = decode_raw_frame(frame).inspect_err(|_| {
            self.stats.rejected_frames = self.stats.rejected_frames.saturating_add(1);
        })?;

        let (cpu, counter) = split_seq(decoded.header.seq);
        let previous = self
            .stats
            .last_counter_by_source
            .insert((decoded.header.channel, cpu), counter);
        if previous.is_some_and(|prev| counter_skipped(prev, counter)) {
            self.stats.seq_gaps = self.stats.seq_gaps.saturating_add(1);
        }
        self.stats.decoded_frames = self.stats.decoded_frames.saturating_add(1);

        if let DecodedPayload::Health {
            channel,
            dropped_events,
            ..
        } = decoded.payload
        {
            let entry = self
                .stats
                .lost_events_by_channel
                .entry(channel)
                .or_insert(0);
            *entry = entry.saturating_add(dropped_events);
        }

        Ok(decoded)
    }

    pub fn to_action_attempt(
        &self,
        event: &DecodedRingEvent,
        device_id: &str,
        device_name: &str,
        catalogue: &HarnessCatalogue,
    ) -> ActionAttempt {
        self.to_sensor_event(event, device_id, device_name, catalogue)
            .attempt
    }

    pub fn to_sensor_event(
        &self,
        event: &DecodedRingEvent,
        device_id: &str,
        device_name: &str,
        catalogue: &HarnessCatalogue,
    ) -> SensorEvent {
        let hdr = event.header;
        let ts = self.event_timestamp(hdr.timestamp_ns);
        let pid = (hdr.tgid != 0).then_some(hdr.tgid);
        let uid = (hdr.uid != u32::MAX).then_some(hdr.uid);

        match &event.payload {
            DecodedPayload::Execve {
                cgroup_id,
                comm,
                filename,
                argv_preview,
                ..
            } => {
                let safe_comm = sanitize_log_fragment(comm, 64);
                let safe_file = sanitize_log_fragment(filename, 256);
                let safe_argv = sanitize_log_fragment(argv_preview, 512);
                let argv: Vec<String> = safe_argv
                    .split_whitespace()
                    .map(ToString::to_string)
                    .collect();
                let agent_name = catalogue
                    .match_process(&safe_comm, &argv, Some(&safe_file), &[])
                    .unwrap_or_else(|| {
                        if safe_comm.trim().is_empty() {
                            "linux-process".into()
                        } else {
                            safe_comm.clone()
                        }
                    });
                let target = if safe_argv.is_empty() {
                    safe_file
                } else {
                    safe_argv
                };
                let executable_path = (!filename.is_empty()
                    && !filename.chars().any(char::is_control))
                .then(|| filename.clone());
                SensorEvent::from_attempt(ActionAttempt {
                    id: format!("att-ebpf-{}", hdr.seq),
                    session_id: cgroup_session_id(*cgroup_id),
                    device_id: device_id.to_string(),
                    device_name: device_name.to_string(),
                    agent_name,
                    action_class: ActionClass::Exec,
                    control_point: ControlPoint::Sensor,
                    target,
                    summary: format!(
                        "eBPF execve tgid={} uid={} comm={} verdict={:?}",
                        hdr.tgid, hdr.uid, safe_comm, hdr.verdict
                    ),
                    timestamp: ts,
                    ..Default::default()
                })
                .with_meta(SensorProcessMetadata {
                    pid,
                    uid,
                    cgroup_id: (*cgroup_id != 0).then_some(*cgroup_id),
                    executable_path,
                    ..SensorProcessMetadata::default()
                })
            }
            DecodedPayload::FileOp {
                op,
                flags,
                cgroup_id,
                path,
                target_path,
                ..
            } => {
                let action_class = match (hdr.kind, op) {
                    (RingEventKind::FileUnlink, _) | (_, 2) => ActionClass::FileDelete,
                    (RingEventKind::FileRename, _) | (_, 1) => ActionClass::FileWrite,
                    _ if (flags & OPEN_ACCESS_MODE_MASK) != 0 => ActionClass::FileWrite,
                    _ => ActionClass::FileRead,
                };
                let safe_path = sanitize_log_fragment(path, 256);
                let safe_target_path = sanitize_log_fragment(target_path, 256);
                let target = if safe_target_path.is_empty() {
                    safe_path
                } else {
                    format!("{safe_path} -> {safe_target_path}")
                };
                SensorEvent::from_attempt(ActionAttempt {
                    id: format!("att-ebpf-{}", hdr.seq),
                    session_id: cgroup_session_id(*cgroup_id),
                    device_id: device_id.to_string(),
                    device_name: device_name.to_string(),
                    agent_name: "linux-ebpf".into(),
                    action_class,
                    control_point: ControlPoint::Sensor,
                    target,
                    summary: format!(
                        "eBPF file tgid={} op={op} verdict={:?}",
                        hdr.tgid, hdr.verdict
                    ),
                    timestamp: ts,
                    ..Default::default()
                })
                .with_meta(SensorProcessMetadata {
                    pid,
                    uid,
                    cgroup_id: (*cgroup_id != 0).then_some(*cgroup_id),
                    ..SensorProcessMetadata::default()
                })
            }
            DecodedPayload::NetOp {
                op,
                port,
                cgroup_id,
                addr,
                ..
            } => SensorEvent::from_attempt(ActionAttempt {
                id: format!("att-ebpf-{}", hdr.seq),
                session_id: cgroup_session_id(*cgroup_id),
                device_id: device_id.to_string(),
                device_name: device_name.to_string(),
                agent_name: "linux-ebpf".into(),
                action_class: ActionClass::NetConnect,
                control_point: ControlPoint::Sensor,
                target: format!("{addr}:{port}"),
                summary: format!(
                    "eBPF net tgid={} op={op} verdict={:?}",
                    hdr.tgid, hdr.verdict
                ),
                timestamp: ts,
                ..Default::default()
            })
            .with_meta(SensorProcessMetadata {
                pid,
                uid,
                cgroup_id: (*cgroup_id != 0).then_some(*cgroup_id),
                ..SensorProcessMetadata::default()
            }),
            DecodedPayload::Ipc {
                op,
                target_pid,
                prev_uid,
                next_uid,
                cgroup_id,
                detail,
            } => SensorEvent::from_attempt(ActionAttempt {
                id: format!("att-ebpf-{}", hdr.seq),
                session_id: cgroup_session_id(*cgroup_id),
                device_id: device_id.to_string(),
                device_name: device_name.to_string(),
                agent_name: "linux-ebpf".into(),
                action_class: ActionClass::Elevate,
                control_point: ControlPoint::Sensor,
                target: format!("pid:{target_pid}:{}", sanitize_log_fragment(detail, 128)),
                summary: format!(
                    "eBPF ipc op={op} uid={prev_uid}->{next_uid} verdict={:?}",
                    hdr.verdict
                ),
                timestamp: ts,
                ..Default::default()
            })
            .with_meta(SensorProcessMetadata {
                pid,
                uid,
                cgroup_id: (*cgroup_id != 0).then_some(*cgroup_id),
                ..SensorProcessMetadata::default()
            }),
            DecodedPayload::ProcExit => SensorEvent::from_attempt(ActionAttempt {
                id: format!("att-ebpf-{}", hdr.seq),
                session_id: format!("sess-tgid-{}", hdr.tgid),
                device_id: device_id.to_string(),
                device_name: device_name.to_string(),
                agent_name: "linux-ebpf".into(),
                action_class: ActionClass::Exec,
                control_point: ControlPoint::Sensor,
                target: format!("exit:tgid:{}", hdr.tgid),
                summary: format!("eBPF proc_exit tgid={}", hdr.tgid),
                timestamp: ts,
                ..Default::default()
            })
            .with_meta(SensorProcessMetadata {
                pid,
                uid,
                ..SensorProcessMetadata::default()
            }),
            DecodedPayload::Health {
                channel,
                ring_utilization_permille,
                dropped_events,
            } => SensorEvent::from_attempt(ActionAttempt {
                id: format!("att-ebpf-health-{}", hdr.seq),
                session_id: "sensor-health".into(),
                device_id: device_id.to_string(),
                device_name: device_name.to_string(),
                agent_name: "grdr-sensor-linux".into(),
                action_class: ActionClass::Exec,
                control_point: ControlPoint::Sensor,
                target: format!("ringbuf-loss:{channel:?}"),
                summary: format!(
                    "ringbuf drop telemetry channel={channel:?} dropped={dropped_events} util={ring_utilization_permille}permille"
                ),
                timestamp: ts,
                ..Default::default()
            }),
        }
    }
}

/// The session id the kernel events of one cgroup carry.
pub fn cgroup_session_id(cgroup_id: u64) -> String {
    format!("{CGROUP_SESSION_PREFIX}{cgroup_id}")
}

/// The cgroup a [`cgroup_session_id`] names, or `None` for any other session id.
pub fn session_cgroup_id(session_id: &str) -> Option<u64> {
    session_id.strip_prefix(CGROUP_SESSION_PREFIX)?.parse().ok()
}

/// Computes `wall_now_ns - monotonic_now_ns` so `bpf_ktime_get_ns()` frames convert to Unix wall time.
pub fn current_boot_wall_offset_ns() -> Option<i128> {
    #[cfg(target_os = "linux")]
    {
        let mono = crate::kernel_clock::monotonic_ns().ok()?;
        let wall = Timestamp::now().as_nanosecond();
        wall.checked_sub(i128::from(mono))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Converts a `CLOCK_MONOTONIC` kernel timestamp to Unix wall time using `boot_wall_offset_ns`.
pub fn kernel_monotonic_to_wall(monotonic_ns: u64, boot_wall_offset_ns: Option<i128>) -> Timestamp {
    if let Some(offset) = boot_wall_offset_ns
        && let Some(wall_ns) = offset.checked_add(i128::from(monotonic_ns))
        && let Ok(ts) = Timestamp::from_nanosecond(wall_ns)
    {
        return ts;
    }
    Timestamp::now()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::{HarnessMatchKind, HarnessMatchRule};
    use crate::ebpf_wire::{RING_EVENT_HEADER_LEN, RING_EVENT_MAGIC, RING_EVENT_VERSION};
    use crate::kernel_abi::shared::wire::SEQ_CPU_BITS;

    fn make_frame(kind: u16, channel: u8, seq: u64, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(RING_EVENT_HEADER_LEN.saturating_add(payload.len()));
        frame.extend_from_slice(&RING_EVENT_MAGIC);
        frame.extend_from_slice(&RING_EVENT_VERSION.to_le_bytes());
        frame.extend_from_slice(&kind.to_le_bytes());
        frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        frame.push(2);
        frame.push(channel);
        frame.extend_from_slice(&0u32.to_le_bytes());
        frame.extend_from_slice(&seq.to_le_bytes());
        frame.extend_from_slice(&1_700_000_000_000_000_000u64.to_le_bytes());
        let tgid_pid = (333u64 << 32) | 333u64;
        frame.extend_from_slice(&tgid_pid.to_le_bytes());
        let uid_gid = (1000u64 << 32) | 1000u64;
        frame.extend_from_slice(&uid_gid.to_le_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn decodes_ringbuf_exec_and_tracks_loss_counters() {
        let mut exec_payload = Vec::new();
        exec_payload.extend_from_slice(&100u32.to_le_bytes());
        exec_payload.extend_from_slice(&[0u8; 16]);
        exec_payload.extend_from_slice(&99u64.to_le_bytes());
        exec_payload.push(6);
        exec_payload.extend_from_slice(&12u16.to_le_bytes());
        exec_payload.extend_from_slice(&10u16.to_le_bytes());
        exec_payload.extend_from_slice(b"runner");
        exec_payload.extend_from_slice(b"/usr/bin/git");
        exec_payload.extend_from_slice(b"git status");
        let exec_frame = make_frame(1, 0, 1 << SEQ_CPU_BITS, &exec_payload);

        let mut health_payload = Vec::new();
        health_payload.push(1);
        health_payload.extend_from_slice(&800u16.to_le_bytes());
        health_payload.extend_from_slice(&0x3FFu32.to_le_bytes());
        health_payload.extend_from_slice(&42u64.to_le_bytes());
        let health_frame = make_frame(11, 4, 1 << SEQ_CPU_BITS, &health_payload);

        let catalogue = HarnessCatalogue::from_rules(vec![HarnessMatchRule {
            id: "test-agent".into(),
            display_name: "Test Agent".into(),
            kind: HarnessMatchKind::CommExact,
            patterns: vec!["runner".into()],
        }]);
        let mut decoder = RingbufDecoder::new();
        let ev1 = decoder.decode_frame(&exec_frame).unwrap();
        let att1 = decoder.to_action_attempt(&ev1, "dev-1", "linux-box", &catalogue);
        assert_eq!(att1.agent_name, "test-agent");
        assert_eq!(att1.session_id, "sess-cg-99");
        assert_eq!(att1.action_class, ActionClass::Exec);
        assert_eq!(att1.target, "git status");

        let ev2 = decoder.decode_frame(&health_frame).unwrap();
        let att2 = decoder.to_action_attempt(&ev2, "dev-1", "linux-box", &catalogue);
        assert!(att2.target.contains("ringbuf-loss:File"));
        assert_eq!(decoder.stats().seq_gaps, 0);

        let exec_gap = make_frame(1, 0, 3 << SEQ_CPU_BITS, &exec_payload);
        let _ = decoder.decode_frame(&exec_gap).unwrap();
        assert_eq!(decoder.stats().seq_gaps, 1);
        assert_eq!(
            decoder
                .stats()
                .lost_events_by_channel
                .get(&RingbufChannel::File),
            Some(&42)
        );
    }

    #[test]
    fn converts_monotonic_kernel_timestamps_and_classifies_file_open_flags() {
        let boot_offset = 1_750_000_000_000_000_000i128;
        let mut decoder = RingbufDecoder::new().with_boot_wall_offset_ns(boot_offset);
        let catalogue = HarnessCatalogue::empty();

        let make_file_frame = |seq: u64, flags: u32, mono_ns: u64| {
            let mut payload = Vec::new();
            payload.push(0);
            payload.extend_from_slice(&flags.to_le_bytes());
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(&7u64.to_le_bytes());
            payload.extend_from_slice(&8u64.to_le_bytes());
            payload.extend_from_slice(&99u64.to_le_bytes());
            payload.extend_from_slice(&10u16.to_le_bytes());
            payload.extend_from_slice(&0u16.to_le_bytes());
            payload.extend_from_slice(b"/tmp/a.txt");
            let mut frame = Vec::with_capacity(RING_EVENT_HEADER_LEN.saturating_add(payload.len()));
            frame.extend_from_slice(&RING_EVENT_MAGIC);
            frame.extend_from_slice(&RING_EVENT_VERSION.to_le_bytes());
            frame.extend_from_slice(&2u16.to_le_bytes());
            frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
            frame.push(0);
            frame.push(1);
            frame.extend_from_slice(&0u32.to_le_bytes());
            frame.extend_from_slice(&seq.to_le_bytes());
            frame.extend_from_slice(&mono_ns.to_le_bytes());
            frame.extend_from_slice(&((100u64 << 32) | 100u64).to_le_bytes());
            frame.extend_from_slice(&((1000u64 << 32) | 1000u64).to_le_bytes());
            frame.extend_from_slice(&payload);
            frame
        };

        let read_ev = decoder
            .decode_frame(&make_file_frame(1 << SEQ_CPU_BITS, 0, 5_000_000_000))
            .unwrap();
        let read_att = decoder.to_action_attempt(&read_ev, "dev-1", "box", &catalogue);
        assert_eq!(read_att.action_class, ActionClass::FileRead);
        assert_eq!(
            read_att.timestamp.as_nanosecond(),
            boot_offset + 5_000_000_000
        );

        let write_ev = decoder
            .decode_frame(&make_file_frame(2 << SEQ_CPU_BITS, 1, 6_000_000_000))
            .unwrap();
        let write_att = decoder.to_action_attempt(&write_ev, "dev-1", "box", &catalogue);
        assert_eq!(write_att.action_class, ActionClass::FileWrite);

        let rdwr_ev = decoder
            .decode_frame(&make_file_frame(3 << SEQ_CPU_BITS, 2, 7_000_000_000))
            .unwrap();
        let rdwr_att = decoder.to_action_attempt(&rdwr_ev, "dev-1", "box", &catalogue);
        assert_eq!(rdwr_att.action_class, ActionClass::FileWrite);

        let live_decoder = RingbufDecoder::new();
        let live_att = live_decoder.to_action_attempt(&read_ev, "dev-1", "box", &catalogue);
        assert!(
            live_att.timestamp.as_second() > 1_700_000_000,
            "live timestamp must not land in 1970: {}",
            live_att.timestamp
        );
    }

    #[test]
    fn rejects_corrupted_bounds_without_panicking() {
        let mut bad_payload = Vec::new();
        bad_payload.extend_from_slice(&[0u8; 28]);
        bad_payload.push(99);
        bad_payload.extend_from_slice(&0u16.to_le_bytes());
        bad_payload.extend_from_slice(&0u16.to_le_bytes());
        let frame = make_frame(1, 0, 1, &bad_payload);
        let mut decoder = RingbufDecoder::new();
        assert!(matches!(
            decoder.decode_frame(&frame),
            Err(SensorError::RingbufDecode { .. })
        ));
        assert_eq!(decoder.stats().rejected_frames, 1);
    }

    #[test]
    fn a_cgroup_session_id_names_its_cgroup_and_no_other_session_does() {
        assert_eq!(session_cgroup_id(&cgroup_session_id(4242)), Some(4242));
        assert_eq!(session_cgroup_id("sensor"), None);
        assert_eq!(session_cgroup_id("sess-cg-x"), None);
        assert_eq!(session_cgroup_id("sess-cg-"), None);
    }
}
