// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Ring frames from the kernel object, decoded by the same codec the object writes them with.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::SensorError;
use crate::kernel_abi::shared::wire::{
    ExecvePayload, FileOpPayload, HealthPayload, IpcSecurityPayload, NetOpPayload, RingEventRecord,
    WireDecodeError, split_seq as split_composed_seq,
};
use crate::kernel_abi::shared::wire_codec::decode_event_frame;
use crate::kernel_abi::{RingEventKind, RingEventVerdict, RingbufChannel, TaskNsIds};

pub use crate::kernel_abi::shared::wire::{
    MAX_ARGV_PREVIEW_LEN, MAX_COMM_LEN, MAX_DETAIL_LEN, MAX_PATH_LEN, MAX_RING_FRAME_LEN,
    RING_EVENT_HEADER_LEN, RING_EVENT_MAGIC, RING_EVENT_VERSION,
};

const COUNTER_HALF_RANGE: u32 = 1 << 31;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedHeader {
    pub kind: RingEventKind,
    pub payload_len: u16,
    pub verdict: RingEventVerdict,
    pub channel: RingbufChannel,
    pub flags: u32,
    pub seq: u64,
    pub timestamp_ns: u64,
    pub tgid: u32,
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedPayload {
    Execve {
        ppid: u32,
        ns: TaskNsIds,
        cgroup_id: u64,
        comm: String,
        filename: String,
        argv_preview: String,
    },
    FileOp {
        op: u8,
        flags: u32,
        mode: u32,
        cgroup_id: u64,
        dev: u64,
        ino: u64,
        path: String,
        target_path: String,
    },
    NetOp {
        op: u8,
        family: u16,
        port: u16,
        cgroup_id: u64,
        addr: String,
    },
    Ipc {
        op: u8,
        target_pid: u32,
        prev_uid: u32,
        next_uid: u32,
        cgroup_id: u64,
        detail: String,
    },
    ProcExit,
    Health {
        channel: RingbufChannel,
        ring_utilization_permille: u16,
        dropped_events: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedRingEvent {
    pub header: DecodedHeader,
    pub payload: DecodedPayload,
}

/// The kernel programs count frames per CPU and carry the CPU id in the low bits of `seq`.
pub fn split_seq(seq: u64) -> (u32, u64) {
    split_composed_seq(seq)
}

/// True when `counter` jumped ahead of `previous`, so frames were lost. The kernel counter has 32
/// bits and wraps; a step backwards is a late frame, not a loss.
pub fn counter_skipped(previous: u64, counter: u64) -> bool {
    let low = |value: u64| u32::try_from(value & u64::from(u32::MAX)).unwrap_or(u32::MAX);
    let step = low(counter).wrapping_sub(low(previous));
    step > 1 && step < COUNTER_HALF_RANGE
}

pub fn decode_raw_frame(frame: &[u8]) -> Result<DecodedRingEvent, SensorError> {
    let (header, record) = decode_event_frame(frame).map_err(wire_error)?;
    let payload = match record {
        RingEventRecord::Execve(payload) => execve(&payload),
        RingEventRecord::FileOp(payload) => file_op(&payload),
        RingEventRecord::NetOp(payload) => net_op(&payload)?,
        RingEventRecord::Ipc(payload) => ipc(&payload),
        RingEventRecord::ProcExit => DecodedPayload::ProcExit,
        RingEventRecord::Health(payload) => health(&payload),
    };
    Ok(DecodedRingEvent {
        header: DecodedHeader {
            kind: header.kind,
            payload_len: header.payload_len,
            verdict: header.verdict,
            channel: header.channel,
            flags: header.flags,
            seq: header.seq,
            timestamp_ns: header.timestamp_ns,
            tgid: high_half(header.tgid_pid),
            pid: low_half(header.tgid_pid),
            uid: high_half(header.uid_gid),
            gid: low_half(header.uid_gid),
        },
        payload,
    })
}

fn wire_error(err: WireDecodeError) -> SensorError {
    SensorError::RingbufDecode {
        detail: format!("{err:?}"),
    }
}

fn high_half(packed: u64) -> u32 {
    u32::try_from(packed >> 32).unwrap_or(u32::MAX)
}

fn low_half(packed: u64) -> u32 {
    u32::try_from(packed & u64::from(u32::MAX)).unwrap_or(u32::MAX)
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The kernel copies the argument block as it sits in memory, with a NUL after each argument.
fn argv_text(bytes: &[u8]) -> String {
    let spaced: Vec<u8> = bytes
        .iter()
        .map(|byte| if *byte == 0 { b' ' } else { *byte })
        .collect();
    lossy(&spaced).trim_end().to_string()
}

fn execve(payload: &ExecvePayload) -> DecodedPayload {
    DecodedPayload::Execve {
        ppid: payload.ppid,
        ns: TaskNsIds::new(
            payload.mnt_ns_inum,
            payload.pid_ns_inum,
            payload.net_ns_inum,
            payload.user_ns_inum,
        ),
        cgroup_id: payload.cgroup_id,
        comm: lossy(payload.comm_bytes()),
        filename: lossy(payload.filename_bytes()),
        argv_preview: argv_text(payload.argv_bytes()),
    }
}

fn file_op(payload: &FileOpPayload) -> DecodedPayload {
    DecodedPayload::FileOp {
        op: payload.op as u8,
        flags: payload.flags,
        mode: payload.mode,
        cgroup_id: payload.cgroup_id,
        dev: payload.dev,
        ino: payload.ino,
        path: lossy(payload.path_bytes()),
        target_path: lossy(payload.target_path_bytes()),
    }
}

fn net_op(payload: &NetOpPayload) -> Result<DecodedPayload, SensorError> {
    let addr = match payload.family {
        AF_INET => {
            let [a, b, c, d, ..] = payload.addr;
            Ipv4Addr::new(a, b, c, d).to_string()
        }
        AF_INET6 => Ipv6Addr::from(payload.addr).to_string(),
        other => {
            return Err(SensorError::RingbufDecode {
                detail: format!("unsupported socket family {other}"),
            });
        }
    };
    Ok(DecodedPayload::NetOp {
        op: payload.op as u8,
        family: payload.family,
        port: payload.port,
        cgroup_id: payload.cgroup_id,
        addr,
    })
}

fn ipc(payload: &IpcSecurityPayload) -> DecodedPayload {
    DecodedPayload::Ipc {
        op: payload.op as u8,
        target_pid: payload.target_pid,
        prev_uid: payload.prev_uid,
        next_uid: payload.next_uid,
        cgroup_id: payload.cgroup_id,
        detail: lossy(payload.detail_bytes()),
    }
}

fn health(payload: &HealthPayload) -> DecodedPayload {
    DecodedPayload::Health {
        channel: payload.channel,
        ring_utilization_permille: payload.ring_utilization_permille,
        dropped_events: payload.dropped_events,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel_abi::shared::wire::{FileOpKind, RingEventHeader};
    use crate::kernel_abi::shared::wire_codec::encode_event_frame;

    fn header(kind: RingEventKind) -> RingEventHeader {
        RingEventHeader {
            magic: RING_EVENT_MAGIC,
            version: RING_EVENT_VERSION,
            kind,
            payload_len: 0,
            verdict: RingEventVerdict::Observed,
            channel: kind.channel(),
            flags: 0,
            seq: 7,
            timestamp_ns: 99,
            tgid_pid: (4242_u64 << 32) | 4243,
            uid_gid: (1000_u64 << 32) | 1001,
        }
    }

    fn encode(kind: RingEventKind, record: &RingEventRecord) -> Vec<u8> {
        let mut frame = vec![0_u8; MAX_RING_FRAME_LEN];
        let len = encode_event_frame(&header(kind), record, &mut frame).expect("encode");
        frame.truncate(len);
        frame
    }

    #[test]
    fn a_counter_that_wraps_is_not_a_gap_and_a_jump_is() {
        assert!(!counter_skipped(5, 6));
        assert!(counter_skipped(5, 8));
        assert!(!counter_skipped(8, 5));
        assert!(!counter_skipped(u64::from(u32::MAX), 0));
        assert!(counter_skipped(u64::from(u32::MAX), 3));
    }

    #[test]
    fn exec_frame_carries_namespaces_and_a_readable_argv() {
        let payload = ExecvePayload::from_slices(
            9,
            TaskNsIds::new(11, 12, 13, 14),
            77,
            b"bash",
            b"/usr/bin/bash",
            b"bash\0-c\0true\0",
        )
        .0;
        let frame = encode(RingEventKind::Execve, &RingEventRecord::Execve(payload));
        let event = decode_raw_frame(&frame).expect("decode");
        assert_eq!(event.header.tgid, 4242);
        assert_eq!(event.header.pid, 4243);
        assert_eq!(event.header.uid, 1000);
        assert_eq!(
            event.payload,
            DecodedPayload::Execve {
                ppid: 9,
                ns: TaskNsIds::new(11, 12, 13, 14),
                cgroup_id: 77,
                comm: "bash".into(),
                filename: "/usr/bin/bash".into(),
                argv_preview: "bash -c true".into(),
            }
        );
    }

    #[test]
    fn file_frame_round_trips_through_the_shared_codec() {
        let mut payload =
            FileOpPayload::from_paths(FileOpKind::Open, 1, 0o600, 5, b"/etc/hosts", b"").0;
        payload.dev = 8;
        payload.ino = 77;
        let frame = encode(RingEventKind::FileOpen, &RingEventRecord::FileOp(payload));
        let event = decode_raw_frame(&frame).expect("decode");
        assert!(matches!(
            event.payload,
            DecodedPayload::FileOp {
                flags: 1,
                mode: 0o600,
                dev: 8,
                ino: 77,
                ref path,
                ..
            } if path == "/etc/hosts"
        ));
    }

    #[test]
    fn frames_with_a_wrong_length_or_magic_are_rejected() {
        let frame = encode(RingEventKind::ProcExit, &RingEventRecord::ProcExit);
        assert!(decode_raw_frame(frame.get(..10).unwrap_or_default()).is_err());
        let mut corrupt = frame.clone();
        if let Some(first) = corrupt.first_mut() {
            *first = b'X';
        }
        assert!(decode_raw_frame(&corrupt).is_err());
        let mut padded = frame;
        padded.push(0);
        assert!(
            decode_raw_frame(&padded).is_ok(),
            "a frame is zero padded after its declared payload"
        );
        padded.push(7);
        assert!(
            decode_raw_frame(&padded).is_err(),
            "bytes after the payload must be zero"
        );
    }
}
