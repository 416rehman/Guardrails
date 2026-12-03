// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::abi::maps::TaskNsIds;
use crate::abi::wire::{
    FileOpKind, IpcOpKind, NetOpKind, RING_EVENT_HEADER_LEN, RingEventHeader, RingEventKind,
    RingEventVerdict, RingTaskIds, RingbufChannel, WireDecodeError,
};
use crate::abi::wire_bytes::{put_u8, put_u16, put_u32, put_u64};

const H: usize = RING_EVENT_HEADER_LEN;

pub const EXEC_FIXED_LEN: usize = 33;
pub const FILE_FIXED_LEN: usize = 37;
pub const IPC_FIXED_LEN: usize = 31;
pub const NET_PAYLOAD_LEN: usize = 35;
pub const HEALTH_PAYLOAD_LEN: usize = 15;

/// Where the variable-length strings start in each frame kind.
pub const EXEC_STRINGS_OFFSET: usize = H + EXEC_FIXED_LEN;
pub const FILE_STRINGS_OFFSET: usize = H + FILE_FIXED_LEN;
pub const IPC_STRINGS_OFFSET: usize = H + IPC_FIXED_LEN;

const EXEC_PPID: usize = H;
const EXEC_MNT_NS: usize = H + 4;
const EXEC_PID_NS: usize = H + 8;
const EXEC_NET_NS: usize = H + 12;
const EXEC_USER_NS: usize = H + 16;
const EXEC_CGROUP: usize = H + 20;
const EXEC_COMM_LEN: usize = H + 28;
const EXEC_FILENAME_LEN: usize = H + 29;
const EXEC_ARGV_LEN: usize = H + 31;
const FILE_OP: usize = H;
const FILE_FLAGS: usize = H + 1;
const FILE_MODE: usize = H + 5;
const FILE_CGROUP: usize = H + 9;
const FILE_DEV: usize = H + 17;
const FILE_INO: usize = H + 25;
const FILE_PATH_LEN: usize = H + 33;
const FILE_TARGET_LEN: usize = H + 35;
const NET_OP: usize = H;
const NET_FAMILY: usize = H + 1;
const NET_PROTOCOL: usize = H + 3;
const NET_PORT: usize = H + 5;
const NET_CGROUP: usize = H + 7;
const NET_IFINDEX: usize = H + 15;
const NET_ADDR: usize = H + 19;
const IPC_OP: usize = H;
const IPC_TARGET_PID: usize = H + 1;
const IPC_PREV_UID: usize = H + 5;
const IPC_NEXT_UID: usize = H + 9;
const IPC_CGROUP: usize = H + 13;
const IPC_CAPS: usize = H + 21;
const IPC_DETAIL_LEN: usize = H + 29;
const HEALTH_CHANNEL: usize = H;
const HEALTH_UTIL: usize = H + 1;
const HEALTH_HOOKS: usize = H + 3;
const HEALTH_DROPPED: usize = H + 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameStamp {
    pub verdict: RingEventVerdict,
    pub seq: u64,
    pub timestamp_ns: u64,
    pub task: RingTaskIds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecFixed {
    pub ppid: u32,
    pub ns: TaskNsIds,
    pub cgroup_id: u64,
    pub comm_len: u8,
    pub filename_len: u16,
    pub argv_len: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFixed {
    pub op: FileOpKind,
    pub flags: u32,
    pub mode: u32,
    pub cgroup_id: u64,
    pub dev: u64,
    pub ino: u64,
    pub path_len: u16,
    pub target_path_len: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetFrame {
    pub op: NetOpKind,
    pub family: u16,
    pub protocol: u16,
    pub port: u16,
    pub cgroup_id: u64,
    pub egress_ifindex: u32,
    pub addr: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcFixed {
    pub op: IpcOpKind,
    pub target_pid: u32,
    pub prev_uid: u32,
    pub next_uid: u32,
    pub cgroup_id: u64,
    pub capability_bits: u64,
    pub detail_len: u16,
}

pub fn write_header(
    buf: &mut [u8],
    kind: RingEventKind,
    payload_len: usize,
    stamp: &FrameStamp,
) -> Result<(), WireDecodeError> {
    let payload_len = u16::try_from(payload_len).map_err(|_| WireDecodeError::PayloadTooLarge)?;
    RingEventHeader::new(
        kind,
        payload_len,
        stamp.verdict,
        stamp.seq,
        stamp.timestamp_ns,
        stamp.task,
    )
    .encode(buf)
    .map(|_| ())
}

pub fn write_exec_fixed(buf: &mut [u8], fixed: &ExecFixed) -> Result<(), WireDecodeError> {
    put_u32(buf, EXEC_PPID, fixed.ppid)?;
    put_u32(buf, EXEC_MNT_NS, fixed.ns.mnt_ns_inum)?;
    put_u32(buf, EXEC_PID_NS, fixed.ns.pid_ns_inum)?;
    put_u32(buf, EXEC_NET_NS, fixed.ns.net_ns_inum)?;
    put_u32(buf, EXEC_USER_NS, fixed.ns.user_ns_inum)?;
    put_u64(buf, EXEC_CGROUP, fixed.cgroup_id)?;
    put_u8(buf, EXEC_COMM_LEN, fixed.comm_len)?;
    put_u16(buf, EXEC_FILENAME_LEN, fixed.filename_len)?;
    put_u16(buf, EXEC_ARGV_LEN, fixed.argv_len)
}

pub fn write_file_fixed(buf: &mut [u8], fixed: &FileFixed) -> Result<(), WireDecodeError> {
    put_u8(buf, FILE_OP, fixed.op as u8)?;
    put_u32(buf, FILE_FLAGS, fixed.flags)?;
    put_u32(buf, FILE_MODE, fixed.mode)?;
    put_u64(buf, FILE_CGROUP, fixed.cgroup_id)?;
    put_u64(buf, FILE_DEV, fixed.dev)?;
    put_u64(buf, FILE_INO, fixed.ino)?;
    put_u16(buf, FILE_PATH_LEN, fixed.path_len)?;
    put_u16(buf, FILE_TARGET_LEN, fixed.target_path_len)
}

pub fn write_net_payload(buf: &mut [u8], frame: &NetFrame) -> Result<(), WireDecodeError> {
    put_u8(buf, NET_OP, frame.op as u8)?;
    put_u16(buf, NET_FAMILY, frame.family)?;
    put_u16(buf, NET_PROTOCOL, frame.protocol)?;
    put_u16(buf, NET_PORT, frame.port)?;
    put_u64(buf, NET_CGROUP, frame.cgroup_id)?;
    put_u32(buf, NET_IFINDEX, frame.egress_ifindex)?;
    let dst = buf
        .get_mut(NET_ADDR..H + NET_PAYLOAD_LEN)
        .ok_or(WireDecodeError::BufferTooShort)?;
    dst.copy_from_slice(&frame.addr);
    Ok(())
}

pub fn write_ipc_fixed(buf: &mut [u8], fixed: &IpcFixed) -> Result<(), WireDecodeError> {
    put_u8(buf, IPC_OP, fixed.op as u8)?;
    put_u32(buf, IPC_TARGET_PID, fixed.target_pid)?;
    put_u32(buf, IPC_PREV_UID, fixed.prev_uid)?;
    put_u32(buf, IPC_NEXT_UID, fixed.next_uid)?;
    put_u64(buf, IPC_CGROUP, fixed.cgroup_id)?;
    put_u64(buf, IPC_CAPS, fixed.capability_bits)?;
    put_u16(buf, IPC_DETAIL_LEN, fixed.detail_len)
}

pub fn write_health_payload(
    buf: &mut [u8],
    channel: RingbufChannel,
    ring_utilization_permille: u16,
    active_hooks_mask: u32,
    dropped_events: u64,
) -> Result<(), WireDecodeError> {
    put_u8(buf, HEALTH_CHANNEL, channel as u8)?;
    put_u16(buf, HEALTH_UTIL, ring_utilization_permille)?;
    put_u32(buf, HEALTH_HOOKS, active_hooks_mask)?;
    put_u64(buf, HEALTH_DROPPED, dropped_events)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::wire::{MAX_RING_FRAME_LEN, RingEventRecord};
    use crate::abi::wire_codec::decode_event_frame;

    fn stamp() -> FrameStamp {
        FrameStamp {
            verdict: RingEventVerdict::Denied,
            seq: 7,
            timestamp_ns: 123_456,
            task: RingTaskIds {
                tgid: 40,
                pid: 41,
                uid: 1000,
                gid: 1001,
            },
        }
    }

    #[test]
    fn exec_frame_written_in_pieces_decodes_to_the_same_record() {
        let mut buf = [0u8; MAX_RING_FRAME_LEN];
        let comm = b"claude";
        let filename = b"/usr/bin/git";
        let total = EXEC_STRINGS_OFFSET + comm.len() + filename.len();
        write_header(
            &mut buf,
            RingEventKind::Execve,
            total - RING_EVENT_HEADER_LEN,
            &stamp(),
        )
        .unwrap();
        write_exec_fixed(
            &mut buf,
            &ExecFixed {
                ppid: 10,
                ns: TaskNsIds::new(1, 2, 3, 4),
                cgroup_id: 99,
                comm_len: 6,
                filename_len: 12,
                argv_len: 0,
            },
        )
        .unwrap();
        buf[EXEC_STRINGS_OFFSET..EXEC_STRINGS_OFFSET + 6].copy_from_slice(comm);
        buf[EXEC_STRINGS_OFFSET + 6..total].copy_from_slice(filename);

        let (header, record) = decode_event_frame(&buf[..total]).unwrap();
        assert_eq!(header.seq, 7);
        assert_eq!(header.verdict, RingEventVerdict::Denied);
        let RingEventRecord::Execve(exec) = record else {
            panic!("expected exec record");
        };
        assert_eq!(exec.ppid, 10);
        assert_eq!(exec.cgroup_id, 99);
        assert_eq!(exec.comm_bytes(), comm);
        assert_eq!(exec.filename_bytes(), filename);
    }

    #[test]
    fn file_net_ipc_and_health_frames_decode() {
        let mut buf = [0u8; MAX_RING_FRAME_LEN];

        let name = b"id_rsa";
        let total = FILE_STRINGS_OFFSET + name.len();
        write_header(
            &mut buf,
            RingEventKind::FileOpen,
            total - RING_EVENT_HEADER_LEN,
            &stamp(),
        )
        .unwrap();
        write_file_fixed(
            &mut buf,
            &FileFixed {
                op: FileOpKind::Open,
                flags: 0,
                mode: 0o600,
                cgroup_id: 5,
                dev: 8,
                ino: 77,
                path_len: 6,
                target_path_len: 0,
            },
        )
        .unwrap();
        buf[FILE_STRINGS_OFFSET..total].copy_from_slice(name);
        let (_, record) = decode_event_frame(&buf[..total]).unwrap();
        let RingEventRecord::FileOp(file) = record else {
            panic!("expected file record");
        };
        assert_eq!((file.dev, file.ino), (8, 77));

        let net_total = RING_EVENT_HEADER_LEN + NET_PAYLOAD_LEN;
        write_header(
            &mut buf,
            RingEventKind::NetConnect,
            NET_PAYLOAD_LEN,
            &stamp(),
        )
        .unwrap();
        write_net_payload(
            &mut buf,
            &NetFrame {
                op: NetOpKind::Connect,
                family: 2,
                protocol: 6,
                port: 443,
                cgroup_id: 5,
                egress_ifindex: 0,
                addr: [1; 16],
            },
        )
        .unwrap();
        let (_, record) = decode_event_frame(&buf[..net_total]).unwrap();
        assert!(matches!(record, RingEventRecord::NetOp(net) if net.port == 443));

        write_header(&mut buf, RingEventKind::TaskPtrace, IPC_FIXED_LEN, &stamp()).unwrap();
        write_ipc_fixed(
            &mut buf,
            &IpcFixed {
                op: IpcOpKind::Ptrace,
                target_pid: 9,
                prev_uid: 0,
                next_uid: 0,
                cgroup_id: 5,
                capability_bits: 0,
                detail_len: 0,
            },
        )
        .unwrap();
        let ipc_total = RING_EVENT_HEADER_LEN + IPC_FIXED_LEN;
        let (_, record) = decode_event_frame(&buf[..ipc_total]).unwrap();
        assert!(matches!(record, RingEventRecord::Ipc(ipc) if ipc.target_pid == 9));

        write_header(
            &mut buf,
            RingEventKind::HealthLost,
            HEALTH_PAYLOAD_LEN,
            &stamp(),
        )
        .unwrap();
        write_health_payload(&mut buf, RingbufChannel::Net, 500, 0b11, 3).unwrap();
        let health_total = RING_EVENT_HEADER_LEN + HEALTH_PAYLOAD_LEN;
        let (_, record) = decode_event_frame(&buf[..health_total]).unwrap();
        assert!(matches!(record, RingEventRecord::Health(h) if h.dropped_events == 3));
    }
}
