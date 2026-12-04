// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::wire::{
    ExecvePayload, FileOpPayload, HealthPayload, IpcSecurityPayload, MAX_EXEC_PAYLOAD_LEN,
    NetOpPayload, RING_EVENT_HEADER_LEN, RING_EVENT_MAGIC, RING_EVENT_VERSION, RingEventHeader,
    RingEventKind, RingEventRecord, RingEventVerdict, RingTaskIds, RingbufChannel, WireDecodeError,
};
use super::wire_bytes::{get_u8, get_u16, get_u32, get_u64, put_u8, put_u16, put_u32, put_u64};

impl RingEventHeader {
    pub const fn new(
        kind: RingEventKind,
        payload_len: u16,
        verdict: RingEventVerdict,
        seq: u64,
        timestamp_ns: u64,
        task: RingTaskIds,
    ) -> Self {
        Self {
            magic: RING_EVENT_MAGIC,
            version: RING_EVENT_VERSION,
            kind,
            payload_len,
            verdict,
            channel: kind.channel(),
            flags: 0,
            seq,
            timestamp_ns,
            tgid_pid: ((task.tgid as u64) << 32) | (task.pid as u64),
            uid_gid: ((task.uid as u64) << 32) | (task.gid as u64),
        }
    }

    pub const fn tgid(&self) -> u32 {
        (self.tgid_pid >> 32) as u32
    }

    pub const fn pid(&self) -> u32 {
        self.tgid_pid as u32
    }

    pub const fn uid(&self) -> u32 {
        (self.uid_gid >> 32) as u32
    }

    pub const fn gid(&self) -> u32 {
        self.uid_gid as u32
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireDecodeError> {
        let head = out
            .get_mut(..RING_EVENT_HEADER_LEN)
            .ok_or(WireDecodeError::BufferTooShort)?;
        if let Some(slot) = head.get_mut(0..4) {
            slot.copy_from_slice(&self.magic);
        }
        put_u16(head, 4, self.version)?;
        put_u16(head, 6, self.kind as u16)?;
        put_u16(head, 8, self.payload_len)?;
        put_u8(head, 10, self.verdict as u8)?;
        put_u8(head, 11, self.channel as u8)?;
        put_u32(head, 12, self.flags)?;
        put_u64(head, 16, self.seq)?;
        put_u64(head, 24, self.timestamp_ns)?;
        put_u64(head, 32, self.tgid_pid)?;
        put_u64(head, 40, self.uid_gid)?;
        Ok(RING_EVENT_HEADER_LEN)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireDecodeError> {
        let head = bytes
            .get(..RING_EVENT_HEADER_LEN)
            .ok_or(WireDecodeError::BufferTooShort)?;
        let magic = head.get(0..4).ok_or(WireDecodeError::BufferTooShort)?;
        if magic != RING_EVENT_MAGIC {
            return Err(WireDecodeError::InvalidMagic);
        }
        let version = get_u16(head, 4)?;
        if version != RING_EVENT_VERSION {
            return Err(WireDecodeError::UnsupportedVersion);
        }
        let kind = RingEventKind::from_u16(get_u16(head, 6)?)?;
        let payload_len = get_u16(head, 8)?;
        if usize::from(payload_len) > MAX_EXEC_PAYLOAD_LEN {
            return Err(WireDecodeError::PayloadTooLarge);
        }
        let verdict = RingEventVerdict::from_u8(get_u8(head, 10)?)?;
        let channel = RingbufChannel::from_u8(get_u8(head, 11)?)?;
        if channel != kind.channel() {
            return Err(WireDecodeError::ChannelMismatch);
        }
        Ok(Self {
            magic: RING_EVENT_MAGIC,
            version,
            kind,
            payload_len,
            verdict,
            channel,
            flags: get_u32(head, 12)?,
            seq: get_u64(head, 16)?,
            timestamp_ns: get_u64(head, 24)?,
            tgid_pid: get_u64(head, 32)?,
            uid_gid: get_u64(head, 40)?,
        })
    }
}

pub fn encode_event_frame(
    header: &RingEventHeader,
    record: &RingEventRecord,
    out: &mut [u8],
) -> Result<usize, WireDecodeError> {
    let payload_buf = out
        .get_mut(RING_EVENT_HEADER_LEN..)
        .ok_or(WireDecodeError::BufferTooShort)?;
    let payload_len = match record {
        RingEventRecord::Execve(p) => p.encode(payload_buf)?,
        RingEventRecord::FileOp(p) => p.encode(payload_buf)?,
        RingEventRecord::NetOp(p) => p.encode(payload_buf)?,
        RingEventRecord::Ipc(p) => p.encode(payload_buf)?,
        RingEventRecord::ProcExit => 0,
        RingEventRecord::Health(p) => p.encode(payload_buf)?,
    };
    let mut final_header = *header;
    final_header.channel = final_header.kind.channel();
    final_header.payload_len =
        u16::try_from(payload_len).map_err(|_| WireDecodeError::PayloadTooLarge)?;
    let _ = final_header.encode(out)?;
    RING_EVENT_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(WireDecodeError::PayloadTooLarge)
}

pub fn decode_event_frame(
    bytes: &[u8],
) -> Result<(RingEventHeader, RingEventRecord), WireDecodeError> {
    let header = RingEventHeader::decode(bytes)?;
    let end = RING_EVENT_HEADER_LEN
        .checked_add(usize::from(header.payload_len))
        .ok_or(WireDecodeError::PayloadTooLarge)?;
    let payload = bytes
        .get(RING_EVENT_HEADER_LEN..end)
        .ok_or(WireDecodeError::BufferTooShort)?;
    let padding = bytes.get(end..).ok_or(WireDecodeError::BufferTooShort)?;
    if padding.iter().any(|byte| *byte != 0) {
        return Err(WireDecodeError::LengthMismatch);
    }
    let record = match header.kind {
        RingEventKind::Execve => RingEventRecord::Execve(ExecvePayload::decode(payload)?),
        RingEventKind::FileOpen | RingEventKind::FileRename | RingEventKind::FileUnlink => {
            RingEventRecord::FileOp(FileOpPayload::decode(payload)?)
        }
        RingEventKind::NetConnect | RingEventKind::NetBind => {
            RingEventRecord::NetOp(NetOpPayload::decode(payload)?)
        }
        RingEventKind::TaskPtrace
        | RingEventKind::CredSetuid
        | RingEventKind::ModuleOrBpfTamper => {
            RingEventRecord::Ipc(IpcSecurityPayload::decode(payload)?)
        }
        RingEventKind::ProcExit => {
            if header.payload_len != 0 {
                return Err(WireDecodeError::LengthMismatch);
            }
            RingEventRecord::ProcExit
        }
        RingEventKind::HealthLost => RingEventRecord::Health(HealthPayload::decode(payload)?),
    };
    Ok((header, record))
}

#[cfg(test)]
mod tests {
    use super::super::maps::TaskNsIds;
    use super::super::wire::{FileOpKind, IpcOpKind, MAX_RING_FRAME_LEN, NetOpKind};
    use super::*;

    #[test]
    fn roundtrips_execve_file_net_ipc_and_health_frames() {
        let mut buf = [0u8; MAX_RING_FRAME_LEN];
        let task = RingTaskIds {
            tgid: 202,
            pid: 202,
            uid: 1000,
            gid: 1000,
        };
        let (exec_payload, truncated) = ExecvePayload::from_slices(
            101,
            TaskNsIds::new(1, 2, 3, 4),
            42,
            b"claude",
            b"/usr/bin/git",
            b"git status",
        );
        assert!(!truncated);
        let exec_hdr = RingEventHeader::new(
            RingEventKind::Execve,
            0,
            RingEventVerdict::Allowed,
            1,
            999,
            task,
        );
        let len = encode_event_frame(&exec_hdr, &RingEventRecord::Execve(exec_payload), &mut buf)
            .unwrap_or(0);
        assert!(len > RING_EVENT_HEADER_LEN);
        let (decoded_hdr, decoded_rec) = decode_event_frame(buf.get(..len).unwrap_or(&[]))
            .unwrap_or((exec_hdr, RingEventRecord::ProcExit));
        assert_eq!(decoded_hdr.tgid(), 202);
        assert_eq!(decoded_hdr.channel, RingbufChannel::Exec);
        assert_eq!(decoded_rec, RingEventRecord::Execve(exec_payload));

        let (file_payload, _) = FileOpPayload::from_paths(
            FileOpKind::Rename,
            2,
            0o600,
            42,
            b"/workspace/a.txt",
            b"/workspace/b.txt",
        );
        let file_hdr = RingEventHeader::new(
            RingEventKind::FileRename,
            0,
            RingEventVerdict::Denied,
            2,
            1001,
            RingTaskIds { pid: 203, ..task },
        );
        let flen = encode_event_frame(&file_hdr, &RingEventRecord::FileOp(file_payload), &mut buf)
            .unwrap_or(0);
        assert!(matches!(
            decode_event_frame(buf.get(..flen).unwrap_or(&[])),
            Ok((_, RingEventRecord::FileOp(p))) if p == file_payload
        ));

        let net_payload = NetOpPayload {
            op: NetOpKind::Connect,
            family: 2,
            protocol: 6,
            port: 443,
            cgroup_id: 42,
            egress_ifindex: 3,
            addr: [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        };
        let net_hdr = RingEventHeader::new(
            RingEventKind::NetConnect,
            0,
            RingEventVerdict::Observed,
            3,
            1002,
            RingTaskIds { pid: 204, ..task },
        );
        let nlen = encode_event_frame(&net_hdr, &RingEventRecord::NetOp(net_payload), &mut buf)
            .unwrap_or(0);
        assert!(matches!(
            decode_event_frame(buf.get(..nlen).unwrap_or(&[])),
            Ok((_, RingEventRecord::NetOp(p))) if p == net_payload
        ));

        let (ipc_payload, _) = IpcSecurityPayload::from_detail(
            IpcOpKind::Ptrace,
            777,
            1000,
            0,
            42,
            1 << 19,
            b"ptrace_attach",
        );
        let ipc_hdr = RingEventHeader::new(
            RingEventKind::TaskPtrace,
            0,
            RingEventVerdict::Denied,
            4,
            1003,
            RingTaskIds { pid: 205, ..task },
        );
        let ilen =
            encode_event_frame(&ipc_hdr, &RingEventRecord::Ipc(ipc_payload), &mut buf).unwrap_or(0);
        assert!(matches!(
            decode_event_frame(buf.get(..ilen).unwrap_or(&[])),
            Ok((_, RingEventRecord::Ipc(p))) if p == ipc_payload
        ));

        let health = HealthPayload {
            channel: RingbufChannel::File,
            ring_utilization_permille: 750,
            active_hooks_mask: 0x3FF,
            dropped_events: 12,
        };
        let health_hdr = RingEventHeader::new(
            RingEventKind::HealthLost,
            0,
            RingEventVerdict::Observed,
            5,
            1004,
            RingTaskIds {
                tgid: 0,
                pid: 0,
                uid: 0,
                gid: 0,
            },
        );
        let hlen = encode_event_frame(&health_hdr, &RingEventRecord::Health(health), &mut buf)
            .unwrap_or(0);
        assert!(matches!(
            decode_event_frame(buf.get(..hlen).unwrap_or(&[])),
            Ok((_, RingEventRecord::Health(p))) if p == health
        ));
    }

    #[test]
    fn rejects_invalid_magic_short_buffers_and_out_of_bounds_lengths() {
        let short = [0u8; 8];
        assert_eq!(
            decode_event_frame(&short),
            Err(WireDecodeError::BufferTooShort)
        );

        let mut bad_magic = [0u8; RING_EVENT_HEADER_LEN];
        bad_magic[0..4].copy_from_slice(b"NOPE");
        assert_eq!(
            RingEventHeader::decode(&bad_magic),
            Err(WireDecodeError::InvalidMagic)
        );

        let mut buf = [0u8; MAX_RING_FRAME_LEN];
        let (exec_payload, _) = ExecvePayload::from_slices(
            1,
            TaskNsIds::new(0, 0, 0, 0),
            1,
            b"sh",
            b"/bin/sh",
            b"-c id",
        );
        let hdr = RingEventHeader::new(
            RingEventKind::Execve,
            0,
            RingEventVerdict::Allowed,
            1,
            1,
            RingTaskIds {
                tgid: 10,
                pid: 10,
                uid: 0,
                gid: 0,
            },
        );
        let len =
            encode_event_frame(&hdr, &RingEventRecord::Execve(exec_payload), &mut buf).unwrap_or(0);
        assert!(len > RING_EVENT_HEADER_LEN);
        buf[RING_EVENT_HEADER_LEN + 29] = 0xFF;
        buf[RING_EVENT_HEADER_LEN + 30] = 0x09;
        assert_eq!(
            decode_event_frame(buf.get(..len).unwrap_or(&[])),
            Err(WireDecodeError::BoundsExceeded)
        );
    }

    #[test]
    fn rejects_channel_mismatch_trailing_bytes_procexit_payload_and_invalid_net_family() {
        let mut buf = [0u8; MAX_RING_FRAME_LEN + 8];
        let task = RingTaskIds {
            tgid: 1,
            pid: 1,
            uid: 0,
            gid: 0,
        };
        let exit_hdr = RingEventHeader::new(
            RingEventKind::ProcExit,
            0,
            RingEventVerdict::Observed,
            1,
            1,
            task,
        );
        let elen = encode_event_frame(&exit_hdr, &RingEventRecord::ProcExit, &mut buf).unwrap_or(0);
        assert_eq!(elen, RING_EVENT_HEADER_LEN);
        assert!(matches!(
            decode_event_frame(buf.get(..elen).unwrap_or(&[])),
            Ok((_, RingEventRecord::ProcExit))
        ));

        buf[elen] = 0xAA;
        assert_eq!(
            decode_event_frame(buf.get(..elen + 1).unwrap_or(&[])),
            Err(WireDecodeError::LengthMismatch)
        );

        let mut bad_exit = buf;
        bad_exit[8] = 1;
        bad_exit[9] = 0;
        assert_eq!(
            decode_event_frame(bad_exit.get(..RING_EVENT_HEADER_LEN + 1).unwrap_or(&[])),
            Err(WireDecodeError::LengthMismatch)
        );

        let mut bad_chan = buf;
        bad_chan[11] = RingbufChannel::Net as u8;
        assert_eq!(
            decode_event_frame(bad_chan.get(..elen).unwrap_or(&[])),
            Err(WireDecodeError::ChannelMismatch)
        );

        let bad_net = NetOpPayload {
            op: NetOpKind::Connect,
            family: 99,
            protocol: 6,
            port: 443,
            cgroup_id: 1,
            egress_ifindex: 0,
            addr: [0; 16],
        };
        let net_hdr = RingEventHeader::new(
            RingEventKind::NetConnect,
            0,
            RingEventVerdict::Observed,
            2,
            2,
            task,
        );
        let nlen =
            encode_event_frame(&net_hdr, &RingEventRecord::NetOp(bad_net), &mut buf).unwrap_or(0);
        assert_eq!(
            decode_event_frame(buf.get(..nlen).unwrap_or(&[])),
            Err(WireDecodeError::InvalidAddressFamily)
        );
    }
}
