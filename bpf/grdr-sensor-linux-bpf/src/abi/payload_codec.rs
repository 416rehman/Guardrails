// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::maps::TaskNsIds;
use super::wire::{
    ExecvePayload, FileOpKind, FileOpPayload, HealthPayload, IpcOpKind, IpcSecurityPayload,
    MAX_ARGV_PREVIEW_LEN, MAX_COMM_LEN, MAX_DETAIL_LEN, MAX_HEALTH_PAYLOAD_LEN,
    MAX_NET_PAYLOAD_LEN, MAX_PATH_LEN, NetOpKind, NetOpPayload, RingbufChannel, WireDecodeError,
};
use super::wire_bytes::{
    copy_bounded, get_u8, get_u16, get_u32, get_u64, put_u8, put_u16, put_u32, put_u64,
    read_segment, write_segment,
};

impl ExecvePayload {
    pub fn from_slices(
        ppid: u32,
        ns: TaskNsIds,
        cgroup_id: u64,
        comm: &[u8],
        filename: &[u8],
        argv_preview: &[u8],
    ) -> (Self, bool) {
        let mut out = Self {
            ppid,
            mnt_ns_inum: ns.mnt_ns_inum,
            pid_ns_inum: ns.pid_ns_inum,
            net_ns_inum: ns.net_ns_inum,
            user_ns_inum: ns.user_ns_inum,
            cgroup_id,
            comm_len: 0,
            filename_len: 0,
            argv_len: 0,
            comm: [0; MAX_COMM_LEN],
            filename: [0; MAX_PATH_LEN],
            argv_preview: [0; MAX_ARGV_PREVIEW_LEN],
        };
        let (c_len, c_trunc) = copy_bounded(&mut out.comm, comm);
        let (f_len, f_trunc) = copy_bounded(&mut out.filename, filename);
        let (a_len, a_trunc) = copy_bounded(&mut out.argv_preview, argv_preview);
        out.comm_len = u8::try_from(c_len).unwrap_or(0);
        out.filename_len = u16::try_from(f_len).unwrap_or(0);
        out.argv_len = u16::try_from(a_len).unwrap_or(0);
        (out, c_trunc || f_trunc || a_trunc)
    }

    pub fn comm_bytes(&self) -> &[u8] {
        self.comm
            .get(..usize::from(self.comm_len).min(MAX_COMM_LEN))
            .unwrap_or(&[])
    }

    pub fn filename_bytes(&self) -> &[u8] {
        self.filename
            .get(..usize::from(self.filename_len).min(MAX_PATH_LEN))
            .unwrap_or(&[])
    }

    pub fn argv_bytes(&self) -> &[u8] {
        self.argv_preview
            .get(..usize::from(self.argv_len).min(MAX_ARGV_PREVIEW_LEN))
            .unwrap_or(&[])
    }

    pub fn encoded_len(&self) -> Result<usize, WireDecodeError> {
        let c = usize::from(self.comm_len);
        let f = usize::from(self.filename_len);
        let a = usize::from(self.argv_len);
        if c > MAX_COMM_LEN || f > MAX_PATH_LEN || a > MAX_ARGV_PREVIEW_LEN {
            return Err(WireDecodeError::BoundsExceeded);
        }
        33usize
            .checked_add(c)
            .and_then(|n| n.checked_add(f))
            .and_then(|n| n.checked_add(a))
            .ok_or(WireDecodeError::PayloadTooLarge)
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireDecodeError> {
        let total = self.encoded_len()?;
        let dst = out
            .get_mut(..total)
            .ok_or(WireDecodeError::BufferTooShort)?;
        put_u32(dst, 0, self.ppid)?;
        put_u32(dst, 4, self.mnt_ns_inum)?;
        put_u32(dst, 8, self.pid_ns_inum)?;
        put_u32(dst, 12, self.net_ns_inum)?;
        put_u32(dst, 16, self.user_ns_inum)?;
        put_u64(dst, 20, self.cgroup_id)?;
        put_u8(dst, 28, self.comm_len)?;
        put_u16(dst, 29, self.filename_len)?;
        put_u16(dst, 31, self.argv_len)?;
        let c1 = write_segment(dst, 33, self.comm_bytes())?;
        let c2 = write_segment(dst, c1, self.filename_bytes())?;
        let _end = write_segment(dst, c2, self.argv_bytes())?;
        Ok(total)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireDecodeError> {
        if bytes.len() < 33 {
            return Err(WireDecodeError::BufferTooShort);
        }
        let comm_len = get_u8(bytes, 28)?;
        let filename_len = get_u16(bytes, 29)?;
        let argv_len = get_u16(bytes, 31)?;
        if usize::from(comm_len) > MAX_COMM_LEN
            || usize::from(filename_len) > MAX_PATH_LEN
            || usize::from(argv_len) > MAX_ARGV_PREVIEW_LEN
        {
            return Err(WireDecodeError::BoundsExceeded);
        }
        let mut out = Self {
            ppid: get_u32(bytes, 0)?,
            mnt_ns_inum: get_u32(bytes, 4)?,
            pid_ns_inum: get_u32(bytes, 8)?,
            net_ns_inum: get_u32(bytes, 12)?,
            user_ns_inum: get_u32(bytes, 16)?,
            cgroup_id: get_u64(bytes, 20)?,
            comm_len,
            filename_len,
            argv_len,
            comm: [0; MAX_COMM_LEN],
            filename: [0; MAX_PATH_LEN],
            argv_preview: [0; MAX_ARGV_PREVIEW_LEN],
        };
        let c1 = read_segment(bytes, 33, usize::from(comm_len), &mut out.comm)?;
        let c2 = read_segment(bytes, c1, usize::from(filename_len), &mut out.filename)?;
        let end = read_segment(bytes, c2, usize::from(argv_len), &mut out.argv_preview)?;
        if end != bytes.len() {
            return Err(WireDecodeError::LengthMismatch);
        }
        Ok(out)
    }
}

impl FileOpPayload {
    pub fn from_paths(
        op: FileOpKind,
        flags: u32,
        mode: u32,
        cgroup_id: u64,
        path: &[u8],
        target_path: &[u8],
    ) -> (Self, bool) {
        let mut out = Self {
            op,
            flags,
            mode,
            cgroup_id,
            dev: 0,
            ino: 0,
            path_len: 0,
            target_path_len: 0,
            path: [0; MAX_PATH_LEN],
            target_path: [0; MAX_PATH_LEN],
        };
        let (p_len, p_trunc) = copy_bounded(&mut out.path, path);
        let (t_len, t_trunc) = copy_bounded(&mut out.target_path, target_path);
        out.path_len = u16::try_from(p_len).unwrap_or(0);
        out.target_path_len = u16::try_from(t_len).unwrap_or(0);
        (out, p_trunc || t_trunc)
    }

    pub fn path_bytes(&self) -> &[u8] {
        self.path
            .get(..usize::from(self.path_len).min(MAX_PATH_LEN))
            .unwrap_or(&[])
    }

    pub fn target_path_bytes(&self) -> &[u8] {
        self.target_path
            .get(..usize::from(self.target_path_len).min(MAX_PATH_LEN))
            .unwrap_or(&[])
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireDecodeError> {
        let p = usize::from(self.path_len);
        let t = usize::from(self.target_path_len);
        if p > MAX_PATH_LEN || t > MAX_PATH_LEN {
            return Err(WireDecodeError::BoundsExceeded);
        }
        let total = 37usize
            .checked_add(p)
            .and_then(|n| n.checked_add(t))
            .ok_or(WireDecodeError::PayloadTooLarge)?;
        let dst = out
            .get_mut(..total)
            .ok_or(WireDecodeError::BufferTooShort)?;
        put_u8(dst, 0, self.op as u8)?;
        put_u32(dst, 1, self.flags)?;
        put_u32(dst, 5, self.mode)?;
        put_u64(dst, 9, self.cgroup_id)?;
        put_u64(dst, 17, self.dev)?;
        put_u64(dst, 25, self.ino)?;
        put_u16(dst, 33, self.path_len)?;
        put_u16(dst, 35, self.target_path_len)?;
        let c1 = write_segment(dst, 37, self.path.get(..p).unwrap_or(&[]))?;
        let _end = write_segment(dst, c1, self.target_path.get(..t).unwrap_or(&[]))?;
        Ok(total)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireDecodeError> {
        if bytes.len() < 37 {
            return Err(WireDecodeError::BufferTooShort);
        }
        let op = FileOpKind::from_u8(get_u8(bytes, 0)?)?;
        let path_len = get_u16(bytes, 33)?;
        let target_path_len = get_u16(bytes, 35)?;
        if usize::from(path_len) > MAX_PATH_LEN || usize::from(target_path_len) > MAX_PATH_LEN {
            return Err(WireDecodeError::BoundsExceeded);
        }
        let mut out = Self {
            op,
            flags: get_u32(bytes, 1)?,
            mode: get_u32(bytes, 5)?,
            cgroup_id: get_u64(bytes, 9)?,
            dev: get_u64(bytes, 17)?,
            ino: get_u64(bytes, 25)?,
            path_len,
            target_path_len,
            path: [0; MAX_PATH_LEN],
            target_path: [0; MAX_PATH_LEN],
        };
        let c1 = read_segment(bytes, 37, usize::from(path_len), &mut out.path)?;
        let end = read_segment(
            bytes,
            c1,
            usize::from(target_path_len),
            &mut out.target_path,
        )?;
        if end != bytes.len() {
            return Err(WireDecodeError::LengthMismatch);
        }
        Ok(out)
    }
}

impl NetOpPayload {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireDecodeError> {
        let dst = out
            .get_mut(..MAX_NET_PAYLOAD_LEN)
            .ok_or(WireDecodeError::BufferTooShort)?;
        put_u8(dst, 0, self.op as u8)?;
        put_u16(dst, 1, self.family)?;
        put_u16(dst, 3, self.protocol)?;
        put_u16(dst, 5, self.port)?;
        put_u64(dst, 7, self.cgroup_id)?;
        put_u32(dst, 15, self.egress_ifindex)?;
        let _end = write_segment(dst, 19, &self.addr)?;
        Ok(MAX_NET_PAYLOAD_LEN)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireDecodeError> {
        if bytes.len() < MAX_NET_PAYLOAD_LEN {
            return Err(WireDecodeError::BufferTooShort);
        }
        if bytes.len() != MAX_NET_PAYLOAD_LEN {
            return Err(WireDecodeError::LengthMismatch);
        }
        let family = get_u16(bytes, 1)?;
        if family != 2 && family != 10 {
            return Err(WireDecodeError::InvalidAddressFamily);
        }
        let mut addr = [0u8; 16];
        let _end = read_segment(bytes, 19, 16, &mut addr)?;
        Ok(Self {
            op: NetOpKind::from_u8(get_u8(bytes, 0)?)?,
            family,
            protocol: get_u16(bytes, 3)?,
            port: get_u16(bytes, 5)?,
            cgroup_id: get_u64(bytes, 7)?,
            egress_ifindex: get_u32(bytes, 15)?,
            addr,
        })
    }
}

impl IpcSecurityPayload {
    pub fn from_detail(
        op: IpcOpKind,
        target_pid: u32,
        prev_uid: u32,
        next_uid: u32,
        cgroup_id: u64,
        capability_bits: u64,
        detail: &[u8],
    ) -> (Self, bool) {
        let mut out = Self {
            op,
            target_pid,
            prev_uid,
            next_uid,
            cgroup_id,
            capability_bits,
            detail_len: 0,
            detail: [0; MAX_DETAIL_LEN],
        };
        let (len, truncated) = copy_bounded(&mut out.detail, detail);
        out.detail_len = u16::try_from(len).unwrap_or(0);
        (out, truncated)
    }

    pub fn detail_bytes(&self) -> &[u8] {
        self.detail
            .get(..usize::from(self.detail_len).min(MAX_DETAIL_LEN))
            .unwrap_or(&[])
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireDecodeError> {
        let detail_len = usize::from(self.detail_len);
        if detail_len > MAX_DETAIL_LEN {
            return Err(WireDecodeError::BoundsExceeded);
        }
        let total = 31usize
            .checked_add(detail_len)
            .ok_or(WireDecodeError::PayloadTooLarge)?;
        let dst = out
            .get_mut(..total)
            .ok_or(WireDecodeError::BufferTooShort)?;
        put_u8(dst, 0, self.op as u8)?;
        put_u32(dst, 1, self.target_pid)?;
        put_u32(dst, 5, self.prev_uid)?;
        put_u32(dst, 9, self.next_uid)?;
        put_u64(dst, 13, self.cgroup_id)?;
        put_u64(dst, 21, self.capability_bits)?;
        put_u16(dst, 29, self.detail_len)?;
        let _end = write_segment(dst, 31, self.detail.get(..detail_len).unwrap_or(&[]))?;
        Ok(total)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireDecodeError> {
        if bytes.len() < 31 {
            return Err(WireDecodeError::BufferTooShort);
        }
        let detail_len = get_u16(bytes, 29)?;
        if usize::from(detail_len) > MAX_DETAIL_LEN {
            return Err(WireDecodeError::BoundsExceeded);
        }
        let mut out = Self {
            op: IpcOpKind::from_u8(get_u8(bytes, 0)?)?,
            target_pid: get_u32(bytes, 1)?,
            prev_uid: get_u32(bytes, 5)?,
            next_uid: get_u32(bytes, 9)?,
            cgroup_id: get_u64(bytes, 13)?,
            capability_bits: get_u64(bytes, 21)?,
            detail_len,
            detail: [0; MAX_DETAIL_LEN],
        };
        let end = read_segment(bytes, 31, usize::from(detail_len), &mut out.detail)?;
        if end != bytes.len() {
            return Err(WireDecodeError::LengthMismatch);
        }
        Ok(out)
    }
}

impl HealthPayload {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireDecodeError> {
        let dst = out
            .get_mut(..MAX_HEALTH_PAYLOAD_LEN)
            .ok_or(WireDecodeError::BufferTooShort)?;
        put_u8(dst, 0, self.channel as u8)?;
        put_u16(dst, 1, self.ring_utilization_permille)?;
        put_u32(dst, 3, self.active_hooks_mask)?;
        put_u64(dst, 7, self.dropped_events)?;
        Ok(MAX_HEALTH_PAYLOAD_LEN)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireDecodeError> {
        match bytes.len().cmp(&MAX_HEALTH_PAYLOAD_LEN) {
            core::cmp::Ordering::Less => return Err(WireDecodeError::BufferTooShort),
            core::cmp::Ordering::Greater => return Err(WireDecodeError::LengthMismatch),
            core::cmp::Ordering::Equal => {}
        }
        Ok(Self {
            channel: RingbufChannel::from_u8(get_u8(bytes, 0)?)?,
            ring_utilization_permille: get_u16(bytes, 1)?,
            active_hooks_mask: get_u32(bytes, 3)?,
            dropped_events: get_u64(bytes, 7)?,
        })
    }
}
