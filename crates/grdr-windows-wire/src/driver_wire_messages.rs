// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Event, floor-table sync and remote floor-eval wire messages for the Windows kernel driver.

use crate::driver_wire::{
    DRIVER_EVENT_FIXED_BODY_BYTES, DRIVER_FLOOR_EVAL_FIXED_BODY_BYTES,
    DRIVER_FLOOR_PATTERN_MAX_BYTES, DRIVER_FLOOR_PATTERN_WIRE_BYTES, DRIVER_FLOOR_PATTERNS_CAP,
    DRIVER_FLOOR_TABLE_HEADER_BYTES, DRIVER_FLOOR_TABLE_MAGIC, DRIVER_FLOOR_TABLE_SYNC_FIXED_BYTES,
    DRIVER_FLOOR_TABLE_VERSION, DRIVER_MAX_PATH_BYTES, DRIVER_MAX_PATH_WCHARS,
    DRIVER_MAX_PAYLOAD_LEN, DRIVER_PROTOCOL_HEADER_BYTES, DriverFileSetInfoOp, DriverMessageKind,
    DriverProcessKey, DriverProtocolHeader, DriverWireError, DriverWireVerdict, copy_slice,
    read_u16_le, read_u32_le, read_u64_le, write_u16_le, write_u32_le, write_u64_le,
};

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverEventMessage {
    pub header: DriverProtocolHeader,
    pub actor_pid: u32,
    pub target_pid: u32,
    pub actor_create_time_100ns: u64,
    pub action_mask: u32,
    pub set_info_op: u32,
    pub remote_ipv4: u32,
    pub remote_port: u16,
    pub reserved_u16: u16,
    pub primary_path_bytes: u32,
    pub secondary_path_bytes: u32,
    pub primary_path: [u16; DRIVER_MAX_PATH_WCHARS],
    pub secondary_path: [u16; DRIVER_MAX_PATH_WCHARS],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloorPatternWire {
    pub action_mask: u32,
    pub verdict: u32,
    pub pattern_len: u32,
    pub pattern: [u8; DRIVER_FLOOR_PATTERN_MAX_BYTES],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloorTableSyncMessage {
    pub header: DriverProtocolHeader,
    pub table_magic: [u8; 8],
    pub table_version: u32,
    pub generation: u32,
    pub pattern_count: u32,
    pub patterns: [FloorPatternWire; DRIVER_FLOOR_PATTERNS_CAP],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloorEvalRequestRef<'a> {
    pub header: DriverProtocolHeader,
    pub action_mask: u32,
    pub agent: &'a str,
    pub target: &'a str,
}

impl DriverEventMessage {
    pub const fn zeroed() -> Self {
        Self {
            header: DriverProtocolHeader::zeroed(),
            actor_pid: 0,
            target_pid: 0,
            actor_create_time_100ns: 0,
            action_mask: 0,
            set_info_op: 0,
            remote_ipv4: 0,
            remote_port: 0,
            reserved_u16: 0,
            primary_path_bytes: 0,
            secondary_path_bytes: 0,
            primary_path: [0; DRIVER_MAX_PATH_WCHARS],
            secondary_path: [0; DRIVER_MAX_PATH_WCHARS],
        }
    }

    pub fn new(
        kind: DriverMessageKind,
        reply_deadline_ms: u32,
        actor: DriverProcessKey,
        target_pid: u32,
        action_mask: u32,
        set_info_op: DriverFileSetInfoOp,
    ) -> Self {
        let mut msg = Self::zeroed();
        msg.header = DriverProtocolHeader::new(
            kind.as_u32(),
            DRIVER_EVENT_FIXED_BODY_BYTES as u32,
            reply_deadline_ms,
        );
        msg.actor_pid = actor.pid;
        msg.target_pid = target_pid;
        msg.actor_create_time_100ns = actor.create_time_100ns;
        msg.action_mask = action_mask;
        msg.set_info_op = set_info_op.as_u32();
        msg
    }

    pub fn set_primary_path_utf16(&mut self, units: &[u16]) {
        self.primary_path_bytes = copy_utf16_path(units, &mut self.primary_path);
        self.refresh_payload_len();
    }

    pub fn set_secondary_path_utf16(&mut self, units: &[u16]) {
        self.secondary_path_bytes = copy_utf16_path(units, &mut self.secondary_path);
        self.refresh_payload_len();
    }

    pub fn primary_path_slice(&self) -> &[u16] {
        let units = usize::try_from(self.primary_path_bytes / 2).unwrap_or(0);
        let cap = units.min(DRIVER_MAX_PATH_WCHARS);
        self.primary_path.get(..cap).unwrap_or(&[])
    }

    pub fn secondary_path_slice(&self) -> &[u16] {
        let units = usize::try_from(self.secondary_path_bytes / 2).unwrap_or(0);
        let cap = units.min(DRIVER_MAX_PATH_WCHARS);
        self.secondary_path.get(..cap).unwrap_or(&[])
    }

    pub fn actor_key(&self) -> DriverProcessKey {
        DriverProcessKey::new(self.actor_pid, self.actor_create_time_100ns)
    }

    pub fn encoded_len(&self) -> usize {
        DRIVER_PROTOCOL_HEADER_BYTES
            .saturating_add(DRIVER_EVENT_FIXED_BODY_BYTES)
            .saturating_add(usize::try_from(self.primary_path_bytes).unwrap_or(0))
            .saturating_add(usize::try_from(self.secondary_path_bytes).unwrap_or(0))
    }

    pub fn encode_le(&self, dst: &mut [u8]) -> Result<usize, DriverWireError> {
        validate_path_bytes(self.primary_path_bytes)?;
        validate_path_bytes(self.secondary_path_bytes)?;
        let total = self.encoded_len();
        let out = dst
            .get_mut(..total)
            .ok_or(DriverWireError::BufferTooShort)?;
        let mut header = self.header;
        header.payload_len = u32::try_from(total.saturating_sub(DRIVER_PROTOCOL_HEADER_BYTES))
            .map_err(|_| DriverWireError::PayloadTooLarge(u32::MAX))?;
        header.encode_le(out)?;
        write_u32_le(out, 24, self.actor_pid)?;
        write_u32_le(out, 28, self.target_pid)?;
        write_u64_le(out, 32, self.actor_create_time_100ns)?;
        write_u32_le(out, 40, self.action_mask)?;
        write_u32_le(out, 44, self.set_info_op)?;
        write_u32_le(out, 48, self.remote_ipv4)?;
        write_u16_le(out, 52, self.remote_port)?;
        write_u16_le(out, 54, self.reserved_u16)?;
        write_u32_le(out, 56, self.primary_path_bytes)?;
        write_u32_le(out, 60, self.secondary_path_bytes)?;
        let off = write_utf16_le(out, 64, self.primary_path_slice())?;
        let _ = write_utf16_le(out, off, self.secondary_path_slice())?;
        Ok(total)
    }

    pub fn decode_le(src: &[u8], max_deadline_ms: u32) -> Result<Self, DriverWireError> {
        let header = DriverProtocolHeader::decode_le(src)?;
        let _ = header.validate_with_bounds(DRIVER_MAX_PAYLOAD_LEN, max_deadline_ms)?;
        let fixed_end = DRIVER_PROTOCOL_HEADER_BYTES.saturating_add(DRIVER_EVENT_FIXED_BODY_BYTES);
        if src.len() < fixed_end {
            return Err(DriverWireError::BufferTooShort);
        }
        let set_info_op = read_u32_le(src, 44)?;
        if DriverFileSetInfoOp::from_u32(set_info_op).is_none() {
            return Err(DriverWireError::InvalidSetInfoOp(set_info_op));
        }
        let primary_path_bytes = read_u32_le(src, 56)?;
        let secondary_path_bytes = read_u32_le(src, 60)?;
        validate_path_bytes(primary_path_bytes)?;
        validate_path_bytes(secondary_path_bytes)?;

        let expected_payload = (DRIVER_EVENT_FIXED_BODY_BYTES as u32)
            .checked_add(primary_path_bytes)
            .and_then(|v| v.checked_add(secondary_path_bytes))
            .ok_or(DriverWireError::PayloadLengthMismatch)?;
        if header.payload_len != expected_payload {
            return Err(DriverWireError::PayloadLengthMismatch);
        }
        let total = DRIVER_PROTOCOL_HEADER_BYTES
            .saturating_add(usize::try_from(expected_payload).unwrap_or(usize::MAX));
        if src.len() < total {
            return Err(DriverWireError::BufferTooShort);
        }
        if src.len() > total {
            return Err(DriverWireError::TrailingBytes);
        }

        let mut msg = Self::zeroed();
        msg.header = header;
        msg.actor_pid = read_u32_le(src, 24)?;
        msg.target_pid = read_u32_le(src, 28)?;
        msg.actor_create_time_100ns = read_u64_le(src, 32)?;
        msg.action_mask = read_u32_le(src, 40)?;
        msg.set_info_op = set_info_op;
        msg.remote_ipv4 = read_u32_le(src, 48)?;
        msg.remote_port = read_u16_le(src, 52)?;
        msg.reserved_u16 = read_u16_le(src, 54)?;
        msg.primary_path_bytes = primary_path_bytes;
        msg.secondary_path_bytes = secondary_path_bytes;
        let off = read_utf16_le(src, 64, primary_path_bytes, &mut msg.primary_path)?;
        let _ = read_utf16_le(src, off, secondary_path_bytes, &mut msg.secondary_path)?;
        Ok(msg)
    }

    fn refresh_payload_len(&mut self) {
        self.header.payload_len = (DRIVER_EVENT_FIXED_BODY_BYTES as u32)
            .saturating_add(self.primary_path_bytes)
            .saturating_add(self.secondary_path_bytes);
    }
}

impl FloorPatternWire {
    pub const fn zeroed() -> Self {
        Self {
            action_mask: 0,
            verdict: 0,
            pattern_len: 0,
            pattern: [0; DRIVER_FLOOR_PATTERN_MAX_BYTES],
        }
    }

    pub fn from_parts(
        action_mask: u32,
        verdict: DriverWireVerdict,
        pattern: &str,
    ) -> Result<Self, DriverWireError> {
        let bytes = pattern.as_bytes();
        if action_mask == 0 || bytes.is_empty() || bytes.len() > DRIVER_FLOOR_PATTERN_MAX_BYTES {
            return Err(DriverWireError::InvalidFloorPattern);
        }
        if bytes.contains(&0) {
            return Err(DriverWireError::InvalidFloorPattern);
        }
        let mut out = Self::zeroed();
        out.action_mask = action_mask;
        out.verdict = verdict.as_u32();
        out.pattern_len =
            u32::try_from(bytes.len()).map_err(|_| DriverWireError::InvalidFloorPattern)?;
        copy_slice(&mut out.pattern, 0, bytes)?;
        Ok(out)
    }

    pub fn pattern_str(&self) -> Result<&str, DriverWireError> {
        let len =
            usize::try_from(self.pattern_len).map_err(|_| DriverWireError::InvalidFloorPattern)?;
        if len == 0 || len > DRIVER_FLOOR_PATTERN_MAX_BYTES {
            return Err(DriverWireError::InvalidFloorPattern);
        }
        let slice = self
            .pattern
            .get(..len)
            .ok_or(DriverWireError::InvalidFloorPattern)?;
        if slice.contains(&0) {
            return Err(DriverWireError::InvalidFloorPattern);
        }
        core::str::from_utf8(slice).map_err(|_| DriverWireError::InvalidUtf8)
    }
}

impl FloorTableSyncMessage {
    pub const fn zeroed() -> Self {
        Self {
            header: DriverProtocolHeader::zeroed(),
            table_magic: DRIVER_FLOOR_TABLE_MAGIC,
            table_version: DRIVER_FLOOR_TABLE_VERSION,
            generation: 0,
            pattern_count: 0,
            patterns: [FloorPatternWire::zeroed(); DRIVER_FLOOR_PATTERNS_CAP],
        }
    }

    pub fn from_patterns(
        reply_deadline_ms: u32,
        generation: u32,
        patterns: &[FloorPatternWire],
    ) -> Result<Self, DriverWireError> {
        if patterns.len() > DRIVER_FLOOR_PATTERNS_CAP {
            return Err(DriverWireError::TooManyFloorPatterns(
                u32::try_from(patterns.len()).unwrap_or(u32::MAX),
            ));
        }
        let mut msg = Self::zeroed();
        msg.generation = generation;
        msg.pattern_count = u32::try_from(patterns.len()).unwrap_or(0);
        for (dst, src) in msg.patterns.iter_mut().zip(patterns.iter()) {
            *dst = *src;
        }
        let payload_len = (DRIVER_FLOOR_TABLE_HEADER_BYTES as u32).saturating_add(
            msg.pattern_count
                .saturating_mul(DRIVER_FLOOR_PATTERN_WIRE_BYTES as u32),
        );
        msg.header = DriverProtocolHeader::new(
            DriverMessageKind::FloorTableSync.as_u32(),
            payload_len,
            reply_deadline_ms,
        );
        Ok(msg)
    }

    pub fn encoded_len(&self) -> usize {
        let count = usize::try_from(self.pattern_count)
            .unwrap_or(0)
            .min(DRIVER_FLOOR_PATTERNS_CAP);
        DRIVER_FLOOR_TABLE_SYNC_FIXED_BYTES
            .saturating_add(count.saturating_mul(DRIVER_FLOOR_PATTERN_WIRE_BYTES))
    }

    pub fn encode_le(&self, dst: &mut [u8]) -> Result<usize, DriverWireError> {
        let count = usize::try_from(self.pattern_count)
            .map_err(|_| DriverWireError::TooManyFloorPatterns(self.pattern_count))?;
        if count > DRIVER_FLOOR_PATTERNS_CAP {
            return Err(DriverWireError::TooManyFloorPatterns(self.pattern_count));
        }
        let total = self.encoded_len();
        let out = dst
            .get_mut(..total)
            .ok_or(DriverWireError::BufferTooShort)?;
        let mut header = self.header;
        header.payload_len = u32::try_from(total.saturating_sub(DRIVER_PROTOCOL_HEADER_BYTES))
            .map_err(|_| DriverWireError::PayloadTooLarge(u32::MAX))?;
        header.encode_le(out)?;
        copy_slice(out, 24, &self.table_magic)?;
        write_u32_le(out, 32, self.table_version)?;
        write_u32_le(out, 36, self.generation)?;
        write_u32_le(out, 40, self.pattern_count)?;
        let mut off = DRIVER_FLOOR_TABLE_SYNC_FIXED_BYTES;
        for pat in self.patterns.iter().take(count) {
            write_u32_le(out, off, pat.action_mask)?;
            write_u32_le(out, off.saturating_add(4), pat.verdict)?;
            write_u32_le(out, off.saturating_add(8), pat.pattern_len)?;
            copy_slice(out, off.saturating_add(12), &pat.pattern)?;
            off = off.saturating_add(DRIVER_FLOOR_PATTERN_WIRE_BYTES);
        }
        Ok(total)
    }

    pub fn decode_le(src: &[u8], max_deadline_ms: u32) -> Result<Self, DriverWireError> {
        if src.len() < DRIVER_FLOOR_TABLE_SYNC_FIXED_BYTES {
            return Err(DriverWireError::BufferTooShort);
        }
        let header = DriverProtocolHeader::decode_le(src)?;
        let kind = header.validate_with_bounds(DRIVER_MAX_PAYLOAD_LEN, max_deadline_ms)?;
        if kind != DriverMessageKind::FloorTableSync {
            return Err(DriverWireError::UnexpectedMessageKind {
                expected: DriverMessageKind::FloorTableSync.as_u32(),
                found: kind.as_u32(),
            });
        }
        let mut table_magic = [0u8; 8];
        let magic_src = src.get(24..32).ok_or(DriverWireError::BufferTooShort)?;
        table_magic.copy_from_slice(magic_src);
        if table_magic != DRIVER_FLOOR_TABLE_MAGIC {
            return Err(DriverWireError::InvalidFloorTableMagic);
        }
        let table_version = read_u32_le(src, 32)?;
        if table_version != DRIVER_FLOOR_TABLE_VERSION {
            return Err(DriverWireError::UnsupportedFloorTableVersion(table_version));
        }
        let generation = read_u32_le(src, 36)?;
        let pattern_count = read_u32_le(src, 40)?;
        let count = usize::try_from(pattern_count)
            .map_err(|_| DriverWireError::TooManyFloorPatterns(pattern_count))?;
        if count > DRIVER_FLOOR_PATTERNS_CAP {
            return Err(DriverWireError::TooManyFloorPatterns(pattern_count));
        }
        let expected_payload = (DRIVER_FLOOR_TABLE_HEADER_BYTES as u32)
            .checked_add(
                pattern_count
                    .checked_mul(DRIVER_FLOOR_PATTERN_WIRE_BYTES as u32)
                    .ok_or(DriverWireError::PayloadLengthMismatch)?,
            )
            .ok_or(DriverWireError::PayloadLengthMismatch)?;
        if header.payload_len != expected_payload {
            return Err(DriverWireError::PayloadLengthMismatch);
        }
        let total = DRIVER_PROTOCOL_HEADER_BYTES
            .saturating_add(usize::try_from(expected_payload).unwrap_or(usize::MAX));
        if src.len() < total {
            return Err(DriverWireError::BufferTooShort);
        }
        if src.len() > total {
            return Err(DriverWireError::TrailingBytes);
        }
        let mut msg = Self::zeroed();
        msg.header = header;
        msg.table_magic = table_magic;
        msg.table_version = table_version;
        msg.generation = generation;
        msg.pattern_count = pattern_count;
        let mut off = DRIVER_FLOOR_TABLE_SYNC_FIXED_BYTES;
        for dst in msg.patterns.iter_mut().take(count) {
            let action_mask = read_u32_le(src, off)?;
            let verdict_raw = read_u32_le(src, off.saturating_add(4))?;
            let pattern_len = read_u32_le(src, off.saturating_add(8))?;
            if action_mask == 0 || DriverWireVerdict::from_u32(verdict_raw).is_none() {
                return Err(DriverWireError::InvalidFloorPattern);
            }
            let pat_bytes = src
                .get(off.saturating_add(12)..off.saturating_add(DRIVER_FLOOR_PATTERN_WIRE_BYTES))
                .ok_or(DriverWireError::BufferTooShort)?;
            let mut pat = FloorPatternWire::zeroed();
            pat.action_mask = action_mask;
            pat.verdict = verdict_raw;
            pat.pattern_len = pattern_len;
            pat.pattern.copy_from_slice(pat_bytes);
            let _ = pat.pattern_str()?;
            *dst = pat;
            off = off.saturating_add(DRIVER_FLOOR_PATTERN_WIRE_BYTES);
        }
        Ok(msg)
    }
}

pub fn encode_floor_eval_request(
    reply_deadline_ms: u32,
    action_mask: u32,
    agent: &str,
    target: &str,
    dst: &mut [u8],
) -> Result<usize, DriverWireError> {
    let agent_bytes = agent.as_bytes();
    let target_bytes = target.as_bytes();
    let agent_len =
        u16::try_from(agent_bytes.len()).map_err(|_| DriverWireError::PayloadTooLarge(u32::MAX))?;
    let target_len = u16::try_from(target_bytes.len())
        .map_err(|_| DriverWireError::PayloadTooLarge(u32::MAX))?;
    let body_len = DRIVER_FLOOR_EVAL_FIXED_BODY_BYTES
        .saturating_add(agent_bytes.len())
        .saturating_add(target_bytes.len());
    let payload_len =
        u32::try_from(body_len).map_err(|_| DriverWireError::PayloadTooLarge(u32::MAX))?;
    if payload_len > DRIVER_MAX_PAYLOAD_LEN {
        return Err(DriverWireError::PayloadTooLarge(payload_len));
    }
    let total = DRIVER_PROTOCOL_HEADER_BYTES.saturating_add(body_len);
    let out = dst
        .get_mut(..total)
        .ok_or(DriverWireError::BufferTooShort)?;
    let header = DriverProtocolHeader::new(
        DriverMessageKind::FloorVerdict.as_u32(),
        payload_len,
        reply_deadline_ms,
    );
    header.encode_le(out)?;
    write_u32_le(out, 24, action_mask)?;
    write_u16_le(out, 28, agent_len)?;
    write_u16_le(out, 30, target_len)?;
    copy_slice(out, 32, agent_bytes)?;
    copy_slice(out, 32usize.saturating_add(agent_bytes.len()), target_bytes)?;
    Ok(total)
}

pub fn decode_floor_eval_request(
    src: &[u8],
    max_deadline_ms: u32,
) -> Result<FloorEvalRequestRef<'_>, DriverWireError> {
    let fixed_end = DRIVER_PROTOCOL_HEADER_BYTES.saturating_add(DRIVER_FLOOR_EVAL_FIXED_BODY_BYTES);
    if src.len() < fixed_end {
        return Err(DriverWireError::BufferTooShort);
    }
    let header = DriverProtocolHeader::decode_le(src)?;
    let kind = header.validate_with_bounds(DRIVER_MAX_PAYLOAD_LEN, max_deadline_ms)?;
    if kind != DriverMessageKind::FloorVerdict {
        return Err(DriverWireError::UnexpectedMessageKind {
            expected: DriverMessageKind::FloorVerdict.as_u32(),
            found: kind.as_u32(),
        });
    }
    let action_mask = read_u32_le(src, 24)?;
    let agent_len = usize::from(read_u16_le(src, 28)?);
    let target_len = usize::from(read_u16_le(src, 30)?);
    let expected_payload = u32::try_from(
        DRIVER_FLOOR_EVAL_FIXED_BODY_BYTES
            .saturating_add(agent_len)
            .saturating_add(target_len),
    )
    .map_err(|_| DriverWireError::PayloadLengthMismatch)?;
    if header.payload_len != expected_payload {
        return Err(DriverWireError::PayloadLengthMismatch);
    }
    let agent_end = fixed_end.saturating_add(agent_len);
    let target_end = agent_end.saturating_add(target_len);
    if src.len() < target_end {
        return Err(DriverWireError::BufferTooShort);
    }
    if src.len() > target_end {
        return Err(DriverWireError::TrailingBytes);
    }
    let agent_bytes = src
        .get(fixed_end..agent_end)
        .ok_or(DriverWireError::BufferTooShort)?;
    let target_bytes = src
        .get(agent_end..target_end)
        .ok_or(DriverWireError::BufferTooShort)?;
    let agent = core::str::from_utf8(agent_bytes).map_err(|_| DriverWireError::InvalidUtf8)?;
    let target = core::str::from_utf8(target_bytes).map_err(|_| DriverWireError::InvalidUtf8)?;
    Ok(FloorEvalRequestRef {
        header,
        action_mask,
        agent,
        target,
    })
}

fn validate_path_bytes(bytes: u32) -> Result<(), DriverWireError> {
    let max_bytes = u32::try_from(DRIVER_MAX_PATH_BYTES).unwrap_or(518);
    if bytes > max_bytes || !bytes.is_multiple_of(2) {
        return Err(DriverWireError::InvalidPathBytes(bytes));
    }
    Ok(())
}

fn copy_utf16_path(units: &[u16], dst: &mut [u16; DRIVER_MAX_PATH_WCHARS]) -> u32 {
    dst.fill(0);
    let max_units = DRIVER_MAX_PATH_WCHARS.saturating_sub(1);
    let count = units.len().min(max_units);
    if let (Some(src_slice), Some(dst_slice)) = (units.get(..count), dst.get_mut(..count)) {
        dst_slice.copy_from_slice(src_slice);
    }
    u32::try_from(count.saturating_mul(2)).unwrap_or(0)
}

fn write_utf16_le(
    dst: &mut [u8],
    mut offset: usize,
    units: &[u16],
) -> Result<usize, DriverWireError> {
    for &unit in units {
        write_u16_le(dst, offset, unit)?;
        offset = offset.saturating_add(2);
    }
    Ok(offset)
}

fn read_utf16_le(
    src: &[u8],
    mut offset: usize,
    byte_len: u32,
    dst: &mut [u16; DRIVER_MAX_PATH_WCHARS],
) -> Result<usize, DriverWireError> {
    let units = usize::try_from(byte_len / 2).unwrap_or(0);
    for slot in dst.iter_mut().take(units) {
        *slot = read_u16_le(src, offset)?;
        offset = offset.saturating_add(2);
    }
    Ok(offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver_wire::{
        DRIVER_ACTION_ALL_FILES, DRIVER_ACTION_FILE_DELETE, DRIVER_ACTION_FILE_READ,
        DRIVER_ACTION_FILE_WRITE, DRIVER_TRACKED_PID_SYNC_BYTES, DRIVER_VERDICT_REPLY_BYTES,
        DriverTrackedPidOp, DriverVerdictReply, TrackedPidSyncMessage,
        validate_driver_altitude_str,
    };

    #[test]
    fn wire_struct_sizes_match_protocol_constants() {
        assert_eq!(
            core::mem::size_of::<DriverProtocolHeader>(),
            DRIVER_PROTOCOL_HEADER_BYTES
        );
        assert_eq!(
            core::mem::size_of::<DriverVerdictReply>(),
            DRIVER_VERDICT_REPLY_BYTES
        );
        assert_eq!(
            core::mem::size_of::<TrackedPidSyncMessage>(),
            DRIVER_TRACKED_PID_SYNC_BYTES
        );
        assert_eq!(
            core::mem::size_of::<FloorPatternWire>(),
            DRIVER_FLOOR_PATTERN_WIRE_BYTES
        );
    }

    #[test]
    fn event_message_round_trips_for_file_set_info_and_wfp_connect() {
        let mut msg = DriverEventMessage::new(
            DriverMessageKind::FileSetInfo,
            50,
            DriverProcessKey::new(4242, 133_500_000_000_000_000),
            4242,
            DRIVER_ACTION_FILE_WRITE | DRIVER_ACTION_FILE_DELETE,
            DriverFileSetInfoOp::Rename,
        );
        let src_path: [u16; 9] = [
            b'C' as u16,
            b':' as u16,
            b'\\' as u16,
            b'a' as u16,
            b'\\' as u16,
            b'.' as u16,
            b's' as u16,
            b's' as u16,
            b'h' as u16,
        ];
        let dst_path: [u16; 6] = [
            b'C' as u16,
            b':' as u16,
            b'\\' as u16,
            b't' as u16,
            b'm' as u16,
            b'p' as u16,
        ];
        msg.set_primary_path_utf16(&src_path);
        msg.set_secondary_path_utf16(&dst_path);
        msg.remote_ipv4 = u32::from_be_bytes([198, 51, 100, 10]);
        msg.remote_port = 443;

        let mut buf = [0u8; 1200];
        let written = msg.encode_le(&mut buf).expect("encode event");
        let decoded = DriverEventMessage::decode_le(&buf[..written], 1000).expect("decode event");
        assert_eq!(decoded, msg);
        assert_eq!(decoded.primary_path_slice(), &src_path);
        assert_eq!(decoded.secondary_path_slice(), &dst_path);

        let mut odd_len = buf;
        odd_len[56..60].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            DriverEventMessage::decode_le(&odd_len[..written], 1000),
            Err(DriverWireError::InvalidPathBytes(3))
        );
        assert_eq!(
            DriverEventMessage::decode_le(&buf[..written + 1], 1000),
            Err(DriverWireError::TrailingBytes)
        );
    }

    #[test]
    fn tracked_pid_sync_and_floor_table_sync_round_trip_and_reject_tamper() {
        let sync = TrackedPidSyncMessage::new(
            50,
            DriverProcessKey::new(9001, 133_500_000_123_456_789),
            DriverTrackedPidOp::Add,
            0,
        );
        let mut buf = [0u8; DRIVER_TRACKED_PID_SYNC_BYTES];
        assert_eq!(sync.encode_le(&mut buf), Ok(DRIVER_TRACKED_PID_SYNC_BYTES));
        assert_eq!(TrackedPidSyncMessage::decode_le(&buf, 1000), Ok(sync));

        let invalid_key = TrackedPidSyncMessage::new(
            50,
            DriverProcessKey::new(9001, 0),
            DriverTrackedPidOp::Add,
            0,
        );
        assert_eq!(
            invalid_key.encode_le(&mut buf),
            Err(DriverWireError::InvalidProcessKey)
        );

        let clear = TrackedPidSyncMessage::new(
            50,
            DriverProcessKey::zeroed(),
            DriverTrackedPidOp::ClearAll,
            0,
        );
        assert_eq!(clear.encode_le(&mut buf), Ok(DRIVER_TRACKED_PID_SYNC_BYTES));
        assert_eq!(TrackedPidSyncMessage::decode_le(&buf, 1000), Ok(clear));

        let p1 =
            FloorPatternWire::from_parts(DRIVER_ACTION_ALL_FILES, DriverWireVerdict::Deny, ".ssh/")
                .expect("pattern");
        let table = FloorTableSyncMessage::from_patterns(50, 7, &[p1]).expect("table");
        let mut tbuf = [0u8; 512];
        let tlen = table.encode_le(&mut tbuf).expect("encode table");
        let decoded = FloorTableSyncMessage::decode_le(&tbuf[..tlen], 1000).expect("decode table");
        assert_eq!(decoded.generation, 7);
        assert_eq!(decoded.pattern_count, 1);
        assert_eq!(decoded.patterns[0].pattern_str(), Ok(".ssh/"));

        tbuf[24] ^= 0xFF;
        assert_eq!(
            FloorTableSyncMessage::decode_le(&tbuf[..tlen], 1000),
            Err(DriverWireError::InvalidFloorTableMagic)
        );
    }

    #[test]
    fn verdict_reply_validates_kind_deadline_and_magic() {
        let reply = DriverVerdictReply::new(
            DriverMessageKind::FilePreCreate,
            50,
            DriverWireVerdict::Deny,
            0,
        );
        let mut buf = [0u8; DRIVER_VERDICT_REPLY_BYTES];
        assert_eq!(reply.encode_le(&mut buf), Ok(DRIVER_VERDICT_REPLY_BYTES));
        let decoded = DriverVerdictReply::decode_le(&buf).expect("decode");
        assert_eq!(
            decoded.validate_reply(DriverMessageKind::FilePreCreate, 1000, 12),
            Ok(DriverWireVerdict::Deny)
        );
        assert_eq!(
            decoded.validate_reply(DriverMessageKind::FilePreCreate, 1000, 51),
            Err(DriverWireError::ReplyDeadlineExceeded)
        );
        assert_eq!(
            decoded.validate_reply(DriverMessageKind::ProcessCreate, 1000, 10),
            Err(DriverWireError::UnexpectedMessageKind {
                expected: DriverMessageKind::ProcessCreate.as_u32(),
                found: DriverMessageKind::FilePreCreate.as_u32(),
            })
        );
    }

    #[test]
    fn floor_eval_request_and_altitude_validation_enforce_bounds() {
        let mut buf = [0u8; 256];
        let n = encode_floor_eval_request(
            50,
            DRIVER_ACTION_FILE_READ,
            "claude-code",
            r"C:\Users\dev\.ssh\id_rsa",
            &mut buf,
        )
        .expect("encode floor eval");
        let req = decode_floor_eval_request(&buf[..n], 1000).expect("decode floor eval");
        assert_eq!(req.action_mask, DRIVER_ACTION_FILE_READ);
        assert_eq!(req.agent, "claude-code");
        assert_eq!(req.target, r"C:\Users\dev\.ssh\id_rsa");

        assert_eq!(validate_driver_altitude_str("370500"), Ok(370_500));
        assert_eq!(validate_driver_altitude_str("360000"), Ok(360_000));
        assert_eq!(validate_driver_altitude_str("389999"), Ok(389_999));
        assert!(validate_driver_altitude_str("325900").is_err());
        assert!(validate_driver_altitude_str("390000").is_err());
        assert!(validate_driver_altitude_str("abc").is_err());
    }
}
