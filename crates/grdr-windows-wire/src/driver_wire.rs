// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Core `no_std` wire header, enums, verdict reply and tracked-process sync definitions shared
//! between `grdr-sensor-windows` and `platform/windows/grdr-driver`.

use core::fmt;

pub use crate::driver_wire_messages::{
    DriverEventMessage, FloorEvalRequestRef, FloorPatternWire, FloorTableSyncMessage,
    decode_floor_eval_request, encode_floor_eval_request,
};

pub const DRIVER_PROTOCOL_MAGIC: [u8; 8] = *b"GRDRWM01";
pub const DRIVER_PROTOCOL_VERSION: u32 = 1;
pub const DRIVER_FLOOR_TABLE_MAGIC: [u8; 8] = *b"GRDRFLT1";
pub const DRIVER_FLOOR_TABLE_VERSION: u32 = 1;

pub const DRIVER_ACTIVITY_MONITOR_ALTITUDE_MIN: u32 = 360_000;
pub const DRIVER_ACTIVITY_MONITOR_ALTITUDE_MAX: u32 = 389_999;

pub const DRIVER_MAX_PATH_WCHARS: usize = 260;
pub const DRIVER_MAX_PATH_BYTES: usize = (DRIVER_MAX_PATH_WCHARS - 1) * 2;
pub const DRIVER_TRACKED_PIDS_CAP: usize = 256;
pub const DRIVER_FLOOR_PATTERNS_CAP: usize = 32;
pub const DRIVER_FLOOR_PATTERN_MAX_BYTES: usize = 64;
pub const DRIVER_MAX_PAYLOAD_LEN: u32 = 65_536;

pub const DRIVER_PROTOCOL_HEADER_BYTES: usize = 24;
pub const DRIVER_VERDICT_REPLY_PAYLOAD_BYTES: u32 = 8;
pub const DRIVER_VERDICT_REPLY_BYTES: usize = 32;
pub const DRIVER_EVENT_FIXED_BODY_BYTES: usize = 40;
pub const DRIVER_TRACKED_PID_SYNC_PAYLOAD_BYTES: u32 = 24;
pub const DRIVER_TRACKED_PID_SYNC_BYTES: usize = 48;
pub const DRIVER_FLOOR_PATTERN_WIRE_BYTES: usize = 76;
pub const DRIVER_FLOOR_TABLE_HEADER_BYTES: usize = 20;
pub const DRIVER_FLOOR_TABLE_SYNC_FIXED_BYTES: usize = 44;
pub const DRIVER_FLOOR_EVAL_FIXED_BODY_BYTES: usize = 8;

pub const DRIVER_REPLY_FLAG_FAIL_CLOSED: u32 = 1 << 0;

pub const DRIVER_ACTION_EXEC: u32 = 1 << 0;
pub const DRIVER_ACTION_FILE_READ: u32 = 1 << 1;
pub const DRIVER_ACTION_FILE_WRITE: u32 = 1 << 2;
pub const DRIVER_ACTION_FILE_DELETE: u32 = 1 << 3;
pub const DRIVER_ACTION_NET_CONNECT: u32 = 1 << 4;
pub const DRIVER_ACTION_CONFIG_CHANGE: u32 = 1 << 11;
pub const DRIVER_ACTION_ALL_FILES: u32 =
    DRIVER_ACTION_FILE_READ | DRIVER_ACTION_FILE_WRITE | DRIVER_ACTION_FILE_DELETE;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverMessageKind {
    ProcessCreate = 1,
    FilePreCreate = 2,
    WfpConnect = 3,
    FloorVerdict = 4,
    FileSetInfo = 5,
    TrackedPidSync = 6,
    FloorTableSync = 7,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverWireVerdict {
    Allow = 0,
    Deny = 1,
    Ask = 2,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverFileSetInfoOp {
    None = 0,
    Rename = 1,
    Delete = 2,
    HardLink = 3,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverTrackedPidOp {
    Add = 1,
    Remove = 2,
    ClearAll = 3,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverProtocolHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub message_kind: u32,
    pub payload_len: u32,
    pub reply_deadline_ms: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverProcessKey {
    pub pid: u32,
    pub reserved: u32,
    pub create_time_100ns: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverVerdictReply {
    pub header: DriverProtocolHeader,
    pub verdict: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrackedPidSyncMessage {
    pub header: DriverProtocolHeader,
    pub process_key: DriverProcessKey,
    pub op: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverWireError {
    BufferTooShort,
    TrailingBytes,
    InvalidMagic,
    UnsupportedVersion(u32),
    InvalidMessageKind(u32),
    PayloadTooLarge(u32),
    PayloadLengthMismatch,
    InvalidDeadline(u32),
    ReplyDeadlineExceeded,
    UnexpectedMessageKind { expected: u32, found: u32 },
    InvalidVerdict(u32),
    InvalidSetInfoOp(u32),
    InvalidTrackedPidOp(u32),
    InvalidProcessKey,
    InvalidPathBytes(u32),
    InvalidFloorTableMagic,
    UnsupportedFloorTableVersion(u32),
    TooManyFloorPatterns(u32),
    InvalidFloorPattern,
    InvalidUtf8,
    InvalidAltitude,
}

impl DriverMessageKind {
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::ProcessCreate),
            2 => Some(Self::FilePreCreate),
            3 => Some(Self::WfpConnect),
            4 => Some(Self::FloorVerdict),
            5 => Some(Self::FileSetInfo),
            6 => Some(Self::TrackedPidSync),
            7 => Some(Self::FloorTableSync),
            _ => None,
        }
    }

    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

impl DriverWireVerdict {
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Allow),
            1 => Some(Self::Deny),
            2 => Some(Self::Ask),
            _ => None,
        }
    }

    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

impl DriverFileSetInfoOp {
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::None),
            1 => Some(Self::Rename),
            2 => Some(Self::Delete),
            3 => Some(Self::HardLink),
            _ => None,
        }
    }

    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

impl DriverTrackedPidOp {
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::Add),
            2 => Some(Self::Remove),
            3 => Some(Self::ClearAll),
            _ => None,
        }
    }

    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

impl DriverProcessKey {
    pub const fn zeroed() -> Self {
        Self {
            pid: 0,
            reserved: 0,
            create_time_100ns: 0,
        }
    }

    pub const fn new(pid: u32, create_time_100ns: u64) -> Self {
        Self {
            pid,
            reserved: 0,
            create_time_100ns,
        }
    }

    pub const fn is_valid(&self) -> bool {
        self.pid != 0 && self.create_time_100ns != 0
    }
}

impl DriverProtocolHeader {
    pub const fn new(message_kind: u32, payload_len: u32, reply_deadline_ms: u32) -> Self {
        Self {
            magic: DRIVER_PROTOCOL_MAGIC,
            version: DRIVER_PROTOCOL_VERSION,
            message_kind,
            payload_len,
            reply_deadline_ms,
        }
    }

    pub const fn zeroed() -> Self {
        Self {
            magic: [0; 8],
            version: 0,
            message_kind: 0,
            payload_len: 0,
            reply_deadline_ms: 0,
        }
    }

    pub fn validate_with_bounds(
        &self,
        max_payload_len: u32,
        max_deadline_ms: u32,
    ) -> Result<DriverMessageKind, DriverWireError> {
        if self.magic != DRIVER_PROTOCOL_MAGIC {
            return Err(DriverWireError::InvalidMagic);
        }
        if self.version != DRIVER_PROTOCOL_VERSION {
            return Err(DriverWireError::UnsupportedVersion(self.version));
        }
        let kind = DriverMessageKind::from_u32(self.message_kind)
            .ok_or(DriverWireError::InvalidMessageKind(self.message_kind))?;
        if self.payload_len > max_payload_len {
            return Err(DriverWireError::PayloadTooLarge(self.payload_len));
        }
        if self.reply_deadline_ms == 0 || self.reply_deadline_ms > max_deadline_ms {
            return Err(DriverWireError::InvalidDeadline(self.reply_deadline_ms));
        }
        Ok(kind)
    }

    pub fn encode_le(&self, dst: &mut [u8]) -> Result<usize, DriverWireError> {
        let out = dst
            .get_mut(..DRIVER_PROTOCOL_HEADER_BYTES)
            .ok_or(DriverWireError::BufferTooShort)?;
        copy_slice(out, 0, &self.magic)?;
        write_u32_le(out, 8, self.version)?;
        write_u32_le(out, 12, self.message_kind)?;
        write_u32_le(out, 16, self.payload_len)?;
        write_u32_le(out, 20, self.reply_deadline_ms)?;
        Ok(DRIVER_PROTOCOL_HEADER_BYTES)
    }

    pub fn decode_le(src: &[u8]) -> Result<Self, DriverWireError> {
        let head = src
            .get(..DRIVER_PROTOCOL_HEADER_BYTES)
            .ok_or(DriverWireError::BufferTooShort)?;
        let mut magic = [0u8; 8];
        let magic_src = head.get(0..8).ok_or(DriverWireError::BufferTooShort)?;
        magic.copy_from_slice(magic_src);
        Ok(Self {
            magic,
            version: read_u32_le(head, 8)?,
            message_kind: read_u32_le(head, 12)?,
            payload_len: read_u32_le(head, 16)?,
            reply_deadline_ms: read_u32_le(head, 20)?,
        })
    }
}

impl DriverVerdictReply {
    pub const fn new(
        kind: DriverMessageKind,
        reply_deadline_ms: u32,
        verdict: DriverWireVerdict,
        flags: u32,
    ) -> Self {
        Self {
            header: DriverProtocolHeader::new(
                kind.as_u32(),
                DRIVER_VERDICT_REPLY_PAYLOAD_BYTES,
                reply_deadline_ms,
            ),
            verdict: verdict.as_u32(),
            flags,
        }
    }

    pub const fn zeroed() -> Self {
        Self {
            header: DriverProtocolHeader::zeroed(),
            verdict: 0,
            flags: 0,
        }
    }

    pub fn encode_le(&self, dst: &mut [u8]) -> Result<usize, DriverWireError> {
        let out = dst
            .get_mut(..DRIVER_VERDICT_REPLY_BYTES)
            .ok_or(DriverWireError::BufferTooShort)?;
        self.header.encode_le(out)?;
        write_u32_le(out, 24, self.verdict)?;
        write_u32_le(out, 28, self.flags)?;
        Ok(DRIVER_VERDICT_REPLY_BYTES)
    }

    pub fn decode_le(src: &[u8]) -> Result<Self, DriverWireError> {
        if src.len() < DRIVER_VERDICT_REPLY_BYTES {
            return Err(DriverWireError::BufferTooShort);
        }
        if src.len() > DRIVER_VERDICT_REPLY_BYTES {
            return Err(DriverWireError::TrailingBytes);
        }
        Ok(Self {
            header: DriverProtocolHeader::decode_le(src)?,
            verdict: read_u32_le(src, 24)?,
            flags: read_u32_le(src, 28)?,
        })
    }

    pub fn validate_reply(
        &self,
        expected_kind: DriverMessageKind,
        max_deadline_ms: u32,
        elapsed_ms: u32,
    ) -> Result<DriverWireVerdict, DriverWireError> {
        let kind = self
            .header
            .validate_with_bounds(DRIVER_VERDICT_REPLY_PAYLOAD_BYTES, max_deadline_ms)?;
        if kind != expected_kind {
            return Err(DriverWireError::UnexpectedMessageKind {
                expected: expected_kind.as_u32(),
                found: kind.as_u32(),
            });
        }
        if self.header.payload_len != DRIVER_VERDICT_REPLY_PAYLOAD_BYTES {
            return Err(DriverWireError::PayloadLengthMismatch);
        }
        if elapsed_ms > self.header.reply_deadline_ms {
            return Err(DriverWireError::ReplyDeadlineExceeded);
        }
        DriverWireVerdict::from_u32(self.verdict)
            .ok_or(DriverWireError::InvalidVerdict(self.verdict))
    }
}

impl TrackedPidSyncMessage {
    pub const fn new(
        reply_deadline_ms: u32,
        process_key: DriverProcessKey,
        op: DriverTrackedPidOp,
        flags: u32,
    ) -> Self {
        Self {
            header: DriverProtocolHeader::new(
                DriverMessageKind::TrackedPidSync.as_u32(),
                DRIVER_TRACKED_PID_SYNC_PAYLOAD_BYTES,
                reply_deadline_ms,
            ),
            process_key,
            op: op.as_u32(),
            flags,
        }
    }

    pub fn encode_le(&self, dst: &mut [u8]) -> Result<usize, DriverWireError> {
        let op = DriverTrackedPidOp::from_u32(self.op)
            .ok_or(DriverWireError::InvalidTrackedPidOp(self.op))?;
        if op != DriverTrackedPidOp::ClearAll && !self.process_key.is_valid() {
            return Err(DriverWireError::InvalidProcessKey);
        }
        let out = dst
            .get_mut(..DRIVER_TRACKED_PID_SYNC_BYTES)
            .ok_or(DriverWireError::BufferTooShort)?;
        self.header.encode_le(out)?;
        write_u32_le(out, 24, self.process_key.pid)?;
        write_u32_le(out, 28, self.process_key.reserved)?;
        write_u64_le(out, 32, self.process_key.create_time_100ns)?;
        write_u32_le(out, 40, self.op)?;
        write_u32_le(out, 44, self.flags)?;
        Ok(DRIVER_TRACKED_PID_SYNC_BYTES)
    }

    pub fn decode_le(src: &[u8], max_deadline_ms: u32) -> Result<Self, DriverWireError> {
        if src.len() < DRIVER_TRACKED_PID_SYNC_BYTES {
            return Err(DriverWireError::BufferTooShort);
        }
        if src.len() > DRIVER_TRACKED_PID_SYNC_BYTES {
            return Err(DriverWireError::TrailingBytes);
        }
        let header = DriverProtocolHeader::decode_le(src)?;
        let kind = header.validate_with_bounds(DRIVER_MAX_PAYLOAD_LEN, max_deadline_ms)?;
        if kind != DriverMessageKind::TrackedPidSync {
            return Err(DriverWireError::UnexpectedMessageKind {
                expected: DriverMessageKind::TrackedPidSync.as_u32(),
                found: kind.as_u32(),
            });
        }
        if header.payload_len != DRIVER_TRACKED_PID_SYNC_PAYLOAD_BYTES {
            return Err(DriverWireError::PayloadLengthMismatch);
        }
        let process_key = DriverProcessKey {
            pid: read_u32_le(src, 24)?,
            reserved: read_u32_le(src, 28)?,
            create_time_100ns: read_u64_le(src, 32)?,
        };
        let op_raw = read_u32_le(src, 40)?;
        let op = DriverTrackedPidOp::from_u32(op_raw)
            .ok_or(DriverWireError::InvalidTrackedPidOp(op_raw))?;
        if op != DriverTrackedPidOp::ClearAll && !process_key.is_valid() {
            return Err(DriverWireError::InvalidProcessKey);
        }
        Ok(Self {
            header,
            process_key,
            op: op_raw,
            flags: read_u32_le(src, 44)?,
        })
    }
}

impl fmt::Display for DriverWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort => f.write_str("driver wire buffer too short"),
            Self::TrailingBytes => f.write_str("unexpected trailing bytes in driver wire frame"),
            Self::InvalidMagic => f.write_str("invalid Windows driver protocol magic"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported Windows driver protocol version {v}")
            }
            Self::InvalidMessageKind(k) => write!(f, "invalid driver message_kind {k}"),
            Self::PayloadTooLarge(n) => write!(f, "driver payload_len {n} exceeds limit"),
            Self::PayloadLengthMismatch => f.write_str("driver payload_len disagrees with frame"),
            Self::InvalidDeadline(d) => write!(f, "invalid driver reply_deadline_ms {d}"),
            Self::ReplyDeadlineExceeded => f.write_str("driver reply exceeded deadline"),
            Self::UnexpectedMessageKind { expected, found } => {
                write!(f, "driver message_kind {found}, expected {expected}")
            }
            Self::InvalidVerdict(v) => write!(f, "invalid driver verdict code {v}"),
            Self::InvalidSetInfoOp(op) => write!(f, "invalid file set-info op {op}"),
            Self::InvalidTrackedPidOp(op) => write!(f, "invalid tracked-pid op {op}"),
            Self::InvalidProcessKey => {
                f.write_str("driver process key requires non-zero pid and create_time_100ns")
            }
            Self::InvalidPathBytes(n) => write!(f, "invalid UTF-16 path byte count {n}"),
            Self::InvalidFloorTableMagic => f.write_str("invalid floor table magic"),
            Self::UnsupportedFloorTableVersion(v) => {
                write!(f, "unsupported floor table version {v}")
            }
            Self::TooManyFloorPatterns(n) => write!(f, "floor pattern count {n} exceeds capacity"),
            Self::InvalidFloorPattern => f.write_str("invalid floor pattern entry"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in driver wire payload"),
            Self::InvalidAltitude => f.write_str("driver altitude outside Activity Monitor band"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for DriverWireError {}

pub fn validate_driver_altitude_str(raw: &str) -> Result<u32, DriverWireError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DriverWireError::InvalidAltitude);
    }
    let mut val: u32 = 0;
    for b in trimmed.bytes() {
        if !b.is_ascii_digit() {
            return Err(DriverWireError::InvalidAltitude);
        }
        let digit = u32::from(b.saturating_sub(b'0'));
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(DriverWireError::InvalidAltitude)?;
    }
    if !(DRIVER_ACTIVITY_MONITOR_ALTITUDE_MIN..=DRIVER_ACTIVITY_MONITOR_ALTITUDE_MAX).contains(&val)
    {
        return Err(DriverWireError::InvalidAltitude);
    }
    Ok(val)
}

pub(crate) fn copy_slice(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<(), DriverWireError> {
    let end = offset.saturating_add(src.len());
    let slot = dst
        .get_mut(offset..end)
        .ok_or(DriverWireError::BufferTooShort)?;
    slot.copy_from_slice(src);
    Ok(())
}

pub(crate) fn write_u16_le(
    dst: &mut [u8],
    offset: usize,
    value: u16,
) -> Result<(), DriverWireError> {
    copy_slice(dst, offset, &value.to_le_bytes())
}

pub(crate) fn write_u32_le(
    dst: &mut [u8],
    offset: usize,
    value: u32,
) -> Result<(), DriverWireError> {
    copy_slice(dst, offset, &value.to_le_bytes())
}

pub(crate) fn write_u64_le(
    dst: &mut [u8],
    offset: usize,
    value: u64,
) -> Result<(), DriverWireError> {
    copy_slice(dst, offset, &value.to_le_bytes())
}

pub(crate) fn read_u16_le(src: &[u8], offset: usize) -> Result<u16, DriverWireError> {
    let end = offset.saturating_add(2);
    let bytes = src
        .get(offset..end)
        .ok_or(DriverWireError::BufferTooShort)?;
    let arr: [u8; 2] = bytes
        .try_into()
        .map_err(|_| DriverWireError::BufferTooShort)?;
    Ok(u16::from_le_bytes(arr))
}

pub(crate) fn read_u32_le(src: &[u8], offset: usize) -> Result<u32, DriverWireError> {
    let end = offset.saturating_add(4);
    let bytes = src
        .get(offset..end)
        .ok_or(DriverWireError::BufferTooShort)?;
    let arr: [u8; 4] = bytes
        .try_into()
        .map_err(|_| DriverWireError::BufferTooShort)?;
    Ok(u32::from_le_bytes(arr))
}

pub(crate) fn read_u64_le(src: &[u8], offset: usize) -> Result<u64, DriverWireError> {
    let end = offset.saturating_add(8);
    let bytes = src
        .get(offset..end)
        .ok_or(DriverWireError::BufferTooShort)?;
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| DriverWireError::BufferTooShort)?;
    Ok(u64::from_le_bytes(arr))
}
