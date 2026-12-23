// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Bounded protobuf `WireFrame` codec and credit flow controller (`docs/design/11`).

use std::fmt;

use prost::Message;

use crate::codes;
pub use crate::credit_flow::{
    ChannelCreditPolicy, CreditFlow, DEFAULT_INITIAL_CREDIT, MAX_CREDIT_WINDOW,
};
use crate::limits::embedded_limits;
use crate::messages::{
    BrowserEventAckFrame, BrowserEventFrame, BrowserHelloRequestFrame, BrowserHelloResponseFrame,
    BundleLoadFrame, CreditGrantFrame, DecideAckFrame, DecideRequestFrame, DecideVerdictFrame,
    EngineForwardFrame, EngineResultFrame, ErrorFrame, HeartbeatFrame, HelloFrame,
    LocalRequestFrame, LocalResponseFrame, McpObservationFrame, ReadyFrame, UpdaterCommandFrame,
    UpdaterEventFrame, UplinkCommandFrame, UplinkEventFrame,
};

pub const IPC_WIRE_VERSION: u32 = 1;
pub const IPC_FRAME_HEADER_LEN: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcFrameError {
    LimitsUnavailable { detail: String },
    FrameTooLarge { len: usize, max: usize },
    TruncatedFrame { expected: usize, available: usize },
    ZeroLengthFrame,
    InvalidProtobuf { detail: String },
    EmptyPayload,
    CreditExhausted { available: u32, required: u32 },
    CreditOverflow,
    InvalidProtocolVersion { found: u32, expected: u32 },
    EndOfStream,
    TimedOut { timeout_ms: u64 },
    Io { detail: String },
}

#[allow(
    clippy::large_enum_variant,
    reason = "prost oneof matches EngineForwardFrame directly across daemon and engine"
)]
#[derive(Clone, PartialEq, Eq, prost::Oneof)]
pub enum WirePayload {
    #[prost(message, tag = "10")]
    Hello(HelloFrame),
    #[prost(message, tag = "11")]
    Ready(ReadyFrame),
    #[prost(message, tag = "12")]
    Heartbeat(HeartbeatFrame),
    #[prost(message, tag = "13")]
    CreditGrant(CreditGrantFrame),
    #[prost(message, tag = "14")]
    DecideRequest(DecideRequestFrame),
    #[prost(message, tag = "15")]
    DecideAck(DecideAckFrame),
    #[prost(message, tag = "16")]
    DecideVerdict(DecideVerdictFrame),
    #[prost(message, tag = "17")]
    LocalRequest(LocalRequestFrame),
    #[prost(message, tag = "18")]
    LocalResponse(LocalResponseFrame),
    #[prost(message, tag = "19")]
    EngineForward(EngineForwardFrame),
    #[prost(message, tag = "20")]
    EngineResult(EngineResultFrame),
    #[prost(message, tag = "21")]
    BundleLoad(BundleLoadFrame),
    #[prost(message, tag = "22")]
    UplinkCommand(UplinkCommandFrame),
    #[prost(message, tag = "23")]
    UplinkEvent(UplinkEventFrame),
    #[prost(message, tag = "24")]
    UpdaterCommand(UpdaterCommandFrame),
    #[prost(message, tag = "25")]
    UpdaterEvent(UpdaterEventFrame),
    #[prost(message, tag = "26")]
    Error(ErrorFrame),
    #[prost(message, tag = "27")]
    McpObservation(McpObservationFrame),
    #[prost(message, tag = "28")]
    BrowserHelloRequest(BrowserHelloRequestFrame),
    #[prost(message, tag = "29")]
    BrowserHelloResponse(BrowserHelloResponseFrame),
    #[prost(message, tag = "30")]
    BrowserEvent(BrowserEventFrame),
    #[prost(message, tag = "31")]
    BrowserEventAck(BrowserEventAckFrame),
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct WireFrame {
    #[prost(uint64, tag = "1")]
    pub stream_id: u64,
    #[prost(uint64, tag = "2")]
    pub seq: u64,
    #[prost(uint32, tag = "3")]
    pub credit_delta: u32,
    #[prost(
        oneof = "WirePayload",
        tags = "10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31"
    )]
    pub payload: Option<WirePayload>,
}

impl IpcFrameError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::LimitsUnavailable { .. } => codes::CODE_WIRE_IPC_LIMITS_UNAVAILABLE,
            Self::FrameTooLarge { .. } => codes::CODE_WIRE_IPC_FRAME_TOO_LARGE,
            Self::TruncatedFrame { .. } => codes::CODE_WIRE_IPC_TRUNCATED_FRAME,
            Self::ZeroLengthFrame => codes::CODE_WIRE_IPC_ZERO_LENGTH,
            Self::InvalidProtobuf { .. } => codes::CODE_WIRE_IPC_INVALID_PROTOBUF,
            Self::EmptyPayload => codes::CODE_WIRE_IPC_EMPTY_PAYLOAD,
            Self::CreditExhausted { .. } => codes::CODE_WIRE_IPC_CREDIT_EXHAUSTED,
            Self::CreditOverflow => codes::CODE_WIRE_IPC_CREDIT_OVERFLOW,
            Self::InvalidProtocolVersion { .. } => codes::CODE_WIRE_IPC_PROTOCOL_VERSION,
            Self::EndOfStream => codes::CODE_WIRE_IPC_END_OF_STREAM,
            Self::TimedOut { .. } => codes::CODE_WIRE_IPC_TIMED_OUT,
            Self::Io { .. } => codes::CODE_WIRE_IPC_IO,
        }
    }
}

impl fmt::Display for IpcFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LimitsUnavailable { detail } => write!(
                f,
                "{}: failed loading embedded IPC frame limit: {detail}",
                self.code()
            ),
            Self::FrameTooLarge { len, max } => write!(
                f,
                "{}: IPC frame length {len} exceeds maximum {max} bytes",
                self.code()
            ),
            Self::TruncatedFrame {
                expected,
                available,
            } => write!(
                f,
                "{}: truncated IPC frame (expected {expected} bytes, have {available})",
                self.code()
            ),
            Self::ZeroLengthFrame => {
                write!(f, "{}: zero-length IPC frame is not permitted", self.code())
            }
            Self::InvalidProtobuf { detail } => {
                write!(
                    f,
                    "{}: invalid protobuf frame payload: {detail}",
                    self.code()
                )
            }
            Self::EmptyPayload => {
                write!(f, "{}: IPC wire frame has no payload variant", self.code())
            }
            Self::CreditExhausted {
                available,
                required,
            } => write!(
                f,
                "{}: outbound IPC credit exhausted (available {available}, required {required})",
                self.code()
            ),
            Self::CreditOverflow => write!(f, "{}: IPC credit window overflow", self.code()),
            Self::InvalidProtocolVersion { found, expected } => write!(
                f,
                "{}: unsupported IPC protocol version {found}, expected {expected}",
                self.code()
            ),
            Self::EndOfStream => write!(
                f,
                "{}: clean end-of-stream before IPC frame header",
                self.code()
            ),
            Self::TimedOut { timeout_ms } => write!(
                f,
                "{}: IPC frame operation timed out after {timeout_ms} ms",
                self.code()
            ),
            Self::Io { detail } => {
                write!(f, "{}: IPC frame stream I/O error: {detail}", self.code())
            }
        }
    }
}

impl std::error::Error for IpcFrameError {}

impl WireFrame {
    #[must_use]
    pub fn with_payload(stream_id: u64, seq: u64, payload: WirePayload) -> Self {
        Self {
            stream_id,
            seq,
            credit_delta: 0,
            payload: Some(payload),
        }
    }

    /// Decision path, heartbeat, handshake, credit grants, and error frames bypass credit gating.
    #[must_use]
    pub fn is_unblockable(&self) -> bool {
        matches!(
            self.payload,
            Some(
                WirePayload::Hello(_)
                    | WirePayload::Ready(_)
                    | WirePayload::Heartbeat(_)
                    | WirePayload::CreditGrant(_)
                    | WirePayload::DecideRequest(_)
                    | WirePayload::DecideAck(_)
                    | WirePayload::DecideVerdict(_)
                    | WirePayload::BrowserHelloRequest(_)
                    | WirePayload::BrowserHelloResponse(_)
                    | WirePayload::BrowserEvent(_)
                    | WirePayload::BrowserEventAck(_)
                    | WirePayload::Error(_)
            )
        )
    }

    #[must_use]
    pub fn is_unblockable_for(&self, policy: ChannelCreditPolicy) -> bool {
        match (&self.payload, policy) {
            (Some(WirePayload::DecideRequest(_)), ChannelCreditPolicy::CreditGatedObservations) => {
                false
            }
            _ => self.is_unblockable(),
        }
    }
}

/// Bytes a channel may add to a frame when it stamps it for sending (sequence number and credit
/// delta), so a size check made before sending holds after it.
pub const SEND_STAMP_SLACK_BYTES: usize = 32;

/// Whether `frame` still fits `max_frame_bytes` once the channel stamps it for sending. A frame
/// that does not is refused as one oversized request, before it can fail a channel.
#[must_use]
pub fn fits_after_send_stamp(frame: &WireFrame, max_frame_bytes: usize) -> bool {
    frame.encoded_len().saturating_add(SEND_STAMP_SLACK_BYTES) <= max_frame_bytes
}

pub fn embedded_max_frame_bytes() -> Result<usize, IpcFrameError> {
    Ok(embedded_limits()?.max_frame_bytes)
}

pub fn encode_proto_payload(
    frame: &WireFrame,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, IpcFrameError> {
    if max_frame_bytes == 0 {
        return Err(IpcFrameError::FrameTooLarge { len: 0, max: 0 });
    }
    if frame.payload.is_none() {
        return Err(IpcFrameError::EmptyPayload);
    }
    let payload = frame.encode_to_vec();
    if payload.is_empty() {
        return Err(IpcFrameError::ZeroLengthFrame);
    }
    if payload.len() > max_frame_bytes {
        return Err(IpcFrameError::FrameTooLarge {
            len: payload.len(),
            max: max_frame_bytes,
        });
    }
    Ok(payload)
}

pub fn encode_proto_frame(
    frame: &WireFrame,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, IpcFrameError> {
    let payload = encode_proto_payload(frame, max_frame_bytes)?;
    let payload_len = u32::try_from(payload.len()).map_err(|_| IpcFrameError::FrameTooLarge {
        len: payload.len(),
        max: max_frame_bytes,
    })?;
    let total_len =
        IPC_FRAME_HEADER_LEN
            .checked_add(payload.len())
            .ok_or(IpcFrameError::FrameTooLarge {
                len: payload.len(),
                max: max_frame_bytes,
            })?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

pub fn decode_proto_payload(
    payload: &[u8],
    max_frame_bytes: usize,
) -> Result<WireFrame, IpcFrameError> {
    if payload.is_empty() {
        return Err(IpcFrameError::ZeroLengthFrame);
    }
    if max_frame_bytes == 0 || payload.len() > max_frame_bytes {
        return Err(IpcFrameError::FrameTooLarge {
            len: payload.len(),
            max: max_frame_bytes,
        });
    }
    let frame = WireFrame::decode(payload).map_err(|err| IpcFrameError::InvalidProtobuf {
        detail: err.to_string(),
    })?;
    if frame.payload.is_none() {
        return Err(IpcFrameError::EmptyPayload);
    }
    Ok(frame)
}

pub fn decode_proto_frame(
    buf: &[u8],
    max_frame_bytes: usize,
) -> Result<(WireFrame, usize), IpcFrameError> {
    let Some(header_bytes) = buf.get(..IPC_FRAME_HEADER_LEN) else {
        return Err(IpcFrameError::TruncatedFrame {
            expected: IPC_FRAME_HEADER_LEN,
            available: buf.len(),
        });
    };
    let len_array: [u8; IPC_FRAME_HEADER_LEN] =
        header_bytes
            .try_into()
            .map_err(|_| IpcFrameError::TruncatedFrame {
                expected: IPC_FRAME_HEADER_LEN,
                available: buf.len(),
            })?;
    let payload_len = usize::try_from(u32::from_le_bytes(len_array)).map_err(|_| {
        IpcFrameError::FrameTooLarge {
            len: usize::MAX,
            max: max_frame_bytes,
        }
    })?;
    if payload_len == 0 {
        return Err(IpcFrameError::ZeroLengthFrame);
    }
    if max_frame_bytes == 0 || payload_len > max_frame_bytes {
        return Err(IpcFrameError::FrameTooLarge {
            len: payload_len,
            max: max_frame_bytes,
        });
    }
    let total_len =
        IPC_FRAME_HEADER_LEN
            .checked_add(payload_len)
            .ok_or(IpcFrameError::FrameTooLarge {
                len: payload_len,
                max: max_frame_bytes,
            })?;
    let Some(frame_bytes) = buf.get(IPC_FRAME_HEADER_LEN..total_len) else {
        return Err(IpcFrameError::TruncatedFrame {
            expected: total_len,
            available: buf.len(),
        });
    };
    let frame = decode_proto_payload(frame_bytes, max_frame_bytes)?;
    Ok((frame, total_len))
}
