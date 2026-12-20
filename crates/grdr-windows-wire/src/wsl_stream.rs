// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Frames a WSL2 guest sends on its connection after the host accepted its enrolment. A frame
//! names no VM and no distribution: the host knows both from the connection and the enrolment
//! record, so the guest has nothing to assert but the WSL session id the host checks.

pub const WSL_STREAM_MAGIC: &[u8; 4] = b"GWSS";
pub const WSL_STREAM_HEADER_BYTES: usize = 12;
/// Largest payload the 16-bit length field can carry; the operator budget sits below it.
pub const WSL_STREAM_PAYLOAD_CEILING: usize = 65_535;

const KIND_HEARTBEAT: u8 = 1;
const KIND_EVENT: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslStreamKind {
    /// Proves the guest sensor is alive; carries no payload.
    Heartbeat,
    /// One event of the Linux sensor, serialised by the guest.
    Event,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WslStreamHeader {
    pub kind: WslStreamKind,
    pub session_id: u32,
    pub payload_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslStreamError {
    BadMagic,
    UnknownKind(u8),
    ReservedNotZero,
    PayloadTooLarge { len: usize, max: usize },
    HeartbeatCarriesPayload,
}

impl WslStreamKind {
    const fn wire_byte(self) -> u8 {
        match self {
            Self::Heartbeat => KIND_HEARTBEAT,
            Self::Event => KIND_EVENT,
        }
    }

    const fn from_wire_byte(byte: u8) -> Option<Self> {
        match byte {
            KIND_HEARTBEAT => Some(Self::Heartbeat),
            KIND_EVENT => Some(Self::Event),
            _ => None,
        }
    }
}

impl std::fmt::Display for WslStreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadMagic => f.write_str("invalid WSL stream frame magic"),
            Self::UnknownKind(kind) => write!(f, "unknown WSL stream frame kind {kind}"),
            Self::ReservedNotZero => f.write_str("WSL stream frame reserved byte is not zero"),
            Self::PayloadTooLarge { len, max } => {
                write!(
                    f,
                    "WSL stream payload {len} exceeds the budget of {max} bytes"
                )
            }
            Self::HeartbeatCarriesPayload => f.write_str("WSL stream heartbeat carries a payload"),
        }
    }
}

impl std::error::Error for WslStreamError {}

/// Encodes one stream frame. `max_payload` is the operator budget the receiving host enforces.
pub fn encode_stream_frame(
    kind: WslStreamKind,
    session_id: u32,
    payload: &[u8],
    max_payload: usize,
) -> Result<Vec<u8>, WslStreamError> {
    check_payload(kind, payload.len(), max_payload)?;
    let len = u16::try_from(payload.len()).map_err(|_| WslStreamError::PayloadTooLarge {
        len: payload.len(),
        max: WSL_STREAM_PAYLOAD_CEILING,
    })?;
    let mut out = Vec::with_capacity(WSL_STREAM_HEADER_BYTES.saturating_add(payload.len()));
    out.extend_from_slice(WSL_STREAM_MAGIC);
    out.push(kind.wire_byte());
    out.push(0);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&session_id.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Reads a frame header and bounds its payload before the reader allocates anything.
pub fn decode_stream_header(
    header: &[u8; WSL_STREAM_HEADER_BYTES],
    max_payload: usize,
) -> Result<WslStreamHeader, WslStreamError> {
    let [m0, m1, m2, m3, kind, reserved, l0, l1, s0, s1, s2, s3] = *header;
    if [m0, m1, m2, m3] != *WSL_STREAM_MAGIC {
        return Err(WslStreamError::BadMagic);
    }
    if reserved != 0 {
        return Err(WslStreamError::ReservedNotZero);
    }
    let kind = WslStreamKind::from_wire_byte(kind).ok_or(WslStreamError::UnknownKind(kind))?;
    let payload_len = usize::from(u16::from_le_bytes([l0, l1]));
    check_payload(kind, payload_len, max_payload)?;
    Ok(WslStreamHeader {
        kind,
        session_id: u32::from_le_bytes([s0, s1, s2, s3]),
        payload_len,
    })
}

fn check_payload(
    kind: WslStreamKind,
    len: usize,
    max_payload: usize,
) -> Result<(), WslStreamError> {
    let max = max_payload.min(WSL_STREAM_PAYLOAD_CEILING);
    if len > max {
        return Err(WslStreamError::PayloadTooLarge { len, max });
    }
    if kind == WslStreamKind::Heartbeat && len != 0 {
        return Err(WslStreamError::HeartbeatCarriesPayload);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUDGET: usize = 1024;

    fn header_of(bytes: &[u8]) -> [u8; WSL_STREAM_HEADER_BYTES] {
        let mut header = [0u8; WSL_STREAM_HEADER_BYTES];
        header.copy_from_slice(&bytes[..WSL_STREAM_HEADER_BYTES]);
        header
    }

    #[test]
    fn an_event_frame_round_trips_its_header() {
        let bytes =
            encode_stream_frame(WslStreamKind::Event, 7, b"payload", BUDGET).expect("encode");
        assert_eq!(bytes.len(), WSL_STREAM_HEADER_BYTES + 7);
        assert_eq!(
            decode_stream_header(&header_of(&bytes), BUDGET),
            Ok(WslStreamHeader {
                kind: WslStreamKind::Event,
                session_id: 7,
                payload_len: 7,
            })
        );
    }

    #[test]
    fn a_heartbeat_is_header_only() {
        let bytes = encode_stream_frame(WslStreamKind::Heartbeat, 3, b"", BUDGET).expect("encode");
        assert_eq!(bytes.len(), WSL_STREAM_HEADER_BYTES);
        assert_eq!(
            encode_stream_frame(WslStreamKind::Heartbeat, 3, b"x", BUDGET),
            Err(WslStreamError::HeartbeatCarriesPayload)
        );
        let mut forged = bytes;
        forged[6..8].copy_from_slice(&4u16.to_le_bytes());
        assert_eq!(
            decode_stream_header(&header_of(&forged), BUDGET),
            Err(WslStreamError::HeartbeatCarriesPayload)
        );
    }

    #[test]
    fn a_payload_over_the_budget_is_refused_on_both_sides() {
        let big = vec![0u8; BUDGET + 1];
        assert_eq!(
            encode_stream_frame(WslStreamKind::Event, 1, &big, BUDGET),
            Err(WslStreamError::PayloadTooLarge {
                len: BUDGET + 1,
                max: BUDGET
            })
        );
        let mut bytes =
            encode_stream_frame(WslStreamKind::Event, 1, b"ok", BUDGET).expect("encode");
        bytes[6..8].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(matches!(
            decode_stream_header(&header_of(&bytes), BUDGET),
            Err(WslStreamError::PayloadTooLarge { max: BUDGET, .. })
        ));
    }

    #[test]
    fn the_budget_never_exceeds_the_length_field() {
        let big = vec![0u8; WSL_STREAM_PAYLOAD_CEILING + 1];
        assert!(matches!(
            encode_stream_frame(WslStreamKind::Event, 1, &big, usize::MAX),
            Err(WslStreamError::PayloadTooLarge {
                max: WSL_STREAM_PAYLOAD_CEILING,
                ..
            })
        ));
    }

    #[test]
    fn bad_magic_unknown_kind_and_reserved_bytes_are_refused() {
        let good = encode_stream_frame(WslStreamKind::Event, 1, b"x", BUDGET).expect("encode");
        let mut bad_magic = header_of(&good);
        bad_magic[0] = b'X';
        assert_eq!(
            decode_stream_header(&bad_magic, BUDGET),
            Err(WslStreamError::BadMagic)
        );
        let mut unknown = header_of(&good);
        unknown[4] = 9;
        assert_eq!(
            decode_stream_header(&unknown, BUDGET),
            Err(WslStreamError::UnknownKind(9))
        );
        let mut reserved = header_of(&good);
        reserved[5] = 1;
        assert_eq!(
            decode_stream_header(&reserved, BUDGET),
            Err(WslStreamError::ReservedNotZero)
        );
    }
}
