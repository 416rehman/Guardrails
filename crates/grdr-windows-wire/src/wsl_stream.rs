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
pub const WSL_STATUS_HEADER_BYTES: usize = 10;
pub const WSL_STATUS_REASON_MAX_BYTES: usize = 128;
pub const WSL_GUEST_ATTR_PREFIX: &str = "wsl.";
pub const MAX_GUEST_STRING_BYTES: usize = 4_096;
pub const MAX_GUEST_SECONDARY_ACTIONS: usize = 8;
pub const MAX_GUEST_SECONDARY_STRING_BYTES: usize = 256;
pub const MAX_GUEST_ATTRIBUTES: usize = 16;
pub const MAX_GUEST_ATTR_KEY_BYTES: usize = 64;
pub const MAX_GUEST_ATTR_VALUE_BYTES: usize = 256;

const KIND_HEARTBEAT: u8 = 1;
const KIND_EVENT: u8 = 2;
const KIND_STATUS: u8 = 3;

const HEALTH_FULL: u8 = 0;
const HEALTH_REDUCED: u8 = 1;
const HEALTH_UNAVAILABLE: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslStreamKind {
    /// Proves the guest sensor is alive; carries no payload.
    Heartbeat,
    /// One event of the Linux sensor, serialised by the guest.
    Event,
    /// Reports the guest sensor's coverage state and guest-side drop count.
    Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestHealthState {
    Full,
    Reduced,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslGuestStatus {
    pub state: GuestHealthState,
    pub dropped_events: u64,
    pub reason: String,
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
    InvalidStatus,
}

impl WslStreamKind {
    const fn wire_byte(self) -> u8 {
        match self {
            Self::Heartbeat => KIND_HEARTBEAT,
            Self::Event => KIND_EVENT,
            Self::Status => KIND_STATUS,
        }
    }

    const fn from_wire_byte(byte: u8) -> Option<Self> {
        match byte {
            KIND_HEARTBEAT => Some(Self::Heartbeat),
            KIND_EVENT => Some(Self::Event),
            KIND_STATUS => Some(Self::Status),
            _ => None,
        }
    }
}

impl GuestHealthState {
    const fn wire_byte(self) -> u8 {
        match self {
            Self::Full => HEALTH_FULL,
            Self::Reduced => HEALTH_REDUCED,
            Self::Unavailable => HEALTH_UNAVAILABLE,
        }
    }

    const fn from_wire_byte(byte: u8) -> Option<Self> {
        match byte {
            HEALTH_FULL => Some(Self::Full),
            HEALTH_REDUCED => Some(Self::Reduced),
            HEALTH_UNAVAILABLE => Some(Self::Unavailable),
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
            Self::InvalidStatus => f.write_str("WSL stream status payload is invalid"),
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

/// Encodes a guest health status payload: `[state: u8, dropped: u64 LE, reason_len: u8, reason]`.
pub fn encode_status_payload(status: &WslGuestStatus) -> Result<Vec<u8>, WslStreamError> {
    let reason = sanitize_status_reason(&status.reason);
    let reason_len = u8::try_from(reason.len()).map_err(|_| WslStreamError::InvalidStatus)?;
    let mut out = Vec::with_capacity(WSL_STATUS_HEADER_BYTES.saturating_add(reason.len()));
    out.push(status.state.wire_byte());
    out.extend_from_slice(&status.dropped_events.to_le_bytes());
    out.push(reason_len);
    out.extend_from_slice(reason.as_bytes());
    Ok(out)
}

/// Decodes a guest health status payload strictly within the fixed byte bounds.
pub fn decode_status_payload(payload: &[u8]) -> Result<WslGuestStatus, WslStreamError> {
    let Some(header) = payload.get(..WSL_STATUS_HEADER_BYTES) else {
        return Err(WslStreamError::InvalidStatus);
    };
    let [state_b, d0, d1, d2, d3, d4, d5, d6, d7, len_b] = *header else {
        return Err(WslStreamError::InvalidStatus);
    };
    let state = GuestHealthState::from_wire_byte(state_b).ok_or(WslStreamError::InvalidStatus)?;
    let reason_len = usize::from(len_b);
    if reason_len > WSL_STATUS_REASON_MAX_BYTES
        || WSL_STATUS_HEADER_BYTES.saturating_add(reason_len) != payload.len()
    {
        return Err(WslStreamError::InvalidStatus);
    }
    let reason_bytes = payload
        .get(WSL_STATUS_HEADER_BYTES..)
        .ok_or(WslStreamError::InvalidStatus)?;
    let reason = std::str::from_utf8(reason_bytes).map_err(|_| WslStreamError::InvalidStatus)?;
    if reason.chars().any(is_forbidden_status_char) {
        return Err(WslStreamError::InvalidStatus);
    }
    Ok(WslGuestStatus {
        state,
        dropped_events: u64::from_le_bytes([d0, d1, d2, d3, d4, d5, d6, d7]),
        reason: reason.to_owned(),
    })
}

/// True for control, Unicode bidi override/isolate, or zero-width/format characters.
pub fn is_forbidden_status_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn sanitize_status_reason(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        let ch = if ch.is_control() {
            ' '
        } else if is_forbidden_status_char(ch) {
            continue;
        } else {
            ch
        };
        let next_len = out.len().saturating_add(ch.len_utf8());
        if next_len > WSL_STATUS_REASON_MAX_BYTES {
            break;
        }
        out.push(ch);
    }
    out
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
    if kind == WslStreamKind::Status
        && (len < WSL_STATUS_HEADER_BYTES
            || len > WSL_STATUS_HEADER_BYTES.saturating_add(WSL_STATUS_REASON_MAX_BYTES))
    {
        return Err(WslStreamError::InvalidStatus);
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

    #[test]
    fn a_status_frame_round_trips_and_rejects_bad_lengths_or_states() {
        let status = WslGuestStatus {
            state: GuestHealthState::Reduced,
            dropped_events: 42,
            reason: "linux-procfs:queue_full".to_owned(),
        };
        let payload = encode_status_payload(&status).expect("encode status");
        let frame =
            encode_stream_frame(WslStreamKind::Status, 9, &payload, BUDGET).expect("encode frame");
        let parsed = decode_stream_header(&header_of(&frame), BUDGET).expect("decode header");
        assert_eq!(parsed.kind, WslStreamKind::Status);
        assert_eq!(parsed.payload_len, payload.len());
        assert_eq!(decode_status_payload(&payload), Ok(status));

        let mut bad_state = payload.clone();
        bad_state[0] = 9;
        assert_eq!(
            decode_status_payload(&bad_state),
            Err(WslStreamError::InvalidStatus)
        );
        let mut short = payload.clone();
        short.truncate(4);
        assert_eq!(
            decode_status_payload(&short),
            Err(WslStreamError::InvalidStatus)
        );
        assert_eq!(
            encode_stream_frame(WslStreamKind::Status, 9, b"short", BUDGET),
            Err(WslStreamError::InvalidStatus)
        );
        let mut bad_len = payload.clone();
        bad_len[9] = 200;
        assert_eq!(
            decode_status_payload(&bad_len),
            Err(WslStreamError::InvalidStatus)
        );
        let mut control = payload;
        let last = control.len() - 1;
        control[last] = b'\n';
        assert_eq!(
            decode_status_payload(&control),
            Err(WslStreamError::InvalidStatus)
        );
        let long_reason = WslGuestStatus {
            state: GuestHealthState::Unavailable,
            dropped_events: 1,
            reason: "x".repeat(WSL_STATUS_REASON_MAX_BYTES + 20),
        };
        let encoded_long = encode_status_payload(&long_reason).expect("truncate");
        let decoded_long = decode_status_payload(&encoded_long).expect("decode");
        assert_eq!(decoded_long.reason.len(), WSL_STATUS_REASON_MAX_BYTES);
    }

    #[test]
    fn status_reason_strips_bidi_and_zero_width_on_encode_and_rejects_on_decode() {
        let encoded = encode_status_payload(&WslGuestStatus {
            state: GuestHealthState::Reduced,
            dropped_events: 1,
            reason: "ok\u{202E}evil\u{200B}\u{2066}x\u{FEFF}!".into(),
        })
        .expect("encode");
        let decoded = decode_status_payload(&encoded).expect("decode");
        assert_eq!(decoded.reason, "okevilx!");

        for forbidden in ["\u{202E}", "\u{2066}", "\u{200B}", "\u{FEFF}", "\u{061C}"] {
            let mut raw = Vec::new();
            raw.push(HEALTH_REDUCED);
            raw.extend_from_slice(&0u64.to_le_bytes());
            raw.push(u8::try_from(forbidden.len()).expect("len"));
            raw.extend_from_slice(forbidden.as_bytes());
            assert_eq!(
                decode_status_payload(&raw),
                Err(WslStreamError::InvalidStatus)
            );
        }
    }
}
