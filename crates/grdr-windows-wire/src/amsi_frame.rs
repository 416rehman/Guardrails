// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

pub const AMSI_FORWARD_MAGIC: u32 = 0x4752_414D;
pub const AMSI_FAULT_MAGIC: u32 = 0x4752_4146;
pub const AMSI_HEADER_BYTES: usize = 12;
pub const AMSI_MAX_PAYLOAD_BYTES: usize = 256 * 1024;
pub const AMSI_LINEAGE_BITMAP_BITS: usize = 65_536;
pub const AMSI_LINEAGE_BITMAP_BYTES: usize = AMSI_LINEAGE_BITMAP_BITS / 8;
pub const AMSI_VERDICT_ALLOW: u32 = 0;
pub const AMSI_VERDICT_DETECTED: u32 = 1;

pub const AMSI_STATE_SELF_UNREGISTERED: &str = "SelfUnregistered";
pub const AMSI_STATE_CRASH_COUNT: &str = "CrashCount24h";
pub const AMSI_STATE_CRASH_TIMESTAMPS: &str = "CrashTimestamps";
pub const AMSI_STATE_LAST_TAMPER: &str = "LastTamperFileTime";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmsiFrameHeader {
    Scan { pid: u32, content_bytes: usize },
    Fault { pid: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmsiFrameError {
    Truncated,
    BadMagic(u32),
    PayloadOutOfBounds(usize),
    FaultCarriesPayload,
}

impl std::fmt::Display for AmsiFrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => f.write_str("AMSI forward header truncated"),
            Self::BadMagic(magic) => write!(f, "invalid AMSI forward magic 0x{magic:08x}"),
            Self::PayloadOutOfBounds(len) => write!(f, "AMSI payload length {len} out of bounds"),
            Self::FaultCarriesPayload => f.write_str("AMSI fault report must not carry a payload"),
        }
    }
}

impl std::error::Error for AmsiFrameError {}

pub fn encode_scan_header(pid: u32, content_bytes: u32) -> [u8; AMSI_HEADER_BYTES] {
    encode_header(AMSI_FORWARD_MAGIC, pid, content_bytes)
}

pub fn encode_fault_header(pid: u32) -> [u8; AMSI_HEADER_BYTES] {
    encode_header(AMSI_FAULT_MAGIC, pid, 0)
}

fn encode_header(magic: u32, pid: u32, content_bytes: u32) -> [u8; AMSI_HEADER_BYTES] {
    let mut out = [0u8; AMSI_HEADER_BYTES];
    let (magic_slot, rest) = out.split_at_mut(4);
    magic_slot.copy_from_slice(&magic.to_le_bytes());
    let (pid_slot, len_slot) = rest.split_at_mut(4);
    pid_slot.copy_from_slice(&pid.to_le_bytes());
    len_slot.copy_from_slice(&content_bytes.to_le_bytes());
    out
}

pub fn parse_header(header: &[u8]) -> Result<AmsiFrameHeader, AmsiFrameError> {
    let magic = read_u32_le(header, 0).ok_or(AmsiFrameError::Truncated)?;
    let pid = read_u32_le(header, 4).ok_or(AmsiFrameError::Truncated)?;
    let raw_len = read_u32_le(header, 8).ok_or(AmsiFrameError::Truncated)?;
    let content_bytes = usize::try_from(raw_len).unwrap_or(usize::MAX);
    match magic {
        AMSI_FORWARD_MAGIC => {
            if content_bytes == 0 || content_bytes > AMSI_MAX_PAYLOAD_BYTES {
                return Err(AmsiFrameError::PayloadOutOfBounds(content_bytes));
            }
            Ok(AmsiFrameHeader::Scan { pid, content_bytes })
        }
        AMSI_FAULT_MAGIC => {
            if content_bytes != 0 {
                return Err(AmsiFrameError::FaultCarriesPayload);
            }
            Ok(AmsiFrameHeader::Fault { pid })
        }
        other => Err(AmsiFrameError::BadMagic(other)),
    }
}

/// Bit position of a process id in the shared lineage bitmap.
pub fn lineage_bit_index(pid: u32) -> usize {
    usize::try_from(pid).unwrap_or(0) % AMSI_LINEAGE_BITMAP_BITS
}

/// Byte index and bit mask of a process id in the shared lineage bitmap.
pub fn lineage_bit(pid: u32) -> (usize, u8) {
    let bit = lineage_bit_index(pid);
    (bit / 8, 1u8 << (bit % 8))
}

/// Rolling record of provider faults inside a time window.
///
/// `record` keeps the timestamps still inside `window_100ns`, adds `now_100ns` and reports
/// whether `trip_count` faults now sit inside the window.
pub fn record_fault(
    prior: &[u64],
    now_100ns: u64,
    window_100ns: u64,
    trip_count: usize,
) -> (Vec<u64>, bool) {
    let mut kept: Vec<u64> = prior
        .iter()
        .copied()
        .filter(|&ts| ts != 0 && now_100ns >= ts && now_100ns.saturating_sub(ts) <= window_100ns)
        .collect();
    kept.push(now_100ns);
    if kept.len() > trip_count {
        let excess = kept.len().saturating_sub(trip_count);
        kept.drain(..excess);
    }
    let tripped = kept.len() >= trip_count;
    (kept, tripped)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.saturating_add(4))?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_and_fault_headers_round_trip_and_reject_bad_input() {
        let scan = encode_scan_header(4242, 1024);
        assert_eq!(
            parse_header(&scan),
            Ok(AmsiFrameHeader::Scan {
                pid: 4242,
                content_bytes: 1024
            })
        );
        assert_eq!(
            parse_header(&encode_fault_header(7)),
            Ok(AmsiFrameHeader::Fault { pid: 7 })
        );
        assert!(parse_header(&encode_scan_header(1, 0)).is_err());
        let oversized = u32::try_from(AMSI_MAX_PAYLOAD_BYTES + 1).expect("fits");
        assert!(parse_header(&encode_scan_header(1, oversized)).is_err());
        let mut bad = scan;
        bad[0] = 0;
        assert!(matches!(
            parse_header(&bad),
            Err(AmsiFrameError::BadMagic(_))
        ));
        let mut fault_with_payload = encode_fault_header(7);
        fault_with_payload[8] = 1;
        assert_eq!(
            parse_header(&fault_with_payload),
            Err(AmsiFrameError::FaultCarriesPayload)
        );
        assert_eq!(parse_header(&scan[..5]), Err(AmsiFrameError::Truncated));
    }

    #[test]
    fn lineage_bit_wraps_at_bitmap_size() {
        assert_eq!(lineage_bit(0), (0, 1));
        assert_eq!(lineage_bit(9), (1, 2));
        let wrapped = u32::try_from(AMSI_LINEAGE_BITMAP_BITS).expect("fits");
        assert_eq!(lineage_bit(wrapped + 9), lineage_bit(9));
    }

    #[test]
    fn fault_ring_trips_after_three_faults_inside_the_window_only() {
        let window = 1_000;
        let (ring, tripped) = record_fault(&[], 100, window, 3);
        assert!(!tripped);
        let (ring, tripped) = record_fault(&ring, 200, window, 3);
        assert!(!tripped);
        let (ring, tripped) = record_fault(&ring, 300, window, 3);
        assert!(tripped);
        assert_eq!(ring, vec![100, 200, 300]);

        let (aged, tripped) = record_fault(&[100, 200], 1_500, window, 3);
        assert!(!tripped, "faults older than the window are dropped");
        assert_eq!(aged, vec![1_500]);
    }
}
