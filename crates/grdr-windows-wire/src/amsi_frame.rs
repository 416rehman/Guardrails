// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::ops::Range;

pub const AMSI_FORWARD_MAGIC: u32 = 0x4752_414D;
pub const AMSI_FAULT_MAGIC: u32 = 0x4752_4146;
pub const AMSI_HEADER_BYTES: usize = 16;
/// Largest payload one scan frame carries. Larger content is streamed as several frames.
pub const AMSI_MAX_PAYLOAD_BYTES: usize = 256 * 1024;
pub const AMSI_VERDICT_ALLOW: u32 = 0;
pub const AMSI_VERDICT_DETECTED: u32 = 1;

pub const AMSI_STATE_SELF_UNREGISTERED: &str = "SelfUnregistered";
pub const AMSI_STATE_CRASH_COUNT: &str = "CrashCount24h";
pub const AMSI_STATE_CRASH_TIMESTAMPS: &str = "CrashTimestamps";
pub const AMSI_STATE_LAST_TAMPER: &str = "LastTamperFileTime";

const CHUNK_FLAG_MORE: u32 = 1;
const CHUNK_FLAG_TRUNCATED: u32 = 2;

/// Where a scan frame sits in the content stream. The daemon answers every frame with a
/// verdict word; the provider stops at the first detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmsiChunkPosition {
    /// More frames of the same content follow.
    More,
    /// Last frame; the whole content was streamed.
    Final,
    /// Last frame; the content was longer than the stream budget and its tail was not sent.
    FinalTruncated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmsiFrameHeader {
    Scan {
        pid: u32,
        content_bytes: usize,
        position: AmsiChunkPosition,
    },
    Fault {
        pid: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmsiFrameError {
    Truncated,
    BadMagic(u32),
    PayloadOutOfBounds(usize),
    FaultCarriesPayload,
    UnknownFlags(u32),
    OverlapNotBelowChunk { overlap: usize },
    EmptyStream,
}

/// The byte ranges of one content buffer, in send order, and whether its tail was cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmsiStreamPlan {
    pub chunks: Vec<Range<usize>>,
    pub truncated: bool,
}

impl std::fmt::Display for AmsiFrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => f.write_str("AMSI forward header truncated"),
            Self::BadMagic(magic) => write!(f, "invalid AMSI forward magic 0x{magic:08x}"),
            Self::PayloadOutOfBounds(len) => write!(f, "AMSI payload length {len} out of bounds"),
            Self::FaultCarriesPayload => f.write_str("AMSI fault report must not carry a payload"),
            Self::UnknownFlags(flags) => {
                write!(f, "AMSI frame carries unknown flags 0x{flags:08x}")
            }
            Self::OverlapNotBelowChunk { overlap } => write!(
                f,
                "AMSI stream overlap {overlap} must be below the {AMSI_MAX_PAYLOAD_BYTES}-byte chunk"
            ),
            Self::EmptyStream => f.write_str("AMSI stream has no content to scan"),
        }
    }
}

impl std::error::Error for AmsiFrameError {}

impl AmsiChunkPosition {
    const fn flags(self) -> u32 {
        match self {
            Self::More => CHUNK_FLAG_MORE,
            Self::Final => 0,
            Self::FinalTruncated => CHUNK_FLAG_TRUNCATED,
        }
    }

    const fn from_flags(flags: u32) -> Result<Self, AmsiFrameError> {
        match flags {
            CHUNK_FLAG_MORE => Ok(Self::More),
            0 => Ok(Self::Final),
            CHUNK_FLAG_TRUNCATED => Ok(Self::FinalTruncated),
            other => Err(AmsiFrameError::UnknownFlags(other)),
        }
    }

    pub const fn is_final(self) -> bool {
        !matches!(self, Self::More)
    }
}

pub fn encode_scan_header(
    pid: u32,
    content_bytes: u32,
    position: AmsiChunkPosition,
) -> [u8; AMSI_HEADER_BYTES] {
    encode_header(AMSI_FORWARD_MAGIC, pid, content_bytes, position.flags())
}

pub fn encode_fault_header(pid: u32) -> [u8; AMSI_HEADER_BYTES] {
    encode_header(AMSI_FAULT_MAGIC, pid, 0, 0)
}

fn encode_header(magic: u32, pid: u32, content_bytes: u32, flags: u32) -> [u8; AMSI_HEADER_BYTES] {
    let mut out = [0u8; AMSI_HEADER_BYTES];
    for (slot, word) in
        out.as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip([magic, pid, content_bytes, flags])
    {
        *slot = word.to_le_bytes();
    }
    out
}

pub fn parse_header(header: &[u8]) -> Result<AmsiFrameHeader, AmsiFrameError> {
    let magic = read_u32_le(header, 0).ok_or(AmsiFrameError::Truncated)?;
    let pid = read_u32_le(header, 4).ok_or(AmsiFrameError::Truncated)?;
    let raw_len = read_u32_le(header, 8).ok_or(AmsiFrameError::Truncated)?;
    let flags = read_u32_le(header, 12).ok_or(AmsiFrameError::Truncated)?;
    let content_bytes = usize::try_from(raw_len).unwrap_or(usize::MAX);
    match magic {
        AMSI_FORWARD_MAGIC => {
            if content_bytes == 0 || content_bytes > AMSI_MAX_PAYLOAD_BYTES {
                return Err(AmsiFrameError::PayloadOutOfBounds(content_bytes));
            }
            Ok(AmsiFrameHeader::Scan {
                pid,
                content_bytes,
                position: AmsiChunkPosition::from_flags(flags)?,
            })
        }
        AMSI_FAULT_MAGIC => {
            if content_bytes != 0 {
                return Err(AmsiFrameError::FaultCarriesPayload);
            }
            if flags != 0 {
                return Err(AmsiFrameError::UnknownFlags(flags));
            }
            Ok(AmsiFrameHeader::Fault { pid })
        }
        other => Err(AmsiFrameError::BadMagic(other)),
    }
}

/// Splits `total_bytes` of content into frames of at most `AMSI_MAX_PAYLOAD_BYTES`, each
/// repeating the last `overlap_bytes` of the previous one so a match across a boundary is
/// still whole in one frame. Content past `max_stream_bytes` is not sent and the plan says so.
pub fn plan_stream_chunks(
    total_bytes: usize,
    max_stream_bytes: usize,
    overlap_bytes: usize,
) -> Result<AmsiStreamPlan, AmsiFrameError> {
    if overlap_bytes >= AMSI_MAX_PAYLOAD_BYTES {
        return Err(AmsiFrameError::OverlapNotBelowChunk {
            overlap: overlap_bytes,
        });
    }
    let streamed = total_bytes.min(max_stream_bytes);
    if streamed == 0 {
        return Err(AmsiFrameError::EmptyStream);
    }
    let mut chunks = Vec::new();
    let mut start = 0usize;
    loop {
        let end = start.saturating_add(AMSI_MAX_PAYLOAD_BYTES).min(streamed);
        chunks.push(start..end);
        if end >= streamed {
            break;
        }
        start = end.saturating_sub(overlap_bytes);
    }
    Ok(AmsiStreamPlan {
        chunks,
        truncated: total_bytes > streamed,
    })
}

/// Most frames one stream may carry under the configured budget. The daemon drops a client
/// that sends more.
pub fn max_stream_chunks(
    max_stream_bytes: usize,
    overlap_bytes: usize,
) -> Result<usize, AmsiFrameError> {
    plan_stream_chunks(max_stream_bytes, max_stream_bytes, overlap_bytes).map(|p| p.chunks.len())
}

/// Position flag of chunk `index` in a plan of `count` chunks.
pub fn chunk_position(index: usize, count: usize, truncated: bool) -> AmsiChunkPosition {
    if index.saturating_add(1) < count {
        AmsiChunkPosition::More
    } else if truncated {
        AmsiChunkPosition::FinalTruncated
    } else {
        AmsiChunkPosition::Final
    }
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
        let scan = encode_scan_header(4242, 1024, AmsiChunkPosition::Final);
        assert_eq!(
            parse_header(&scan),
            Ok(AmsiFrameHeader::Scan {
                pid: 4242,
                content_bytes: 1024,
                position: AmsiChunkPosition::Final,
            })
        );
        for position in [AmsiChunkPosition::More, AmsiChunkPosition::FinalTruncated] {
            assert!(matches!(
                parse_header(&encode_scan_header(9, 7, position)),
                Ok(AmsiFrameHeader::Scan { position: p, .. }) if p == position
            ));
        }
        assert_eq!(
            parse_header(&encode_fault_header(7)),
            Ok(AmsiFrameHeader::Fault { pid: 7 })
        );
        assert!(parse_header(&encode_scan_header(1, 0, AmsiChunkPosition::Final)).is_err());
        let oversized = u32::try_from(AMSI_MAX_PAYLOAD_BYTES + 1).expect("fits");
        assert!(parse_header(&encode_scan_header(1, oversized, AmsiChunkPosition::More)).is_err());
        let mut bad = scan;
        bad[0] = 0;
        assert!(matches!(
            parse_header(&bad),
            Err(AmsiFrameError::BadMagic(_))
        ));
        let mut unknown_flags = scan;
        unknown_flags[12] = 3;
        assert_eq!(
            parse_header(&unknown_flags),
            Err(AmsiFrameError::UnknownFlags(3))
        );
        let mut fault_with_payload = encode_fault_header(7);
        fault_with_payload[8] = 1;
        assert_eq!(
            parse_header(&fault_with_payload),
            Err(AmsiFrameError::FaultCarriesPayload)
        );
        assert_eq!(parse_header(&scan[..13]), Err(AmsiFrameError::Truncated));
    }

    #[test]
    fn stream_plan_overlaps_chunks_and_covers_every_byte_up_to_the_budget() {
        let total = AMSI_MAX_PAYLOAD_BYTES * 2 + 100;
        let plan = plan_stream_chunks(total, usize::MAX, 4096).expect("plan");
        assert!(!plan.truncated);
        assert_eq!(plan.chunks.first().map(|r| r.start), Some(0));
        assert_eq!(plan.chunks.last().map(|r| r.end), Some(total));
        for pair in plan.chunks.windows(2) {
            let (a, b) = (&pair[0], &pair[1]);
            assert_eq!(a.end - b.start, 4096, "neighbours repeat the overlap");
            assert!(a.len() <= AMSI_MAX_PAYLOAD_BYTES);
        }

        let small = plan_stream_chunks(10, usize::MAX, 4096).expect("small");
        assert_eq!(small.chunks, vec![0..10]);

        let cut = plan_stream_chunks(total, AMSI_MAX_PAYLOAD_BYTES, 4096).expect("cut");
        assert!(cut.truncated);
        assert_eq!(cut.chunks, vec![0..AMSI_MAX_PAYLOAD_BYTES]);

        assert_eq!(
            plan_stream_chunks(total, usize::MAX, AMSI_MAX_PAYLOAD_BYTES),
            Err(AmsiFrameError::OverlapNotBelowChunk {
                overlap: AMSI_MAX_PAYLOAD_BYTES
            })
        );
        assert_eq!(
            plan_stream_chunks(0, usize::MAX, 0),
            Err(AmsiFrameError::EmptyStream)
        );
    }

    #[test]
    fn chunk_positions_mark_only_the_last_frame_final() {
        assert_eq!(chunk_position(0, 3, false), AmsiChunkPosition::More);
        assert_eq!(chunk_position(1, 3, true), AmsiChunkPosition::More);
        assert_eq!(chunk_position(2, 3, false), AmsiChunkPosition::Final);
        assert_eq!(
            chunk_position(2, 3, true),
            AmsiChunkPosition::FinalTruncated
        );
        assert_eq!(max_stream_chunks(AMSI_MAX_PAYLOAD_BYTES, 0), Ok(1));
        assert_eq!(max_stream_chunks(AMSI_MAX_PAYLOAD_BYTES * 2, 0), Ok(2));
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
