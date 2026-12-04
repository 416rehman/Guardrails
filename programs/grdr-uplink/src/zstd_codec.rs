// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Pure-Rust RFC 8878 `zstd` transport codec (`Content-Encoding: zstd`, `D-22`).

use grdr_wire::limits::embedded_limits;

use crate::error::UplinkError;
use crate::zstd_block::{FrameDecodeState, decode_compressed_block};

const ZSTD_MAGIC_LE: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const ZSTD_BLOCK_MAX_BYTES: usize = 128 * 1024;
const DEFAULT_MAX_ZSTD_PAYLOAD_BYTES: usize = 1_048_576;
const MAX_EMPTY_ZSTD_BLOCKS: usize = 64;
const MIN_RLE_RUN_LEN: usize = 16;
const MAX_ZSTD_DECOMPRESSION_RATIO: usize = 64;

const XXH_PRIME1: u64 = 0x9E37_79B1_85EB_CA87;
const XXH_PRIME2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const XXH_PRIME3: u64 = 0x1656_67B1_9E37_79F9;
const XXH_PRIME4: u64 = 0x85EB_CA77_C2B2_AE63;
const XXH_PRIME5: u64 = 0x27D4_EB2F_1656_67C5;

/// Transport body compression policy (`D-22`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RequestCompression {
    #[default]
    Disabled,
    Zstd,
}

/// Encode `input` into a bounded RFC 8878 Zstd frame using RLE/Raw blocks and XXH64 checksum.
pub fn encode_zstd_frame(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, UplinkError> {
    if input.len() > max_bytes {
        return Err(UplinkError::Transport {
            detail: format!(
                "zstd payload length {} exceeds {} byte cap",
                input.len(),
                max_bytes
            ),
        });
    }
    let fcs = u32::try_from(input.len()).map_err(|_| UplinkError::Transport {
        detail: "zstd payload length exceeds u32 frame limit".to_string(),
    })?;
    // Frame_Header_Descriptor: Single_Segment=1 (0x20) + Content_Checksum=1 (0x04) + FCS=4-byte (0x80) = 0xA4.
    let mut out = Vec::with_capacity(input.len().saturating_add(16));
    out.extend_from_slice(&ZSTD_MAGIC_LE);
    out.push(0xA4);
    out.extend_from_slice(&fcs.to_le_bytes());

    if input.is_empty() {
        write_zstd_block_header(&mut out, true, 0, 0);
    } else {
        let chunks: Vec<&[u8]> = input.chunks(ZSTD_BLOCK_MAX_BYTES).collect();
        let last_idx = chunks.len().saturating_sub(1);
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let is_last = idx == last_idx;
            let len_u32 = u32::try_from(chunk.len()).unwrap_or(0);
            if let Some(&first_byte) = chunk.first()
                && chunk.len() >= MIN_RLE_RUN_LEN
                && chunk.iter().all(|&b| b == first_byte)
            {
                write_zstd_block_header(&mut out, is_last, 1, len_u32);
                out.push(first_byte);
            } else {
                write_zstd_block_header(&mut out, is_last, 0, len_u32);
                out.extend_from_slice(chunk);
            }
        }
    }

    let cksum = u32::try_from(xxh64(input) & 0xFFFF_FFFF).unwrap_or(0);
    out.extend_from_slice(&cksum.to_le_bytes());
    Ok(out)
}

/// Decode and verify an RFC 8878 Zstd frame with strict decoded-size and compression-ratio caps.
pub fn decode_zstd_frame(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, UplinkError> {
    if input.len() < 8 {
        return Err(UplinkError::AckUnverified {
            reason: "truncated RFC 8878 zstd frame".to_string(),
        });
    }
    if input.get(..4) != Some(&ZSTD_MAGIC_LE) {
        return Err(UplinkError::AckUnverified {
            reason: "invalid RFC 8878 zstd magic".to_string(),
        });
    }
    let fhd = input.get(4).copied().unwrap_or(0);
    if (fhd & 0x08) != 0 {
        return Err(UplinkError::AckUnverified {
            reason: "reserved zstd frame header bit set".to_string(),
        });
    }
    let single_segment = (fhd & 0x20) != 0;
    let has_checksum = (fhd & 0x04) != 0;
    let dict_flag = fhd & 0x03;
    if dict_flag != 0 {
        return Err(UplinkError::AckUnverified {
            reason: "zstd dictionary IDs are unsupported".to_string(),
        });
    }
    let mut pos = if single_segment { 5usize } else { 6usize };
    if input.len() < pos {
        return Err(UplinkError::AckUnverified {
            reason: "truncated zstd frame header".to_string(),
        });
    }

    let fcs_flag = (fhd >> 6) & 0x03;
    let fcs_bytes = match (fhd >> 6) & 0x03 {
        0 if single_segment => 1usize,
        0 => 0usize,
        1 => 2usize,
        2 => 4usize,
        _ => 8usize,
    };
    let ratio_budget = input.len().saturating_mul(MAX_ZSTD_DECOMPRESSION_RATIO);
    let budget = max_output_bytes.min(ratio_budget);
    let declared_size = if fcs_bytes > 0 {
        let mut declared = read_le_uint(input, pos, fcs_bytes)?;
        if fcs_flag == 1 {
            declared = declared.saturating_add(256);
        }
        if declared > u64::try_from(budget).unwrap_or(u64::MAX) {
            return Err(UplinkError::AckUnverified {
                reason: "zstd declared frame size exceeds allowed budget".to_string(),
            });
        }
        pos = pos.saturating_add(fcs_bytes);
        Some(declared)
    } else {
        None
    };

    let end_limit = if has_checksum {
        if input.len() < pos.saturating_add(4) {
            return Err(UplinkError::AckUnverified {
                reason: "truncated zstd frame checksum".to_string(),
            });
        }
        input.len().saturating_sub(4)
    } else {
        input.len()
    };

    let out = decode_blocks(input, pos, end_limit, budget)?;
    if let Some(expected_len) = declared_size
        && u64::try_from(out.len()).ok() != Some(expected_len)
    {
        return Err(UplinkError::AckUnverified {
            reason: "zstd decoded length mismatches frame content size".to_string(),
        });
    }
    if has_checksum {
        let expected = u32::try_from(read_le_uint(input, end_limit, 4)? & 0xFFFF_FFFF).unwrap_or(0);
        let actual = u32::try_from(xxh64(&out) & 0xFFFF_FFFF).unwrap_or(0);
        if actual != expected {
            return Err(UplinkError::AckUnverified {
                reason: "zstd XXH64 checksum mismatch".to_string(),
            });
        }
    }
    Ok(out)
}

/// Prepare request bytes and optional `Content-Encoding` header value.
pub fn maybe_encode_request_body(
    compression: RequestCompression,
    raw: Vec<u8>,
) -> Result<(Option<&'static str>, Vec<u8>), UplinkError> {
    match compression {
        RequestCompression::Disabled => Ok((None, raw)),
        RequestCompression::Zstd => {
            let max_bytes =
                embedded_limits().map_or(DEFAULT_MAX_ZSTD_PAYLOAD_BYTES, |l| l.max_frame_bytes);
            let encoded = encode_zstd_frame(&raw, max_bytes)?;
            Ok((Some("zstd"), encoded))
        }
    }
}

/// Decode HTTP response bytes according to optional `Content-Encoding` header.
pub fn decode_http_response_body(
    content_encoding: Option<&str>,
    body: &[u8],
    max_output_bytes: usize,
) -> Result<Vec<u8>, UplinkError> {
    let Some(raw_enc) = content_encoding else {
        return check_identity_size(body, max_output_bytes);
    };
    let norm = raw_enc.trim().to_ascii_lowercase();
    if norm.is_empty() || norm == "identity" {
        return check_identity_size(body, max_output_bytes);
    }
    if norm == "zstd" {
        return decode_zstd_frame(body, max_output_bytes);
    }
    Err(UplinkError::AckUnverified {
        reason: format!("unsupported HTTP response Content-Encoding '{raw_enc}'"),
    })
}

fn check_identity_size(body: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, UplinkError> {
    if body.len() > max_output_bytes {
        return Err(UplinkError::AckUnverified {
            reason: "HTTP response body exceeds operational limit".to_string(),
        });
    }
    Ok(body.to_vec())
}

fn decode_blocks(
    input: &[u8],
    mut pos: usize,
    end_limit: usize,
    budget: usize,
) -> Result<Vec<u8>, UplinkError> {
    let mut out = Vec::new();
    let mut frame_state = FrameDecodeState::new();
    let mut saw_last = false;
    let mut empty_blocks = 0usize;

    while pos < end_limit {
        let hdr =
            input
                .get(pos..pos.saturating_add(3))
                .ok_or_else(|| UplinkError::AckUnverified {
                    reason: "truncated zstd block header".to_string(),
                })?;
        pos = pos.saturating_add(3);
        let raw_hdr = u32::from(hdr.first().copied().unwrap_or(0))
            | (u32::from(hdr.get(1).copied().unwrap_or(0)) << 8)
            | (u32::from(hdr.get(2).copied().unwrap_or(0)) << 16);
        let is_last = (raw_hdr & 1) != 0;
        let block_type = (raw_hdr >> 1) & 3;
        let block_size = usize::try_from(raw_hdr >> 3).unwrap_or(usize::MAX);
        if block_size > ZSTD_BLOCK_MAX_BYTES {
            return Err(UplinkError::AckUnverified {
                reason: "zstd block size exceeds 128 KiB limit".to_string(),
            });
        }
        if block_size == 0 {
            empty_blocks = empty_blocks.saturating_add(1);
            if empty_blocks > MAX_EMPTY_ZSTD_BLOCKS {
                return Err(UplinkError::AckUnverified {
                    reason: "excessive empty zstd blocks".to_string(),
                });
            }
        }
        match block_type {
            0 => {
                let next_len = out.len().checked_add(block_size).ok_or_else(|| {
                    UplinkError::AckUnverified {
                        reason: "zstd decoded size overflow".to_string(),
                    }
                })?;
                if next_len > budget {
                    return Err(UplinkError::AckUnverified {
                        reason: "zstd decoded size exceeds allowed budget".to_string(),
                    });
                }
                let block_end = pos.saturating_add(block_size);
                let slice =
                    input
                        .get(pos..block_end)
                        .ok_or_else(|| UplinkError::AckUnverified {
                            reason: "truncated zstd raw block".to_string(),
                        })?;
                out.extend_from_slice(slice);
                pos = block_end;
            }
            1 => {
                let next_len = out.len().checked_add(block_size).ok_or_else(|| {
                    UplinkError::AckUnverified {
                        reason: "zstd decoded size overflow".to_string(),
                    }
                })?;
                if next_len > budget {
                    return Err(UplinkError::AckUnverified {
                        reason: "zstd decoded size exceeds allowed budget".to_string(),
                    });
                }
                let byte = input
                    .get(pos)
                    .copied()
                    .ok_or_else(|| UplinkError::AckUnverified {
                        reason: "truncated zstd RLE block byte".to_string(),
                    })?;
                pos = pos.saturating_add(1);
                out.resize(next_len, byte);
            }
            2 => {
                let block_end = pos.saturating_add(block_size);
                let slice =
                    input
                        .get(pos..block_end)
                        .ok_or_else(|| UplinkError::AckUnverified {
                            reason: "truncated zstd compressed block".to_string(),
                        })?;
                decode_compressed_block(slice, &mut frame_state, budget, &mut out)?;
                pos = block_end;
            }
            _ => {
                return Err(UplinkError::AckUnverified {
                    reason: "reserved zstd block type unsupported".to_string(),
                });
            }
        }
        if is_last {
            saw_last = true;
            break;
        }
    }

    if !saw_last || pos != end_limit {
        return Err(UplinkError::AckUnverified {
            reason: "malformed or truncated zstd block stream".to_string(),
        });
    }
    Ok(out)
}

fn write_zstd_block_header(out: &mut Vec<u8>, is_last: bool, block_type: u32, block_size: u32) {
    let hdr = u32::from(is_last) | ((block_type & 0x03) << 1) | (block_size << 3);
    let le = hdr.to_le_bytes();
    out.extend_from_slice(le.get(..3).unwrap_or(&[]));
}

fn read_le_uint(input: &[u8], offset: usize, count: usize) -> Result<u64, UplinkError> {
    let slice = input
        .get(offset..offset.saturating_add(count))
        .ok_or_else(|| UplinkError::AckUnverified {
            reason: "truncated zstd header integer".to_string(),
        })?;
    let mut acc = 0u64;
    for (idx, &b) in slice.iter().enumerate() {
        acc |= u64::from(b) << (idx.saturating_mul(8));
    }
    Ok(acc)
}

fn xxh64(data: &[u8]) -> u64 {
    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    let mut pos = 0usize;
    let mut h64 = if data.len() >= 32 {
        let mut v1 = XXH_PRIME1.wrapping_add(XXH_PRIME2);
        let mut v2 = XXH_PRIME2;
        let mut v3 = 0u64;
        let mut v4 = 0u64.wrapping_sub(XXH_PRIME1);
        while pos.saturating_add(32) <= data.len() {
            v1 = xxh64_round(v1, read_le_u64(data, pos));
            v2 = xxh64_round(v2, read_le_u64(data, pos.saturating_add(8)));
            v3 = xxh64_round(v3, read_le_u64(data, pos.saturating_add(16)));
            v4 = xxh64_round(v4, read_le_u64(data, pos.saturating_add(24)));
            pos = pos.saturating_add(32);
        }
        let mut h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        h = xxh64_merge_round(h, v1);
        h = xxh64_merge_round(h, v2);
        h = xxh64_merge_round(h, v3);
        xxh64_merge_round(h, v4)
    } else {
        XXH_PRIME5
    };
    h64 = h64.wrapping_add(len);
    while pos.saturating_add(8) <= data.len() {
        let k1 = xxh64_round(0, read_le_u64(data, pos));
        h64 ^= k1;
        h64 = h64
            .rotate_left(27)
            .wrapping_mul(XXH_PRIME1)
            .wrapping_add(XXH_PRIME4);
        pos = pos.saturating_add(8);
    }
    if pos.saturating_add(4) <= data.len() {
        h64 ^= u64::from(read_le_u32(data, pos)).wrapping_mul(XXH_PRIME1);
        h64 = h64
            .rotate_left(23)
            .wrapping_mul(XXH_PRIME2)
            .wrapping_add(XXH_PRIME3);
        pos = pos.saturating_add(4);
    }
    while let Some(&b) = data.get(pos) {
        h64 ^= u64::from(b).wrapping_mul(XXH_PRIME5);
        h64 = h64.rotate_left(11).wrapping_mul(XXH_PRIME1);
        pos = pos.saturating_add(1);
    }
    h64 ^= h64 >> 33;
    h64 = h64.wrapping_mul(XXH_PRIME2);
    h64 ^= h64 >> 29;
    h64 = h64.wrapping_mul(XXH_PRIME3);
    h64 ^ (h64 >> 32)
}

fn xxh64_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(XXH_PRIME2))
        .rotate_left(31)
        .wrapping_mul(XXH_PRIME1)
}

fn xxh64_merge_round(mut acc: u64, val: u64) -> u64 {
    acc ^= xxh64_round(0, val);
    acc.wrapping_mul(XXH_PRIME1).wrapping_add(XXH_PRIME4)
}

fn read_le_u64(data: &[u8], offset: usize) -> u64 {
    let slice = data.get(offset..offset.saturating_add(8)).unwrap_or(&[]);
    let buf: [u8; 8] = slice.try_into().unwrap_or([0u8; 8]);
    u64::from_le_bytes(buf)
}

fn read_le_u32(data: &[u8], offset: usize) -> u32 {
    let slice = data.get(offset..offset.saturating_add(4)).unwrap_or(&[]);
    let buf: [u8; 4] = slice.try_into().unwrap_or([0u8; 4]);
    u32::from_le_bytes(buf)
}
