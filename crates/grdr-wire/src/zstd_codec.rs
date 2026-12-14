// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Pure-Rust RFC 8878 `zstd` codec supporting standard frames and `--patch-from` prefix deltas (`D-22`).

use std::collections::HashMap;

use crate::WireError;
use crate::zstd_block::{FrameDecodeState, decode_compressed_block, encode_single_match_block};

const ZSTD_MAGIC_LE: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const ZSTD_BLOCK_MAX_BYTES: usize = 128 * 1024;
const MAX_EMPTY_ZSTD_BLOCKS: usize = 64;
const MIN_RLE_RUN_LEN: usize = 16;
const MAX_ZSTD_DECOMPRESSION_RATIO: usize = 64;
const PATCH_ANCHOR_BYTES: usize = 16;

const XXH_PRIME1: u64 = 0x9E37_79B1_85EB_CA87;
const XXH_PRIME2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const XXH_PRIME3: u64 = 0x1656_67B1_9E37_79F9;
const XXH_PRIME4: u64 = 0x85EB_CA77_C2B2_AE63;
const XXH_PRIME5: u64 = 0x27D4_EB2F_1656_67C5;

enum PatchOp {
    Block {
        is_compressed: bool,
        payload: Vec<u8>,
    },
}

/// Encode `input` into a bounded RFC 8878 Zstd frame using RLE/Raw blocks and XXH64 checksum.
pub fn encode_zstd_frame(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, WireError> {
    if input.len() > max_bytes {
        return Err(WireError::Codec(format!(
            "zstd payload length {} exceeds {} byte cap",
            input.len(),
            max_bytes
        )));
    }
    let fcs = u32::try_from(input.len())
        .map_err(|_| WireError::Codec("zstd payload length exceeds u32 frame limit".to_owned()))?;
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

/// Encode `target` as an RFC 8878 Zstd `--patch-from` prefix delta referencing `base`.
pub fn encode_zstd_patch_from(
    base: &[u8],
    target: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, WireError> {
    if target.len() > max_bytes {
        return Err(WireError::Codec(format!(
            "zstd patch target length {} exceeds {} byte cap",
            target.len(),
            max_bytes
        )));
    }
    if base.len() < PATCH_ANCHOR_BYTES || target.is_empty() {
        return encode_zstd_frame(target, max_bytes);
    }
    let fcs = u32::try_from(target.len())
        .map_err(|_| WireError::Codec("zstd target exceeds u32 frame limit".to_owned()))?;
    let index = build_patch_index(base);
    let ops = plan_patch_blocks(base, target, &index)?;
    let mut out = Vec::with_capacity(target.len().min(65_536).saturating_add(32));
    out.extend_from_slice(&ZSTD_MAGIC_LE);
    out.push(0xA4);
    out.extend_from_slice(&fcs.to_le_bytes());
    let last_idx = ops.len().saturating_sub(1);
    for (idx, op) in ops.into_iter().enumerate() {
        let is_last = idx == last_idx;
        let PatchOp::Block {
            is_compressed,
            payload,
        } = op;
        let len_u32 = u32::try_from(payload.len())
            .map_err(|_| WireError::Codec("patch block header size overflow".to_owned()))?;
        let block_type = if is_compressed { 2 } else { 0 };
        write_zstd_block_header(&mut out, is_last, block_type, len_u32);
        out.extend_from_slice(&payload);
    }
    let cksum = u32::try_from(xxh64(target) & 0xFFFF_FFFF).unwrap_or(0);
    out.extend_from_slice(&cksum.to_le_bytes());
    Ok(out)
}

/// Decode and verify an RFC 8878 Zstd frame with strict size and compression-ratio caps.
pub fn decode_zstd_frame(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, WireError> {
    decode_zstd_frame_with_prefix(input, &[], max_output_bytes)
}

/// Decode and verify an RFC 8878 Zstd frame using an already-verified raw prefix base (`--patch-from`).
pub fn decode_zstd_frame_with_prefix(
    input: &[u8],
    prefix: &[u8],
    max_output_bytes: usize,
) -> Result<Vec<u8>, WireError> {
    if input.len() < 8 {
        return Err(WireError::Codec("truncated RFC 8878 zstd frame".to_owned()));
    }
    if input.get(..4) != Some(&ZSTD_MAGIC_LE) {
        return Err(WireError::Codec("invalid RFC 8878 zstd magic".to_owned()));
    }
    let fhd = input.get(4).copied().unwrap_or(0);
    if (fhd & 0x08) != 0 {
        return Err(WireError::Codec(
            "reserved zstd frame header bit set".to_owned(),
        ));
    }
    let single_segment = (fhd & 0x20) != 0;
    let has_checksum = (fhd & 0x04) != 0;
    let dict_flag = fhd & 0x03;
    if dict_flag != 0 && prefix.is_empty() {
        return Err(WireError::Codec(
            "zstd dictionary IDs are unsupported without verified prefix".to_owned(),
        ));
    }
    let mut pos = if single_segment { 5usize } else { 6usize };
    let dict_id_bytes = match dict_flag {
        0 => 0usize,
        1 => 1usize,
        2 => 2usize,
        _ => 4usize,
    };
    pos = pos.saturating_add(dict_id_bytes);
    if input.len() < pos {
        return Err(WireError::Codec("truncated zstd frame header".to_owned()));
    }

    let fcs_flag = (fhd >> 6) & 0x03;
    let fcs_bytes = match fcs_flag {
        0 if single_segment => 1usize,
        0 => 0usize,
        1 => 2usize,
        2 => 4usize,
        _ => 8usize,
    };
    let budget = if prefix.is_empty() {
        max_output_bytes.min(input.len().saturating_mul(MAX_ZSTD_DECOMPRESSION_RATIO))
    } else {
        max_output_bytes
    };
    let declared_size = if fcs_bytes > 0 {
        let mut declared = read_le_uint(input, pos, fcs_bytes)?;
        if fcs_flag == 1 {
            declared = declared.saturating_add(256);
        }
        if declared > u64::try_from(budget).unwrap_or(u64::MAX) {
            return Err(WireError::Codec(
                "zstd declared frame size exceeds allowed budget".to_owned(),
            ));
        }
        pos = pos.saturating_add(fcs_bytes);
        Some(declared)
    } else {
        None
    };

    let end_limit = if has_checksum {
        if input.len() < pos.saturating_add(4) {
            return Err(WireError::Codec("truncated zstd frame checksum".to_owned()));
        }
        input.len().saturating_sub(4)
    } else {
        input.len()
    };

    let out = decode_blocks(input, prefix, pos, end_limit, budget)?;
    if let Some(expected_len) = declared_size
        && u64::try_from(out.len()).ok() != Some(expected_len)
    {
        return Err(WireError::Codec(
            "zstd decoded length mismatches frame content size".to_owned(),
        ));
    }
    if has_checksum {
        let expected = u32::try_from(read_le_uint(input, end_limit, 4)? & 0xFFFF_FFFF).unwrap_or(0);
        let actual = u32::try_from(xxh64(&out) & 0xFFFF_FFFF).unwrap_or(0);
        if actual != expected {
            return Err(WireError::Codec("zstd XXH64 checksum mismatch".to_owned()));
        }
    }
    Ok(out)
}

fn build_patch_index(base: &[u8]) -> HashMap<[u8; PATCH_ANCHOR_BYTES], usize> {
    let mut index = HashMap::new();
    let step = 8usize;
    let mut pos = 0usize;
    while pos.saturating_add(PATCH_ANCHOR_BYTES) <= base.len() {
        if let Some(win) = base.get(pos..pos.saturating_add(PATCH_ANCHOR_BYTES))
            && let Ok(key) = <[u8; PATCH_ANCHOR_BYTES]>::try_from(win)
        {
            index.entry(key).or_insert(pos);
        }
        pos = pos.saturating_add(step);
    }
    index
}

fn plan_patch_blocks(
    base: &[u8],
    target: &[u8],
    index: &HashMap<[u8; PATCH_ANCHOR_BYTES], usize>,
) -> Result<Vec<PatchOp>, WireError> {
    let mut ops = Vec::new();
    let mut pos = 0usize;
    let mut lit_start = 0usize;
    while pos < target.len() {
        let matched = target
            .get(pos..pos.saturating_add(PATCH_ANCHOR_BYTES))
            .and_then(|win| <[u8; PATCH_ANCHOR_BYTES]>::try_from(win).ok())
            .and_then(|key| index.get(&key).copied());
        let Some(base_pos) = matched else {
            let pending = pos.saturating_sub(lit_start);
            if pending >= ZSTD_BLOCK_MAX_BYTES {
                let raw = target
                    .get(lit_start..lit_start.saturating_add(ZSTD_BLOCK_MAX_BYTES))
                    .unwrap_or(&[])
                    .to_vec();
                ops.push(PatchOp::Block {
                    is_compressed: false,
                    payload: raw,
                });
                lit_start = lit_start.saturating_add(ZSTD_BLOCK_MAX_BYTES);
            }
            pos = pos.saturating_add(1);
            continue;
        };
        let mut match_len = PATCH_ANCHOR_BYTES;
        let max_ml = ZSTD_BLOCK_MAX_BYTES
            .saturating_sub(pos.saturating_sub(lit_start))
            .min(base.len().saturating_sub(base_pos))
            .min(target.len().saturating_sub(pos));
        while match_len < max_ml
            && base.get(base_pos.saturating_add(match_len))
                == target.get(pos.saturating_add(match_len))
        {
            match_len = match_len.saturating_add(1);
        }
        let lits = target.get(lit_start..pos).unwrap_or(&[]);
        let offset = base.len().saturating_sub(base_pos).saturating_add(pos);
        if lits.len().saturating_add(match_len) <= ZSTD_BLOCK_MAX_BYTES && offset > 0 {
            let compressed = encode_single_match_block(lits, offset, match_len)?;
            ops.push(PatchOp::Block {
                is_compressed: true,
                payload: compressed,
            });
            pos = pos.saturating_add(match_len);
            lit_start = pos;
        } else {
            pos = pos.saturating_add(1);
        }
    }
    if lit_start < target.len() {
        for chunk in target
            .get(lit_start..)
            .unwrap_or(&[])
            .chunks(ZSTD_BLOCK_MAX_BYTES)
        {
            ops.push(PatchOp::Block {
                is_compressed: false,
                payload: chunk.to_vec(),
            });
        }
    }
    Ok(ops)
}

fn decode_blocks(
    input: &[u8],
    prefix: &[u8],
    mut pos: usize,
    end_limit: usize,
    budget: usize,
) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    let mut frame_state = FrameDecodeState::new();
    let mut saw_last = false;
    let mut empty_blocks = 0usize;

    while pos < end_limit {
        let hdr = input
            .get(pos..pos.saturating_add(3))
            .ok_or_else(|| WireError::Codec("truncated zstd block header".to_owned()))?;
        pos = pos.saturating_add(3);
        let raw_hdr = u32::from(hdr.first().copied().unwrap_or(0))
            | (u32::from(hdr.get(1).copied().unwrap_or(0)) << 8)
            | (u32::from(hdr.get(2).copied().unwrap_or(0)) << 16);
        let is_last = (raw_hdr & 1) != 0;
        let block_type = (raw_hdr >> 1) & 3;
        let block_size = usize::try_from(raw_hdr >> 3).unwrap_or(usize::MAX);
        if block_size > ZSTD_BLOCK_MAX_BYTES {
            return Err(WireError::Codec(
                "zstd block size exceeds 128 KiB limit".to_owned(),
            ));
        }
        if block_size == 0 {
            empty_blocks = empty_blocks.saturating_add(1);
            if empty_blocks > MAX_EMPTY_ZSTD_BLOCKS {
                return Err(WireError::Codec("excessive empty zstd blocks".to_owned()));
            }
        }
        match block_type {
            0 => {
                let next_len = out
                    .len()
                    .checked_add(block_size)
                    .ok_or_else(|| WireError::Codec("zstd decoded size overflow".to_owned()))?;
                if next_len > budget {
                    return Err(WireError::Codec(
                        "zstd decoded size exceeds allowed budget".to_owned(),
                    ));
                }
                let block_end = pos.saturating_add(block_size);
                let slice = input
                    .get(pos..block_end)
                    .ok_or_else(|| WireError::Codec("truncated zstd raw block".to_owned()))?;
                out.extend_from_slice(slice);
                pos = block_end;
            }
            1 => {
                let next_len = out
                    .len()
                    .checked_add(block_size)
                    .ok_or_else(|| WireError::Codec("zstd decoded size overflow".to_owned()))?;
                if next_len > budget {
                    return Err(WireError::Codec(
                        "zstd decoded size exceeds allowed budget".to_owned(),
                    ));
                }
                let byte = input
                    .get(pos)
                    .copied()
                    .ok_or_else(|| WireError::Codec("truncated zstd RLE block byte".to_owned()))?;
                pos = pos.saturating_add(1);
                out.resize(next_len, byte);
            }
            2 => {
                let block_end = pos.saturating_add(block_size);
                let slice = input.get(pos..block_end).ok_or_else(|| {
                    WireError::Codec("truncated zstd compressed block".to_owned())
                })?;
                decode_compressed_block(slice, prefix, &mut frame_state, budget, &mut out)?;
                pos = block_end;
            }
            _ => {
                return Err(WireError::Codec(
                    "reserved zstd block type unsupported".to_owned(),
                ));
            }
        }
        if is_last {
            saw_last = true;
            break;
        }
    }

    if !saw_last || pos != end_limit {
        return Err(WireError::Codec(
            "malformed or truncated zstd block stream".to_owned(),
        ));
    }
    Ok(out)
}

fn write_zstd_block_header(out: &mut Vec<u8>, is_last: bool, block_type: u32, block_size: u32) {
    let hdr = u32::from(is_last) | ((block_type & 0x03) << 1) | (block_size << 3);
    let le = hdr.to_le_bytes();
    out.extend_from_slice(le.get(..3).unwrap_or(&[]));
}

fn read_le_uint(input: &[u8], offset: usize, count: usize) -> Result<u64, WireError> {
    let slice = input
        .get(offset..offset.saturating_add(count))
        .ok_or_else(|| WireError::Codec("truncated zstd header integer".to_owned()))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_standard_and_patch_from_zstd_frames() {
        let mut base = Vec::new();
        for i in 0..400u16 {
            base.extend_from_slice(format!("block-{i:04}-immutable-binary-section-").as_bytes());
        }
        let mut target = base.clone();
        target.splice(512..540, b"PATCHED-V2-BINARY-SEGMENT".iter().copied());
        target.extend_from_slice(b"\n--tail-v2--\n");

        let std_frame = encode_zstd_frame(&target, 1_048_576).unwrap();
        assert_eq!(decode_zstd_frame(&std_frame, 1_048_576).unwrap(), target);

        let delta = encode_zstd_patch_from(&base, &target, 1_048_576).unwrap();
        assert!(delta.len() < target.len() / 2);
        let reconstructed = decode_zstd_frame_with_prefix(&delta, &base, 1_048_576).unwrap();
        assert_eq!(reconstructed, target);

        let mut bad_base = base.clone();
        bad_base[0] ^= 0xFF;
        assert!(decode_zstd_frame_with_prefix(&delta, &bad_base, 1_048_576).is_err());
    }
}
