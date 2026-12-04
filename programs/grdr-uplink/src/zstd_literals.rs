// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! RFC 8878 Zstandard literals section decoder (Raw, RLE, Compressed Huffman, and Treeless).

use crate::error::UplinkError;
use crate::zstd_fse::{HuffmanTable, RevBitReader, read_fse_ncount, zstd_err};

const ZSTD_BLOCK_MAX_BYTES: usize = 128 * 1024;
const MAX_HUFFMAN_WEIGHTS: usize = 255;

pub(crate) fn decode_literals_section(
    block: &[u8],
    cached_huff: &mut Option<HuffmanTable>,
) -> Result<(Vec<u8>, usize), UplinkError> {
    let b0 = *block
        .first()
        .ok_or_else(|| zstd_err("truncated zstd literals header"))?;
    let lit_type = b0 & 0x03;
    let size_fmt = (b0 >> 2) & 0x03;

    if lit_type <= 1 {
        let (regen_size, hdr_len) = match size_fmt {
            0 | 2 => (usize::from(b0 >> 3), 1usize),
            1 => {
                let b1 = *block
                    .get(1)
                    .ok_or_else(|| zstd_err("truncated raw/rle literals size"))?;
                let raw = u16::from_le_bytes([b0, b1]);
                (usize::from(raw >> 4), 2usize)
            }
            _ => {
                let b1 = *block.get(1).ok_or_else(|| zstd_err("truncated literals"))?;
                let b2 = *block.get(2).ok_or_else(|| zstd_err("truncated literals"))?;
                let raw = u32::from(b0) | (u32::from(b1) << 8) | (u32::from(b2) << 16);
                (usize::try_from(raw >> 4).unwrap_or(usize::MAX), 3usize)
            }
        };
        if regen_size > ZSTD_BLOCK_MAX_BYTES {
            return Err(zstd_err("zstd literals exceed 128 KiB block limit"));
        }
        if lit_type == 0 {
            let end = hdr_len
                .checked_add(regen_size)
                .ok_or_else(|| zstd_err("raw literals size overflow"))?;
            let lits = block
                .get(hdr_len..end)
                .ok_or_else(|| zstd_err("truncated raw literals section"))?;
            return Ok((lits.to_vec(), end));
        }
        let byte = *block
            .get(hdr_len)
            .ok_or_else(|| zstd_err("truncated RLE literal byte"))?;
        return Ok((vec![byte; regen_size], hdr_len.saturating_add(1)));
    }

    let (streams, regen_size, comp_size, hdr_len) = read_huff_literals_header(block, size_fmt)?;
    if regen_size > ZSTD_BLOCK_MAX_BYTES {
        return Err(zstd_err("compressed literals exceed 128 KiB block limit"));
    }
    let section_end = hdr_len
        .checked_add(comp_size)
        .ok_or_else(|| zstd_err("compressed literals length overflow"))?;
    let payload = block
        .get(hdr_len..section_end)
        .ok_or_else(|| zstd_err("truncated compressed literals section"))?;

    let (table, stream_data) = if lit_type == 2 {
        let (tbl, tree_len) = read_huffman_tree_description(payload)?;
        *cached_huff = Some(tbl.clone());
        let data = payload
            .get(tree_len..)
            .ok_or_else(|| zstd_err("missing Huffman coded literal stream"))?;
        (tbl, data)
    } else {
        let tbl = cached_huff
            .as_ref()
            .cloned()
            .ok_or_else(|| zstd_err("treeless literals block without prior Huffman table"))?;
        (tbl, payload)
    };

    let mut out = Vec::with_capacity(regen_size);
    if streams == 1 {
        table.decode_stream(stream_data, regen_size, &mut out)?;
    } else {
        let jump_hdr = stream_data
            .get(..6)
            .ok_or_else(|| zstd_err("missing 4-stream Huffman jump table"))?;
        let s1 = usize::from(u16::from_le_bytes([
            jump_hdr.first().copied().unwrap_or(0),
            jump_hdr.get(1).copied().unwrap_or(0),
        ]));
        let s2 = usize::from(u16::from_le_bytes([
            jump_hdr.get(2).copied().unwrap_or(0),
            jump_hdr.get(3).copied().unwrap_or(0),
        ]));
        let s3 = usize::from(u16::from_le_bytes([
            jump_hdr.get(4).copied().unwrap_or(0),
            jump_hdr.get(5).copied().unwrap_or(0),
        ]));
        let p1 = 6usize;
        let p2 = p1.saturating_add(s1);
        let p3 = p2.saturating_add(s2);
        let p4 = p3.saturating_add(s3);
        if p4 > stream_data.len() {
            return Err(zstd_err("invalid 4-stream Huffman jump sizes"));
        }
        let chunk = regen_size.saturating_add(3) / 4;
        let rem = regen_size.saturating_sub(chunk.saturating_mul(3));
        table.decode_stream(stream_data.get(p1..p2).unwrap_or(&[]), chunk, &mut out)?;
        table.decode_stream(stream_data.get(p2..p3).unwrap_or(&[]), chunk, &mut out)?;
        table.decode_stream(stream_data.get(p3..p4).unwrap_or(&[]), chunk, &mut out)?;
        table.decode_stream(stream_data.get(p4..).unwrap_or(&[]), rem, &mut out)?;
    }
    Ok((out, section_end))
}

fn read_huff_literals_header(
    block: &[u8],
    size_fmt: u8,
) -> Result<(usize, usize, usize, usize), UplinkError> {
    let streams = if size_fmt == 0 { 1usize } else { 4usize };
    let hdr_bytes = match size_fmt {
        0 | 1 => 3usize,
        2 => 4usize,
        _ => 5usize,
    };
    let slice = block
        .get(..hdr_bytes)
        .ok_or_else(|| zstd_err("truncated compressed literals header"))?;
    let mut val = 0u64;
    for (idx, &b) in slice.iter().enumerate() {
        val |= u64::from(b) << idx.saturating_mul(8);
    }
    let shifted = val >> 4;
    let (bits, mask) = match size_fmt {
        0 | 1 => (10u32, 0x3FFu64),
        2 => (14u32, 0x3FFFu64),
        _ => (18u32, 0x3_FFFFu64),
    };
    let regen = usize::try_from(shifted & mask).unwrap_or(usize::MAX);
    let comp = usize::try_from((shifted >> bits) & mask).unwrap_or(usize::MAX);
    Ok((streams, regen, comp, hdr_bytes))
}

fn read_huffman_tree_description(payload: &[u8]) -> Result<(HuffmanTable, usize), UplinkError> {
    let hb = *payload
        .first()
        .ok_or_else(|| zstd_err("missing Huffman tree header byte"))?;
    if hb >= 128 {
        let num_weights = usize::from(hb.saturating_sub(127));
        let byte_len = num_weights.saturating_add(1) / 2;
        let weight_bytes = payload
            .get(1..1usize.saturating_add(byte_len))
            .ok_or_else(|| zstd_err("truncated direct Huffman weight table"))?;
        let mut weights = Vec::with_capacity(num_weights);
        for &b in weight_bytes {
            weights.push(b >> 4);
            if weights.len() < num_weights {
                weights.push(b & 0x0F);
            }
        }
        return Ok((
            HuffmanTable::from_weights(&weights)?,
            1usize.saturating_add(byte_len),
        ));
    }
    let comp_len = usize::from(hb);
    let fse_slice = payload
        .get(1..1usize.saturating_add(comp_len))
        .ok_or_else(|| zstd_err("truncated FSE-compressed Huffman weights"))?;
    let (fse_tbl, hdr_len) = read_fse_ncount(fse_slice, 12, 6)?;
    let bits_slice = fse_slice
        .get(hdr_len..)
        .ok_or_else(|| zstd_err("missing Huffman weight FSE bitstream"))?;
    let mut reader = RevBitReader::new(bits_slice)?;
    let log = usize::from(fse_tbl.accuracy_log);
    let mut s1 = usize::try_from(reader.read_bits(log)?).unwrap_or(0);
    let mut s2 = usize::try_from(reader.read_bits(log)?).unwrap_or(0);
    let mut weights = Vec::with_capacity(MAX_HUFFMAN_WEIGHTS);

    for _ in 0..MAX_HUFFMAN_WEIGHTS {
        let e1 = fse_tbl.entry(s1)?;
        weights.push(e1.symbol);
        let nb1 = usize::from(e1.nb_bits);
        if nb1 > reader.bits_left() {
            if weights.len() < MAX_HUFFMAN_WEIGHTS {
                weights.push(fse_tbl.entry(s2)?.symbol);
            }
            break;
        }
        s1 = usize::from(e1.new_state_base)
            .saturating_add(usize::try_from(reader.read_bits(nb1)?).unwrap_or(0));

        if weights.len() >= MAX_HUFFMAN_WEIGHTS {
            break;
        }
        let e2 = fse_tbl.entry(s2)?;
        weights.push(e2.symbol);
        let nb2 = usize::from(e2.nb_bits);
        if nb2 > reader.bits_left() {
            if weights.len() < MAX_HUFFMAN_WEIGHTS {
                weights.push(fse_tbl.entry(s1)?.symbol);
            }
            break;
        }
        s2 = usize::from(e2.new_state_base)
            .saturating_add(usize::try_from(reader.read_bits(nb2)?).unwrap_or(0));
    }
    Ok((
        HuffmanTable::from_weights(&weights)?,
        1usize.saturating_add(comp_len),
    ))
}
