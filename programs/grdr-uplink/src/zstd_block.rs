// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! RFC 8878 `block_type = 2` (Compressed Block) literals and sequences decoder (`D-22`).

use crate::error::UplinkError;
use crate::zstd_fse::{FseTable, HuffmanTable, RevBitReader, read_fse_ncount, zstd_err};
use crate::zstd_literals::decode_literals_section;

const ZSTD_BLOCK_MAX_BYTES: usize = 128 * 1024;

const LL_DEFAULT_NORM: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
const OF_DEFAULT_NORM: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];
const ML_DEFAULT_NORM: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

const LL_EXTRA_TABLE: [(usize, usize); 20] = [
    (16, 1),
    (18, 1),
    (20, 1),
    (22, 1),
    (24, 2),
    (28, 2),
    (32, 3),
    (40, 3),
    (48, 4),
    (64, 6),
    (128, 7),
    (256, 8),
    (512, 9),
    (1024, 10),
    (2048, 11),
    (4096, 12),
    (8192, 13),
    (16384, 14),
    (32768, 15),
    (65536, 16),
];

const ML_EXTRA_TABLE: [(usize, usize); 21] = [
    (35, 1),
    (37, 1),
    (39, 1),
    (41, 1),
    (43, 2),
    (47, 2),
    (51, 3),
    (59, 3),
    (67, 4),
    (83, 4),
    (99, 5),
    (131, 7),
    (259, 8),
    (515, 9),
    (1027, 10),
    (2051, 11),
    (4099, 12),
    (8195, 13),
    (16387, 14),
    (32771, 15),
    (65539, 16),
];

pub(crate) struct FrameDecodeState {
    huffman: Option<HuffmanTable>,
    ll_table: Option<FseTable>,
    of_table: Option<FseTable>,
    ml_table: Option<FseTable>,
    repeat_offsets: [usize; 3],
}

impl FrameDecodeState {
    pub(crate) fn new() -> Self {
        Self {
            huffman: None,
            ll_table: None,
            of_table: None,
            ml_table: None,
            repeat_offsets: [1, 4, 8],
        }
    }
}

pub(crate) fn decode_compressed_block(
    block: &[u8],
    state: &mut FrameDecodeState,
    budget: usize,
    out: &mut Vec<u8>,
) -> Result<(), UplinkError> {
    let block_start = out.len();
    let (literals, mut pos) = decode_literals_section(block, &mut state.huffman)?;
    let seq_slice = block
        .get(pos..)
        .ok_or_else(|| zstd_err("zstd sequence offset out of bounds"))?;
    pos = 0;

    let (num_sequences, hdr_len) = read_num_sequences(seq_slice)?;
    pos = pos.saturating_add(hdr_len);
    if num_sequences == 0 {
        if pos != seq_slice.len() {
            return Err(zstd_err("unexpected trailing bytes in zero-sequence block"));
        }
        return append_literals_bounded(out, &literals, block_start, budget);
    }

    let modes = *seq_slice
        .get(pos)
        .ok_or_else(|| zstd_err("missing zstd symbol compression modes"))?;
    pos = pos.saturating_add(1);
    if (modes & 0x03) != 0 {
        return Err(zstd_err(
            "reserved bits set in zstd sequence compression modes",
        ));
    }
    let ll_mode = (modes >> 6) & 3;
    let of_mode = (modes >> 4) & 3;
    let ml_mode = (modes >> 2) & 3;

    let ll_tbl = resolve_seq_table(
        seq_slice.get(pos..).unwrap_or(&[]),
        &mut pos,
        ll_mode,
        &mut state.ll_table,
        &LL_DEFAULT_NORM,
        35,
        9,
    )?;
    let of_tbl = resolve_seq_table(
        seq_slice.get(pos..).unwrap_or(&[]),
        &mut pos,
        of_mode,
        &mut state.of_table,
        &OF_DEFAULT_NORM,
        31,
        8,
    )?;
    let ml_tbl = resolve_seq_table(
        seq_slice.get(pos..).unwrap_or(&[]),
        &mut pos,
        ml_mode,
        &mut state.ml_table,
        &ML_DEFAULT_NORM,
        52,
        9,
    )?;

    let bitstream = seq_slice
        .get(pos..)
        .ok_or_else(|| zstd_err("truncated zstd sequence bitstream"))?;
    let mut reader = RevBitReader::new(bitstream)?;
    let mut ll_state =
        usize::try_from(reader.read_bits(usize::from(ll_tbl.accuracy_log))?).unwrap_or(0);
    let mut of_state =
        usize::try_from(reader.read_bits(usize::from(of_tbl.accuracy_log))?).unwrap_or(0);
    let mut ml_state =
        usize::try_from(reader.read_bits(usize::from(ml_tbl.accuracy_log))?).unwrap_or(0);

    let mut lit_cursor = 0usize;
    for seq_idx in 0..num_sequences {
        let ll_e = ll_tbl.entry(ll_state)?;
        let of_e = of_tbl.entry(of_state)?;
        let ml_e = ml_tbl.entry(ml_state)?;

        let of_code = usize::from(of_e.symbol);
        if of_code > 31 {
            return Err(zstd_err("zstd match offset code exceeds 31"));
        }
        let of_extra = u64::from(reader.read_bits(of_code)?);
        let offset_val = (1u64 << of_code).saturating_add(of_extra);

        let (ml_base, ml_bits) = ml_code_params(ml_e.symbol)?;
        let ml_extra = usize::try_from(reader.read_bits(ml_bits)?).unwrap_or(usize::MAX);
        let ml = ml_base
            .checked_add(ml_extra)
            .ok_or_else(|| zstd_err("zstd match length overflow"))?;

        let (ll_base, ll_bits) = ll_code_params(ll_e.symbol)?;
        let ll_extra = usize::try_from(reader.read_bits(ll_bits)?).unwrap_or(usize::MAX);
        let ll = ll_base
            .checked_add(ll_extra)
            .ok_or_else(|| zstd_err("zstd literal length overflow"))?;

        if seq_idx.saturating_add(1) < num_sequences {
            ll_state = usize::from(ll_e.new_state_base).saturating_add(
                usize::try_from(reader.read_bits(usize::from(ll_e.nb_bits))?).unwrap_or(0),
            );
            ml_state = usize::from(ml_e.new_state_base).saturating_add(
                usize::try_from(reader.read_bits(usize::from(ml_e.nb_bits))?).unwrap_or(0),
            );
            of_state = usize::from(of_e.new_state_base).saturating_add(
                usize::try_from(reader.read_bits(usize::from(of_e.nb_bits))?).unwrap_or(0),
            );
        }

        let lit_end = lit_cursor
            .checked_add(ll)
            .ok_or_else(|| zstd_err("zstd literal cursor overflow"))?;
        let lit_chunk = literals
            .get(lit_cursor..lit_end)
            .ok_or_else(|| zstd_err("zstd sequence literal length exceeds decoded literals"))?;
        lit_cursor = lit_end;
        append_literals_bounded(out, lit_chunk, block_start, budget)?;

        let offset = compute_match_offset(offset_val, ll, &mut state.repeat_offsets)?;
        execute_match_copy(out, offset, ml, block_start, budget)?;
    }

    if reader.bits_left() != 0 {
        return Err(zstd_err(
            "trailing bits remaining in zstd sequence bitstream",
        ));
    }
    let rem_lits = literals.get(lit_cursor..).unwrap_or(&[]);
    append_literals_bounded(out, rem_lits, block_start, budget)
}

fn append_literals_bounded(
    out: &mut Vec<u8>,
    bytes: &[u8],
    block_start: usize,
    budget: usize,
) -> Result<(), UplinkError> {
    let next_len = out
        .len()
        .checked_add(bytes.len())
        .ok_or_else(|| zstd_err("zstd decoded size overflow"))?;
    if next_len > budget {
        return Err(zstd_err("zstd decoded size exceeds allowed budget"));
    }
    if next_len.saturating_sub(block_start) > ZSTD_BLOCK_MAX_BYTES {
        return Err(zstd_err(
            "zstd compressed block output exceeds 128 KiB limit",
        ));
    }
    out.extend_from_slice(bytes);
    Ok(())
}

fn execute_match_copy(
    out: &mut Vec<u8>,
    offset: usize,
    ml: usize,
    block_start: usize,
    budget: usize,
) -> Result<(), UplinkError> {
    if offset == 0 || offset > out.len() {
        return Err(zstd_err("zstd match offset out of decoded window range"));
    }
    let next_len = out
        .len()
        .checked_add(ml)
        .ok_or_else(|| zstd_err("zstd match output length overflow"))?;
    if next_len > budget {
        return Err(zstd_err("zstd decoded size exceeds allowed budget"));
    }
    if next_len.saturating_sub(block_start) > ZSTD_BLOCK_MAX_BYTES {
        return Err(zstd_err(
            "zstd compressed block output exceeds 128 KiB limit",
        ));
    }
    for _ in 0..ml {
        let src_idx = out.len().saturating_sub(offset);
        let b = out
            .get(src_idx)
            .copied()
            .ok_or_else(|| zstd_err("zstd match copy index out of bounds"))?;
        out.push(b);
    }
    Ok(())
}

fn compute_match_offset(
    offset_val: u64,
    ll: usize,
    rep: &mut [usize; 3],
) -> Result<usize, UplinkError> {
    if offset_val > 3 {
        let offset = usize::try_from(offset_val.saturating_sub(3))
            .map_err(|_| zstd_err("zstd offset exceeds addressable size"))?;
        *rep = [offset, rep[0], rep[1]];
        return Ok(offset);
    }
    let code = usize::try_from(offset_val).unwrap_or(0);
    let temp = if ll > 0 {
        match code {
            1 => rep[0],
            2 => {
                rep.swap(0, 1);
                rep[0]
            }
            3 => {
                let v = rep[2];
                *rep = [v, rep[0], rep[1]];
                v
            }
            _ => return Err(zstd_err("invalid zero offset value")),
        }
    } else {
        match code {
            1 => {
                let v = rep[1];
                *rep = [v, rep[0], rep[2]];
                v
            }
            2 => {
                let v = rep[2];
                *rep = [v, rep[0], rep[1]];
                v
            }
            3 => {
                let v = rep[0]
                    .checked_sub(1)
                    .filter(|&x| x > 0)
                    .ok_or_else(|| zstd_err("invalid zero repeat offset minus one"))?;
                *rep = [v, rep[0], rep[1]];
                v
            }
            _ => return Err(zstd_err("invalid zero offset value")),
        }
    };
    Ok(temp)
}

fn read_num_sequences(slice: &[u8]) -> Result<(usize, usize), UplinkError> {
    let b0 = *slice
        .first()
        .ok_or_else(|| zstd_err("missing zstd number of sequences byte"))?;
    if b0 == 0 {
        return Ok((0, 1));
    }
    if b0 < 128 {
        return Ok((usize::from(b0), 1));
    }
    let b1 = *slice
        .get(1)
        .ok_or_else(|| zstd_err("truncated zstd number of sequences"))?;
    if b0 < 255 {
        let val = (usize::from(b0.saturating_sub(128)) << 8).saturating_add(usize::from(b1));
        return Ok((val, 2));
    }
    let b2 = *slice
        .get(2)
        .ok_or_else(|| zstd_err("truncated 3-byte zstd number of sequences"))?;
    let val = usize::from(b1)
        .saturating_add(usize::from(b2) << 8)
        .saturating_add(0x7F00);
    Ok((val, 3))
}

fn resolve_seq_table(
    rem: &[u8],
    pos: &mut usize,
    mode: u8,
    cached: &mut Option<FseTable>,
    default_norm: &[i16],
    max_sym: usize,
    max_log: u8,
) -> Result<FseTable, UplinkError> {
    let tbl = match mode {
        0 => {
            let log = if max_sym == 31 { 5 } else { 6 };
            FseTable::from_normalized(log, default_norm)?
        }
        1 => {
            let sym = *rem
                .first()
                .ok_or_else(|| zstd_err("truncated sequence RLE mode byte"))?;
            if usize::from(sym) > max_sym {
                return Err(zstd_err("RLE sequence symbol out of range"));
            }
            *pos = pos.saturating_add(1);
            FseTable::from_rle(sym)
        }
        2 => {
            let (t, used) = read_fse_ncount(rem, max_sym, max_log)?;
            *pos = pos.saturating_add(used);
            t
        }
        _ => {
            return cached
                .clone()
                .ok_or_else(|| zstd_err("zstd sequence repeat table missing prior block"));
        }
    };
    *cached = Some(tbl.clone());
    Ok(tbl)
}

fn ll_code_params(code: u8) -> Result<(usize, usize), UplinkError> {
    if code <= 15 {
        return Ok((usize::from(code), 0));
    }
    LL_EXTRA_TABLE
        .get(usize::from(code.saturating_sub(16)))
        .copied()
        .ok_or_else(|| zstd_err("zstd literal length code exceeds 35"))
}

fn ml_code_params(code: u8) -> Result<(usize, usize), UplinkError> {
    if code <= 31 {
        return Ok((usize::from(code).saturating_add(3), 0));
    }
    ML_EXTRA_TABLE
        .get(usize::from(code.saturating_sub(32)))
        .copied()
        .ok_or_else(|| zstd_err("zstd match length code exceeds 52"))
}
