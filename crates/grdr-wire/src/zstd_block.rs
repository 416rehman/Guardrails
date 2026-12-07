// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! RFC 8878 `block_type = 2` (Compressed Block) literals and sequences decoder/encoder (`D-22`).

use crate::WireError;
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
    prefix: &[u8],
    state: &mut FrameDecodeState,
    budget: usize,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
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
        execute_match_copy(out, prefix, offset, ml, block_start, budget)?;
    }

    if reader.bits_left() != 0 {
        return Err(zstd_err(
            "trailing bits remaining in zstd sequence bitstream",
        ));
    }
    let rem_lits = literals.get(lit_cursor..).unwrap_or(&[]);
    append_literals_bounded(out, rem_lits, block_start, budget)
}

/// Encodes one RFC 8878 compressed block containing `literals` plus one `(ll, offset, ml)` match
/// copy against the decoded window/prefix using RLE sequence tables.
pub(crate) fn encode_single_match_block(
    literals: &[u8],
    offset: usize,
    match_len: usize,
) -> Result<Vec<u8>, WireError> {
    if literals.len() > ZSTD_BLOCK_MAX_BYTES
        || literals.len().saturating_add(match_len) > ZSTD_BLOCK_MAX_BYTES
    {
        return Err(zstd_err("compressed patch block exceeds 128 KiB limit"));
    }
    if offset == 0 || match_len < 3 {
        return Err(zstd_err(
            "compressed patch sequence requires offset >= 1 and ml >= 3",
        ));
    }
    let mut block = Vec::with_capacity(literals.len().saturating_add(32));
    write_raw_literals_header(&mut block, literals.len())?;
    block.extend_from_slice(literals);

    let offset_val = u64::try_from(offset)
        .map_err(|_| zstd_err("patch match offset overflow"))?
        .checked_add(3)
        .ok_or_else(|| zstd_err("patch match offset overflow"))?;
    let of_code = u8::try_from(63u32.saturating_sub(offset_val.leading_zeros())).unwrap_or(0);
    let of_extra = offset_val.saturating_sub(1u64 << of_code);
    let (ll_sym, ll_extra, ll_bits) = encode_ll_params(literals.len())?;
    let (ml_sym, ml_extra, ml_bits) = encode_ml_params(match_len)?;

    block.push(1);
    block.push(0x54);
    block.push(ll_sym);
    block.push(of_code);
    block.push(ml_sym);

    let mut bits: Vec<u8> = Vec::new();
    push_lsb_bits(&mut bits, ll_extra, ll_bits);
    push_lsb_bits(&mut bits, ml_extra, ml_bits);
    push_lsb_bits(&mut bits, of_extra, usize::from(of_code));
    bits.push(1);
    let byte_len = bits.len().div_ceil(8);
    let base_idx = block.len();
    block.resize(base_idx.saturating_add(byte_len), 0u8);
    for (idx, bit) in bits.into_iter().enumerate() {
        if bit != 0
            && let Some(slot) = block.get_mut(base_idx.saturating_add(idx / 8))
        {
            *slot |= 1u8 << (idx % 8);
        }
    }
    Ok(block)
}

fn write_raw_literals_header(out: &mut Vec<u8>, len: usize) -> Result<(), WireError> {
    if len < 32 {
        let len_u8 = u8::try_from(len).map_err(|_| zstd_err("literal len overflow"))?;
        out.push(len_u8 << 3);
    } else if len < 4096 {
        let val = u16::try_from(len << 4).map_err(|_| zstd_err("literal len overflow"))? | 0x04;
        out.extend_from_slice(&val.to_le_bytes());
    } else {
        let val = u32::try_from(len << 4).map_err(|_| zstd_err("literal len overflow"))? | 0x0C;
        let le = val.to_le_bytes();
        out.extend_from_slice(le.get(..3).unwrap_or(&[]));
    }
    Ok(())
}

fn push_lsb_bits(bits: &mut Vec<u8>, val: u64, count: usize) {
    for i in 0..count {
        bits.push(u8::try_from((val >> i) & 1).unwrap_or(0));
    }
}

fn encode_ll_params(ll: usize) -> Result<(u8, u64, usize), WireError> {
    if ll <= 15 {
        return Ok((u8::try_from(ll).unwrap_or(0), 0, 0));
    }
    for (idx, &(base, bits)) in LL_EXTRA_TABLE.iter().enumerate() {
        let span = 1usize << bits;
        if ll >= base && ll < base.saturating_add(span) {
            let sym = u8::try_from(16usize.saturating_add(idx))
                .map_err(|_| zstd_err("literal len code overflow"))?;
            return Ok((
                sym,
                u64::try_from(ll.saturating_sub(base)).unwrap_or(0),
                bits,
            ));
        }
    }
    Err(zstd_err(
        "literal length exceeds RFC 8878 single block table",
    ))
}

fn encode_ml_params(ml: usize) -> Result<(u8, u64, usize), WireError> {
    if (3..=34).contains(&ml) {
        return Ok((u8::try_from(ml.saturating_sub(3)).unwrap_or(0), 0, 0));
    }
    for (idx, &(base, bits)) in ML_EXTRA_TABLE.iter().enumerate() {
        let span = 1usize << bits;
        if ml >= base && ml < base.saturating_add(span) {
            let sym = u8::try_from(32usize.saturating_add(idx))
                .map_err(|_| zstd_err("match len code overflow"))?;
            return Ok((
                sym,
                u64::try_from(ml.saturating_sub(base)).unwrap_or(0),
                bits,
            ));
        }
    }
    Err(zstd_err("match length exceeds RFC 8878 single block table"))
}

fn append_literals_bounded(
    out: &mut Vec<u8>,
    bytes: &[u8],
    block_start: usize,
    budget: usize,
) -> Result<(), WireError> {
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
    prefix: &[u8],
    offset: usize,
    ml: usize,
    block_start: usize,
    budget: usize,
) -> Result<(), WireError> {
    let available = prefix.len().saturating_add(out.len());
    if offset == 0 || offset > available {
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
        let total = prefix.len().saturating_add(out.len());
        let src_idx = total.saturating_sub(offset);
        let b = if src_idx < prefix.len() {
            prefix.get(src_idx).copied()
        } else {
            out.get(src_idx.saturating_sub(prefix.len())).copied()
        }
        .ok_or_else(|| zstd_err("zstd match copy index out of bounds"))?;
        out.push(b);
    }
    Ok(())
}

fn compute_match_offset(
    offset_val: u64,
    ll: usize,
    rep: &mut [usize; 3],
) -> Result<usize, WireError> {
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

fn read_num_sequences(slice: &[u8]) -> Result<(usize, usize), WireError> {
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
) -> Result<FseTable, WireError> {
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

fn ll_code_params(code: u8) -> Result<(usize, usize), WireError> {
    if code <= 15 {
        return Ok((usize::from(code), 0));
    }
    LL_EXTRA_TABLE
        .get(usize::from(code.saturating_sub(16)))
        .copied()
        .ok_or_else(|| zstd_err("zstd literal length code exceeds 35"))
}

fn ml_code_params(code: u8) -> Result<(usize, usize), WireError> {
    if code <= 31 {
        return Ok((usize::from(code).saturating_add(3), 0));
    }
    ML_EXTRA_TABLE
        .get(usize::from(code.saturating_sub(32)))
        .copied()
        .ok_or_else(|| zstd_err("zstd match length code exceeds 52"))
}
