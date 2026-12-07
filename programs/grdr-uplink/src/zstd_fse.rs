// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Pure-Rust RFC 8878 FSE distribution tables, canonical Huffman tables, and forward/reverse bit
//! readers backing compressed Zstd block decoding (`D-22`).

use crate::error::UplinkError;

pub(crate) const MAX_FSE_LOG: u8 = 9;
pub(crate) const MAX_HUFFMAN_BITS: u8 = 11;
const MAX_HUFFMAN_SYMBOLS: usize = 256;

#[derive(Clone, Copy, Debug)]
pub(crate) struct FseEntry {
    pub(crate) symbol: u8,
    pub(crate) nb_bits: u8,
    pub(crate) new_state_base: u16,
}

#[derive(Clone, Debug)]
pub(crate) struct FseTable {
    pub(crate) accuracy_log: u8,
    pub(crate) entries: Vec<FseEntry>,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct HuffEntry {
    pub(crate) symbol: u8,
    pub(crate) nb_bits: u8,
}

#[derive(Clone, Debug)]
pub(crate) struct HuffmanTable {
    pub(crate) max_bits: u8,
    pub(crate) entries: Vec<HuffEntry>,
}

pub(crate) struct ForwardBitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}

impl<'a> ForwardBitReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit_pos: 0 }
    }

    pub(crate) fn bytes_consumed(&self) -> usize {
        self.bit_pos.saturating_add(7) / 8
    }

    pub(crate) fn peek_u32_lsb(&self, n: usize) -> u32 {
        let mut acc = 0u32;
        for i in 0..n.min(31) {
            let idx = self.bit_pos.saturating_add(i);
            let byte = self.bytes.get(idx / 8).copied().unwrap_or(0);
            let bit = u32::from((byte >> (idx % 8)) & 1);
            acc |= bit << i;
        }
        acc
    }

    pub(crate) fn consume_bits(&mut self, n: usize) -> Result<(), UplinkError> {
        let next = self
            .bit_pos
            .checked_add(n)
            .ok_or_else(|| zstd_err("FSE table header bit offset overflow"))?;
        let total = self.bytes.len().saturating_mul(8);
        if next > total {
            return Err(zstd_err("truncated FSE table header"));
        }
        self.bit_pos = next;
        Ok(())
    }

    pub(crate) fn read_bits_lsb(&mut self, n: usize) -> Result<u32, UplinkError> {
        let val = self.peek_u32_lsb(n);
        self.consume_bits(n)?;
        Ok(val)
    }
}

pub(crate) struct RevBitReader<'a> {
    bytes: &'a [u8],
    bits_left: usize,
}

impl<'a> RevBitReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Result<Self, UplinkError> {
        let Some(&last) = bytes.last() else {
            return Err(zstd_err("empty zstd reverse bitstream"));
        };
        if last == 0 {
            return Err(zstd_err("invalid zstd bitstream missing trailing 1 bit"));
        }
        let top_bit = 7usize.saturating_sub(usize::try_from(last.leading_zeros()).unwrap_or(7));
        let full_bytes = bytes.len().saturating_sub(1);
        let bits_left = full_bytes
            .checked_mul(8)
            .and_then(|v| v.checked_add(top_bit))
            .ok_or_else(|| zstd_err("zstd bitstream length overflow"))?;
        Ok(Self { bytes, bits_left })
    }

    pub(crate) fn bits_left(&self) -> usize {
        self.bits_left
    }

    pub(crate) fn read_bits(&mut self, n: usize) -> Result<u32, UplinkError> {
        if n == 0 {
            return Ok(0);
        }
        if n > 32 || n > self.bits_left {
            return Err(zstd_err("zstd backward bitstream underflow"));
        }
        let mut acc = 0u32;
        for _ in 0..n {
            self.bits_left = self.bits_left.saturating_sub(1);
            let byte = self.bytes.get(self.bits_left / 8).copied().unwrap_or(0);
            let bit = u32::from((byte >> (self.bits_left % 8)) & 1);
            acc = (acc << 1) | bit;
        }
        Ok(acc)
    }

    pub(crate) fn peek_padded(&self, n: usize) -> usize {
        let mut acc = 0usize;
        for offset in 0..n.min(16) {
            acc <<= 1;
            if offset < self.bits_left {
                let idx = self.bits_left.saturating_sub(1).saturating_sub(offset);
                let byte = self.bytes.get(idx / 8).copied().unwrap_or(0);
                acc |= usize::from((byte >> (idx % 8)) & 1);
            }
        }
        acc
    }
}

impl FseTable {
    pub(crate) fn from_rle(symbol: u8) -> Self {
        Self {
            accuracy_log: 0,
            entries: vec![FseEntry {
                symbol,
                nb_bits: 0,
                new_state_base: 0,
            }],
        }
    }

    pub(crate) fn from_normalized(accuracy_log: u8, norm: &[i16]) -> Result<Self, UplinkError> {
        if accuracy_log > MAX_FSE_LOG || norm.len() > MAX_HUFFMAN_SYMBOLS {
            return Err(zstd_err("FSE accuracy log or symbol count exceeds limit"));
        }
        let table_size = 1usize << usize::from(accuracy_log);
        let mut entries = vec![
            FseEntry {
                symbol: 0,
                nb_bits: 0,
                new_state_base: 0,
            };
            table_size
        ];
        let mut high_threshold = table_size;
        let mut total_assigned = 0usize;

        for (sym_idx, &prob) in norm.iter().enumerate() {
            if prob == -1 {
                if high_threshold == 0 {
                    return Err(zstd_err("invalid FSE low-probability sum"));
                }
                high_threshold = high_threshold.saturating_sub(1);
                if let Some(cell) = entries.get_mut(high_threshold) {
                    cell.symbol = u8::try_from(sym_idx).unwrap_or(0);
                }
                total_assigned = total_assigned.saturating_add(1);
            } else if prob > 0 {
                total_assigned =
                    total_assigned.saturating_add(usize::try_from(prob).unwrap_or(usize::MAX));
            } else if prob < -1 {
                return Err(zstd_err("invalid negative FSE normalized frequency"));
            }
        }
        if total_assigned != table_size {
            return Err(zstd_err(
                "FSE normalized frequency sum mismatches table size",
            ));
        }

        let mask = table_size.saturating_sub(1);
        let step = (table_size >> 1)
            .saturating_add(table_size >> 3)
            .saturating_add(3);
        let mut pos = 0usize;
        for (sym_idx, &prob) in norm.iter().enumerate() {
            if prob <= 0 {
                continue;
            }
            let sym = u8::try_from(sym_idx).unwrap_or(0);
            for _ in 0..usize::try_from(prob).unwrap_or(0) {
                while pos >= high_threshold {
                    pos = pos.saturating_add(step) & mask;
                }
                if let Some(cell) = entries.get_mut(pos) {
                    cell.symbol = sym;
                }
                pos = pos.saturating_add(step) & mask;
            }
        }
        if pos != 0 {
            return Err(zstd_err(
                "FSE symbol spreading failed to fill table cleanly",
            ));
        }

        let mut sym_next: Vec<usize> = norm
            .iter()
            .map(|&p| {
                if p == -1 {
                    1
                } else {
                    usize::try_from(p.max(0)).unwrap_or(0)
                }
            })
            .collect();

        for cell in &mut entries {
            let sym_slot = sym_next
                .get_mut(usize::from(cell.symbol))
                .ok_or_else(|| zstd_err("FSE symbol out of range"))?;
            let next_state = *sym_slot;
            *sym_slot = next_state.saturating_add(1);
            if next_state == 0 {
                return Err(zstd_err("invalid zero FSE next_state"));
            }
            let high_bit = 31u8.saturating_sub(
                u8::try_from(u32::try_from(next_state).unwrap_or(1).leading_zeros()).unwrap_or(31),
            );
            let nb_bits = accuracy_log.saturating_sub(high_bit);
            let shifted = next_state << usize::from(nb_bits);
            cell.nb_bits = nb_bits;
            cell.new_state_base = u16::try_from(shifted.saturating_sub(table_size))
                .map_err(|_| zstd_err("FSE state base overflow"))?;
        }

        Ok(Self {
            accuracy_log,
            entries,
        })
    }

    pub(crate) fn entry(&self, state: usize) -> Result<FseEntry, UplinkError> {
        self.entries
            .get(state)
            .copied()
            .ok_or_else(|| zstd_err("FSE state out of bounds"))
    }
}

pub(crate) fn read_fse_ncount(
    bytes: &[u8],
    max_symbol: usize,
    max_accuracy_log: u8,
) -> Result<(FseTable, usize), UplinkError> {
    let mut reader = ForwardBitReader::new(bytes);
    let accuracy_log = u8::try_from(reader.read_bits_lsb(4)?)
        .unwrap_or(0)
        .saturating_add(5);
    if accuracy_log > max_accuracy_log {
        return Err(zstd_err("FSE accuracy log exceeds section limit"));
    }
    let table_size = 1usize << usize::from(accuracy_log);
    let mut remaining = table_size.saturating_add(1);
    let mut threshold = table_size;
    let mut nb_bits = usize::from(accuracy_log).saturating_add(1);
    let mut norm = vec![0i16; max_symbol.saturating_add(1)];
    let mut sym = 0usize;
    let mut previous_zero = false;

    while remaining > 1 && sym <= max_symbol {
        if previous_zero {
            let mut n0 = sym;
            loop {
                let repeat = usize::try_from(reader.read_bits_lsb(2)?).unwrap_or(0);
                n0 = n0.saturating_add(repeat);
                if repeat < 3 {
                    break;
                }
            }
            sym = n0;
            if sym > max_symbol {
                break;
            }
        }
        let max = (2usize.saturating_mul(threshold).saturating_sub(1)).saturating_sub(remaining);
        let peek = usize::try_from(reader.peek_u32_lsb(nb_bits)).unwrap_or(0);
        let low_mask = threshold.saturating_sub(1);
        let count_raw = if (peek & low_mask) < max {
            reader.consume_bits(nb_bits.saturating_sub(1))?;
            peek & low_mask
        } else {
            let full_mask = 2usize.saturating_mul(threshold).saturating_sub(1);
            let mut val = peek & full_mask;
            if val >= threshold {
                val = val.saturating_sub(max);
            }
            reader.consume_bits(nb_bits)?;
            val
        };
        let prob = i32::try_from(count_raw)
            .unwrap_or(i32::MAX)
            .saturating_sub(1);
        previous_zero = prob == 0;
        let abs_prob = usize::try_from(prob.unsigned_abs()).unwrap_or(usize::MAX);
        if abs_prob >= remaining {
            return Err(zstd_err("FSE probability sum exceeded table size"));
        }
        remaining = remaining.saturating_sub(abs_prob);
        if let Some(slot) = norm.get_mut(sym) {
            *slot = i16::try_from(prob).map_err(|_| zstd_err("FSE probability overflow"))?;
        }
        sym = sym.saturating_add(1);
        while remaining < threshold && nb_bits > 1 {
            nb_bits = nb_bits.saturating_sub(1);
            threshold >>= 1;
        }
    }
    if remaining != 1 {
        return Err(zstd_err("incomplete FSE probability table"));
    }
    let trim_len = norm.len().min(sym.max(1));
    let table = FseTable::from_normalized(accuracy_log, norm.get(..trim_len).unwrap_or(&[]))?;
    Ok((table, reader.bytes_consumed()))
}

impl HuffmanTable {
    pub(crate) fn from_weights(explicit_weights: &[u8]) -> Result<Self, UplinkError> {
        if explicit_weights.is_empty() || explicit_weights.len() >= MAX_HUFFMAN_SYMBOLS {
            return Err(zstd_err("invalid zstd Huffman weight count"));
        }
        let mut sum: u32 = 0;
        for &w in explicit_weights {
            if w > MAX_HUFFMAN_BITS {
                return Err(zstd_err("zstd Huffman weight exceeds 11-bit limit"));
            }
            if w > 0 {
                sum = sum.saturating_add(1u32 << u32::from(w.saturating_sub(1)));
            }
        }
        let mut max_bits = 1u8;
        while (1u32 << u32::from(max_bits)) <= sum && max_bits <= MAX_HUFFMAN_BITS {
            max_bits = max_bits.saturating_add(1);
        }
        if max_bits > MAX_HUFFMAN_BITS {
            return Err(zstd_err("zstd Huffman weights exceed 2^11 capacity"));
        }
        let leftover = (1u32 << u32::from(max_bits)).saturating_sub(sum);
        if leftover == 0 || !leftover.is_power_of_two() {
            return Err(zstd_err(
                "zstd Huffman weights do not leave a power-of-2 last weight",
            ));
        }
        let last_weight = u8::try_from(leftover.trailing_zeros())
            .unwrap_or(0)
            .saturating_add(1);

        let total_syms = explicit_weights.len().saturating_add(1);
        let mut weights = Vec::with_capacity(total_syms);
        weights.extend_from_slice(explicit_weights);
        weights.push(last_weight);

        let mut rank_count = [0usize; 13];
        for &w in &weights {
            if w > 0 {
                let nb = usize::from(max_bits.saturating_add(1).saturating_sub(w));
                if let Some(cnt) = rank_count.get_mut(nb) {
                    *cnt = cnt.saturating_add(1);
                }
            }
        }
        let mut base_code = [0usize; 13];
        let mut running = 0usize;
        for len in (1..=usize::from(max_bits)).rev() {
            if let Some(slot) = base_code.get_mut(len) {
                *slot = running;
            }
            running = running.saturating_add(rank_count.get(len).copied().unwrap_or(0)) >> 1;
        }

        let table_size = 1usize << usize::from(max_bits);
        let mut entries = vec![HuffEntry::default(); table_size];
        for (sym_idx, &w) in weights.iter().enumerate() {
            if w == 0 {
                continue;
            }
            let nb_bits = max_bits.saturating_add(1).saturating_sub(w);
            let len_idx = usize::from(nb_bits);
            let code_slot = base_code
                .get_mut(len_idx)
                .ok_or_else(|| zstd_err("Huffman code length out of range"))?;
            let code = *code_slot;
            *code_slot = code.saturating_add(1);

            let shift = usize::from(max_bits.saturating_sub(nb_bits));
            let start = code << shift;
            let count = 1usize << shift;
            let sym = u8::try_from(sym_idx).unwrap_or(0);
            for offset in 0..count {
                if let Some(entry) = entries.get_mut(start.saturating_add(offset)) {
                    entry.symbol = sym;
                    entry.nb_bits = nb_bits;
                }
            }
        }
        Ok(Self { max_bits, entries })
    }

    pub(crate) fn decode_stream(
        &self,
        stream: &[u8],
        expected_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), UplinkError> {
        let mut reader = RevBitReader::new(stream)?;
        let bits = usize::from(self.max_bits);
        for _ in 0..expected_len {
            let idx = reader.peek_padded(bits);
            let entry = self
                .entries
                .get(idx)
                .copied()
                .ok_or_else(|| zstd_err("Huffman table index out of bounds"))?;
            if entry.nb_bits == 0 || usize::from(entry.nb_bits) > reader.bits_left() {
                return Err(zstd_err("truncated or invalid zstd Huffman literal stream"));
            }
            let _ = reader.read_bits(usize::from(entry.nb_bits))?;
            out.push(entry.symbol);
        }
        if reader.bits_left() != 0 {
            return Err(zstd_err("trailing bits remaining in zstd Huffman stream"));
        }
        Ok(())
    }
}

pub(crate) fn zstd_err(msg: &str) -> UplinkError {
    UplinkError::AckUnverified {
        reason: msg.to_string(),
    }
}
