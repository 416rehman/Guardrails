// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Deterministic bounded decoders for base64, UTF-16LE, hex, and URL-percent (`D-10`).

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

use crate::decode_limits::PayloadDecodeLimits;

pub use crate::decode_layers::{
    EmbeddedDecodedSpan, decode_embedded_tokens_checked, decode_payload_layers,
    decode_payload_layers_checked, decode_payload_layers_with_budget,
    decode_whole_payload_layers_checked,
};

pub const MAX_DECODE_LAYERS: u8 = 3;
pub const MAX_DECODED_BYTES: usize = 1_048_576;

pub(crate) const MIN_HEX_RUN_BYTES: usize = 6;
pub(crate) const MIN_AUTO_B64_CHARS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DecodeKind {
    Base64Utf8,
    Base64Utf16Le,
    Hex,
    UrlPercent,
    Gzip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DecodeStatus {
    Clean,
    Decoded,
    Malformed,
    LimitExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeOutcome {
    pub status: DecodeStatus,
    pub layers: u8,
    pub kinds: Vec<DecodeKind>,
    pub decoded_payloads: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeBudget {
    pub remaining_bytes: usize,
    pub max_layers: u8,
    pub remaining_nodes: usize,
}

impl DecodeStatus {
    #[must_use]
    pub const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::LimitExceeded, _) | (_, Self::LimitExceeded) => Self::LimitExceeded,
            (Self::Malformed, _) | (_, Self::Malformed) => Self::Malformed,
            (Self::Decoded, _) | (_, Self::Decoded) => Self::Decoded,
            (Self::Clean, Self::Clean) => Self::Clean,
        }
    }
}

impl DecodeOutcome {
    #[must_use]
    pub fn empty_clean() -> Self {
        Self {
            status: DecodeStatus::Clean,
            layers: 0,
            kinds: Vec::new(),
            decoded_payloads: Vec::new(),
        }
    }
}

impl DecodeBudget {
    #[must_use]
    pub fn from_schema() -> Self {
        let limits = PayloadDecodeLimits::from_schema();
        Self {
            remaining_bytes: limits.decode_max_bytes,
            max_layers: limits.decode_max_layers,
            remaining_nodes: limits.decode_max_nodes,
        }
    }

    #[must_use]
    pub const fn new(remaining_bytes: usize, max_layers: u8, remaining_nodes: usize) -> Self {
        Self {
            remaining_bytes,
            max_layers,
            remaining_nodes,
        }
    }

    pub fn consume_bytes(&mut self, len: usize) -> Result<(), DecodeStatus> {
        if len > self.remaining_bytes {
            return Err(DecodeStatus::LimitExceeded);
        }
        self.remaining_bytes = self.remaining_bytes.saturating_sub(len);
        Ok(())
    }

    pub fn take_node(&mut self) -> Result<(), DecodeStatus> {
        if self.remaining_nodes == 0 {
            return Err(DecodeStatus::LimitExceeded);
        }
        self.remaining_nodes = self.remaining_nodes.saturating_sub(1);
        Ok(())
    }
}

pub fn decode_base64_bounded(raw: &str) -> Result<Vec<u8>, DecodeStatus> {
    let mut budget = DecodeBudget::from_schema();
    decode_base64_with_budget(raw, &mut budget)
}

pub fn decode_base64_with_budget(
    raw: &str,
    budget: &mut DecodeBudget,
) -> Result<Vec<u8>, DecodeStatus> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DecodeStatus::Malformed);
    }
    let estimated = trimmed.len().saturating_mul(3) / 4;
    if estimated > budget.remaining_bytes.saturating_add(2) {
        return Err(DecodeStatus::LimitExceeded);
    }
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(trimmed) {
            budget.consume_bytes(bytes.len())?;
            return Ok(bytes);
        }
    }
    Err(DecodeStatus::Malformed)
}

/// Strictly decodes PowerShell `-EncodedCommand` as UTF-16LE (rejecting odd lengths, surrogates, and NULs).
pub fn decode_powershell_encoded_command(b64: &str) -> Result<String, DecodeStatus> {
    let mut budget = DecodeBudget::from_schema();
    decode_powershell_encoded_with_budget(b64, &mut budget)
}

pub fn decode_powershell_encoded_with_budget(
    b64: &str,
    budget: &mut DecodeBudget,
) -> Result<String, DecodeStatus> {
    let raw_bytes = decode_base64_with_budget(b64, budget)?;
    decode_strict_utf16le(&raw_bytes)
}

pub fn decode_strict_utf16le(bytes: &[u8]) -> Result<String, DecodeStatus> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return Err(DecodeStatus::Malformed);
    }
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        units.push(u16::from_le_bytes(*chunk));
    }
    if units.first() == Some(&0xFFFE) {
        return Err(DecodeStatus::Malformed);
    }
    let slice = if units.first() == Some(&0xFEFF) {
        units.get(1..).unwrap_or(&[])
    } else {
        units.as_slice()
    };
    let text = String::from_utf16(slice).map_err(|_| DecodeStatus::Malformed)?;
    if text.contains('\0') {
        return Err(DecodeStatus::Malformed);
    }
    Ok(text)
}

pub fn decode_hex_bounded(raw: &str) -> Result<Vec<u8>, DecodeStatus> {
    let mut budget = DecodeBudget::from_schema();
    decode_hex_with_budget(raw, &mut budget)
}

pub fn decode_hex_with_budget(
    raw: &str,
    budget: &mut DecodeBudget,
) -> Result<Vec<u8>, DecodeStatus> {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let mut hex_count = 0usize;
    for b in body.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if !b.is_ascii_hexdigit() {
            return Err(DecodeStatus::Malformed);
        }
        hex_count = hex_count.saturating_add(1);
    }
    if hex_count == 0 || !hex_count.is_multiple_of(2) {
        return Err(DecodeStatus::Malformed);
    }
    let byte_len = hex_count / 2;
    budget.consume_bytes(byte_len)?;

    let mut out = Vec::with_capacity(byte_len);
    let mut pending_hi: Option<u8> = None;
    for b in body.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        let nib = hex_nibble(b).ok_or(DecodeStatus::Malformed)?;
        if let Some(hi) = pending_hi.take() {
            out.push((hi << 4) | nib);
        } else {
            pending_hi = Some(nib);
        }
    }
    Ok(out)
}

/// Decodes `%HH` sequences to raw bytes so binary payloads (such as gzip `%1f%8b`) are preserved.
#[must_use]
pub fn decode_url_percent_once_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut idx: usize = 0;
    while idx < raw.len() {
        if raw.get(idx) == Some(&b'%')
            && let (Some(&hi), Some(&lo)) = (
                raw.get(idx.saturating_add(1)),
                raw.get(idx.saturating_add(2)),
            )
            && let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo))
        {
            out.push((h << 4) | l);
            idx = idx.saturating_add(3);
            continue;
        }
        if let Some(&b) = raw.get(idx) {
            out.push(b);
        }
        idx = idx.saturating_add(1);
    }
    out
}

#[must_use]
pub fn decode_url_percent_once(raw: &str) -> String {
    let bytes = decode_url_percent_once_bytes(raw.as_bytes());
    String::from_utf8_lossy(&bytes).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}
