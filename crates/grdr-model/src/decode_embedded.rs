// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Embedded base64 and hex token discovery and bounded multi-layer peeling (`D-10`).

use crate::decode::{DecodeBudget, DecodeStatus, MIN_HEX_RUN_BYTES, decode_hex_with_budget};
use crate::decode_layers::{
    decode_b64_matching_alphabet, has_further_encoded_layer, is_b64_char, is_plausible_b64_payload,
    looks_like_clean_utf16le, peel_one_layer,
};

const MIN_EMBEDDED_B64_CHARS: usize = 12;
const MAX_REJECTED_PROBE_ATTEMPTS: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddedDecodedSpan {
    pub start: usize,
    pub end: usize,
    pub layers: u8,
    pub variants: Vec<Vec<u8>>,
    pub status: Option<DecodeStatus>,
}

struct RejectedProbeBudget {
    remaining_attempts: usize,
    remaining_bytes: usize,
}

impl RejectedProbeBudget {
    fn from_source(raw_len: usize, max_bytes: usize) -> Self {
        Self {
            remaining_attempts: MAX_REJECTED_PROBE_ATTEMPTS,
            remaining_bytes: max_bytes.max(raw_len).saturating_mul(2),
        }
    }

    fn consume(&mut self, len: usize) -> bool {
        if self.remaining_attempts == 0 || len > self.remaining_bytes {
            return false;
        }
        self.remaining_attempts = self.remaining_attempts.saturating_sub(1);
        self.remaining_bytes = self.remaining_bytes.saturating_sub(len);
        true
    }
}

#[must_use]
pub fn decode_embedded_tokens_checked(raw: &[u8]) -> Vec<EmbeddedDecodedSpan> {
    let mut budget = DecodeBudget::from_schema();
    if raw.len() > budget.remaining_bytes {
        return vec![EmbeddedDecodedSpan {
            start: 0,
            end: raw.len(),
            layers: 0,
            variants: Vec::new(),
            status: Some(DecodeStatus::LimitExceeded),
        }];
    }
    let max_layers = budget.max_layers;
    decode_embedded_tokens_with_budget(raw, &mut budget, max_layers)
}

pub(crate) fn decode_embedded_tokens_with_budget(
    raw: &[u8],
    budget: &mut DecodeBudget,
    max_layers: u8,
) -> Vec<EmbeddedDecodedSpan> {
    if max_layers == 0 {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        return Vec::new();
    };
    let bytes = text.as_bytes();
    let trimmed_len = raw.trim_ascii().len();
    let mut probe = RejectedProbeBudget::from_source(raw.len(), budget.remaining_bytes);
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < bytes.len() {
        while idx < bytes.len() && !bytes.get(idx).is_some_and(|&b| is_b64_char(b)) {
            idx = idx.saturating_add(1);
        }
        let run_start = idx;
        while idx < bytes.len() && bytes.get(idx).is_some_and(|&b| is_b64_char(b)) {
            idx = idx.saturating_add(1);
        }
        let run_end = idx;
        if run_start == run_end {
            continue;
        }
        for (start, end) in split_kv_b64_run(bytes, run_start, run_end) {
            let Some(cand) = bytes.get(start..end) else {
                continue;
            };
            if cand.len() == trimmed_len {
                continue;
            }
            if !cand_might_be_encoded(cand) {
                continue;
            }
            if !probe.consume(cand.len()) {
                out.push(EmbeddedDecodedSpan {
                    start,
                    end: bytes.len(),
                    layers: 0,
                    variants: Vec::new(),
                    status: Some(DecodeStatus::LimitExceeded),
                });
                return out;
            }
            if let Some(span) = try_peel_embedded_candidate(cand, start, end, budget, max_layers) {
                out.push(span);
            }
        }
    }
    out
}

fn split_kv_b64_run(bytes: &[u8], run_start: usize, run_end: usize) -> Vec<(usize, usize)> {
    let Some(run) = bytes.get(run_start..run_end) else {
        return Vec::new();
    };
    let Some(last_non_eq) = run.iter().rposition(|&b| b != b'=') else {
        return Vec::new();
    };
    let content_end = run_start.saturating_add(last_non_eq).saturating_add(1);
    let mut segs = Vec::new();
    let mut seg_start = run_start;
    for (rel, &b) in bytes
        .get(run_start..content_end)
        .unwrap_or(&[])
        .iter()
        .enumerate()
    {
        if b == b'=' {
            let eq_pos = run_start.saturating_add(rel);
            if eq_pos > seg_start {
                segs.push((seg_start, eq_pos));
            }
            seg_start = eq_pos.saturating_add(1);
        }
    }
    if run_end > seg_start {
        segs.push((seg_start, run_end));
    }
    segs
}

fn try_peel_embedded_candidate(
    cand: &[u8],
    start: usize,
    end: usize,
    budget: &mut DecodeBudget,
    max_layers: u8,
) -> Option<EmbeddedDecodedSpan> {
    let mut trial = *budget;
    let first = peel_embedded_first_layer(cand, &mut trial)?;
    let (decoded, mut status): (Vec<u8>, Option<DecodeStatus>) = match first {
        Ok(bytes) => (bytes, None),
        Err(DecodeStatus::LimitExceeded) => {
            return Some(EmbeddedDecodedSpan {
                start,
                end,
                layers: 0,
                variants: Vec::new(),
                status: Some(DecodeStatus::LimitExceeded),
            });
        }
        Err(_) => return None,
    };
    if budget.take_node().is_err() {
        return Some(EmbeddedDecodedSpan {
            start,
            end,
            layers: 0,
            variants: Vec::new(),
            status: Some(DecodeStatus::LimitExceeded),
        });
    }
    *budget = trial;
    let mut variants = vec![decoded.clone()];
    let mut current = decoded;
    let mut layers: u8 = 1;
    while layers < max_layers {
        match peel_one_layer(&current, budget) {
            Ok(Some(next)) if next != current => {
                layers = layers.saturating_add(1);
                variants.push(next.clone());
                current = next;
            }
            Ok(_) => break,
            Err(s) => {
                status = Some(status.map_or(s, |prev| prev.merge(s)));
                break;
            }
        }
    }
    if status.is_none() && layers >= max_layers && has_further_encoded_layer(&current, budget) {
        status = Some(DecodeStatus::LimitExceeded);
    }
    Some(EmbeddedDecodedSpan {
        start,
        end,
        layers,
        variants,
        status,
    })
}

fn cand_might_be_encoded(cand: &[u8]) -> bool {
    let hex_body = cand
        .strip_prefix(b"0x")
        .or_else(|| cand.strip_prefix(b"0X"))
        .unwrap_or(cand);
    if hex_body.len() >= MIN_HEX_RUN_BYTES.saturating_mul(2)
        && hex_body.len().is_multiple_of(2)
        && hex_body.iter().all(u8::is_ascii_hexdigit)
    {
        return true;
    }
    cand.len() >= MIN_EMBEDDED_B64_CHARS && cand.len() % 4 != 1
}

fn peel_embedded_first_layer(
    cand: &[u8],
    budget: &mut DecodeBudget,
) -> Option<Result<Vec<u8>, DecodeStatus>> {
    let text = std::str::from_utf8(cand).ok()?;
    let hex_body = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if hex_body.len() >= MIN_HEX_RUN_BYTES.saturating_mul(2)
        && hex_body.len().is_multiple_of(2)
        && hex_body.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return match decode_hex_with_budget(text, budget) {
            Ok(decoded) if is_plausible_embedded_payload(&decoded) => Some(Ok(decoded)),
            Err(DecodeStatus::LimitExceeded) => Some(Err(DecodeStatus::LimitExceeded)),
            _ => None,
        };
    }
    if text.len() >= MIN_EMBEDDED_B64_CHARS && text.len() % 4 != 1 {
        return match decode_b64_matching_alphabet(text, budget) {
            Ok(decoded) if is_plausible_embedded_payload(&decoded) => Some(Ok(decoded)),
            Err(DecodeStatus::LimitExceeded) => Some(Err(DecodeStatus::LimitExceeded)),
            _ => None,
        };
    }
    None
}

fn is_plausible_embedded_payload(decoded: &[u8]) -> bool {
    if decoded.starts_with(&[0x1F, 0x8B]) || looks_like_clean_utf16le(decoded) {
        return true;
    }
    if !is_plausible_b64_payload(decoded) {
        return false;
    }
    decoded.len() >= 20
        || decoded
            .iter()
            .all(|&b| b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
}
