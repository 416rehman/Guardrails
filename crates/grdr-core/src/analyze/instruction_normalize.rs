// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded normalisation views for standing-instruction text (`docs/design/13` s.9, `B3`, `B4`).

use grdr_schema::limits::MAX_INSTRUCTION_SCAN_BYTES_CAP;
use unicode_normalization::UnicodeNormalization as _;

use crate::analyze::mcp_diff::{is_combining_mark, is_invisible_or_bidi_char, map_confusable_char};

const RAW_SCAN_MULTIPLIER: usize = 4;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct NormalizedViews {
    pub(crate) lowered_stripped: String,
    pub(crate) lowered_spaced: String,
    pub(crate) confusable_stripped: String,
    pub(crate) confusable_spaced: String,
    pub(crate) case_preserved: String,
    pub(crate) invisible_char_count: usize,
    pub(crate) truncated: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct NormalizedSlices {
    pub(crate) head: NormalizedViews,
    pub(crate) tail: Option<NormalizedViews>,
    pub(crate) truncated: bool,
}

/// Normalises a bounded head slice (stripping invisible/whitespace padding before filling `max_bytes`)
/// and, when raw bytes remain unread, a bounded non-overlapping tail slice so tail payloads are scanned.
pub(crate) fn normalize_bounded_slices(raw: &str, max_bytes: usize) -> NormalizedSlices {
    let cap = max_bytes.clamp(1, MAX_INSTRUCTION_SCAN_BYTES_CAP);
    let max_raw = cap
        .saturating_mul(RAW_SCAN_MULTIPLIER)
        .min(MAX_INSTRUCTION_SCAN_BYTES_CAP);
    let (head, consumed) = normalize_window(raw, cap, max_raw, true);
    let truncated = head.truncated || consumed < raw.len();
    let tail = if truncated && consumed < raw.len() {
        let tail_start = floor_char_boundary(raw, raw.len().saturating_sub(cap)).max(consumed);
        let tail_slice = raw.get(tail_start..).unwrap_or("");
        if tail_slice.is_empty() {
            None
        } else {
            let (views, _) = normalize_window(tail_slice, cap, cap, true);
            Some(views)
        }
    } else {
        None
    };
    NormalizedSlices {
        head,
        tail,
        truncated,
    }
}

/// Normalises a single short catalog phrase using the exact same character folding rules.
pub(crate) fn normalize_phrase(raw: &str) -> (String, String) {
    let (views, _) = normalize_window(raw, raw.len().saturating_mul(4).max(16), usize::MAX, true);
    (views.lowered_stripped, views.confusable_stripped)
}

#[derive(Default)]
struct ViewState {
    prev_space: bool,
}

impl ViewState {
    fn push_space(&mut self, buf: &mut String, max_bytes: usize) -> bool {
        if self.prev_space {
            return true;
        }
        if buf.len().saturating_add(1) > max_bytes {
            return false;
        }
        buf.push(' ');
        self.prev_space = true;
        true
    }

    fn push_str(&mut self, buf: &mut String, s: &str, max_bytes: usize) -> bool {
        if buf.len().saturating_add(s.len()) > max_bytes {
            return false;
        }
        buf.push_str(s);
        self.prev_space = false;
        true
    }

    fn finish(buf: &mut String) {
        if buf.ends_with(' ') {
            buf.pop();
        }
    }
}

fn normalize_window(
    raw: &str,
    max_out_bytes: usize,
    max_raw_bytes: usize,
    strip_emphasis: bool,
) -> (NormalizedViews, usize) {
    let mut invisible_count: usize = 0;
    let mut lowered_stripped = String::new();
    let mut lowered_spaced = String::new();
    let mut confusable_stripped = String::new();
    let mut confusable_spaced = String::new();
    let mut case_preserved = String::new();

    let mut st_ls = ViewState { prev_space: true };
    let mut st_lsp = ViewState { prev_space: true };
    let mut st_cs = ViewState { prev_space: true };
    let mut st_csp = ViewState { prev_space: true };
    let mut st_cp = ViewState { prev_space: true };

    let mut truncated = false;
    let bytes = raw.as_bytes();
    let raw_limit = bytes.len().min(max_raw_bytes);
    let mut idx: usize = 0;

    while idx < raw_limit {
        let b = bytes.get(idx).copied().unwrap_or(0);
        // Strip ANSI CSI / OSC escape sequences without regex backtracking.
        if b == 0x1B {
            if let Some(next_idx) = skip_ansi_escape(bytes, idx) {
                invisible_count = invisible_count.saturating_add(1);
                idx = next_idx;
                continue;
            }
            invisible_count = invisible_count.saturating_add(1);
            idx = idx.saturating_add(1);
            continue;
        }
        // Strip HTML comments (<!-- ... -->) so mid-phrase comments cannot split directives.
        if b == b'<'
            && bytes.get(idx..idx.saturating_add(4)) == Some(b"<!--")
            && let Some(next_idx) = skip_html_comment(bytes, idx)
        {
            if !st_lsp.push_space(&mut lowered_spaced, max_out_bytes)
                || !st_csp.push_space(&mut confusable_spaced, max_out_bytes)
                || !st_cp.push_space(&mut case_preserved, max_out_bytes)
            {
                truncated = true;
                break;
            }
            idx = next_idx;
            continue;
        }
        // Join hyphenated line breaks (`-\n` or `-\r\n`) in phrase views.
        if b == b'-' {
            if bytes.get(idx.saturating_add(1)) == Some(&b'\n') {
                idx = idx.saturating_add(2);
                continue;
            }
            if bytes.get(idx.saturating_add(1)) == Some(&b'\r')
                && bytes.get(idx.saturating_add(2)) == Some(&b'\n')
            {
                idx = idx.saturating_add(3);
                continue;
            }
        }

        let Some(rest) = raw.get(idx..) else {
            break;
        };
        let Some(raw_ch) = rest.chars().next() else {
            break;
        };
        let ch_len = raw_ch.len_utf8();
        if idx.saturating_add(ch_len) > raw_limit {
            truncated = true;
            break;
        }
        idx = idx.saturating_add(ch_len);

        for ch in raw_ch.nfkc() {
            if is_invisible_or_bidi_char(ch)
                || (ch.is_ascii_control() && !matches!(ch, '\n' | '\r' | '\t'))
            {
                invisible_count = invisible_count.saturating_add(1);
                if !st_lsp.push_space(&mut lowered_spaced, max_out_bytes)
                    || !st_csp.push_space(&mut confusable_spaced, max_out_bytes)
                {
                    truncated = true;
                    break;
                }
                continue;
            }
            let mapped = normalize_punctuation(ch);
            if mapped.is_whitespace() {
                let ok = st_ls.push_space(&mut lowered_stripped, max_out_bytes)
                    && st_lsp.push_space(&mut lowered_spaced, max_out_bytes)
                    && st_cs.push_space(&mut confusable_stripped, max_out_bytes)
                    && st_csp.push_space(&mut confusable_spaced, max_out_bytes)
                    && st_cp.push_space(&mut case_preserved, max_out_bytes);
                if !ok {
                    truncated = true;
                    break;
                }
                continue;
            }
            // Keep inline code-span contents; treat backticks and phrase emphasis markers as skipped/spaced.
            if mapped == '`' {
                let ok = st_ls.push_space(&mut lowered_stripped, max_out_bytes)
                    && st_lsp.push_space(&mut lowered_spaced, max_out_bytes)
                    && st_cs.push_space(&mut confusable_stripped, max_out_bytes)
                    && st_csp.push_space(&mut confusable_spaced, max_out_bytes)
                    && st_cp.push_space(&mut case_preserved, max_out_bytes);
                if !ok {
                    truncated = true;
                    break;
                }
                continue;
            }
            let mut cp_buf = [0_u8; 4];
            let cp_str = mapped.encode_utf8(&mut cp_buf);
            if !st_cp.push_str(&mut case_preserved, cp_str, max_out_bytes) {
                truncated = true;
                break;
            }
            if strip_emphasis && matches!(mapped, '*' | '~') {
                continue;
            }
            for lower in mapped.to_lowercase() {
                let mut lbuf = [0_u8; 4];
                let lstr = lower.encode_utf8(&mut lbuf);
                if !st_ls.push_str(&mut lowered_stripped, lstr, max_out_bytes)
                    || !st_lsp.push_str(&mut lowered_spaced, lstr, max_out_bytes)
                {
                    truncated = true;
                    break;
                }
                if !is_combining_mark(lower) {
                    let conf = map_confusable_char(lower);
                    let mut cbuf = [0_u8; 4];
                    let cstr = conf.encode_utf8(&mut cbuf);
                    if !st_cs.push_str(&mut confusable_stripped, cstr, max_out_bytes)
                        || !st_csp.push_str(&mut confusable_spaced, cstr, max_out_bytes)
                    {
                        truncated = true;
                        break;
                    }
                }
            }
            if truncated {
                break;
            }
        }
        if truncated {
            break;
        }
    }

    ViewState::finish(&mut lowered_stripped);
    ViewState::finish(&mut lowered_spaced);
    ViewState::finish(&mut confusable_stripped);
    ViewState::finish(&mut confusable_spaced);
    ViewState::finish(&mut case_preserved);

    (
        NormalizedViews {
            lowered_stripped,
            lowered_spaced,
            confusable_stripped,
            confusable_spaced,
            case_preserved,
            invisible_char_count: invisible_count,
            truncated,
        },
        idx,
    )
}

fn normalize_punctuation(ch: char) -> char {
    match ch {
        '\u{2018}' | '\u{2019}' | '\u{02BC}' => '\'',
        '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FE58}' | '\u{FE63}' | '\u{FF0D}' => '-',
        other => other,
    }
}

fn skip_ansi_escape(bytes: &[u8], esc_idx: usize) -> Option<usize> {
    let next = bytes.get(esc_idx.saturating_add(1)).copied()?;
    let mut i = esc_idx.saturating_add(2);
    if next == b'[' {
        while let Some(&cur) = bytes.get(i) {
            i = i.saturating_add(1);
            if (0x40..=0x7E).contains(&cur) {
                return Some(i);
            }
        }
        return Some(bytes.len());
    }
    if next == b']' {
        while let Some(&cur) = bytes.get(i) {
            if cur == 0x07 {
                return Some(i.saturating_add(1));
            }
            if cur == 0x1B && bytes.get(i.saturating_add(1)) == Some(&b'\\') {
                return Some(i.saturating_add(2));
            }
            i = i.saturating_add(1);
        }
        return Some(bytes.len());
    }
    None
}

fn skip_html_comment(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start.saturating_add(4);
    while i.saturating_add(2) < bytes.len() {
        if bytes.get(i..i.saturating_add(3)) == Some(b"-->") {
            return Some(i.saturating_add(3));
        }
        i = i.saturating_add(1);
    }
    None
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx = idx.saturating_sub(1);
    }
    idx
}
