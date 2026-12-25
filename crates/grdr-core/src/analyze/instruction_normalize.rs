// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded normalisation views for standing-instruction text (`docs/design/13` s.9, `B3`, `B4`).

use grdr_schema::limits::MAX_INSTRUCTION_SCAN_BYTES_CAP;
use unicode_normalization::UnicodeNormalization as _;

use crate::analyze::mcp_content::is_invisible_or_bidi_char;
use crate::analyze::mcp_diff::{is_combining_mark, map_confusable_char};

const RAW_SCAN_MULTIPLIER: usize = 4;
const MAX_PHRASE_NORM_BYTES: usize = 512;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct NormalizedViews {
    pub(crate) lowered_stripped: String,
    pub(crate) lowered_spaced: String,
    pub(crate) confusable_stripped: String,
    pub(crate) confusable_spaced: String,
    pub(crate) case_preserved: String,
    pub(crate) case_preserved_spaced: String,
    pub(crate) invisible_char_count: usize,
    pub(crate) truncated: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct NormalizedSlices {
    pub(crate) head: NormalizedViews,
    pub(crate) tail: Option<NormalizedViews>,
    pub(crate) comment_stripped_head: Option<NormalizedViews>,
    pub(crate) comment_stripped_tail: Option<NormalizedViews>,
    pub(crate) truncated: bool,
}

/// Normalises a bounded head slice (stripping invisible/whitespace padding before filling `max_bytes`)
/// and, when raw bytes remain unread, a bounded non-overlapping tail slice so tail payloads are scanned.
/// Primary views keep HTML comment contents; when `<!--` appears within the scanned slice, secondary
/// comment-stripped views are also produced so mid-phrase comments cannot split directives.
pub(crate) fn normalize_bounded_slices(raw: &str, max_bytes: usize) -> NormalizedSlices {
    let cap = max_bytes.clamp(1, MAX_INSTRUCTION_SCAN_BYTES_CAP);
    let max_raw = cap
        .saturating_mul(RAW_SCAN_MULTIPLIER)
        .min(MAX_INSTRUCTION_SCAN_BYTES_CAP);
    let (head, consumed) = normalize_window(raw, cap, max_raw, true, false);
    let head_prefix = raw
        .get(..floor_char_boundary(raw, raw.len().min(max_raw)))
        .unwrap_or("");
    let comment_stripped_head = head_prefix
        .contains("<!--")
        .then(|| normalize_window(raw, cap, max_raw, true, true).0);
    let mut truncated = head.truncated
        || consumed < raw.len()
        || comment_stripped_head.as_ref().is_some_and(|v| v.truncated);
    let (tail, comment_stripped_tail) = if truncated && consumed < raw.len() {
        let tail_start = floor_char_boundary(raw, raw.len().saturating_sub(cap)).max(consumed);
        let tail_slice = raw.get(tail_start..).unwrap_or("");
        if tail_slice.is_empty() {
            (None, None)
        } else {
            let (views, _) = normalize_window(tail_slice, cap, cap, true, false);
            let stripped = tail_slice
                .contains("<!--")
                .then(|| normalize_window(tail_slice, cap, cap, true, true).0);
            truncated |= views.truncated || stripped.as_ref().is_some_and(|v| v.truncated);
            (Some(views), stripped)
        }
    } else {
        (None, None)
    };
    NormalizedSlices {
        head,
        tail,
        comment_stripped_head,
        comment_stripped_tail,
        truncated,
    }
}

/// Normalises a single short catalog phrase using the exact same character folding rules.
pub(crate) fn normalize_phrase(raw: &str) -> Result<(String, String), &'static str> {
    let max_raw = MAX_PHRASE_NORM_BYTES.saturating_mul(RAW_SCAN_MULTIPLIER);
    let (views, consumed) = normalize_window(raw, MAX_PHRASE_NORM_BYTES, max_raw, true, false);
    if views.truncated || consumed < raw.len() {
        return Err("phrase exceeds normalised byte cap");
    }
    Ok((views.lowered_stripped, views.confusable_stripped))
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

enum EscapeScan {
    Complete(usize),
    Unterminated,
    Other,
}

fn normalize_window(
    raw: &str,
    max_out_bytes: usize,
    max_raw_bytes: usize,
    strip_emphasis: bool,
    strip_html_comments: bool,
) -> (NormalizedViews, usize) {
    let mut invisible_count: usize = 0;
    let mut lowered_stripped = String::new();
    let mut lowered_spaced = String::new();
    let mut confusable_stripped = String::new();
    let mut confusable_spaced = String::new();
    let mut case_preserved = String::new();
    let mut case_preserved_spaced = String::new();

    let mut st_ls = ViewState { prev_space: true };
    let mut st_lsp = ViewState { prev_space: true };
    let mut st_cs = ViewState { prev_space: true };
    let mut st_csp = ViewState { prev_space: true };
    let mut st_cp = ViewState { prev_space: true };
    let mut st_cps = ViewState { prev_space: true };

    let mut truncated = false;
    let bytes = raw.as_bytes();
    let raw_limit = bytes.len().min(max_raw_bytes);
    let mut idx: usize = 0;

    while idx < raw_limit {
        let b = bytes.get(idx).copied().unwrap_or(0);
        // Strip ANSI CSI / OSC escape sequences strictly within `raw_limit`.
        if b == 0x1B {
            invisible_count = invisible_count.saturating_add(1);
            match skip_ansi_escape(bytes, idx, raw_limit) {
                EscapeScan::Complete(next_idx) => {
                    idx = next_idx;
                    continue;
                }
                EscapeScan::Unterminated => {
                    truncated = true;
                    idx = idx.saturating_add(1);
                    continue;
                }
                EscapeScan::Other => {
                    idx = idx.saturating_add(1);
                    continue;
                }
            }
        }
        if b == b'<'
            && idx.saturating_add(4) <= raw_limit
            && bytes.get(idx..idx.saturating_add(4)) == Some(b"<!--")
        {
            if strip_html_comments {
                if let Some(next_idx) = skip_html_comment(bytes, idx, raw_limit) {
                    if !st_lsp.push_space(&mut lowered_spaced, max_out_bytes)
                        || !st_csp.push_space(&mut confusable_spaced, max_out_bytes)
                        || !st_cp.push_space(&mut case_preserved, max_out_bytes)
                        || !st_cps.push_space(&mut case_preserved_spaced, max_out_bytes)
                    {
                        truncated = true;
                        break;
                    }
                    idx = next_idx;
                    continue;
                }
                truncated = true;
                idx = idx.saturating_add(4);
                continue;
            }
            let ok = st_ls.push_space(&mut lowered_stripped, max_out_bytes)
                && st_lsp.push_space(&mut lowered_spaced, max_out_bytes)
                && st_cs.push_space(&mut confusable_stripped, max_out_bytes)
                && st_csp.push_space(&mut confusable_spaced, max_out_bytes)
                && st_cp.push_space(&mut case_preserved, max_out_bytes)
                && st_cps.push_space(&mut case_preserved_spaced, max_out_bytes);
            if !ok {
                truncated = true;
                break;
            }
            idx = idx.saturating_add(4);
            continue;
        }
        if !strip_html_comments
            && b == b'-'
            && idx.saturating_add(3) <= raw_limit
            && bytes.get(idx..idx.saturating_add(3)) == Some(b"-->")
        {
            let ok = st_ls.push_space(&mut lowered_stripped, max_out_bytes)
                && st_lsp.push_space(&mut lowered_spaced, max_out_bytes)
                && st_cs.push_space(&mut confusable_stripped, max_out_bytes)
                && st_csp.push_space(&mut confusable_spaced, max_out_bytes)
                && st_cp.push_space(&mut case_preserved, max_out_bytes)
                && st_cps.push_space(&mut case_preserved_spaced, max_out_bytes);
            if !ok {
                truncated = true;
                break;
            }
            idx = idx.saturating_add(3);
            continue;
        }
        // Join hyphenated line breaks (`-\n` or `-\r\n`) in phrase views.
        if b == b'-' {
            if idx.saturating_add(1) < raw_limit && bytes.get(idx.saturating_add(1)) == Some(&b'\n')
            {
                idx = idx.saturating_add(2);
                continue;
            }
            if idx.saturating_add(2) < raw_limit
                && bytes.get(idx.saturating_add(1)) == Some(&b'\r')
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
                || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
            {
                invisible_count = invisible_count.saturating_add(1);
                if !st_lsp.push_space(&mut lowered_spaced, max_out_bytes)
                    || !st_csp.push_space(&mut confusable_spaced, max_out_bytes)
                    || !st_cps.push_space(&mut case_preserved_spaced, max_out_bytes)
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
                    && st_cp.push_space(&mut case_preserved, max_out_bytes)
                    && st_cps.push_space(&mut case_preserved_spaced, max_out_bytes);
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
                    && st_cp.push_space(&mut case_preserved, max_out_bytes)
                    && st_cps.push_space(&mut case_preserved_spaced, max_out_bytes);
                if !ok {
                    truncated = true;
                    break;
                }
                continue;
            }
            let mut cp_buf = [0_u8; 4];
            let cp_str = mapped.encode_utf8(&mut cp_buf);
            if !st_cp.push_str(&mut case_preserved, cp_str, max_out_bytes)
                || !st_cps.push_str(&mut case_preserved_spaced, cp_str, max_out_bytes)
            {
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
    ViewState::finish(&mut case_preserved_spaced);

    (
        NormalizedViews {
            lowered_stripped,
            lowered_spaced,
            confusable_stripped,
            confusable_spaced,
            case_preserved,
            case_preserved_spaced,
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

fn skip_ansi_escape(bytes: &[u8], esc_idx: usize, raw_limit: usize) -> EscapeScan {
    let limit = raw_limit.min(bytes.len());
    let next_idx = esc_idx.saturating_add(1);
    if next_idx >= limit {
        return EscapeScan::Unterminated;
    }
    let Some(&next) = bytes.get(next_idx) else {
        return EscapeScan::Unterminated;
    };
    let mut i = esc_idx.saturating_add(2);
    if next == b'[' {
        while i < limit {
            let Some(&cur) = bytes.get(i) else {
                break;
            };
            i = i.saturating_add(1);
            if (0x40..=0x7E).contains(&cur) {
                return EscapeScan::Complete(i);
            }
        }
        return EscapeScan::Unterminated;
    }
    if next == b']' {
        while i < limit {
            let Some(&cur) = bytes.get(i) else {
                break;
            };
            if cur == 0x07 {
                return EscapeScan::Complete(i.saturating_add(1));
            }
            if cur == 0x1B
                && i.saturating_add(1) < limit
                && bytes.get(i.saturating_add(1)) == Some(&b'\\')
            {
                return EscapeScan::Complete(i.saturating_add(2));
            }
            i = i.saturating_add(1);
        }
        return EscapeScan::Unterminated;
    }
    EscapeScan::Other
}

fn skip_html_comment(bytes: &[u8], start: usize, raw_limit: usize) -> Option<usize> {
    let limit = raw_limit.min(bytes.len());
    let mut i = start.saturating_add(4);
    while i.saturating_add(2) < limit {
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
