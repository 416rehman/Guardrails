// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use core::str;

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;

const fn splat_u64(byte: u8) -> u64 {
    SWAR_LO.wrapping_mul(byte as u64)
}

const fn has_byte_u64(word: u64, mask: u64) -> bool {
    let v = word ^ mask;
    ((v.wrapping_sub(SWAR_LO) & !v) & SWAR_HI) != 0
}

pub(crate) fn norm_byte(byte: u8) -> u8 {
    if byte == b'\\' {
        b'/'
    } else {
        byte.to_ascii_lowercase()
    }
}

pub fn starts_with_norm_icase(haystack: &str, prefix: &str) -> bool {
    let h = haystack.as_bytes();
    let p = prefix.as_bytes();
    if h.len() < p.len() {
        return false;
    }
    h.iter()
        .zip(p.iter())
        .all(|(x, y)| norm_byte(*x) == norm_byte(*y))
}

fn pick_anchor(n: &[u8]) -> usize {
    for (idx, &b) in n.iter().enumerate() {
        if !matches!(b, b'/' | b'\\' | b'.' | b' ' | b'-' | b'_') {
            return idx;
        }
    }
    0
}

fn window_matches_and_boundary(
    h: &[u8],
    idx: usize,
    n: &[u8],
    boundary: &impl Fn(&[u8], usize) -> bool,
) -> bool {
    let Some(end) = idx.checked_add(n.len()) else {
        return false;
    };
    let Some(window) = h.get(idx..end) else {
        return false;
    };
    window
        .iter()
        .zip(n.iter())
        .all(|(x, y)| norm_byte(*x) == norm_byte(*y))
        && boundary(h, idx)
}

fn match_in_slice(
    h: &[u8],
    slice: &[u8],
    base_off: usize,
    n: &[u8],
    anchor_norm: u8,
    anchor_alt: u8,
    boundary: &impl Fn(&[u8], usize) -> bool,
) -> bool {
    for (offset, &b) in slice.iter().enumerate() {
        if (b == anchor_norm || b == anchor_alt)
            && window_matches_and_boundary(h, base_off.saturating_add(offset), n, boundary)
        {
            return true;
        }
    }
    false
}

fn contains_norm_match(h: &[u8], n: &[u8], boundary: impl Fn(&[u8], usize) -> bool) -> bool {
    if n.is_empty() {
        return true;
    }
    let Some(last_start) = h.len().checked_sub(n.len()) else {
        return false;
    };
    let anchor = pick_anchor(n);
    let Some(&anchor_raw) = n.get(anchor) else {
        return true;
    };
    let anchor_norm = norm_byte(anchor_raw);
    let anchor_alt = match anchor_norm {
        b'/' => b'\\',
        b'a'..=b'z' => anchor_norm.to_ascii_uppercase(),
        _ => anchor_norm,
    };
    let scan_end = last_start.saturating_add(anchor);
    let Some(scan) = h.get(anchor..=scan_end) else {
        return false;
    };
    let mask_a = splat_u64(anchor_norm);
    let mask_b = splat_u64(anchor_alt);
    let same_mask = mask_a == mask_b;

    let (chunks, remainder) = scan.as_chunks::<8>();
    let mut chunk_off = 0usize;
    for &arr in chunks {
        let word = u64::from_ne_bytes(arr);
        if (has_byte_u64(word, mask_a) || (!same_mask && has_byte_u64(word, mask_b)))
            && match_in_slice(h, &arr, chunk_off, n, anchor_norm, anchor_alt, &boundary)
        {
            return true;
        }
        chunk_off = chunk_off.saturating_add(8);
    }
    match_in_slice(
        h,
        remainder,
        chunk_off,
        n,
        anchor_norm,
        anchor_alt,
        &boundary,
    )
}

fn is_already_lower_slashed(s: &str) -> bool {
    s.bytes().all(|b| b != b'\\' && !b.is_ascii_uppercase())
}

fn contains_match_impl(
    haystack: &str,
    needle: &str,
    lowered_haystack: bool,
    boundary: impl Fn(&[u8], usize) -> bool,
) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    if lowered_haystack && is_already_lower_slashed(needle) {
        let h = haystack.as_bytes();
        return haystack
            .match_indices(needle)
            .any(|(idx, _)| boundary(h, idx));
    }
    contains_norm_match(haystack.as_bytes(), needle.as_bytes(), boundary)
}

fn is_after_uri_scheme_slash(h: &[u8], idx: usize) -> bool {
    idx.checked_sub(1)
        .is_some_and(|prev_idx| is_uri_scheme_slash(h, prev_idx))
}

fn contains_norm_impl(haystack: &str, needle: &str, lowered_haystack: bool) -> bool {
    let leading_slash = needle
        .as_bytes()
        .first()
        .is_some_and(|&b| b == b'/' || b == b'\\');
    contains_match_impl(haystack, needle, lowered_haystack, |bytes, idx| {
        !leading_slash || idx == 0 || !is_uri_scheme_slash(bytes, idx)
    })
}

pub fn contains_norm_icase(haystack: &str, needle: &str) -> bool {
    contains_norm_impl(haystack, needle, false)
}

pub fn contains_norm_icase_lowered(lower_slashed: &str, needle: &str) -> bool {
    contains_norm_impl(lower_slashed, needle, true)
}

pub(crate) fn contains_norm_icase_bytes(h: &[u8], n: &[u8]) -> bool {
    let leading_slash = n.first().is_some_and(|&b| b == b'/' || b == b'\\');
    contains_norm_match(h, n, |bytes, idx| {
        !leading_slash || idx == 0 || !is_uri_scheme_slash(bytes, idx)
    })
}

fn contains_path_pattern_impl(lower_path: &str, needle: &str, lowered_haystack: bool) -> bool {
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if is_dir_stem_needle_bytes(n) {
        return contains_segment_impl(lower_path, needle, lowered_haystack);
    }
    if n.first().is_some_and(|&b| b == b'/' || b == b'\\') {
        return contains_norm_impl(lower_path, needle, lowered_haystack);
    }
    if n.iter().any(|&b| b == b'/' || b == b'\\') {
        if n.last() == Some(&b'_') {
            return contains_match_impl(lower_path, needle, lowered_haystack, |bytes, idx| {
                is_segment_left_boundary(bytes, idx, false)
            });
        }
        return contains_segment_impl(lower_path, needle, lowered_haystack);
    }
    contains_match_impl(lower_path, needle, lowered_haystack, |bytes, idx| {
        !is_after_uri_scheme_slash(bytes, idx)
    })
}

pub fn contains_path_pattern(lower_path: &str, needle: &str) -> bool {
    contains_path_pattern_impl(lower_path, needle, false)
}

pub fn contains_path_pattern_lowered(lower_slashed: &str, needle: &str) -> bool {
    contains_path_pattern_impl(lower_slashed, needle, true)
}

fn is_non_file_scheme(scheme: &[u8]) -> bool {
    scheme.len() > 1
        && scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme.iter().all(|&b| is_scheme_byte(b))
        && !scheme.eq_ignore_ascii_case(b"file")
}

pub fn split_uri_scheme_root(slashed: &str) -> Option<(&str, &str)> {
    let bytes = slashed.as_bytes();
    let colon_idx = bytes.iter().position(|&b| b == b':')?;
    let scheme = bytes.get(..colon_idx)?;
    if !is_non_file_scheme(scheme) {
        return None;
    }
    let root_end = colon_idx.checked_add(3)?;
    let after_colon = bytes.get(colon_idx..root_end)?;
    if after_colon != b"://" {
        return None;
    }
    let root = slashed.get(..root_end)?;
    let rest = slashed.get(root_end..)?;
    Some((root, rest))
}

fn dir_stem_prefix(n: &[u8]) -> Option<&[u8]> {
    let (&last, prefix) = n.split_last()?;
    (n.len() > 1
        && matches!(last, b'/' | b'\\')
        && prefix
            .last()
            .is_some_and(|&prev| !prev.is_ascii_whitespace() && !matches!(prev, b'/' | b'\\')))
    .then_some(prefix)
}

fn strip_dir_trailing_slash(n: &[u8]) -> &[u8] {
    dir_stem_prefix(n).unwrap_or(n)
}

fn strip_dir_trailing_slash_str(s: &str) -> &str {
    str::from_utf8(strip_dir_trailing_slash(s.as_bytes())).unwrap_or(s)
}

fn is_command_boundary(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || matches!(
            byte,
            b'\''
                | b'"'
                | b'='
                | b':'
                | b';'
                | b'('
                | b'{'
                | b'<'
                | b'>'
                | b'|'
                | b','
                | b'&'
                | b'~'
                | b'`'
        )
}

fn is_scheme_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
}

pub fn is_uri_scheme_slash(h: &[u8], idx: usize) -> bool {
    let Some(head) = h.get(..idx) else {
        return false;
    };
    let Some(before_slash) = head
        .strip_suffix(b":/")
        .or_else(|| head.strip_suffix(b":\\"))
    else {
        return false;
    };
    let scheme_len = before_slash
        .iter()
        .rev()
        .take_while(|&&b| is_scheme_byte(b))
        .count();
    if scheme_len <= 1 {
        return false;
    }
    let Some(scheme_start) = before_slash.len().checked_sub(scheme_len) else {
        return false;
    };
    let Some(scheme) = before_slash.get(scheme_start..) else {
        return false;
    };
    if !is_non_file_scheme(scheme) {
        return false;
    }
    match scheme_start.checked_sub(1) {
        None => true,
        Some(prev) => before_slash
            .get(prev)
            .is_some_and(|&b| is_command_boundary(b)),
    }
}

fn is_segment_left_boundary(h: &[u8], idx: usize, leading_slash: bool) -> bool {
    if leading_slash {
        return idx == 0 || !is_uri_scheme_slash(h, idx);
    }
    let Some(prev_idx) = idx.checked_sub(1) else {
        return true;
    };
    let Some(&prev) = h.get(prev_idx) else {
        return true;
    };
    if prev == b'/' || prev == b'\\' {
        return !is_uri_scheme_slash(h, prev_idx);
    }
    is_command_boundary(prev)
}

fn is_segment_right_boundary(h: &[u8], end: usize) -> bool {
    let Some(&next) = h.get(end) else {
        return true;
    };
    next == b'/'
        || next == b'\\'
        || next.is_ascii_whitespace()
        || matches!(
            next,
            b'\''
                | b'"'
                | b';'
                | b')'
                | b'}'
                | b'>'
                | b'|'
                | b','
                | b'&'
                | b':'
                | b'?'
                | b'#'
                | b'`'
        )
}

fn segment_boundary_matches(bytes: &[u8], idx: usize, len: usize, leading_slash: bool) -> bool {
    idx.checked_add(len).is_some_and(|end| {
        is_segment_left_boundary(bytes, idx, leading_slash) && is_segment_right_boundary(bytes, end)
    })
}

fn contains_segment_impl(haystack: &str, raw_needle: &str, lowered_haystack: bool) -> bool {
    let needle = strip_dir_trailing_slash_str(raw_needle);
    let n = needle.as_bytes();
    let leading_slash = n.first().is_some_and(|&b| b == b'/' || b == b'\\');
    contains_match_impl(haystack, needle, lowered_haystack, |bytes, idx| {
        segment_boundary_matches(bytes, idx, n.len(), leading_slash)
    })
}

pub fn contains_segment_icase(haystack: &str, needle: &str) -> bool {
    contains_segment_impl(haystack, needle, false)
}

pub fn contains_segment_icase_lowered(lower_slashed: &str, needle: &str) -> bool {
    contains_segment_impl(lower_slashed, needle, true)
}

pub fn contains_segment_icase_bytes(h: &[u8], raw_n: &[u8]) -> bool {
    let n = strip_dir_trailing_slash(raw_n);
    let leading_slash = n.first().is_some_and(|&b| b == b'/' || b == b'\\');
    contains_norm_match(h, n, |bytes, idx| {
        segment_boundary_matches(bytes, idx, n.len(), leading_slash)
    })
}

pub(crate) fn is_dir_stem_needle_bytes(bytes: &[u8]) -> bool {
    dir_stem_prefix(bytes).is_some()
}

fn is_segment_needle(rule_id: &str, needle: &str) -> bool {
    rule_id == crate::manifest::AGENT_CONTROL_RULE_ID
        || is_dir_stem_needle_bytes(needle.as_bytes())
        || crate::catalogue_generated::AGENT_CONTROL_FLOOR_NEEDLES
            .iter()
            .any(|known| known.eq_ignore_ascii_case(needle))
}

fn target_matches_contain_needle_impl(
    rule_id: &str,
    target: &str,
    needle: &str,
    lowered_haystack: bool,
) -> bool {
    if needle.is_empty() {
        return true;
    }
    if is_segment_needle(rule_id, needle) {
        contains_segment_impl(target, needle, lowered_haystack)
    } else {
        contains_norm_impl(target, needle, lowered_haystack)
    }
}

pub fn target_matches_contain_needle(rule_id: &str, target: &str, needle: &str) -> bool {
    target_matches_contain_needle_impl(rule_id, target, needle, false)
}

pub fn target_matches_contain_needle_lowered(
    rule_id: &str,
    lower_slashed: &str,
    needle: &str,
) -> bool {
    target_matches_contain_needle_impl(rule_id, lower_slashed, needle, true)
}
