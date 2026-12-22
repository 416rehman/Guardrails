// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

pub(crate) fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k == key {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(raw: &str) -> String {
    percent_decode_with_plus(raw, true)
}

pub(crate) fn percent_decode_segment_strict(raw: &str) -> Option<String> {
    if !raw.contains('%') {
        return (!raw.bytes().any(|b| b == 0)).then(|| raw.to_owned());
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(b) = bytes.get(i).copied() {
        if b == b'%' {
            let h1 = bytes.get(i.saturating_add(1)).copied().and_then(hex_val)?;
            let h2 = bytes.get(i.saturating_add(2)).copied().and_then(hex_val)?;
            let decoded = (h1 << 4) | h2;
            if decoded == 0 {
                return None;
            }
            out.push(decoded);
            i = i.saturating_add(3);
        } else if b == 0 {
            return None;
        } else {
            out.push(b);
            i = i.saturating_add(1);
        }
    }
    String::from_utf8(out).ok()
}

fn percent_decode_with_plus(raw: &str, plus_as_space: bool) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(b) = bytes.get(i).copied() {
        if plus_as_space && b == b'+' {
            out.push(b' ');
            i = i.saturating_add(1);
        } else if b == b'%'
            && let (Some(h1), Some(h2)) = (
                bytes.get(i.saturating_add(1)),
                bytes.get(i.saturating_add(2)),
            )
            && let (Some(n1), Some(n2)) = (hex_val(*h1), hex_val(*h2))
        {
            out.push((n1 << 4) | n2);
            i = i.saturating_add(3);
        } else {
            out.push(b);
            i = i.saturating_add(1);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}
