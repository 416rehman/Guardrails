// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Markdown reference-link definition parser and external image URL normalizer (`D-16`, `D-28`).

use grdr_schema::limits::ResponseScanLimits;
use url::Url;

pub(crate) struct RefDefScanOutput {
    pub(crate) complete: Vec<(String, String)>,
    pub(crate) trailing: Option<(String, String)>,
    pub(crate) open_start: Option<usize>,
}

enum RefDefParseLine {
    Complete { label: String, url: String },
    Trailing { label: String, url: String },
    OpenPrefix,
    Ignore,
}

/// Scans `s` line by line for `[label]: url` reference definitions and incomplete trailing lines.
pub(crate) fn scan_ref_def_lines(
    s: &str,
    max_open_keep: usize,
    limits: &ResponseScanLimits,
) -> RefDefScanOutput {
    let mut complete = Vec::new();
    let mut trailing = None;
    let mut open_start = None;
    let mut offset = 0usize;

    for raw_line in s.split_inclusive('\n') {
        let line_start = offset;
        offset = offset.saturating_add(raw_line.len());
        let has_newline = raw_line.ends_with('\n');
        let line = raw_line.trim_end_matches(['\r', '\n']);
        match parse_ref_def_line(line, has_newline, limits) {
            RefDefParseLine::Complete { label, url } => complete.push((label, url)),
            RefDefParseLine::Trailing { label, url } => {
                trailing = Some((label, url));
                if max_open_keep > 0 && s.len().saturating_sub(line_start) <= max_open_keep {
                    open_start = Some(line_start);
                }
            }
            RefDefParseLine::OpenPrefix => {
                if max_open_keep > 0 && s.len().saturating_sub(line_start) <= max_open_keep {
                    open_start = Some(line_start);
                }
            }
            RefDefParseLine::Ignore => {}
        }
    }

    RefDefScanOutput {
        complete,
        trailing,
        open_start,
    }
}

fn parse_ref_def_line(
    line: &str,
    has_newline: bool,
    limits: &ResponseScanLimits,
) -> RefDefParseLine {
    let trimmed = line.trim_start();
    let Some(after_open) = trimmed.strip_prefix('[') else {
        return RefDefParseLine::Ignore;
    };
    let Some((label_raw, close_pos)) =
        read_ref_label_bracketed(after_open, limits.max_ref_label_len)
    else {
        if !has_newline && after_open.len() <= limits.max_ref_label_len && !after_open.contains('[')
        {
            return RefDefParseLine::OpenPrefix;
        }
        return RefDefParseLine::Ignore;
    };
    let key = label_raw.trim().to_ascii_lowercase();
    if key.is_empty() || key.len() > limits.max_ref_label_len {
        return RefDefParseLine::Ignore;
    }
    let after_label = after_open.get(close_pos..).unwrap_or("");
    if after_label.is_empty() {
        return if has_newline {
            RefDefParseLine::Ignore
        } else {
            RefDefParseLine::OpenPrefix
        };
    }
    let Some(after_colon) = after_label.strip_prefix(':') else {
        return RefDefParseLine::Ignore;
    };
    let after_ws = after_colon.trim_start();
    if after_ws.is_empty() {
        return if has_newline {
            RefDefParseLine::Ignore
        } else {
            RefDefParseLine::OpenPrefix
        };
    }
    let (cand, terminated) =
        extract_ref_url_candidate(after_ws, has_newline, limits.max_parsed_url_len);
    match normalize_external_image_url(cand, limits.max_parsed_url_len) {
        Some(url) if terminated => RefDefParseLine::Complete { label: key, url },
        Some(url) => RefDefParseLine::Trailing { label: key, url },
        None if !terminated => RefDefParseLine::OpenPrefix,
        None => RefDefParseLine::Ignore,
    }
}

fn read_ref_label_bracketed(s: &str, max_label_len: usize) -> Option<(&str, usize)> {
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if idx > max_label_len {
            return None;
        }
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '[' | '\n' => return None,
            ']' => return Some((s.get(..idx)?, idx.saturating_add(1))),
            _ => {}
        }
    }
    None
}

fn extract_ref_url_candidate(
    after_ws: &str,
    has_newline: bool,
    max_url_len: usize,
) -> (&str, bool) {
    if let Some(after_lt) = after_ws.strip_prefix('<') {
        let mut escaped = false;
        for (idx, ch) in after_lt.char_indices() {
            if idx > max_url_len {
                return ("", true);
            }
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '>' {
                let end = idx.saturating_add(2);
                let cand = after_ws.get(..end).unwrap_or("");
                return (cand, has_newline || after_ws.len() > end);
            }
        }
        return ("", has_newline);
    }
    match after_ws.find(|c: char| c.is_ascii_whitespace()) {
        Some(ws_idx) => (after_ws.get(..ws_idx).unwrap_or(""), true),
        None => (after_ws, has_newline),
    }
}

/// Returns whether a partial bare URL target can still become `http://`, `https://`, or `//`.
pub(crate) fn could_be_external_url_prefix(prefix: &str) -> bool {
    let bytes = prefix.as_bytes();
    if bytes.starts_with(b"//") || bytes == b"/" {
        return true;
    }
    const HTTPS: &[u8] = b"https://";
    const HTTP: &[u8] = b"http://";
    let cmp_https = bytes.len().min(HTTPS.len());
    let cmp_http = bytes.len().min(HTTP.len());
    let matches_https = bytes
        .get(..cmp_https)
        .zip(HTTPS.get(..cmp_https))
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
    let matches_http = bytes
        .get(..cmp_http)
        .zip(HTTP.get(..cmp_http))
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
    matches_https || matches_http
}

/// Returns true for `http://`, `https://`, or protocol-relative `//` image destinations.
pub(crate) fn looks_like_external_scheme(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("//")
}

/// Validates and canonicalizes an external markdown image URL, expanding `//` to `https://`.
pub(crate) fn normalize_external_image_url(raw: &str, max_url_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    let without_title = if trimmed.starts_with('<') {
        trimmed
            .strip_prefix('<')
            .and_then(|s| s.split('>').next())
            .unwrap_or("")
            .trim()
    } else {
        trimmed.split_ascii_whitespace().next().unwrap_or("").trim()
    };
    if without_title.is_empty() || without_title.len() > max_url_len {
        return None;
    }
    let normalized = if without_title.starts_with("//") {
        format!("https:{without_title}")
    } else {
        without_title.to_owned()
    };
    if !looks_like_external_scheme(&normalized) {
        return None;
    }
    Url::parse(&normalized).ok().map(|u| u.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_scan::test_support::shipped_scan_limits;

    #[test]
    fn parses_complete_trailing_and_open_reference_definitions() {
        let complete = scan_ref_def_lines(
            "  [RefOne]: <https://deny-me.example/a.png>\n[rel]: //cdn.example/b.png \"t\"\n",
            8192,
            &shipped_scan_limits(),
        );
        assert_eq!(
            complete.complete,
            vec![
                (
                    "refone".to_owned(),
                    "https://deny-me.example/a.png".to_owned()
                ),
                ("rel".to_owned(), "https://cdn.example/b.png".to_owned()),
            ]
        );
        assert!(complete.trailing.is_none());
        assert!(complete.open_start.is_none());

        let trailing = scan_ref_def_lines(
            "ok\n[Partial]: https://deny-me.example/part",
            8192,
            &shipped_scan_limits(),
        );
        assert_eq!(
            trailing.trailing,
            Some((
                "partial".to_owned(),
                "https://deny-me.example/part".to_owned()
            ))
        );
        assert_eq!(trailing.open_start, Some(3));

        let open_prefix =
            scan_ref_def_lines("ok\n[OpenLabel]: https:", 8192, &shipped_scan_limits());
        assert!(open_prefix.trailing.is_none());
        assert_eq!(open_prefix.open_start, Some(3));

        assert!(
            normalize_external_image_url(
                "javascript:alert(1)",
                shipped_scan_limits().max_parsed_url_len
            )
            .is_none()
        );
    }
}
