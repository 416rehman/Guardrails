// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::time::SystemTime;

use reqwest::header::{DATE, HeaderMap, HeaderName, RETRY_AFTER};

const MAX_RETRY_AFTER_BYTES: usize = 128;

/// Reads a single `Retry-After` header (delay-seconds or RFC 9110 HTTP-date) relative to a single
/// valid `Date` header when present, otherwise `now`. Duplicate headers return `None`.
pub(crate) fn retry_after_from_headers(headers: &HeaderMap, now: SystemTime) -> Option<u64> {
    let value = single_header_str(headers, RETRY_AFTER)?;
    let reference = single_header_str(headers, DATE)
        .and_then(parse_http_date_bounded)
        .unwrap_or(now);
    parse_retry_after(value, reference)
}

/// Parses a `Retry-After` value as seconds from `now`. A date already past reads as zero;
/// unreadable, overlong or non-GMT values return `None`, and overflowing digit counts saturate to
/// `u64::MAX` so callers clamp to their maximum backoff instead of retrying early.
pub(crate) fn parse_retry_after(value: &str, now: SystemTime) -> Option<u64> {
    if value.len() > MAX_RETRY_AFTER_BYTES {
        return None;
    }
    let value = trim_ows(value);
    if value.is_empty() {
        return None;
    }
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return Some(value.parse::<u64>().unwrap_or(u64::MAX));
    }
    let at = httpdate::parse_http_date(value).ok()?;
    let Ok(wait) = at.duration_since(now) else {
        return Some(0);
    };
    let secs = wait.as_secs();
    Some(if wait.subsec_nanos() > 0 {
        secs.saturating_add(1)
    } else {
        secs
    })
}

fn single_header_str(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let raw = values.next()?;
    if values.next().is_some() {
        return None;
    }
    raw.to_str().ok()
}

fn parse_http_date_bounded(value: &str) -> Option<SystemTime> {
    if value.len() > MAX_RETRY_AFTER_BYTES {
        return None;
    }
    httpdate::parse_http_date(trim_ows(value)).ok()
}

fn trim_ows(value: &str) -> &str {
    value.trim_matches(|c| c == ' ' || c == '\t')
}
