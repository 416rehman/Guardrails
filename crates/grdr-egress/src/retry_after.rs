// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use jiff::fmt::rfc2822;

/// Reads a `Retry-After` value (delay-seconds or IMF-fixdate HTTP date) as seconds from `now`.
/// A date already past reads as zero; unreadable values return `None`, and overflowing digit
/// counts saturate to `u64::MAX` so callers clamp to their maximum backoff instead of retrying early.
pub(crate) fn parse_retry_after(value: &str, now: Timestamp) -> Option<u64> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return Some(value.parse::<u64>().unwrap_or(u64::MAX));
    }
    let at = rfc2822::parse(value).ok()?.timestamp();
    Some(u64::try_from(at.as_second().saturating_sub(now.as_second())).unwrap_or(0))
}
