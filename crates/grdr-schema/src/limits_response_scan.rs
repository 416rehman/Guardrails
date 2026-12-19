// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounds for the markdown image scan of proxy responses, kept in `[endpoint.proxy_mitm]`.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_usize};
use crate::limits_proxy_mitm::PROXY_MITM_SECTION;
use crate::limits_types::LimitsError;

const MAX_SCAN_WINDOW_BYTES: usize = 1_048_576;
const MAX_CHECKED_URLS: usize = 65_536;
const MAX_URL_AND_LABEL_LEN: usize = 65_536;
const MAX_PAREN_SPAN: usize = 262_144;
const MAX_BLOCKING_THRESHOLD_BYTES: usize = 16_777_216;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseScanLimits {
    /// Most response text the markdown tracker holds and scans at once.
    pub markdown_text_window_bytes: usize,
    /// Text kept behind a trimmed window so a URL split across chunks is still seen whole.
    pub markdown_text_tail_keep_bytes: usize,
    /// Most text kept to finish an image tag that is still open at the end of the window.
    pub max_open_tag_keep_bytes: usize,
    /// Distinct image URLs, reference labels and reference definitions one response may carry.
    pub max_checked_markdown_urls: usize,
    /// Longest image URL the scanner will parse.
    pub max_parsed_url_len: usize,
    /// Longest reference label the scanner will parse.
    pub max_ref_label_len: usize,
    /// Longest `(...)` destination span the scanner follows after an image's alt text.
    pub max_paren_span_len: usize,
    /// Unary JSON bodies larger than this are scanned on the blocking pool.
    pub blocking_unary_json_scan_threshold_bytes: usize,
}

pub(crate) fn parse_response_scan(
    sections: &SectionMap<'_>,
) -> Result<ResponseScanLimits, LimitsError> {
    let s = PROXY_MITM_SECTION;
    Ok(ResponseScanLimits {
        markdown_text_window_bytes: req_usize(sections, s, "markdown_text_window_bytes")?,
        markdown_text_tail_keep_bytes: req_usize(sections, s, "markdown_text_tail_keep_bytes")?,
        max_open_tag_keep_bytes: req_usize(sections, s, "max_open_tag_keep_bytes")?,
        max_checked_markdown_urls: req_usize(sections, s, "max_checked_markdown_urls")?,
        max_parsed_url_len: req_usize(sections, s, "max_parsed_url_len")?,
        max_ref_label_len: req_usize(sections, s, "max_ref_label_len")?,
        max_paren_span_len: req_usize(sections, s, "max_paren_span_len")?,
        blocking_unary_json_scan_threshold_bytes: req_usize(
            sections,
            s,
            "blocking_unary_json_scan_threshold_bytes",
        )?,
    })
}

pub(crate) fn validate_response_scan(limits: &ResponseScanLimits) -> Result<(), LimitsError> {
    let bad = |key: &str, reason: &str| LimitsError::InvalidBound {
        key: format!("{PROXY_MITM_SECTION}.{key}"),
        reason: reason.to_string(),
    };
    if limits.markdown_text_window_bytes == 0
        || limits.markdown_text_window_bytes > MAX_SCAN_WINDOW_BYTES
    {
        return Err(bad("markdown_text_window_bytes", "must be in 1..=1048576"));
    }
    if limits.markdown_text_tail_keep_bytes == 0
        || limits.markdown_text_tail_keep_bytes > limits.markdown_text_window_bytes
    {
        return Err(bad(
            "markdown_text_tail_keep_bytes",
            "must be at least 1 and no more than markdown_text_window_bytes",
        ));
    }
    if limits.max_open_tag_keep_bytes < limits.markdown_text_tail_keep_bytes
        || limits.max_open_tag_keep_bytes > limits.markdown_text_window_bytes
    {
        return Err(bad(
            "max_open_tag_keep_bytes",
            "must be at least markdown_text_tail_keep_bytes and no more than markdown_text_window_bytes",
        ));
    }
    if limits.max_checked_markdown_urls == 0 || limits.max_checked_markdown_urls > MAX_CHECKED_URLS
    {
        return Err(bad("max_checked_markdown_urls", "must be in 1..=65536"));
    }
    for (key, len) in [
        ("max_parsed_url_len", limits.max_parsed_url_len),
        ("max_ref_label_len", limits.max_ref_label_len),
    ] {
        if len == 0 || len > MAX_URL_AND_LABEL_LEN {
            return Err(bad(key, "must be in 1..=65536"));
        }
    }
    if limits.max_paren_span_len < limits.max_parsed_url_len
        || limits.max_paren_span_len > MAX_PAREN_SPAN
    {
        return Err(bad(
            "max_paren_span_len",
            "must be at least max_parsed_url_len and no more than 262144",
        ));
    }
    if limits.blocking_unary_json_scan_threshold_bytes == 0
        || limits.blocking_unary_json_scan_threshold_bytes > MAX_BLOCKING_THRESHOLD_BYTES
    {
        return Err(bad(
            "blocking_unary_json_scan_threshold_bytes",
            "must be in 1..=16777216",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    type Mutate = fn(&mut ResponseScanLimits);

    fn sample() -> ResponseScanLimits {
        ResponseScanLimits {
            markdown_text_window_bytes: 16_384,
            markdown_text_tail_keep_bytes: 4_096,
            max_open_tag_keep_bytes: 8_704,
            max_checked_markdown_urls: 256,
            max_parsed_url_len: 4_096,
            max_ref_label_len: 1_024,
            max_paren_span_len: 8_192,
            blocking_unary_json_scan_threshold_bytes: 16_384,
        }
    }

    #[test]
    fn the_shipped_values_are_valid() {
        assert!(validate_response_scan(&sample()).is_ok());
    }

    #[test]
    fn every_bound_is_enforced() {
        let cases: [(&str, Mutate); 17] = [
            ("markdown_text_window_bytes", |l| {
                l.markdown_text_window_bytes = 0
            }),
            ("markdown_text_window_bytes", |l| {
                l.markdown_text_window_bytes = 1_048_577
            }),
            ("markdown_text_tail_keep_bytes", |l| {
                l.markdown_text_tail_keep_bytes = 0
            }),
            ("markdown_text_tail_keep_bytes", |l| {
                l.markdown_text_tail_keep_bytes = 16_385
            }),
            ("max_open_tag_keep_bytes", |l| {
                l.max_open_tag_keep_bytes = 4_095
            }),
            ("max_open_tag_keep_bytes", |l| {
                l.max_open_tag_keep_bytes = 16_385
            }),
            ("max_checked_markdown_urls", |l| {
                l.max_checked_markdown_urls = 0
            }),
            ("max_checked_markdown_urls", |l| {
                l.max_checked_markdown_urls = 65_537
            }),
            ("max_parsed_url_len", |l| l.max_parsed_url_len = 0),
            ("max_parsed_url_len", |l| l.max_parsed_url_len = 65_537),
            ("max_ref_label_len", |l| l.max_ref_label_len = 0),
            ("max_ref_label_len", |l| l.max_ref_label_len = 65_537),
            ("max_paren_span_len", |l| l.max_paren_span_len = 4_095),
            ("max_paren_span_len", |l| l.max_paren_span_len = 262_145),
            ("blocking_unary_json_scan_threshold_bytes", |l| {
                l.blocking_unary_json_scan_threshold_bytes = 0
            }),
            ("blocking_unary_json_scan_threshold_bytes", |l| {
                l.blocking_unary_json_scan_threshold_bytes = 16_777_217
            }),
            ("max_paren_span_len", |l| {
                l.max_parsed_url_len = 8_193;
                l.max_paren_span_len = 8_192
            }),
        ];
        for (key, mutate) in cases {
            let mut limits = sample();
            mutate(&mut limits);
            let err = validate_response_scan(&limits).unwrap_err().to_string();
            assert!(err.contains(key), "{key}: {err}");
        }
    }
}
