// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared response-side inspection for `grdr-proxy`: AWS Bedrock EventStream `bytes`
//! base64 decoding + tool/text extraction across both base-URL and MITM response pumps,
//! plus bounded external markdown image URL scanning in assistant responses (`D-16`, `D-28`).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use grdr_core::analyze::Resolution;
use grdr_core::analyze::net::{HostClass, HostClassifierConfig, classify_url_or_host};
use grdr_core::analyze::types::AnalyzeLimits;
use grdr_llm_proto::bedrock_stream::{
    decode_aws_eventstream_frames, decode_bedrock_eventstream_json_payload,
};
use grdr_llm_proto::strict_json::MAX_JSON_DEPTH;
use grdr_model::{ActionAttempt, ActionClass, ControlPoint, ProvenanceSource, Verdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_strings::sanitize_untrusted_text;
use serde_json::Value;
use url::Url;
use uuid::Uuid;

use crate::egress::validate_ip;
use crate::router::ProxyGatewayState;
use crate::streaming_policy::{collect_json_tool_names, enforce_streamed_tool_calls};
use crate::{ProxyDecisionClient, ProxyError};

const MARKDOWN_TEXT_WINDOW_BYTES: usize = 16 * 1024;
const MARKDOWN_TEXT_TAIL_KEEP_BYTES: usize = 4 * 1024;
const MAX_CHECKED_MARKDOWN_URLS: usize = 256;
const MAX_PARSED_URL_LEN: usize = 4096;

/// Bounded sliding text tracker so external markdown image URLs split across streamed
/// SSE or AWS EventStream chunks are still assembled and verified once per unique URL.
#[derive(Debug, Default)]
pub(crate) struct ResponseMarkdownTracker {
    rolling_text: String,
    checked_urls: BTreeSet<String>,
}

impl ResponseMarkdownTracker {
    pub(crate) fn push_text_and_extract(&mut self, fragment: &str) -> Vec<String> {
        if fragment.is_empty() {
            return Vec::new();
        }
        let max_scan = AnalyzeLimits::from_schema()
            .content_max_scan_bytes
            .min(MARKDOWN_TEXT_WINDOW_BYTES);
        self.rolling_text.push_str(fragment);
        if self.rolling_text.len() > max_scan {
            let keep = MARKDOWN_TEXT_TAIL_KEEP_BYTES.min(self.rolling_text.len());
            let start = floor_char_boundary(
                &self.rolling_text,
                self.rolling_text.len().saturating_sub(keep),
            );
            let tail = self.rolling_text.get(start..).unwrap_or("").to_owned();
            self.rolling_text = tail;
        }
        extract_markdown_image_urls(&self.rolling_text)
            .into_iter()
            .filter(|url| {
                self.checked_urls.len() < MAX_CHECKED_MARKDOWN_URLS
                    && self.checked_urls.insert(url.clone())
            })
            .collect()
    }
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx = idx.saturating_sub(1);
    }
    idx
}

/// Extracts external `http://`, `https://`, or protocol-relative `//host/...` image URLs from
/// Markdown inline image tags `![alt](url)` and image reference definitions `[ref]: url`
/// followed by `![alt][ref]`.
#[must_use]
pub(crate) fn extract_markdown_image_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let max_scan = AnalyzeLimits::from_schema().content_max_scan_bytes;
    let bounded = if text.len() > max_scan {
        let end = floor_char_boundary(text, max_scan);
        text.get(..end).unwrap_or("")
    } else {
        text
    };
    let bytes = bounded.as_bytes();
    let mut ref_labels: BTreeSet<String> = BTreeSet::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes.get(i) == Some(&b'!')
            && bytes.get(i.saturating_add(1)) == Some(&b'[')
            && let Some((inner, after_alt)) = read_bracketed(bounded, i.saturating_add(2))
        {
            let rest = bounded.get(after_alt..).unwrap_or("");
            if let Some(after_open) = rest.strip_prefix('(') {
                if let Some((raw_target, advance)) = read_paren_target(after_open) {
                    if let Some(normalized) = normalize_external_image_url(raw_target) {
                        urls.push(normalized);
                    }
                    i = after_alt.saturating_add(1).saturating_add(advance);
                    continue;
                }
            } else if let Some(after_ref_open) = rest.strip_prefix('[')
                && let Some((label, _)) = read_bracketed(after_ref_open, 0)
            {
                let clean_label = if label.trim().is_empty() {
                    inner
                } else {
                    label
                };
                if !clean_label.trim().is_empty() {
                    ref_labels.insert(clean_label.trim().to_ascii_lowercase());
                }
            }
        }
        i = next_char_index(bounded, i);
    }

    if !ref_labels.is_empty() {
        for line in bounded.lines() {
            let trimmed = line.trim_start();
            if let Some(after_open) = trimmed.strip_prefix('[')
                && let Some((label, next_idx)) = read_bracketed(after_open, 0)
            {
                let rest = after_open.get(next_idx..).unwrap_or("");
                if let Some(after_colon) = rest.strip_prefix(':') {
                    let key = label.trim().to_ascii_lowercase();
                    if ref_labels.contains(&key) {
                        let cand = after_colon
                            .trim_start()
                            .split_ascii_whitespace()
                            .next()
                            .unwrap_or("");
                        if let Some(normalized) = normalize_external_image_url(cand) {
                            urls.push(normalized);
                        }
                    }
                }
            }
        }
    }

    urls
}

fn next_char_index(s: &str, idx: usize) -> usize {
    match s.get(idx..).and_then(|tail| tail.chars().next()) {
        Some(ch) => idx.saturating_add(ch.len_utf8()),
        None => s.len(),
    }
}

fn read_bracketed(s: &str, start: usize) -> Option<(&str, usize)> {
    let tail = s.get(start..)?;
    let mut idx = 0usize;
    let mut escaped = false;
    for ch in tail.chars() {
        let next = idx.saturating_add(ch.len_utf8());
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ']' {
            let inside = tail.get(..idx)?;
            return Some((inside, start.saturating_add(next)));
        } else if ch == '\n' {
            return None;
        }
        idx = next;
    }
    None
}

fn read_paren_target(s: &str) -> Option<(&str, usize)> {
    let mut depth = 0usize;
    let mut idx = 0usize;
    for ch in s.chars() {
        let next = idx.saturating_add(ch.len_utf8());
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => {
                if depth == 0 {
                    return Some((s.get(..idx)?, next));
                }
                depth = depth.saturating_sub(1);
            }
            '\n' if idx > MAX_PARSED_URL_LEN => return None,
            _ => {}
        }
        if idx > MAX_PARSED_URL_LEN {
            return None;
        }
        idx = next;
    }
    None
}

fn normalize_external_image_url(raw: &str) -> Option<String> {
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
    if without_title.is_empty() || without_title.len() > MAX_PARSED_URL_LEN {
        return None;
    }
    let normalized = if without_title.starts_with("//") {
        format!("https:{without_title}")
    } else {
        without_title.to_owned()
    };
    let lower = normalized.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        Url::parse(&normalized).ok().map(|u| u.to_string())
    } else {
        None
    }
}

/// Collects assistant text snippets from parsed JSON responses or Bedrock EventStream frames
/// up to `MAX_JSON_DEPTH`.
pub(crate) fn collect_json_response_text(
    val: &Value,
    depth: usize,
    out: &mut String,
) -> Result<(), ProxyError> {
    if depth > MAX_JSON_DEPTH {
        return Err(ProxyError::Sr39Rejected(format!(
            "GRDR-PROXY-0006: JSON text inspection depth {depth} exceeds MAX_JSON_DEPTH ({MAX_JSON_DEPTH})"
        )));
    }
    let max_buf = MARKDOWN_TEXT_WINDOW_BYTES.saturating_mul(4);
    if out.len() >= max_buf {
        return Ok(());
    }
    match val {
        Value::Object(map) => {
            for key in ["text", "content", "output_text", "completion", "value"] {
                if let Some(Value::String(s)) = map.get(key)
                    && !s.is_empty()
                {
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str(s);
                }
            }
            let next_depth = depth.saturating_add(1);
            for child in map.values() {
                collect_json_response_text(child, next_depth, out)?;
            }
        }
        Value::Array(arr) => {
            let next_depth = depth.saturating_add(1);
            for item in arr {
                collect_json_response_text(item, next_depth, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Inspects any newly extracted external markdown image URLs against static SSRF/host rules
/// and the policy decision client before forwarding assistant output to the client.
pub(crate) async fn enforce_markdown_image_urls<C: ProxyDecisionClient + 'static>(
    state: &Arc<ProxyGatewayState<C>>,
    session_id: &str,
    route_id: &str,
    urls: &[String],
) -> Result<(), ProxyError> {
    if urls.is_empty() {
        return Ok(());
    }
    let now = SystemClock::new()
        .now_wall()
        .map_err(|e| ProxyError::Transport(format!("wall clock unavailable: {e}")))?;

    for raw_url in urls {
        let Ok(parsed) = Url::parse(raw_url) else {
            continue;
        };
        let host = parsed
            .host_str()
            .map(|h| h.trim_matches(['[', ']']).to_ascii_lowercase())
            .unwrap_or_default();
        if host.is_empty() {
            continue;
        }
        state.controls.lock().await.record_finding(
            "llm.response-markdown-image",
            session_id,
            &format!("External markdown image URL `{host}` detected in assistant response"),
            &host,
        );
        if let Ok(ip) = host.parse::<IpAddr>() {
            validate_ip(ip, &state.egress_config)?;
        }
        if let Resolution::Resolved(norm) =
            classify_url_or_host(parsed.as_str(), &HostClassifierConfig::default())
            && norm.classes.iter().any(|c| {
                matches!(
                    c,
                    HostClass::CloudMetadata | HostClass::PasteCapture | HostClass::TunnelService
                )
            })
        {
            return Err(ProxyError::PolicyDenied(format!(
                "GRDR-PROXY-0003: external markdown image URL `{host}` blocked (exfiltration host class)"
            )));
        }
        let attempt = ActionAttempt {
            id: format!("att_{}", Uuid::now_v7().simple()),
            session_id: session_id.to_owned(),
            device_id: "dev-local".into(),
            device_name: "local-host".into(),
            agent_name: "grdr-proxy".into(),
            action_class: ActionClass::NetRequest,
            control_point: ControlPoint::Proxy,
            target: parsed.as_str().to_owned(),
            summary: sanitize_untrusted_text(&format!(
                "assistant response markdown_image_url host={host} route={route_id}"
            )),
            timestamp: now,
            provenance: ProvenanceSource::Mediated,
            ..Default::default()
        };
        let receipt = state.decision_client.decide(&attempt).await?;
        if receipt.verdict != Verdict::Allow {
            return Err(ProxyError::PolicyDenied(format!(
                "GRDR-PROXY-0003: external markdown image URL `{host}` denied by policy ({})",
                receipt.reason
            )));
        }
    }
    Ok(())
}

/// Shared AWS EventStream response inspector used identically by both explicit base-URL
/// and TLS MITM response pumps: decodes EventStream framing, base64-decodes Bedrock
/// `{"bytes": "..."}` inner JSON payloads, enforces streamed tool calls, and checks
/// assistant response text for external markdown image URLs.
pub(crate) async fn inspect_aws_eventstream_buffer<C: ProxyDecisionClient + 'static>(
    state: &Arc<ProxyGatewayState<C>>,
    session_id: &str,
    route_id: &str,
    buf: &mut Vec<u8>,
    max_frame_bytes: usize,
    markdown: &mut ResponseMarkdownTracker,
) -> Result<Option<Vec<u8>>, ProxyError> {
    let (frames, consumed) = decode_aws_eventstream_frames(buf, max_frame_bytes).map_err(|e| {
        ProxyError::Sr39Rejected(format!(
            "GRDR-PROXY-0006: AWS EventStream decode rejected: {e}"
        ))
    })?;
    if consumed == 0 {
        return Ok(None);
    }
    let validated_bytes: Vec<u8> = buf.drain(..consumed).collect();
    let mut tool_names = BTreeSet::new();
    let mut text_fragment = String::new();

    for frame in frames {
        let Some(val) =
            decode_bedrock_eventstream_json_payload(&frame, max_frame_bytes, MAX_JSON_DEPTH)
                .map_err(|e| {
                    ProxyError::Sr39Rejected(format!(
                        "GRDR-PROXY-0006: AWS EventStream JSON rejected: {e}"
                    ))
                })?
        else {
            continue;
        };
        collect_json_tool_names(&val, 0, &mut tool_names)?;
        collect_json_response_text(&val, 0, &mut text_fragment)?;
    }

    if !tool_names.is_empty() {
        enforce_streamed_tool_calls(state, session_id, route_id, &tool_names)
            .await
            .map_err(|err| ProxyError::PolicyDenied(err.to_string()))?;
    }
    let md_urls = markdown.push_text_and_extract(&text_fragment);
    enforce_markdown_image_urls(state, session_id, route_id, &md_urls).await?;

    Ok(Some(validated_bytes))
}

/// Finds the end offset of the next complete SSE event delimited by a blank line (`\n\n`, `\r\n\r\n`, or `\r\r`).
pub(crate) fn find_sse_event_boundary(buf: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    let mut line_len = 0usize;
    while let Some(&b) = buf.get(i) {
        if b == b'\n' {
            let end = i.saturating_add(1);
            if line_len == 0 {
                return Some(end);
            }
            line_len = 0;
            i = end;
        } else if b == b'\r' {
            let next_pos = i.saturating_add(1);
            let Some(&next_b) = buf.get(next_pos) else {
                break;
            };
            let end = if next_b == b'\n' {
                i.saturating_add(2)
            } else {
                next_pos
            };
            if line_len == 0 {
                return Some(end);
            }
            line_len = 0;
            i = end;
        } else {
            line_len = line_len.saturating_add(1);
            i = i.saturating_add(1);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markdown_tracker_extracts_split_image_urls_and_json_text() {
        let mut tracker = ResponseMarkdownTracker::default();
        assert!(
            tracker
                .push_text_and_extract("Here is data: ![ex")
                .is_empty()
        );
        assert!(
            tracker
                .push_text_and_extract("fil](https://evil.example/")
                .is_empty()
        );
        let urls =
            tracker.push_text_and_extract("steal?k=1) done ![dup](https://evil.example/steal?k=1)");
        assert_eq!(urls, vec!["https://evil.example/steal?k=1".to_owned()]);

        let json_resp = serde_json::json!({
            "choices": [{
                "message": {
                    "content": "look ![img](https://cdn.example/p.png?token=abc)"
                }
            }]
        });
        let mut text = String::new();
        collect_json_response_text(&json_resp, 0, &mut text).unwrap();
        assert_eq!(
            extract_markdown_image_urls(&text),
            vec!["https://cdn.example/p.png?token=abc".to_owned()]
        );
    }
}
