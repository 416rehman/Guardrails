// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded sliding-window markdown image tracker, unary JSON response scanning, and SSE
//! boundary detection for `grdr-proxy` (`D-16`, `D-28`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use grdr_core::analyze::Resolution;
use grdr_core::analyze::net::{HostClass, HostClassifierConfig, classify_url_or_host};
use grdr_core::analyze::types::AnalyzeLimits;
use grdr_llm_proto::strict_json::MAX_JSON_DEPTH;
use grdr_model::{ActionAttempt, ActionClass, ControlPoint, ProvenanceSource, Verdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_schema::limits::ResponseScanLimits;
use grdr_strings::sanitize_untrusted_text;
use serde_json::Value;
use url::Url;
use uuid::Uuid;

use crate::egress::validate_ip;
use crate::response_markdown::{
    RollingPrefixState, find_open_candidate_start, floor_char_boundary, next_char_index,
    scan_markdown_window, scan_prefix_state_through,
};
use crate::router::ProxyGatewayState;
use crate::{ProxyDecisionClient, ProxyError};

/// Bounded sliding text tracker so external markdown image URLs split across streamed
/// SSE or AWS EventStream chunks are still assembled and verified once per unique URL.
#[derive(Debug)]
pub(crate) struct ResponseMarkdownTracker {
    limits: ResponseScanLimits,
    rolling_text: String,
    prefix_state: RollingPrefixState,
    checked_urls: BTreeSet<String>,
    ref_labels: BTreeSet<String>,
    ref_defs: BTreeMap<String, BTreeSet<String>>,
    ref_def_count: usize,
}

struct JsonMarkdownBatcher<'a> {
    tracker: &'a mut ResponseMarkdownTracker,
    batch: String,
    urls: Vec<String>,
    window_bytes: usize,
    needs_separator: bool,
}

impl ResponseMarkdownTracker {
    pub(crate) fn new(limits: ResponseScanLimits) -> Self {
        Self {
            limits,
            rolling_text: String::new(),
            prefix_state: RollingPrefixState::default(),
            checked_urls: BTreeSet::new(),
            ref_labels: BTreeSet::new(),
            ref_defs: BTreeMap::new(),
            ref_def_count: 0,
        }
    }

    pub(crate) fn push_text_and_extract(
        &mut self,
        fragment: &str,
    ) -> Result<Vec<String>, ProxyError> {
        if fragment.is_empty() {
            return Ok(Vec::new());
        }
        let max_scan = markdown_scan_window_bytes(&self.limits);
        let base_keep = self.limits.markdown_text_tail_keep_bytes.min(max_scan / 2);
        let max_open_keep = self
            .limits
            .max_open_tag_keep_bytes
            .min(max_scan.saturating_sub(max_scan / 4).max(base_keep));
        let mut new_urls = Vec::new();
        let mut remaining = fragment;

        while !remaining.is_empty() {
            let mut room = max_scan.saturating_sub(self.rolling_text.len());
            let mut take = floor_char_boundary(remaining, room);
            if take == 0 {
                let open_start = find_open_candidate_start(
                    &self.rolling_text,
                    self.prefix_state,
                    max_open_keep,
                    &self.limits,
                );
                self.trim_rolling_tail(open_start, base_keep, max_open_keep);
                room = max_scan.saturating_sub(self.rolling_text.len());
                take = floor_char_boundary(remaining, room);
                if take == 0 {
                    take = next_char_index(remaining, 0);
                }
            }
            let slice = remaining.get(..take).unwrap_or("");
            remaining = remaining.get(take..).unwrap_or("");
            self.rolling_text.push_str(slice);
            let open_start =
                self.extract_new_urls_into(&mut new_urls, remaining.is_empty(), max_open_keep)?;

            if !remaining.is_empty() || self.rolling_text.len() >= max_scan {
                self.trim_rolling_tail(open_start, base_keep, max_open_keep);
            }
        }

        Ok(new_urls)
    }

    fn extract_new_urls_into(
        &mut self,
        new_urls: &mut Vec<String>,
        include_trailing_ref: bool,
        max_open_keep: usize,
    ) -> Result<Option<usize>, ProxyError> {
        let scan = scan_markdown_window(
            &self.rolling_text,
            self.prefix_state,
            max_open_keep,
            &self.limits,
        );
        for url in scan.inline_urls {
            self.record_checked_url(url, new_urls)?;
        }
        for label in scan.ref_usages {
            self.record_ref_label(&label, new_urls)?;
        }
        for (label, url) in scan.complete_ref_defs {
            self.record_complete_ref_def(&label, url, new_urls)?;
        }
        if include_trailing_ref
            && let Some((label, url)) = scan.trailing_ref_def
            && self.ref_labels.contains(&label)
        {
            self.record_checked_url(url, new_urls)?;
        }
        Ok(scan.open_candidate_start)
    }

    fn record_checked_url(
        &mut self,
        url: String,
        new_urls: &mut Vec<String>,
    ) -> Result<(), ProxyError> {
        if self.checked_urls.contains(&url) {
            return Ok(());
        }
        if self.checked_urls.len() >= self.limits.max_checked_markdown_urls {
            return Err(url_cap_exceeded_error(
                self.limits.max_checked_markdown_urls,
            ));
        }
        self.checked_urls.insert(url.clone());
        new_urls.push(url);
        Ok(())
    }

    fn record_ref_label(
        &mut self,
        label: &str,
        new_urls: &mut Vec<String>,
    ) -> Result<(), ProxyError> {
        if self.ref_labels.contains(label) {
            return Ok(());
        }
        let cap = self.limits.max_checked_markdown_urls;
        if self.ref_labels.len() >= cap {
            return Err(ProxyError::PolicyDenied(format!(
                "assistant response exceeded maximum distinct markdown image reference labels ({cap})"
            )));
        }
        self.ref_labels.insert(label.to_owned());
        if let Some(urls) = self.ref_defs.get(label).cloned() {
            for url in urls {
                self.record_checked_url(url, new_urls)?;
            }
        }
        Ok(())
    }

    fn record_complete_ref_def(
        &mut self,
        label: &str,
        url: String,
        new_urls: &mut Vec<String>,
    ) -> Result<(), ProxyError> {
        let already_present = self
            .ref_defs
            .get(label)
            .is_some_and(|urls| urls.contains(&url));
        if !already_present {
            let cap = self.limits.max_checked_markdown_urls;
            if self.ref_def_count >= cap {
                return Err(ProxyError::PolicyDenied(format!(
                    "assistant response exceeded maximum distinct markdown reference definitions ({cap})"
                )));
            }
            self.ref_defs
                .entry(label.to_owned())
                .or_default()
                .insert(url.clone());
            self.ref_def_count = self.ref_def_count.saturating_add(1);
        }
        if self.ref_labels.contains(label) {
            self.record_checked_url(url, new_urls)?;
        }
        Ok(())
    }

    fn trim_rolling_tail(
        &mut self,
        open_candidate_start: Option<usize>,
        base_keep: usize,
        max_open_keep: usize,
    ) {
        let len = self.rolling_text.len();
        if len <= base_keep {
            return;
        }
        let target_keep = match open_candidate_start {
            Some(start) if len.saturating_sub(start) <= max_open_keep => {
                base_keep.max(len.saturating_sub(start)).min(max_open_keep)
            }
            _ => base_keep,
        };
        let drain_end = floor_char_boundary(&self.rolling_text, len.saturating_sub(target_keep));
        if drain_end == 0 {
            return;
        }
        let drained = self.rolling_text.get(..drain_end).unwrap_or("");
        self.prefix_state = scan_prefix_state_through(drained, self.prefix_state, &self.limits);
        self.rolling_text.drain(..drain_end);
    }
}

impl<'a> JsonMarkdownBatcher<'a> {
    fn new(tracker: &'a mut ResponseMarkdownTracker) -> Self {
        let window_bytes = markdown_scan_window_bytes(&tracker.limits);
        Self {
            tracker,
            batch: String::new(),
            urls: Vec::new(),
            window_bytes,
            needs_separator: false,
        }
    }

    fn push_str(&mut self, s: &str) -> Result<(), ProxyError> {
        if s.is_empty() {
            return Ok(());
        }
        if self.needs_separator {
            if self.batch.len() >= self.window_bytes {
                self.flush()?;
            }
            self.batch.push('\n');
        }
        if s.len() >= self.window_bytes {
            self.flush()?;
            self.urls.extend(self.tracker.push_text_and_extract(s)?);
        } else {
            if self.batch.len().saturating_add(s.len()) > self.window_bytes {
                self.flush()?;
            }
            self.batch.push_str(s);
        }
        self.needs_separator = true;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ProxyError> {
        if self.batch.is_empty() {
            return Ok(());
        }
        self.urls
            .extend(self.tracker.push_text_and_extract(&self.batch)?);
        self.batch.clear();
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<String>, ProxyError> {
        self.flush()?;
        Ok(self.urls)
    }
}

fn url_cap_exceeded_error(cap: usize) -> ProxyError {
    ProxyError::PolicyDenied(format!(
        "assistant response exceeded maximum distinct markdown image URLs ({cap})"
    ))
}

fn markdown_scan_window_bytes(limits: &ResponseScanLimits) -> usize {
    AnalyzeLimits::from_schema()
        .content_max_scan_bytes
        .clamp(1, limits.markdown_text_window_bytes)
}

/// Streams all string fields from a parsed JSON response through `tracker` in bounded
/// overlapping windows up to `MAX_JSON_DEPTH`.
pub(crate) fn scan_json_response_markdown(
    val: &Value,
    tracker: &mut ResponseMarkdownTracker,
) -> Result<Vec<String>, ProxyError> {
    let mut batcher = JsonMarkdownBatcher::new(tracker);
    let mut stack = vec![(val, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_JSON_DEPTH {
            return Err(ProxyError::UpstreamPayloadRejected(format!(
                "JSON text inspection depth {depth} exceeds MAX_JSON_DEPTH ({MAX_JSON_DEPTH})"
            )));
        }
        match node {
            Value::String(s) => batcher.push_str(s)?,
            Value::Object(map) => {
                let next_depth = depth.saturating_add(1);
                for child in map.values().rev() {
                    stack.push((child, next_depth));
                }
            }
            Value::Array(arr) => {
                let next_depth = depth.saturating_add(1);
                for item in arr.iter().rev() {
                    stack.push((item, next_depth));
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
    batcher.finish()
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
    let cap = state.response_scan.max_checked_markdown_urls;
    if urls.len() > cap {
        return Err(url_cap_exceeded_error(cap));
    }
    let now = SystemClock::new()
        .now_wall()
        .map_err(|e| ProxyError::Transport(format!("wall clock unavailable: {e}")))?;

    for raw_url in urls {
        let parsed = Url::parse(raw_url).map_err(|_| {
            ProxyError::PolicyDenied("malformed external markdown image URL".into())
        })?;
        let host = parsed
            .host_str()
            .map(|h| h.trim_matches(['[', ']']).to_ascii_lowercase())
            .unwrap_or_default();
        if host.is_empty() {
            return Err(ProxyError::PolicyDenied(
                "external markdown image URL missing host".to_owned(),
            ));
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
                "external markdown image URL `{host}` blocked (exfiltration host class)"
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
        let receipt = state.decide_action(&attempt).await?;
        if receipt.verdict != Verdict::Allow {
            return Err(ProxyError::PolicyDenied(format!(
                "external markdown image URL `{host}` denied by policy ({})",
                receipt.reason
            )));
        }
    }
    Ok(())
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
pub(crate) mod test_support {
    use grdr_schema::limits::{ResponseScanLimits, load_embedded_limits};

    use super::ResponseMarkdownTracker;

    pub(crate) fn shipped_scan_limits() -> ResponseScanLimits {
        load_embedded_limits()
            .unwrap()
            .endpoint
            .proxy_mitm
            .response_scan
    }

    pub(crate) fn shipped_tracker() -> ResponseMarkdownTracker {
        ResponseMarkdownTracker::new(shipped_scan_limits())
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{shipped_scan_limits, shipped_tracker};
    use super::*;
    use grdr_model::CodedError;

    fn max_urls() -> usize {
        shipped_scan_limits().max_checked_markdown_urls
    }

    #[test]
    fn the_distinct_url_cap_is_read_from_the_limits() {
        let limits = ResponseScanLimits {
            max_checked_markdown_urls: 2,
            ..shipped_scan_limits()
        };
        let text = "![a](https://x.example/1) ![b](https://x.example/2) ![c](https://x.example/3)";

        let mut tight = ResponseMarkdownTracker::new(limits);
        let err = tight.push_text_and_extract(text).unwrap_err();
        assert!(
            matches!(&err, ProxyError::PolicyDenied(msg) if msg.contains("(2)")),
            "{err}"
        );

        let mut shipped = shipped_tracker();
        assert_eq!(shipped.push_text_and_extract(text).unwrap().len(), 3);
    }

    #[test]
    fn the_url_length_cap_is_read_from_the_limits() {
        let text = "![a](https://deny-me.example/a-path-longer-than-thirty-two-bytes.png)";
        let limits = ResponseScanLimits {
            max_parsed_url_len: 32,
            ..shipped_scan_limits()
        };

        let mut tight = ResponseMarkdownTracker::new(limits);
        assert!(tight.push_text_and_extract(text).unwrap().is_empty());

        let mut shipped = shipped_tracker();
        assert_eq!(shipped.push_text_and_extract(text).unwrap().len(), 1);
    }

    #[test]
    fn the_text_window_is_read_from_the_limits() {
        let limits = ResponseScanLimits {
            markdown_text_window_bytes: 64,
            markdown_text_tail_keep_bytes: 16,
            max_open_tag_keep_bytes: 48,
            ..shipped_scan_limits()
        };
        let mut tracker = ResponseMarkdownTracker::new(limits);
        tracker.push_text_and_extract(&"a".repeat(1000)).unwrap();
        assert!(tracker.rolling_text.len() <= 64);
    }

    #[test]
    fn markdown_tracker_extracts_split_image_urls_and_json_text() {
        let mut tracker = shipped_tracker();
        assert!(
            tracker
                .push_text_and_extract("Here is data: ![ex")
                .unwrap()
                .is_empty()
        );
        assert!(
            tracker
                .push_text_and_extract("fil](https://evil.example/")
                .unwrap()
                .is_empty()
        );
        let urls = tracker
            .push_text_and_extract("steal?k=1) done ![dup](https://evil.example/steal?k=1)")
            .unwrap();
        assert_eq!(urls, vec!["https://evil.example/steal?k=1".to_owned()]);

        let json_resp = serde_json::json!({
            "choices": [{
                "message": {
                    "content": "look ![img](https://cdn.example/p.png?token=abc)"
                }
            }]
        });
        let mut json_tracker = shipped_tracker();
        assert_eq!(
            scan_json_response_markdown(&json_resp, &mut json_tracker).unwrap(),
            vec!["https://cdn.example/p.png?token=abc".to_owned()]
        );
    }

    #[test]
    fn markdown_tracker_scans_large_fragments_across_windows_before_trimming() {
        let padding = "x".repeat(20 * 1024);
        let prefix_fragment = format!("![head](https://deny-me.example/head.png) {padding}");
        let mut prefix_tracker = shipped_tracker();
        let found_head = prefix_tracker
            .push_text_and_extract(&prefix_fragment)
            .unwrap();
        assert_eq!(
            found_head,
            vec!["https://deny-me.example/head.png".to_owned()]
        );

        let left_pad = "a".repeat(16 * 1024 - 18);
        let right_pad = "b".repeat(8 * 1024);
        let boundary_fragment =
            format!("{left_pad}![mid](https://deny-me.example/mid.png){right_pad}");
        let mut boundary_tracker = shipped_tracker();
        let found_mid = boundary_tracker
            .push_text_and_extract(&boundary_fragment)
            .unwrap();
        assert_eq!(
            found_mid,
            vec!["https://deny-me.example/mid.png".to_owned()]
        );

        let utf8_pad = "\u{1f600}".repeat(5 * 1024);
        let utf8_fragment = format!(
            "![u](https://deny-me.example/utf8.png) {utf8_pad} ![tail](https://deny-me.example/tail.png)"
        );
        let mut utf8_tracker = shipped_tracker();
        let found_utf8 = utf8_tracker.push_text_and_extract(&utf8_fragment).unwrap();
        assert_eq!(
            found_utf8,
            vec![
                "https://deny-me.example/utf8.png".to_owned(),
                "https://deny-me.example/tail.png".to_owned(),
            ]
        );
    }

    #[test]
    fn markdown_tracker_catches_straddling_tags_over_4k_and_huge_alt_across_windows() {
        // 4080-byte alt starting at byte 12285 (< 16384 - 4096) across single and multi-chunk pushes.
        let long_alt_tag = format!(
            "{}![{}](https://deny-me.example/long-alt.png)",
            "x".repeat(12_285),
            "a".repeat(4_080)
        );
        let mut t1 = shipped_tracker();
        assert_eq!(
            t1.push_text_and_extract(&long_alt_tag).unwrap(),
            vec!["https://deny-me.example/long-alt.png".to_owned()]
        );
        let mut t1_split = shipped_tracker();
        let mut collected = t1_split
            .push_text_and_extract(long_alt_tag.get(..16_384).unwrap_or(""))
            .unwrap();
        assert!(collected.is_empty());
        collected.extend(
            t1_split
                .push_text_and_extract(long_alt_tag.get(16_384..).unwrap_or(""))
                .unwrap(),
        );
        assert_eq!(
            collected,
            vec!["https://deny-me.example/long-alt.png".to_owned()]
        );

        // 4095-byte URL (<= max_parsed_url_len) starting at byte 12285.
        let expected_long_url = format!("https://deny-me.example/{}", "p".repeat(4_071));
        assert_eq!(expected_long_url.len(), 4_095);
        let long_url_tag = format!("{}![a]({expected_long_url})", "x".repeat(12_285));
        let mut t2 = shipped_tracker();
        assert_eq!(
            t2.push_text_and_extract(&long_url_tag).unwrap(),
            vec![expected_long_url.clone()]
        );
        let mut t2_split = shipped_tracker();
        let mut collected_url = t2_split
            .push_text_and_extract(long_url_tag.get(..16_384).unwrap_or(""))
            .unwrap();
        assert!(collected_url.is_empty());
        collected_url.extend(
            t2_split
                .push_text_and_extract(long_url_tag.get(16_384..).unwrap_or(""))
                .unwrap(),
        );
        assert_eq!(collected_url, vec![expected_long_url]);

        // 20 KiB alt text spanning multiple window trims still extracts the URL, while
        // a newline cancels carried alt state cleanly.
        let mut t3 = shipped_tracker();
        assert!(
            t3.push_text_and_extract(&format!("![{}", "a".repeat(20_000)))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            t3.push_text_and_extract("](https://deny-me.example/20k-alt.png)")
                .unwrap(),
            vec!["https://deny-me.example/20k-alt.png".to_owned()]
        );
        let mut t4 = shipped_tracker();
        assert!(
            t4.push_text_and_extract(&format!("![{}", "a".repeat(20_000)))
                .unwrap()
                .is_empty()
        );
        assert!(
            t4.push_text_and_extract("\n](https://deny-me.example/not-image.png)")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn markdown_tracker_resolves_cross_window_references_and_caps_ref_maps() {
        let gap = "z".repeat(24 * 1024);

        // Reference usage in Window 1, definition >24 KiB later without trailing newline.
        let mut forward = shipped_tracker();
        assert!(
            forward
                .push_text_and_extract("Look ![alt][r1]\n")
                .unwrap()
                .is_empty()
        );
        assert!(forward.push_text_and_extract(&gap).unwrap().is_empty());
        assert_eq!(
            forward
                .push_text_and_extract("\n[r1]: https://deny-me.example/fwd-ref.png")
                .unwrap(),
            vec!["https://deny-me.example/fwd-ref.png".to_owned()]
        );

        // Reference definition split across Window 1/2, usage >24 KiB later.
        let mut backward = shipped_tracker();
        let def_prefix = format!("{}\n[r2]: https://deny-me.", "x".repeat(12_285));
        assert!(
            backward
                .push_text_and_extract(&def_prefix)
                .unwrap()
                .is_empty()
        );
        assert!(
            backward
                .push_text_and_extract(&format!("example/bwd-ref.png\n{gap}"))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            backward.push_text_and_extract("![alt][R2]").unwrap(),
            vec!["https://deny-me.example/bwd-ref.png".to_owned()]
        );

        // Overflowing ref_labels or ref_defs past max_checked_markdown_urls fails closed.
        let mut many_labels = shipped_tracker();
        for idx in 0..max_urls() {
            assert!(
                many_labels
                    .push_text_and_extract(&format!("![a][lbl_{idx}] "))
                    .unwrap()
                    .is_empty()
            );
        }
        let lbl_err = many_labels
            .push_text_and_extract("![a][lbl_overflow]")
            .unwrap_err();
        assert!(matches!(lbl_err, ProxyError::PolicyDenied(_)));

        let mut many_defs = shipped_tracker();
        for idx in 0..max_urls() {
            assert!(
                many_defs
                    .push_text_and_extract(&format!("[d_{idx}]: https://safe.example/{idx}.png\n"))
                    .unwrap()
                    .is_empty()
            );
        }
        let def_err = many_defs
            .push_text_and_extract("[d_over]: https://safe.example/over.png\n")
            .unwrap_err();
        assert!(matches!(def_err, ProxyError::PolicyDenied(_)));
    }

    #[test]
    fn markdown_tracker_allows_cap_with_duplicates_and_denies_past_cap() {
        let mut tracker = shipped_tracker();
        let mut batch = String::new();
        for idx in 0..max_urls() {
            batch.push_str(&format!("![i{idx}](https://safe.example/img/{idx}.png) "));
        }
        let initial = tracker.push_text_and_extract(&batch).unwrap();
        assert_eq!(initial.len(), max_urls());

        let duplicate = tracker
            .push_text_and_extract("![dup](https://safe.example/img/0.png)")
            .unwrap();
        assert!(duplicate.is_empty());

        let err = tracker
            .push_text_and_extract("![over](https://safe.example/img/overflow.png)")
            .unwrap_err();
        assert!(matches!(err, ProxyError::PolicyDenied(_)));
    }

    #[test]
    fn scan_json_response_markdown_inspects_past_64k_and_enforces_cap_and_depth() {
        let large_pad = "p".repeat(70 * 1024);
        let single_large = serde_json::json!({
            "choices": [{
                "message": {
                    "content": format!("{large_pad} ![late](https://deny-me.example/single-70k.png)")
                }
            }]
        });
        let mut tracker_single = shipped_tracker();
        assert_eq!(
            scan_json_response_markdown(&single_large, &mut tracker_single).unwrap(),
            vec!["https://deny-me.example/single-70k.png".to_owned()]
        );

        let multi_large = serde_json::json!({
            "output": [
                { "type": "text", "text": large_pad },
                { "type": "note", "reasoning_content": "![after](https://deny-me.example/multi-70k.png)" }
            ]
        });
        let mut tracker_multi = shipped_tracker();
        assert_eq!(
            scan_json_response_markdown(&multi_large, &mut tracker_multi).unwrap(),
            vec!["https://deny-me.example/multi-70k.png".to_owned()]
        );

        let over_cap_items: Vec<String> = (0..=max_urls())
            .map(|idx| format!("![u{idx}](https://safe.example/json/{idx}.png)"))
            .collect();
        let over_cap_json = serde_json::json!({ "items": over_cap_items });
        let mut tracker_cap = shipped_tracker();
        let cap_err = scan_json_response_markdown(&over_cap_json, &mut tracker_cap).unwrap_err();
        assert!(matches!(cap_err, ProxyError::PolicyDenied(_)));

        let mut at_limit = serde_json::json!("![ok](https://safe.example/depth-ok.png)");
        for _ in 0..MAX_JSON_DEPTH {
            at_limit = serde_json::json!({ "v": at_limit });
        }
        let mut depth_ok_tracker = shipped_tracker();
        assert_eq!(
            scan_json_response_markdown(&at_limit, &mut depth_ok_tracker).unwrap(),
            vec!["https://safe.example/depth-ok.png".to_owned()]
        );

        let over_limit = serde_json::json!({ "wrap": at_limit });
        let mut depth_err_tracker = shipped_tracker();
        let depth_err =
            scan_json_response_markdown(&over_limit, &mut depth_err_tracker).unwrap_err();
        assert!(matches!(depth_err, ProxyError::UpstreamPayloadRejected(_)));
        let rendered = depth_err.to_string();
        assert!(rendered.starts_with("GRDR-PROXY-0006:"));
        assert!(!rendered.contains("GRDR-PROXY-0001"));
        assert_eq!(CodedError::from(depth_err).code, "GRDR-PROXY-0006");
    }

    #[test]
    fn markdown_tracker_preserves_nested_brackets_and_escapes_across_window_trims() {
        let nested = format!(
            "![a[{}]{}](https://deny-me.example/nested-trim-bypass.png)",
            "c".repeat(12_284),
            "d".repeat(4_100)
        );
        let mut t_nested = shipped_tracker();
        assert_eq!(
            t_nested.push_text_and_extract(&nested).unwrap(),
            vec!["https://deny-me.example/nested-trim-bypass.png".to_owned()]
        );
        let mut t_nested_split = shipped_tracker();
        assert!(
            t_nested_split
                .push_text_and_extract(nested.get(..16_384).unwrap_or(""))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            t_nested_split
                .push_text_and_extract(nested.get(16_384..).unwrap_or(""))
                .unwrap(),
            vec!["https://deny-me.example/nested-trim-bypass.png".to_owned()]
        );

        let multi_nested = format!(
            "![a[[{}]{}]{}](https://deny-me.example/multi-nested-trim.png)",
            "c".repeat(12_283),
            "e".repeat(12_288),
            "d".repeat(4_100)
        );
        let mut t_multi = shipped_tracker();
        assert_eq!(
            t_multi.push_text_and_extract(&multi_nested).unwrap(),
            vec!["https://deny-me.example/multi-nested-trim.png".to_owned()]
        );

        // Byte 12287 (`drain_end - 1`) is '\', escaping ']' at byte 12288 across the trim.
        let esc_bracket = format!(
            "![a{}\\]{}](https://deny-me.example/escape-trim-bypass.png)",
            "c".repeat(12_284),
            "d".repeat(4_100)
        );
        let mut t_esc_bracket = shipped_tracker();
        assert_eq!(
            t_esc_bracket.push_text_and_extract(&esc_bracket).unwrap(),
            vec!["https://deny-me.example/escape-trim-bypass.png".to_owned()]
        );
        let mut t_esc_bracket_split = shipped_tracker();
        assert!(
            t_esc_bracket_split
                .push_text_and_extract(esc_bracket.get(..16_384).unwrap_or(""))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            t_esc_bracket_split
                .push_text_and_extract(esc_bracket.get(16_384..).unwrap_or(""))
                .unwrap(),
            vec!["https://deny-me.example/escape-trim-bypass.png".to_owned()]
        );

        // Byte 12287 (`drain_end - 1`) is '\', escaping '[' at byte 12288 so bracket_depth stays 0.
        let esc_open_bracket = format!(
            "![a{}\\[{}](https://deny-me.example/escape-open-bracket.png)",
            "c".repeat(12_284),
            "d".repeat(4_100)
        );
        let mut t_esc_open = shipped_tracker();
        assert_eq!(
            t_esc_open.push_text_and_extract(&esc_open_bracket).unwrap(),
            vec!["https://deny-me.example/escape-open-bracket.png".to_owned()]
        );

        // Byte 12287 (`drain_end - 1`) is '\', escaping '\n' at byte 12288 across the trim.
        let esc_newline = format!(
            "![a{}\\\n{}](https://deny-me.example/escape-nl-trim-bypass.png)",
            "c".repeat(12_284),
            "d".repeat(4_100)
        );
        let mut t_esc_nl = shipped_tracker();
        assert_eq!(
            t_esc_nl.push_text_and_extract(&esc_newline).unwrap(),
            vec!["https://deny-me.example/escape-nl-trim-bypass.png".to_owned()]
        );
        let mut t_esc_nl_split = shipped_tracker();
        assert!(
            t_esc_nl_split
                .push_text_and_extract(esc_newline.get(..16_384).unwrap_or(""))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            t_esc_nl_split
                .push_text_and_extract(esc_newline.get(16_384..).unwrap_or(""))
                .unwrap(),
            vec!["https://deny-me.example/escape-nl-trim-bypass.png".to_owned()]
        );

        // Two backslashes ending at byte 12287 leave ']' at byte 12288 unescaped.
        let unescaped_after_pair = format!(
            "![a{}\\\\](https://deny-me.example/even-backslash.png)",
            "c".repeat(12_283)
        );
        let mut t_even = shipped_tracker();
        assert_eq!(
            t_even.push_text_and_extract(&unescaped_after_pair).unwrap(),
            vec!["https://deny-me.example/even-backslash.png".to_owned()]
        );
    }

    #[test]
    fn markdown_tracker_deduplicates_and_caps_streamed_trailing_ref_defs() {
        let mut dedup = shipped_tracker();
        assert_eq!(
            dedup
                .push_text_and_extract("![img][r]\n[r]: https://safe.example/a.png")
                .unwrap(),
            vec!["https://safe.example/a.png".to_owned()]
        );
        assert!(dedup.push_text_and_extract("\n").unwrap().is_empty());
        assert!(
            dedup
                .push_text_and_extract("![img2][r]")
                .unwrap()
                .is_empty()
        );
        assert!(
            dedup
                .push_text_and_extract("![other](https://safe.example/a.png)")
                .unwrap()
                .is_empty()
        );

        let mut capped = shipped_tracker();
        let first = capped
            .push_text_and_extract("![img][r]\n[r]: https://safe.example/p?")
            .unwrap();
        assert_eq!(first, vec!["https://safe.example/p?".to_owned()]);
        for idx in 1..max_urls() {
            let next = capped.push_text_and_extract("1").unwrap();
            assert_eq!(next.len(), 1, "expected single URL at step {idx}");
        }
        let overflow_err = capped.push_text_and_extract("1").unwrap_err();
        assert!(matches!(overflow_err, ProxyError::PolicyDenied(_)));

        let mut mixed_cap = shipped_tracker();
        let mut prefix_inline = String::new();
        for idx in 0..(max_urls() - 1) {
            prefix_inline.push_str(&format!("![i{idx}](https://safe.example/i/{idx}.png) "));
        }
        assert_eq!(
            mixed_cap
                .push_text_and_extract(&prefix_inline)
                .unwrap()
                .len(),
            max_urls() - 1
        );
        assert_eq!(
            mixed_cap
                .push_text_and_extract("![img][r]\n[r]: https://safe.example/p?")
                .unwrap(),
            vec!["https://safe.example/p?".to_owned()]
        );
        let mixed_err = mixed_cap.push_text_and_extract("x").unwrap_err();
        assert!(matches!(mixed_err, ProxyError::PolicyDenied(_)));
    }
}
