// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[endpoint.proxy_mitm]`: bounds for the bodies the proxy buffers while it intercepts TLS.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u16, req_u32, req_u64, req_usize};
use crate::limits_response_scan::{
    ResponseScanLimits, parse_response_scan, validate_response_scan,
};
use crate::limits_types::LimitsError;

pub(crate) const PROXY_MITM_SECTION: &str = "endpoint.proxy_mitm";
pub(crate) const PROXY_MITM_KEYS: &[&str] = &[
    "body_read_deadline_s",
    "body_read_idle_s",
    "blocking_slots",
    "session_budget_pct",
    "response_delivery_deadline_s",
    "upstream_request_deadline_s",
    "delivery_slice_kib",
    "body_budget_mib",
    "h2_max_concurrent_streams",
    "h2_stream_window_kib",
    "h2_connection_window_kib",
    "stream_channel_frames",
    "max_tunnels",
    "max_tunnels_per_session",
    "markdown_text_window_bytes",
    "markdown_text_tail_keep_bytes",
    "max_open_tag_keep_bytes",
    "max_checked_markdown_urls",
    "max_parsed_url_len",
    "max_ref_label_len",
    "max_paren_span_len",
    "blocking_unary_json_scan_threshold_bytes",
];

const MAX_BODY_READ_DEADLINE_S: u64 = 3600;
const MAX_BLOCKING_SLOTS: usize = 64;
const MIN_DELIVERY_SLICE_KIB: usize = 8;
const MAX_DELIVERY_SLICE_KIB: usize = 1024;
const MAX_BODY_BUDGET_MIB: usize = 4096;
const MAX_H2_STREAMS: u32 = 256;
const MAX_H2_WINDOW_KIB: u32 = 65_536;
const MAX_STREAM_CHANNEL_FRAMES: usize = 1024;
const MAX_TUNNELS: usize = 65_535;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointProxyMitmLimits {
    /// Longest a whole intercepted body may take to arrive.
    pub body_read_deadline_s: u64,
    /// Longest the sender may stay silent in the middle of a body.
    pub body_read_idle_s: u64,
    /// Scans and decodes that may run on the blocking pool at once.
    pub blocking_slots: usize,
    /// Share of `body_budget_mib` one agent session may hold, in percent.
    pub session_budget_pct: u16,
    /// Longest a buffered response may take to be flushed to the agent before the connection is cut.
    pub response_delivery_deadline_s: u64,
    /// Longest a buffered request may take to be flushed upstream before the connection is cut.
    pub upstream_request_deadline_s: u64,
    /// Size of the slices a buffered body is handed to hyper in, so its flow control applies.
    pub delivery_slice_kib: usize,
    /// Bytes the proxy may hold for buffered bodies and in-flight streams, across all sessions.
    pub body_budget_mib: usize,
    /// HTTP/2 streams one intercepted connection may have open.
    pub h2_max_concurrent_streams: u32,
    /// Fixed HTTP/2 receive window per stream, on both legs.
    pub h2_stream_window_kib: u32,
    /// Fixed HTTP/2 receive window per connection, on both legs.
    pub h2_connection_window_kib: u32,
    /// Frames a streamed response may queue between the upstream and the agent.
    pub stream_channel_frames: usize,
    /// Tunnels (CONNECT and SOCKS5) the listener serves at once, across all sessions.
    pub max_tunnels: usize,
    /// Tunnels one agent session may hold at once; its next CONNECT is refused, not queued.
    pub max_tunnels_per_session: usize,
    /// Bounds of the markdown image scan applied to responses.
    pub response_scan: ResponseScanLimits,
}

pub(crate) fn parse_proxy_mitm(
    sections: &SectionMap<'_>,
) -> Result<EndpointProxyMitmLimits, LimitsError> {
    let s = PROXY_MITM_SECTION;
    Ok(EndpointProxyMitmLimits {
        body_read_deadline_s: req_u64(sections, s, "body_read_deadline_s")?,
        body_read_idle_s: req_u64(sections, s, "body_read_idle_s")?,
        blocking_slots: req_usize(sections, s, "blocking_slots")?,
        session_budget_pct: req_u16(sections, s, "session_budget_pct")?,
        response_delivery_deadline_s: req_u64(sections, s, "response_delivery_deadline_s")?,
        upstream_request_deadline_s: req_u64(sections, s, "upstream_request_deadline_s")?,
        delivery_slice_kib: req_usize(sections, s, "delivery_slice_kib")?,
        body_budget_mib: req_usize(sections, s, "body_budget_mib")?,
        h2_max_concurrent_streams: req_u32(sections, s, "h2_max_concurrent_streams")?,
        h2_stream_window_kib: req_u32(sections, s, "h2_stream_window_kib")?,
        h2_connection_window_kib: req_u32(sections, s, "h2_connection_window_kib")?,
        stream_channel_frames: req_usize(sections, s, "stream_channel_frames")?,
        max_tunnels: req_usize(sections, s, "max_tunnels")?,
        max_tunnels_per_session: req_usize(sections, s, "max_tunnels_per_session")?,
        response_scan: parse_response_scan(sections)?,
    })
}

pub(crate) fn validate_proxy_mitm(limits: &EndpointProxyMitmLimits) -> Result<(), LimitsError> {
    let bad = |key: &str, reason: &str| LimitsError::InvalidBound {
        key: format!("{PROXY_MITM_SECTION}.{key}"),
        reason: reason.to_string(),
    };
    if limits.body_read_deadline_s == 0 || limits.body_read_deadline_s > MAX_BODY_READ_DEADLINE_S {
        return Err(bad("body_read_deadline_s", "must be in 1..=3600"));
    }
    if limits.body_read_idle_s == 0 || limits.body_read_idle_s > limits.body_read_deadline_s {
        return Err(bad(
            "body_read_idle_s",
            "must be at least 1 and no more than body_read_deadline_s",
        ));
    }
    if limits.blocking_slots == 0 || limits.blocking_slots > MAX_BLOCKING_SLOTS {
        return Err(bad("blocking_slots", "must be in 1..=64"));
    }
    if limits.session_budget_pct == 0 || limits.session_budget_pct > 100 {
        return Err(bad("session_budget_pct", "must be in 1..=100"));
    }
    for (key, seconds) in [
        (
            "response_delivery_deadline_s",
            limits.response_delivery_deadline_s,
        ),
        (
            "upstream_request_deadline_s",
            limits.upstream_request_deadline_s,
        ),
    ] {
        if seconds == 0 || seconds > MAX_BODY_READ_DEADLINE_S {
            return Err(bad(key, "must be in 1..=3600"));
        }
    }
    if limits.delivery_slice_kib < MIN_DELIVERY_SLICE_KIB
        || limits.delivery_slice_kib > MAX_DELIVERY_SLICE_KIB
    {
        return Err(bad("delivery_slice_kib", "must be in 8..=1024"));
    }
    if limits.body_budget_mib == 0 || limits.body_budget_mib > MAX_BODY_BUDGET_MIB {
        return Err(bad("body_budget_mib", "must be in 1..=4096"));
    }
    if limits.h2_max_concurrent_streams == 0 || limits.h2_max_concurrent_streams > MAX_H2_STREAMS {
        return Err(bad("h2_max_concurrent_streams", "must be in 1..=256"));
    }
    for (key, kib) in [
        ("h2_stream_window_kib", limits.h2_stream_window_kib),
        ("h2_connection_window_kib", limits.h2_connection_window_kib),
    ] {
        if kib == 0 || kib > MAX_H2_WINDOW_KIB {
            return Err(bad(key, "must be in 1..=65536"));
        }
    }
    if limits.h2_connection_window_kib < limits.h2_stream_window_kib {
        return Err(bad(
            "h2_connection_window_kib",
            "must be at least h2_stream_window_kib",
        ));
    }
    if limits.stream_channel_frames == 0 || limits.stream_channel_frames > MAX_STREAM_CHANNEL_FRAMES
    {
        return Err(bad("stream_channel_frames", "must be in 1..=1024"));
    }
    if limits.max_tunnels == 0 || limits.max_tunnels > MAX_TUNNELS {
        return Err(bad("max_tunnels", "must be in 1..=65535"));
    }
    if limits.max_tunnels_per_session == 0 || limits.max_tunnels_per_session > limits.max_tunnels {
        return Err(bad(
            "max_tunnels_per_session",
            "must be at least 1 and no more than max_tunnels",
        ));
    }
    validate_response_scan(&limits.response_scan)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Mutate = fn(&mut EndpointProxyMitmLimits);

    fn sample() -> EndpointProxyMitmLimits {
        EndpointProxyMitmLimits {
            body_read_deadline_s: 60,
            body_read_idle_s: 15,
            blocking_slots: 8,
            session_budget_pct: 55,
            response_delivery_deadline_s: 60,
            upstream_request_deadline_s: 60,
            delivery_slice_kib: 64,
            body_budget_mib: 64,
            h2_max_concurrent_streams: 32,
            h2_stream_window_kib: 256,
            h2_connection_window_kib: 1024,
            stream_channel_frames: 8,
            max_tunnels: 256,
            max_tunnels_per_session: 32,
            response_scan: ResponseScanLimits {
                markdown_text_window_bytes: 16_384,
                markdown_text_tail_keep_bytes: 4_096,
                max_open_tag_keep_bytes: 8_704,
                max_checked_markdown_urls: 256,
                max_parsed_url_len: 4_096,
                max_ref_label_len: 1_024,
                max_paren_span_len: 8_192,
                blocking_unary_json_scan_threshold_bytes: 16_384,
            },
        }
    }

    #[test]
    fn the_shipped_values_are_valid() {
        assert!(validate_proxy_mitm(&sample()).is_ok());
    }

    #[test]
    fn every_bound_is_enforced() {
        let cases: [(&str, Mutate); 27] = [
            ("body_read_deadline_s", |l| l.body_read_deadline_s = 0),
            ("body_read_deadline_s", |l| l.body_read_deadline_s = 3601),
            ("body_read_idle_s", |l| l.body_read_idle_s = 0),
            ("body_read_idle_s", |l| l.body_read_idle_s = 61),
            ("blocking_slots", |l| l.blocking_slots = 0),
            ("blocking_slots", |l| l.blocking_slots = 65),
            ("session_budget_pct", |l| l.session_budget_pct = 0),
            ("session_budget_pct", |l| l.session_budget_pct = 101),
            ("response_delivery_deadline_s", |l| {
                l.response_delivery_deadline_s = 0
            }),
            ("response_delivery_deadline_s", |l| {
                l.response_delivery_deadline_s = 3601
            }),
            ("upstream_request_deadline_s", |l| {
                l.upstream_request_deadline_s = 0
            }),
            ("upstream_request_deadline_s", |l| {
                l.upstream_request_deadline_s = 3601
            }),
            ("delivery_slice_kib", |l| l.delivery_slice_kib = 7),
            ("delivery_slice_kib", |l| l.delivery_slice_kib = 1025),
            ("body_budget_mib", |l| l.body_budget_mib = 0),
            ("body_budget_mib", |l| l.body_budget_mib = 4097),
            ("h2_max_concurrent_streams", |l| {
                l.h2_max_concurrent_streams = 0
            }),
            ("h2_max_concurrent_streams", |l| {
                l.h2_max_concurrent_streams = 257
            }),
            ("h2_stream_window_kib", |l| l.h2_stream_window_kib = 0),
            ("h2_connection_window_kib", |l| {
                l.h2_connection_window_kib = 65_537
            }),
            ("h2_connection_window_kib", |l| {
                l.h2_connection_window_kib = 128
            }),
            ("stream_channel_frames", |l| l.stream_channel_frames = 0),
            ("stream_channel_frames", |l| l.stream_channel_frames = 1025),
            ("max_tunnels", |l| l.max_tunnels = 0),
            ("max_tunnels", |l| l.max_tunnels = 65_536),
            ("max_tunnels_per_session", |l| l.max_tunnels_per_session = 0),
            ("max_tunnels_per_session", |l| {
                l.max_tunnels_per_session = 257
            }),
        ];
        for (key, mutate) in cases {
            let mut limits = sample();
            mutate(&mut limits);
            let err = validate_proxy_mitm(&limits).unwrap_err().to_string();
            assert!(err.contains(key), "{key}: {err}");
        }
    }
}
