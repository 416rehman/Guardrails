// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[endpoint.mcp]`: bounds for MCP stdio, HTTP, SSE relays and strict JSON-RPC parsing.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const MCP_SECTION: &str = "endpoint.mcp";
pub(crate) const MCP_KEYS: &[&str] = &[
    "stdio_line_max_bytes",
    "http_body_max_bytes",
    "max_frame_bytes",
    "json_max_depth",
    "tracked_tools_per_server",
    "sse_event_max_bytes",
    "sse_stream_max_bytes",
    "sse_chunk_idle_timeout_s",
    "http_request_timeout_s",
    "diagnostic_max_chars",
    "config_file_max_bytes",
];

pub const MAX_MCP_FRAME_CEILING_BYTES: usize = 268_435_456;
const MAX_MCP_SSE_STREAM_CEILING_BYTES: usize = 536_870_912;
const MAX_MCP_JSON_DEPTH_CEILING: usize = 256;
const MAX_TRACKED_TOOLS_PER_SERVER_CEILING: usize = 65_536;
const MAX_MCP_TIMEOUT_S: u64 = 3_600;
const MAX_MCP_DIAGNOSTIC_CHARS_CEILING: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointMcpLimits {
    /// Maximum UTF-8 line length on stdio MCP streams.
    pub stdio_line_max_bytes: usize,
    /// Maximum Streamable HTTP MCP request and non-SSE response body size in bytes.
    pub http_body_max_bytes: usize,
    /// Maximum JSON-RPC MCP frame payload parsed by `grdr-mcp-proto`.
    pub max_frame_bytes: usize,
    /// Maximum nested JSON container depth accepted by strict MCP JSON parsing.
    pub json_max_depth: usize,
    /// Maximum tool descriptors cached per server id from `tools/list` replies.
    pub tracked_tools_per_server: usize,
    /// Maximum size of one decoded SSE event frame in bytes.
    pub sse_event_max_bytes: usize,
    /// Maximum aggregate bytes read across one upstream SSE stream.
    pub sse_stream_max_bytes: usize,
    /// Idle read timeout in seconds waiting for the next SSE chunk.
    pub sse_chunk_idle_timeout_s: u64,
    /// Request timeout in seconds for upstream HTTP MCP POST/GET/DELETE calls.
    pub http_request_timeout_s: u64,
    /// Maximum characters retained in sanitized MCP relay diagnostic strings.
    pub diagnostic_max_chars: usize,
    /// Largest agent config file read by discovery scans and hook installation, in bytes.
    pub config_file_max_bytes: u64,
}

pub(crate) fn parse_mcp(sections: &SectionMap<'_>) -> Result<EndpointMcpLimits, LimitsError> {
    let s = MCP_SECTION;
    Ok(EndpointMcpLimits {
        stdio_line_max_bytes: req_usize(sections, s, "stdio_line_max_bytes")?,
        http_body_max_bytes: req_usize(sections, s, "http_body_max_bytes")?,
        max_frame_bytes: req_usize(sections, s, "max_frame_bytes")?,
        json_max_depth: req_usize(sections, s, "json_max_depth")?,
        tracked_tools_per_server: req_usize(sections, s, "tracked_tools_per_server")?,
        sse_event_max_bytes: req_usize(sections, s, "sse_event_max_bytes")?,
        sse_stream_max_bytes: req_usize(sections, s, "sse_stream_max_bytes")?,
        sse_chunk_idle_timeout_s: req_u64(sections, s, "sse_chunk_idle_timeout_s")?,
        http_request_timeout_s: req_u64(sections, s, "http_request_timeout_s")?,
        diagnostic_max_chars: req_usize(sections, s, "diagnostic_max_chars")?,
        config_file_max_bytes: req_u64(sections, s, "config_file_max_bytes")?,
    })
}

pub(crate) fn validate_mcp(limits: &EndpointMcpLimits) -> Result<(), LimitsError> {
    let bad = |key: &str, reason: &str| LimitsError::InvalidBound {
        key: format!("{MCP_SECTION}.{key}"),
        reason: reason.to_string(),
    };
    if limits.max_frame_bytes == 0 || limits.max_frame_bytes > MAX_MCP_FRAME_CEILING_BYTES {
        return Err(bad("max_frame_bytes", "must be in 1..=268435456"));
    }
    if limits.stdio_line_max_bytes == 0 || limits.stdio_line_max_bytes > limits.max_frame_bytes {
        return Err(bad(
            "stdio_line_max_bytes",
            "must be positive and at most max_frame_bytes",
        ));
    }
    if limits.http_body_max_bytes == 0 || limits.http_body_max_bytes > limits.max_frame_bytes {
        return Err(bad(
            "http_body_max_bytes",
            "must be positive and at most max_frame_bytes",
        ));
    }
    if limits.json_max_depth == 0 || limits.json_max_depth > MAX_MCP_JSON_DEPTH_CEILING {
        return Err(bad("json_max_depth", "must be in 1..=256"));
    }
    if limits.tracked_tools_per_server == 0
        || limits.tracked_tools_per_server > MAX_TRACKED_TOOLS_PER_SERVER_CEILING
    {
        return Err(bad("tracked_tools_per_server", "must be in 1..=65536"));
    }
    if limits.sse_stream_max_bytes == 0
        || limits.sse_stream_max_bytes > MAX_MCP_SSE_STREAM_CEILING_BYTES
    {
        return Err(bad("sse_stream_max_bytes", "must be in 1..=536870912"));
    }
    if limits.sse_event_max_bytes == 0
        || limits.sse_event_max_bytes > limits.max_frame_bytes
        || limits.sse_event_max_bytes > limits.sse_stream_max_bytes
    {
        return Err(bad(
            "sse_event_max_bytes",
            "must be positive and at most both max_frame_bytes and sse_stream_max_bytes",
        ));
    }
    if limits.sse_chunk_idle_timeout_s == 0 || limits.sse_chunk_idle_timeout_s > MAX_MCP_TIMEOUT_S {
        return Err(bad("sse_chunk_idle_timeout_s", "must be in 1..=3600"));
    }
    if limits.http_request_timeout_s == 0 || limits.http_request_timeout_s > MAX_MCP_TIMEOUT_S {
        return Err(bad("http_request_timeout_s", "must be in 1..=3600"));
    }
    if limits.diagnostic_max_chars == 0
        || limits.diagnostic_max_chars > MAX_MCP_DIAGNOSTIC_CHARS_CEILING
    {
        return Err(bad("diagnostic_max_chars", "must be in 1..=4096"));
    }
    if limits.config_file_max_bytes == 0
        || limits.config_file_max_bytes > MAX_MCP_FRAME_CEILING_BYTES as u64
    {
        return Err(bad("config_file_max_bytes", "must be in 1..=268435456"));
    }
    Ok(())
}
