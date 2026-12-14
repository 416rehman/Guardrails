// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Decision-free stdio and Streamable HTTP/SSE MCP relay with pass-through call observation.
//!
//! Partner integrations instantiate [`McpCallObserver`] to observe server identities, MCP methods,
//! tool names, canonical tool digests, JSON-RPC ids, and request/response timing without policy
//! coupling or argument capture. Enforcing brokers plug into [`McpRelayHook`].

pub mod error;
pub mod hook;
pub mod http;
pub mod http_router;
pub mod observer;
mod pending;
pub mod sse;
pub mod ssrf;
pub mod stdio;

pub use error::{
    CODE_MCPRELAY_FRAME_LIMIT, CODE_MCPRELAY_FRAMING, CODE_MCPRELAY_HOOK_REJECTED,
    CODE_MCPRELAY_SSRF, CODE_MCPRELAY_TRANSPORT, McpRelayError, sanitize_diagnostic,
    sanitize_diagnostic_with_limit,
};
pub use hook::{
    ClientRequestOutcome, HookFuture, McpCallParseStatus, McpObservedCall, McpRelayHook,
    McpServerIdentity, McpTransportIdentity, RelayChannel, ServerResponseOutcome,
    stdio_argv_digest,
};
pub use http::{
    HttpPostRelayOptions, HttpRelayConfig, RelayHttpState, UpstreamAuthHandling,
    UpstreamPostOutcome, build_relay_http_router, collect_safe_mcp_headers,
    has_loopback_host_header, map_relay_error_response, read_bounded_http_body,
    read_limited_request_body, relay_delete_upstream, relay_get_sse_upstream,
    relay_post_to_upstream,
};
pub use observer::McpCallObserver;
pub use sse::{SseStreamOptions, reject_non_identity_encoding, stream_upstream_sse};
pub use ssrf::{
    SsrfPolicy, VettedUpstream, build_pinned_http_client, resolve_and_vet_upstream,
    verify_pinned_peer,
};
pub use stdio::run_stdio_relay;
