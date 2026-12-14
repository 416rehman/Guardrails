// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Standalone local Axum `/mcp` relay router, loopback Host validation, and HTTP error mapping.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use tokio::sync::Mutex;

use crate::McpRelayError;
use crate::hook::McpRelayHook;
use crate::http::{
    HttpPostRelayOptions, HttpRelayConfig, UpstreamPostOutcome, read_limited_request_body,
    relay_delete_upstream, relay_get_sse_upstream, relay_post_to_upstream,
};

const SAFE_PASSTHROUGH_HEADERS: &[&str] = &["accept", "mcp-protocol-version", "mcp-session-id"];

/// Shared Axum state for the standalone pass-through HTTP relay router.
pub struct RelayHttpState<H> {
    pub hook: Arc<Mutex<H>>,
    pub config: HttpRelayConfig,
    pub expected_port: Option<u16>,
}

/// Builds a standalone Streamable HTTP `/mcp` router passing traffic through `hook`.
pub fn build_relay_http_router<H: McpRelayHook + 'static>(state: RelayHttpState<H>) -> Router {
    let body_limit = state.config.limits.http_body_max_bytes;
    let shared = Arc::new(state);
    Router::new()
        .route(
            "/mcp",
            post(handle_relay_post::<H>)
                .get(handle_relay_get::<H>)
                .delete(handle_relay_delete::<H>),
        )
        .layer(DefaultBodyLimit::max(body_limit))
        .with_state(shared)
}

/// Verifies `Host` header targets loopback and matches `expected_port` when bound.
#[must_use]
pub fn has_loopback_host_header(headers: &HeaderMap, expected_port: Option<u16>) -> bool {
    if headers.get_all("host").iter().count() != 1 {
        return false;
    }
    let Some(raw) = headers.get("host").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let lower = raw.trim().to_ascii_lowercase();
    let (host_part, port_part) = if let Some(rest) = lower.strip_prefix('[') {
        let Some((h, tail)) = rest.split_once(']') else {
            return false;
        };
        let p = tail.strip_prefix(':');
        if !tail.is_empty() && p.is_none() {
            return false;
        }
        (h, p)
    } else if let Some((h, p)) = lower.rsplit_once(':') {
        (h, Some(p))
    } else {
        (lower.as_str(), None)
    };
    if host_part != "127.0.0.1" && host_part != "localhost" && host_part != "::1" {
        return false;
    }
    let parsed_port = match port_part {
        Some(raw_p) => match raw_p.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => return false,
        },
        None => None,
    };
    match expected_port {
        Some(0) => false,
        Some(expected) => match parsed_port {
            Some(p) => p == expected,
            None => expected == 80 || expected == 443,
        },
        None => true,
    }
}

/// Converts a `McpRelayError` into an HTTP status/JSON response.
#[must_use]
pub fn map_relay_error_response(err: &McpRelayError) -> Response {
    let status = match err {
        McpRelayError::FrameLimitExceeded {
            kind: "http_request_body",
            ..
        } => StatusCode::PAYLOAD_TOO_LARGE,
        McpRelayError::InvalidUrlOrSsrf(_)
        | McpRelayError::HookRejected(_)
        | McpRelayError::InvalidUtf8OrFraming(_) => StatusCode::FORBIDDEN,
        McpRelayError::FrameLimitExceeded { .. } | McpRelayError::Transport(_) => {
            StatusCode::BAD_GATEWAY
        }
    };
    (
        status,
        axum::Json(serde_json::json!({ "error": err.to_string() })),
    )
        .into_response()
}

fn check_local_listener_headers(
    headers: &HeaderMap,
    expected_port: Option<u16>,
) -> Option<Response> {
    if headers.contains_key("origin") {
        return Some(
            (
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({
                    "error": "GRDR-MCPRELAY-0001: browser Origin header rejected on local MCP relay",
                })),
            )
                .into_response(),
        );
    }
    if !has_loopback_host_header(headers, expected_port) {
        return Some(
            (
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({
                    "error": "GRDR-MCPRELAY-0001: Host header missing or non-loopback on local MCP relay",
                })),
            )
                .into_response(),
        );
    }
    None
}

async fn handle_relay_post<H: McpRelayHook + 'static>(
    State(state): State<Arc<RelayHttpState<H>>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if let Some(err_resp) = check_local_listener_headers(&headers, state.expected_port) {
        return err_resp;
    }
    let raw_bytes =
        match read_limited_request_body(body, state.config.limits.http_body_max_bytes).await {
            Ok(b) => b,
            Err(err) => return map_relay_error_response(&err),
        };
    let options = HttpPostRelayOptions::new(&headers, SAFE_PASSTHROUGH_HEADERS);
    match relay_post_to_upstream(Arc::clone(&state.hook), &state.config, raw_bytes, options).await {
        Ok(UpstreamPostOutcome::HttpResponse(resp)) => resp,
        Ok(UpstreamPostOutcome::Unauthorized { .. }) => StatusCode::UNAUTHORIZED.into_response(),
        Err(err) => map_relay_error_response(&err),
    }
}

async fn handle_relay_get<H: McpRelayHook + 'static>(
    State(state): State<Arc<RelayHttpState<H>>>,
    headers: HeaderMap,
) -> Response {
    if let Some(err_resp) = check_local_listener_headers(&headers, state.expected_port) {
        return err_resp;
    }
    match relay_get_sse_upstream(
        Arc::clone(&state.hook),
        &state.config,
        &headers,
        SAFE_PASSTHROUGH_HEADERS,
    )
    .await
    {
        Ok(resp) => resp,
        Err(err) => map_relay_error_response(&err),
    }
}

async fn handle_relay_delete<H: McpRelayHook + 'static>(
    State(state): State<Arc<RelayHttpState<H>>>,
    headers: HeaderMap,
) -> Response {
    if let Some(err_resp) = check_local_listener_headers(&headers, state.expected_port) {
        return err_resp;
    }
    match relay_delete_upstream(&state.config, &headers, SAFE_PASSTHROUGH_HEADERS).await {
        Ok(resp) => resp,
        Err(err) => map_relay_error_response(&err),
    }
}
