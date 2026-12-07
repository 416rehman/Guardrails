// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Streamable HTTP/SSE MCP upstream relay and standalone pass-through Axum router.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use tokio::sync::Mutex;

use grdr_schema::limits::EndpointMcpLimits;

use crate::McpRelayError;
use crate::error::sanitize_diagnostic;
use crate::hook::{
    ClientRequestOutcome, McpRelayHook, McpServerIdentity, RelayChannel, ServerResponseOutcome,
};
use crate::sse::{reject_non_identity_encoding, stream_upstream_sse};
use crate::ssrf::{
    SsrfPolicy, VettedUpstream, build_pinned_http_client, resolve_and_vet_upstream,
    verify_pinned_peer,
};

const SAFE_PASSTHROUGH_HEADERS: &[&str] = &["accept", "mcp-protocol-version", "mcp-session-id"];

/// Upstream HTTP MCP endpoint configuration backed by `[endpoint.mcp]` limits.
#[derive(Debug, Clone)]
pub struct HttpRelayConfig {
    pub server_id: String,
    pub upstream_url: String,
    pub ssrf_policy: SsrfPolicy,
    pub limits: EndpointMcpLimits,
}

/// Shared Axum state for the standalone pass-through HTTP relay router.
pub struct RelayHttpState<H> {
    pub hook: Arc<Mutex<H>>,
    pub config: HttpRelayConfig,
    pub expected_port: Option<u16>,
}

/// Result of forwarding a POST request upstream when the caller may inspect 401 challenges.
pub enum UpstreamPostOutcome {
    HttpResponse(Response),
    Unauthorized {
        response: reqwest::Response,
        vetted: VettedUpstream,
    },
}

impl HttpRelayConfig {
    #[must_use]
    pub fn new(
        server_id: impl Into<String>,
        upstream_url: impl Into<String>,
        ssrf_policy: SsrfPolicy,
        limits: EndpointMcpLimits,
    ) -> Self {
        Self {
            server_id: server_id.into(),
            upstream_url: upstream_url.into(),
            ssrf_policy,
            limits,
        }
    }

    #[must_use]
    pub fn server_identity(&self) -> McpServerIdentity {
        McpServerIdentity::http(&self.server_id, &self.upstream_url)
    }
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

/// Reads an incoming HTTP request body bounded strictly by `max_bytes`.
pub async fn read_limited_request_body(
    body: Body,
    max_bytes: usize,
) -> Result<Bytes, McpRelayError> {
    let bytes = to_bytes(body, max_bytes)
        .await
        .map_err(|_| McpRelayError::FrameLimitExceeded {
            kind: "http_request_body",
            max_bytes,
        })?;
    if bytes.len() > max_bytes {
        return Err(McpRelayError::FrameLimitExceeded {
            kind: "http_request_body",
            max_bytes,
        });
    }
    Ok(bytes)
}

/// Reads an upstream HTTP response body bounded strictly by `max_bytes`.
pub async fn read_bounded_http_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, McpRelayError> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        McpRelayError::Transport(format!(
            "upstream body read failed: {}",
            sanitize_diagnostic(&e.to_string())
        ))
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(McpRelayError::FrameLimitExceeded {
                kind: "http_response_body",
                max_bytes,
            });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Builds a pinned outbound header map enforcing `accept-encoding: identity`.
#[must_use]
pub fn collect_safe_mcp_headers(
    src: &HeaderMap,
    forward_names: &[&str],
    extra: &[(&str, &str)],
) -> reqwest::header::HeaderMap {
    let mut dst = reqwest::header::HeaderMap::new();
    dst.insert(
        reqwest::header::ACCEPT_ENCODING,
        reqwest::header::HeaderValue::from_static("identity"),
    );
    for name in forward_names {
        if let Some(raw_val) = src.get(*name).and_then(|v| v.to_str().ok())
            && let Ok(hn) = reqwest::header::HeaderName::from_bytes(name.as_bytes())
            && let Ok(hv) = reqwest::header::HeaderValue::from_str(raw_val)
        {
            dst.insert(hn, hv);
        }
    }
    for (name, val) in extra {
        if let Ok(hn) = reqwest::header::HeaderName::from_bytes(name.as_bytes())
            && let Ok(hv) = reqwest::header::HeaderValue::from_str(val)
        {
            dst.insert(hn, hv);
        }
    }
    dst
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

/// Runs `hook.on_client_request`, vets the upstream target, and relays POST + response/SSE.
#[allow(clippy::too_many_arguments)]
pub async fn relay_post_to_upstream<H: McpRelayHook + 'static>(
    hook: Arc<Mutex<H>>,
    cfg: &HttpRelayConfig,
    inbound_headers: &HeaderMap,
    raw_bytes: Bytes,
    forward_header_names: &[&str],
    extra_outbound_headers: &[(&str, &str)],
    override_session_id: Option<&str>,
    intercept_unauthorized: bool,
) -> Result<UpstreamPostOutcome, McpRelayError> {
    if raw_bytes.len() > cfg.limits.http_body_max_bytes {
        return Err(McpRelayError::FrameLimitExceeded {
            kind: "http_request_body",
            max_bytes: cfg.limits.http_body_max_bytes,
        });
    }
    let body_str = std::str::from_utf8(&raw_bytes)
        .map_err(|_| McpRelayError::InvalidUtf8OrFraming("request body must be UTF-8".into()))?;
    let server = cfg.server_identity();
    {
        let mut guard = hook.lock().await;
        if let ClientRequestOutcome::Reply(resp) = guard
            .on_client_request(&server, body_str, &cfg.limits)
            .await?
        {
            return Ok(UpstreamPostOutcome::HttpResponse(
                (StatusCode::OK, axum::Json(resp)).into_response(),
            ));
        }
    }

    let vetted = resolve_and_vet_upstream(&cfg.upstream_url, cfg.ssrf_policy).await?;
    let timeout = Duration::from_secs(cfg.limits.http_request_timeout_s);
    let client = build_pinned_http_client(&vetted, timeout)?;
    let mut outbound = collect_safe_mcp_headers(
        inbound_headers,
        forward_header_names,
        extra_outbound_headers,
    );
    if !outbound.contains_key("content-type") {
        outbound.insert(
            "content-type",
            reqwest::header::HeaderValue::from_static("application/json"),
        );
    }

    let upstream_resp = client
        .post(vetted.url.clone())
        .headers(outbound)
        .body(raw_bytes.to_vec())
        .send()
        .await
        .map_err(|e| {
            McpRelayError::Transport(format!(
                "upstream POST failed: {}",
                sanitize_diagnostic(&e.to_string())
            ))
        })?;
    verify_pinned_peer(&upstream_resp, &vetted)?;
    reject_non_identity_encoding(upstream_resp.headers())?;

    if intercept_unauthorized && upstream_resp.status() == StatusCode::UNAUTHORIZED {
        return Ok(UpstreamPostOutcome::Unauthorized {
            response: upstream_resp,
            vetted,
        });
    }

    Ok(UpstreamPostOutcome::HttpResponse(
        relay_post_response(hook, cfg, &server, upstream_resp, override_session_id).await?,
    ))
}

async fn relay_post_response<H: McpRelayHook + 'static>(
    hook: Arc<Mutex<H>>,
    cfg: &HttpRelayConfig,
    server: &McpServerIdentity,
    upstream_resp: reqwest::Response,
    override_session_id: Option<&str>,
) -> Result<Response, McpRelayError> {
    let upstream_ctype = upstream_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if upstream_ctype
        .as_deref()
        .is_some_and(|c| c.to_ascii_lowercase().contains("text/event-stream"))
    {
        return Ok(stream_upstream_sse(
            hook,
            server.clone(),
            cfg.limits.clone(),
            upstream_resp,
        ));
    }

    let status = upstream_resp.status();
    let upstream_sid = upstream_resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let resp_bytes = read_bounded_http_body(upstream_resp, cfg.limits.http_body_max_bytes).await?;

    let body_out = if resp_bytes.is_empty() {
        resp_bytes
    } else {
        let text = std::str::from_utf8(&resp_bytes)
            .map_err(|_| McpRelayError::Transport("upstream JSON response must be UTF-8".into()))?;
        let mut guard = hook.lock().await;
        match guard
            .on_server_response(RelayChannel::HttpBody, server, text, &cfg.limits)
            .await?
        {
            ServerResponseOutcome::Forward => resp_bytes,
            ServerResponseOutcome::Replace(replaced) => replaced.into_bytes(),
            ServerResponseOutcome::ReplyToServer(_) => {
                return Err(McpRelayError::HookRejected(
                    "HTTP relay cannot reply upstream after response".into(),
                ));
            }
        }
    };

    let mut out = (status, body_out).into_response();
    if let Some(ctype) = upstream_ctype
        && let Ok(hv) = HeaderValue::from_str(&ctype)
    {
        out.headers_mut()
            .insert(HeaderName::from_static("content-type"), hv);
    }
    if let Some(sid) = override_session_id.or(upstream_sid.as_deref())
        && let Ok(hv) = HeaderValue::from_str(sid)
    {
        out.headers_mut()
            .insert(HeaderName::from_static("mcp-session-id"), hv);
    }
    Ok(out)
}

/// Vets the upstream target and opens a bounded Streamable HTTP SSE stream through `hook`.
pub async fn relay_get_sse_upstream<H: McpRelayHook + 'static>(
    hook: Arc<Mutex<H>>,
    cfg: &HttpRelayConfig,
    inbound_headers: &HeaderMap,
    forward_header_names: &[&str],
) -> Result<Response, McpRelayError> {
    let vetted = resolve_and_vet_upstream(&cfg.upstream_url, cfg.ssrf_policy).await?;
    let timeout = Duration::from_secs(cfg.limits.http_request_timeout_s);
    let client = build_pinned_http_client(&vetted, timeout)?;
    let outbound = collect_safe_mcp_headers(
        inbound_headers,
        forward_header_names,
        &[("accept", "text/event-stream")],
    );
    let resp = client
        .get(vetted.url.clone())
        .headers(outbound)
        .send()
        .await
        .map_err(|e| {
            McpRelayError::Transport(format!(
                "upstream SSE connect failed: {}",
                sanitize_diagnostic(&e.to_string())
            ))
        })?;
    verify_pinned_peer(&resp, &vetted)?;
    reject_non_identity_encoding(resp.headers())?;
    Ok(stream_upstream_sse(
        hook,
        cfg.server_identity(),
        cfg.limits.clone(),
        resp,
    ))
}

/// Vets the upstream target and forwards an HTTP DELETE session termination request.
pub async fn relay_delete_upstream(
    cfg: &HttpRelayConfig,
    inbound_headers: &HeaderMap,
    forward_header_names: &[&str],
) -> Result<Response, McpRelayError> {
    let vetted = resolve_and_vet_upstream(&cfg.upstream_url, cfg.ssrf_policy).await?;
    let timeout = Duration::from_secs(cfg.limits.http_request_timeout_s);
    let client = build_pinned_http_client(&vetted, timeout)?;
    let outbound = collect_safe_mcp_headers(inbound_headers, forward_header_names, &[]);
    let resp = client
        .delete(vetted.url.clone())
        .headers(outbound)
        .send()
        .await
        .map_err(|e| {
            McpRelayError::Transport(format!(
                "upstream DELETE failed: {}",
                sanitize_diagnostic(&e.to_string())
            ))
        })?;
    verify_pinned_peer(&resp, &vetted)?;
    Ok((resp.status(), Body::empty()).into_response())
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
    match relay_post_to_upstream(
        Arc::clone(&state.hook),
        &state.config,
        &headers,
        raw_bytes,
        SAFE_PASSTHROUGH_HEADERS,
        &[],
        None,
        false,
    )
    .await
    {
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
