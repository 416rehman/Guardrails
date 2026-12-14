// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Streamable HTTP/SSE MCP upstream relay client forwarding and body/header bounds.

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes, to_bytes};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use tokio::sync::Mutex;

use grdr_schema::limits::EndpointMcpLimits;

use crate::McpRelayError;
use crate::error::{embedded_diagnostic_max_chars, sanitize_diagnostic_with_limit};
use crate::hook::{
    ClientRequestOutcome, McpRelayHook, McpServerIdentity, RelayChannel, ServerResponseOutcome,
};
use crate::pending::{PendingRequestLifecycle, PendingRequestPayload, next_request_token};
use crate::sse::{reject_non_identity_encoding_with_diag_limit, stream_upstream_sse_with_pending};
use crate::ssrf::{
    SsrfPolicy, VettedUpstream, build_pinned_http_client_with_diag_limit,
    resolve_and_vet_upstream_with_diag_limit, verify_pinned_peer,
};

pub use crate::http_router::{
    RelayHttpState, build_relay_http_router, has_loopback_host_header, map_relay_error_response,
};

/// Upstream HTTP MCP endpoint configuration backed by `[endpoint.mcp]` limits.
#[derive(Debug, Clone)]
pub struct HttpRelayConfig {
    pub server_id: String,
    pub upstream_url: String,
    pub ssrf_policy: SsrfPolicy,
    pub limits: EndpointMcpLimits,
}

/// Controls whether HTTP 401 responses from upstream are intercepted or relayed as responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpstreamAuthHandling {
    #[default]
    ForwardAsHttpResponse,
    InterceptUnauthorized,
}

/// Per-request forwarding options for [`relay_post_to_upstream`].
#[derive(Debug, Clone, Copy)]
pub struct HttpPostRelayOptions<'a> {
    pub inbound_headers: &'a HeaderMap,
    pub forward_header_names: &'a [&'a str],
    pub extra_outbound_headers: &'a [(&'a str, &'a str)],
    pub override_session_id: Option<&'a str>,
    pub auth_handling: UpstreamAuthHandling,
}

/// Result of forwarding a POST request upstream when the caller may inspect 401 challenges.
pub enum UpstreamPostOutcome {
    HttpResponse(Response),
    Unauthorized {
        response: reqwest::Response,
        vetted: VettedUpstream,
    },
}

struct PendingRequestGuard<'a, H: McpRelayHook + 'static> {
    hook: &'a Arc<Mutex<H>>,
    server: &'a McpServerIdentity,
    limits: &'a EndpointMcpLimits,
    lifecycle: PendingRequestLifecycle,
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

impl<'a> HttpPostRelayOptions<'a> {
    #[must_use]
    pub const fn new(inbound_headers: &'a HeaderMap, forward_header_names: &'a [&'a str]) -> Self {
        Self {
            inbound_headers,
            forward_header_names,
            extra_outbound_headers: &[],
            override_session_id: None,
            auth_handling: UpstreamAuthHandling::ForwardAsHttpResponse,
        }
    }
}

impl<'a, H: McpRelayHook + 'static> PendingRequestGuard<'a, H> {
    fn new(
        hook: &'a Arc<Mutex<H>>,
        server: &'a McpServerIdentity,
        raw_bytes: Bytes,
        limits: &'a EndpointMcpLimits,
        request_token: u64,
    ) -> Self {
        Self {
            hook,
            server,
            limits,
            lifecycle: PendingRequestLifecycle::armed(raw_bytes, limits, Some(request_token)),
        }
    }

    fn take_for_sse(&mut self) -> Option<PendingRequestPayload> {
        self.lifecycle.take_if_armed()
    }

    fn finish_http_response(&mut self, server_frame: &str, hook: &mut H) {
        if !self.lifecycle.disarm_if_resolved(server_frame, self.limits) {
            self.lifecycle
                .notify_abort_with_hook(hook, self.server, self.limits);
        }
    }

    async fn abort(&mut self) {
        self.lifecycle
            .notify_abort(self.hook, self.server, self.limits)
            .await;
    }
}

impl<H: McpRelayHook + 'static> Drop for PendingRequestGuard<'_, H> {
    fn drop(&mut self) {
        self.lifecycle
            .try_notify_abort_in_drop(self.hook, self.server, self.limits);
    }
}

/// Reads an upstream HTTP response body bounded strictly by `max_bytes`.
pub async fn read_bounded_http_body(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, McpRelayError> {
    read_bounded_http_body_with_diag_limit(resp, max_bytes, embedded_diagnostic_max_chars()).await
}

async fn read_bounded_http_body_with_diag_limit(
    mut resp: reqwest::Response,
    max_bytes: usize,
    diag_max_chars: usize,
) -> Result<Vec<u8>, McpRelayError> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        McpRelayError::Transport(format!(
            "upstream body read failed: {}",
            sanitize_diagnostic_with_limit(&e.to_string(), diag_max_chars)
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

/// Builds a pinned outbound header map enforcing `accept-encoding: identity`.
#[must_use]
pub fn collect_safe_mcp_headers(
    src: &HeaderMap,
    forward_names: &[&str],
    extra: &[(&str, &str)],
) -> reqwest::header::HeaderMap {
    let mut dst = reqwest::header::HeaderMap::new();
    for name in forward_names {
        if name.eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        if let Some(raw_val) = src.get(*name).and_then(|v| v.to_str().ok())
            && let Ok(hn) = reqwest::header::HeaderName::from_bytes(name.as_bytes())
            && let Ok(hv) = reqwest::header::HeaderValue::from_str(raw_val)
        {
            dst.insert(hn, hv);
        }
    }
    for (name, val) in extra {
        if name.eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        if let Ok(hn) = reqwest::header::HeaderName::from_bytes(name.as_bytes())
            && let Ok(hv) = reqwest::header::HeaderValue::from_str(val)
        {
            dst.insert(hn, hv);
        }
    }
    dst.insert(
        reqwest::header::ACCEPT_ENCODING,
        reqwest::header::HeaderValue::from_static("identity"),
    );
    dst
}

/// Runs `hook.on_client_request`, vets the upstream target, and relays POST + response/SSE.
pub async fn relay_post_to_upstream<H: McpRelayHook + 'static>(
    hook: Arc<Mutex<H>>,
    cfg: &HttpRelayConfig,
    raw_bytes: Bytes,
    options: HttpPostRelayOptions<'_>,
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
    let request_token = next_request_token();
    {
        let mut guard = hook.lock().await;
        if let ClientRequestOutcome::Reply(resp) = guard
            .on_client_request_tracked(&server, body_str, &cfg.limits, request_token)
            .await?
        {
            return Ok(UpstreamPostOutcome::HttpResponse(
                (StatusCode::OK, axum::Json(resp)).into_response(),
            ));
        }
    }

    let mut pending_guard = PendingRequestGuard::new(
        &hook,
        &server,
        raw_bytes.clone(),
        &cfg.limits,
        request_token,
    );
    let outcome = execute_post_and_relay_response(
        &hook,
        cfg,
        &server,
        raw_bytes,
        options,
        &mut pending_guard,
    )
    .await;
    if outcome.is_err() {
        pending_guard.abort().await;
    }
    outcome
}

async fn prepare_pinned_upstream(
    cfg: &HttpRelayConfig,
) -> Result<(VettedUpstream, reqwest::Client), McpRelayError> {
    let diag_max = cfg.limits.diagnostic_max_chars;
    let vetted =
        resolve_and_vet_upstream_with_diag_limit(&cfg.upstream_url, cfg.ssrf_policy, diag_max)
            .await?;
    let timeout = Duration::from_secs(cfg.limits.http_request_timeout_s);
    let client = build_pinned_http_client_with_diag_limit(&vetted, timeout, diag_max)?;
    Ok((vetted, client))
}

async fn execute_post_and_relay_response<H: McpRelayHook + 'static>(
    hook: &Arc<Mutex<H>>,
    cfg: &HttpRelayConfig,
    server: &McpServerIdentity,
    raw_bytes: Bytes,
    options: HttpPostRelayOptions<'_>,
    pending_guard: &mut PendingRequestGuard<'_, H>,
) -> Result<UpstreamPostOutcome, McpRelayError> {
    let diag_max = cfg.limits.diagnostic_max_chars;
    let (vetted, client) = prepare_pinned_upstream(cfg).await?;
    let mut outbound = collect_safe_mcp_headers(
        options.inbound_headers,
        options.forward_header_names,
        options.extra_outbound_headers,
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
        .body(raw_bytes)
        .send()
        .await
        .map_err(|e| {
            McpRelayError::Transport(format!(
                "upstream POST failed: {}",
                sanitize_diagnostic_with_limit(&e.to_string(), diag_max)
            ))
        })?;
    verify_pinned_peer(&upstream_resp, &vetted)?;
    reject_non_identity_encoding_with_diag_limit(upstream_resp.headers(), diag_max)?;

    if options.auth_handling == UpstreamAuthHandling::InterceptUnauthorized
        && upstream_resp.status() == StatusCode::UNAUTHORIZED
    {
        pending_guard.abort().await;
        return Ok(UpstreamPostOutcome::Unauthorized {
            response: upstream_resp,
            vetted,
        });
    }

    Ok(UpstreamPostOutcome::HttpResponse(
        relay_post_response(
            Arc::clone(hook),
            cfg,
            server,
            upstream_resp,
            options.override_session_id,
            pending_guard,
        )
        .await?,
    ))
}

async fn relay_post_response<H: McpRelayHook + 'static>(
    hook: Arc<Mutex<H>>,
    cfg: &HttpRelayConfig,
    server: &McpServerIdentity,
    upstream_resp: reqwest::Response,
    override_session_id: Option<&str>,
    pending_guard: &mut PendingRequestGuard<'_, H>,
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
        let pending_payload = pending_guard.take_for_sse();
        return Ok(stream_upstream_sse_with_pending(
            hook,
            server.clone(),
            cfg.limits.clone(),
            upstream_resp,
            override_session_id,
            pending_payload,
        ));
    }

    let status = upstream_resp.status();
    let upstream_sid = upstream_resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let resp_bytes = read_bounded_http_body_with_diag_limit(
        upstream_resp,
        cfg.limits.http_body_max_bytes,
        cfg.limits.diagnostic_max_chars,
    )
    .await?;

    let body_out = if resp_bytes.is_empty() {
        pending_guard.abort().await;
        resp_bytes
    } else {
        let text = std::str::from_utf8(&resp_bytes)
            .map_err(|_| McpRelayError::Transport("upstream JSON response must be UTF-8".into()))?;
        let outcome = {
            let mut guard = hook.lock().await;
            let outcome = guard
                .on_server_response(RelayChannel::HttpBody, server, text, &cfg.limits)
                .await?;
            if matches!(
                outcome,
                ServerResponseOutcome::Forward | ServerResponseOutcome::Replace(_)
            ) {
                pending_guard.finish_http_response(text, &mut *guard);
            }
            outcome
        };
        match outcome {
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
    let diag_max = cfg.limits.diagnostic_max_chars;
    let (vetted, client) = prepare_pinned_upstream(cfg).await?;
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
                sanitize_diagnostic_with_limit(&e.to_string(), diag_max)
            ))
        })?;
    verify_pinned_peer(&resp, &vetted)?;
    reject_non_identity_encoding_with_diag_limit(resp.headers(), diag_max)?;
    Ok(stream_upstream_sse_with_pending(
        hook,
        cfg.server_identity(),
        cfg.limits.clone(),
        resp,
        None,
        None,
    ))
}

/// Vets the upstream target and forwards an HTTP DELETE session termination request.
pub async fn relay_delete_upstream(
    cfg: &HttpRelayConfig,
    inbound_headers: &HeaderMap,
    forward_header_names: &[&str],
) -> Result<Response, McpRelayError> {
    let diag_max = cfg.limits.diagnostic_max_chars;
    let (vetted, client) = prepare_pinned_upstream(cfg).await?;
    let outbound = collect_safe_mcp_headers(inbound_headers, forward_header_names, &[]);
    let resp = client
        .delete(vetted.url.clone())
        .headers(outbound)
        .send()
        .await
        .map_err(|e| {
            McpRelayError::Transport(format!(
                "upstream DELETE failed: {}",
                sanitize_diagnostic_with_limit(&e.to_string(), diag_max)
            ))
        })?;
    verify_pinned_peer(&resp, &vetted)?;
    Ok((resp.status(), Body::empty()).into_response())
}
