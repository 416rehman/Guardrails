// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Broker HTTP `/mcp` policy/revision/OAuth adapter delegating transport relay to `grdr-mcp-relay`.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use tokio::sync::Mutex;

use grdr_mcp_proto::{McpMethod, McpRequest, build_oauth_step_up_response, parse_mcp_request};
use grdr_mcp_relay::{
    ClientRequestOutcome, HookFuture, HttpPostRelayOptions, HttpRelayConfig, McpRelayError,
    McpRelayHook, McpServerIdentity, RelayChannel, ServerResponseOutcome, SsrfPolicy,
    UpstreamAuthHandling, UpstreamPostOutcome, map_relay_error_response, read_limited_request_body,
    relay_delete_upstream, relay_get_sse_upstream, relay_post_to_upstream,
    resolve_and_vet_upstream,
};
use grdr_schema::limits::EndpointMcpLimits;

use crate::McpBrokerError;
use crate::decision::AsyncDecisionSource;
use crate::oauth::parse_www_authenticate_step_up;
use crate::revisions::{
    MCP_HEADER_PROTOCOL_VERSION, MCP_HEADER_SESSION_ID, McpProtocolRevision,
    has_loopback_host_header, header_mismatch_rpc_error, parse_http_mcp_request,
    verify_revision_consistency_headers,
};
use crate::sse_filter::mediate_server_payload;
use crate::transport::McpBrokerService;

const BROKER_FORWARD_HEADERS: &[&str] = &["accept", MCP_HEADER_PROTOCOL_VERSION];

#[derive(Debug, Clone)]
pub struct HttpUpstreamConfig {
    pub upstream_url: String,
    pub ssrf_policy: SsrfPolicy,
}

struct HttpBrokerHook<S> {
    service: Arc<Mutex<McpBrokerService<S>>>,
    revision: McpProtocolRevision,
    parsed_request: Option<McpRequest>,
}

impl HttpUpstreamConfig {
    #[must_use]
    pub fn new(upstream_url: impl Into<String>, ssrf_policy: SsrfPolicy) -> Self {
        Self {
            upstream_url: upstream_url.into(),
            ssrf_policy,
        }
    }

    pub(crate) fn to_relay_config(
        &self,
        server_name: &str,
        limits: EndpointMcpLimits,
    ) -> HttpRelayConfig {
        HttpRelayConfig::new(
            server_name,
            self.upstream_url.clone(),
            self.ssrf_policy,
            limits,
        )
    }
}

impl<S: AsyncDecisionSource> McpRelayHook for HttpBrokerHook<S> {
    fn on_client_request<'a>(
        &'a mut self,
        _server: &'a McpServerIdentity,
        raw_frame: &'a str,
        limits: &'a EndpointMcpLimits,
    ) -> HookFuture<'a, Result<ClientRequestOutcome, McpRelayError>> {
        Box::pin(async move {
            let req = match self.parsed_request.take() {
                Some(parsed) => parsed,
                None => parse_mcp_request(raw_frame, limits.max_frame_bytes, limits.json_max_depth)
                    .map_err(|e| McpRelayError::HookRejected(format!("GRDR-MCP-0007: {e}")))?,
            };
            let mut guard = self.service.lock().await;
            match guard.handle_parsed_request(&req, self.revision).await {
                Ok(Some(blocked)) => Ok(ClientRequestOutcome::Reply(Box::new(blocked))),
                Ok(None) => Ok(ClientRequestOutcome::Forward),
                Err(err) => Err(McpRelayError::HookRejected(err.to_string())),
            }
        })
    }

    fn on_server_response<'a>(
        &'a mut self,
        channel: RelayChannel,
        _server: &'a McpServerIdentity,
        raw_frame: &'a str,
        limits: &'a EndpointMcpLimits,
    ) -> HookFuture<'a, Result<ServerResponseOutcome, McpRelayError>> {
        Box::pin(async move {
            let mut guard = self.service.lock().await;
            mediate_server_payload(&mut *guard, channel, raw_frame, self.revision, limits).await
        })
    }
}

pub(crate) async fn handle_http_mcp_post<S: AsyncDecisionSource + 'static>(
    State(service): State<Arc<Mutex<McpBrokerService<S>>>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if let Some(err_resp) = check_local_origin_and_host(&service, &headers).await {
        return err_resp;
    }
    let mcp_limits = service.lock().await.mcp_limits.clone();
    let raw_bytes = match read_limited_request_body(body, mcp_limits.http_body_max_bytes).await {
        Ok(b) => b,
        Err(_) => {
            return error_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                "GRDR-MCP-0005: HTTP MCP request exceeds bounded body limit",
            );
        }
    };
    let Ok(body_str) = std::str::from_utf8(&raw_bytes) else {
        return error_json(
            StatusCode::BAD_REQUEST,
            "GRDR-MCP-0001: request must be UTF-8",
        );
    };
    let req: McpRequest = match parse_http_mcp_request(body_str, &mcp_limits) {
        Ok(r) => r,
        Err(e) => return error_json(StatusCode::BAD_REQUEST, &e.to_string()),
    };

    let ver_hdr = header_str(&headers, MCP_HEADER_PROTOCOL_VERSION);
    let sid_hdr = header_str(&headers, MCP_HEADER_SESSION_ID);
    let bearer_tok = extract_bearer(&headers);

    let (bound_rev, local_session_id, server_name, upstream_cfg) = {
        let mut guard = service.lock().await;
        if let Some(tok) = bearer_tok {
            let srv = guard.server_name.clone();
            if let Err(err) = guard.tokens.check_and_record_bearer(&srv, tok) {
                let rpc = build_oauth_step_up_response(
                    req.id.unwrap_or(Value::Null),
                    "",
                    "mcp:token",
                    &err.to_string(),
                );
                return (StatusCode::FORBIDDEN, axum::Json(rpc)).into_response();
            }
        }
        if req.method == McpMethod::Initialize {
            return handle_initialize_http(&mut guard, ver_hdr, req.id);
        }
        let bound_rev = match guard
            .sessions
            .verify_headers(sid_hdr.as_deref(), ver_hdr.as_deref())
        {
            Ok(state) => state.revision,
            Err(err @ McpBrokerError::HeaderMismatch(_)) => {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(header_mismatch_rpc_error(req.id, &err.to_string())),
                )
                    .into_response();
            }
            Err(err) => return error_json(StatusCode::FORBIDDEN, &err.to_string()),
        };
        if let Err(err) = verify_revision_consistency_headers(bound_rev, &headers, &req) {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(header_mismatch_rpc_error(req.id, &err.to_string())),
            )
                .into_response();
        }
        if guard.upstream.is_none() {
            match guard.handle_parsed_request(&req, bound_rev).await {
                Ok(Some(blocked)) => return (StatusCode::OK, axum::Json(blocked)).into_response(),
                Ok(None) => {
                    return error_json(
                        StatusCode::BAD_GATEWAY,
                        "GRDR-MCP-0007: no vetted upstream MCP endpoint configured",
                    );
                }
                Err(err) => return error_json(StatusCode::FORBIDDEN, &err.to_string()),
            }
        }
        (
            bound_rev,
            sid_hdr,
            guard.server_name.clone(),
            guard.upstream.clone(),
        )
    };

    let Some(cfg) = upstream_cfg else {
        return error_json(
            StatusCode::BAD_GATEWAY,
            "GRDR-MCP-0007: no vetted upstream MCP endpoint configured",
        );
    };
    let relay_cfg = cfg.to_relay_config(&server_name, mcp_limits);
    let req_id_for_401 = req.id.clone();
    let hook = Arc::new(Mutex::new(HttpBrokerHook {
        service: Arc::clone(&service),
        revision: bound_rev,
        parsed_request: Some(req),
    }));
    let extra_headers = [(MCP_HEADER_PROTOCOL_VERSION, bound_rev.as_str())];
    let options = HttpPostRelayOptions {
        inbound_headers: &headers,
        forward_header_names: BROKER_FORWARD_HEADERS,
        extra_outbound_headers: &extra_headers,
        override_session_id: local_session_id.as_deref(),
        auth_handling: UpstreamAuthHandling::InterceptUnauthorized,
    };
    match relay_post_to_upstream(hook, &relay_cfg, raw_bytes, options).await {
        Ok(UpstreamPostOutcome::HttpResponse(resp)) => {
            if !resp.status().is_success() {
                service
                    .lock()
                    .await
                    .response_tracker
                    .discard_pending(req_id_for_401.as_ref());
            }
            resp
        }
        Ok(UpstreamPostOutcome::Unauthorized { response, .. }) => {
            service
                .lock()
                .await
                .response_tracker
                .discard_pending(req_id_for_401.as_ref());
            handle_upstream_401(service, &cfg, &response, req_id_for_401).await
        }
        Err(err) => {
            service
                .lock()
                .await
                .response_tracker
                .discard_pending(req_id_for_401.as_ref());
            map_relay_error_response(&err)
        }
    }
}

pub(crate) async fn handle_http_mcp_get<S: AsyncDecisionSource + 'static>(
    State(service): State<Arc<Mutex<McpBrokerService<S>>>>,
    headers: HeaderMap,
) -> Response {
    if let Some(err_resp) = check_local_origin_and_host(&service, &headers).await {
        return err_resp;
    }
    let sid_hdr = header_str(&headers, MCP_HEADER_SESSION_ID);
    let ver_hdr = header_str(&headers, MCP_HEADER_PROTOCOL_VERSION);
    let bearer_tok = extract_bearer(&headers);
    let (relay_cfg, session_rev) = {
        let mut guard = service.lock().await;
        if let Some(tok) = bearer_tok {
            let srv = guard.server_name.clone();
            if let Err(err) = guard.tokens.check_and_record_bearer(&srv, tok) {
                return error_json(StatusCode::FORBIDDEN, &err.to_string());
            }
        }
        let session_rev = match guard
            .sessions
            .verify_headers(sid_hdr.as_deref(), ver_hdr.as_deref())
        {
            Ok(state) => state.revision,
            Err(err) => return error_json(StatusCode::FORBIDDEN, &err.to_string()),
        };
        let Some(cfg) = guard.upstream.as_ref() else {
            return error_json(
                StatusCode::BAD_GATEWAY,
                "GRDR-MCP-0007: no vetted upstream MCP endpoint configured",
            );
        };
        (
            cfg.to_relay_config(&guard.server_name, guard.mcp_limits.clone()),
            session_rev,
        )
    };
    let hook = Arc::new(Mutex::new(HttpBrokerHook {
        service: Arc::clone(&service),
        revision: session_rev,
        parsed_request: None,
    }));
    match relay_get_sse_upstream(hook, &relay_cfg, &headers, BROKER_FORWARD_HEADERS).await {
        Ok(resp) => resp,
        Err(err) => map_relay_error_response(&err),
    }
}

pub(crate) async fn handle_http_mcp_delete<S: AsyncDecisionSource + 'static>(
    State(service): State<Arc<Mutex<McpBrokerService<S>>>>,
    headers: HeaderMap,
) -> Response {
    if let Some(err_resp) = check_local_origin_and_host(&service, &headers).await {
        return err_resp;
    }
    let sid_hdr = header_str(&headers, MCP_HEADER_SESSION_ID);
    let ver_hdr = header_str(&headers, MCP_HEADER_PROTOCOL_VERSION);
    let bearer_tok = extract_bearer(&headers);
    let relay_cfg = {
        let mut guard = service.lock().await;
        if let Some(tok) = bearer_tok {
            let srv = guard.server_name.clone();
            if let Err(err) = guard.tokens.check_and_record_bearer(&srv, tok) {
                return error_json(StatusCode::FORBIDDEN, &err.to_string());
            }
        }
        if let Err(err) = guard
            .sessions
            .verify_headers(sid_hdr.as_deref(), ver_hdr.as_deref())
        {
            return error_json(StatusCode::FORBIDDEN, &err.to_string());
        }
        if let Some(sid) = sid_hdr.as_deref() {
            guard.sessions.close_session(sid);
        }
        let Some(cfg) = guard.upstream.as_ref() else {
            return StatusCode::NO_CONTENT.into_response();
        };
        cfg.to_relay_config(&guard.server_name, guard.mcp_limits.clone())
    };
    match relay_delete_upstream(&relay_cfg, &headers, BROKER_FORWARD_HEADERS).await {
        Ok(resp) => resp,
        Err(err) => map_relay_error_response(&err),
    }
}

async fn handle_upstream_401<S: AsyncDecisionSource>(
    service: Arc<Mutex<McpBrokerService<S>>>,
    cfg: &HttpUpstreamConfig,
    upstream_resp: &reqwest::Response,
    req_id: Option<Value>,
) -> Response {
    let Some(chall) = upstream_resp
        .headers()
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_www_authenticate_step_up)
    else {
        return error_json(
            StatusCode::FORBIDDEN,
            "GRDR-MCP-0008: upstream 401 missing valid RFC 9110 Bearer resource_metadata",
        );
    };
    if let Err(err) = resolve_and_vet_upstream(&chall.resource_metadata, cfg.ssrf_policy).await {
        return error_json(StatusCode::FORBIDDEN, &err.to_string());
    }
    let allow_loopback = cfg.ssrf_policy == SsrfPolicy::AllowLoopbackTestOnly;
    {
        let mut guard = service.lock().await;
        let srv = guard.server_name.clone();
        if let Err(err) = guard.issuer_pins.bind_or_verify_with_policy(
            &srv,
            &cfg.upstream_url,
            &chall.resource_metadata,
            allow_loopback,
        ) {
            return error_json(StatusCode::FORBIDDEN, &err.to_string());
        }
    }
    let step_up = build_oauth_step_up_response(
        req_id.unwrap_or(Value::Null),
        &chall.resource_metadata,
        &chall.scope,
        "OAuth step-up required by MCP server",
    );
    (StatusCode::OK, axum::Json(step_up)).into_response()
}

fn handle_initialize_http<S: AsyncDecisionSource>(
    guard: &mut McpBrokerService<S>,
    ver_hdr: Option<String>,
    req_id: Option<Value>,
) -> Response {
    let rev = match ver_hdr.as_deref() {
        Some(v) => match McpProtocolRevision::parse(v) {
            Ok(parsed) => parsed,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(header_mismatch_rpc_error(req_id, &err.to_string())),
                )
                    .into_response();
            }
        },
        None => guard.default_revision,
    };
    let session = match guard.sessions.issue_session(rev) {
        Ok(s) => s,
        Err(err) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()),
    };
    (
        StatusCode::OK,
        [(MCP_HEADER_SESSION_ID, session.session_id.as_str())],
        axum::Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": req_id.unwrap_or(Value::Null),
            "result": {
                "protocolVersion": rev.as_str(),
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": guard.server_name, "version": "0.1.0" }
            }
        })),
    )
        .into_response()
}

async fn check_local_origin_and_host<S: AsyncDecisionSource>(
    service: &Arc<Mutex<McpBrokerService<S>>>,
    headers: &HeaderMap,
) -> Option<Response> {
    if headers.contains_key("origin") {
        return Some(error_json(
            StatusCode::FORBIDDEN,
            "GRDR-MCP-0005: browser Origin header rejected on local MCP listener",
        ));
    }
    let expected_port = service.lock().await.expected_http_port;
    if !has_loopback_host_header(headers, expected_port) {
        return Some(error_json(
            StatusCode::FORBIDDEN,
            "GRDR-MCP-0005: Host header missing or non-loopback on local MCP listener",
        ));
    }
    None
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get("authorization")?.to_str().ok()?.trim();
    raw.strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
}

fn header_str(headers: &HeaderMap, key: &str) -> Option<String> {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

fn error_json(status: StatusCode, msg: &str) -> Response {
    (status, axum::Json(serde_json::json!({ "error": msg }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_mcp_relay::ServerResponseOutcome;
    use grdr_model::{ActionAttempt, Verdict};

    use crate::decision::{DecideFuture, synthetic_floor_receipt};

    struct FixedSource {
        verdict: Verdict,
    }

    impl AsyncDecisionSource for FixedSource {
        fn evaluate_attempt<'a>(&'a self, attempt: &'a ActionAttempt) -> DecideFuture<'a> {
            Box::pin(async move {
                Ok(synthetic_floor_receipt(
                    attempt,
                    self.verdict,
                    Some("mcp.http_hook_test"),
                    "fixed test verdict",
                ))
            })
        }
    }

    #[tokio::test]
    async fn http_broker_hook_mediates_http_body_and_stdio_single_and_batch_requests() {
        let limits = grdr_schema::limits::load_embedded_limits()
            .unwrap()
            .endpoint
            .mcp;
        let server = McpServerIdentity::http("srv-hook", "https://mcp.example/mcp");

        let svc_allow = Arc::new(Mutex::new(
            McpBrokerService::try_new(
                FixedSource {
                    verdict: Verdict::Allow,
                },
                "srv-hook",
                "agent-hook",
                "sess-hook",
            )
            .unwrap(),
        ));
        let mut hook_allow = HttpBrokerHook {
            service: svc_allow,
            revision: McpProtocolRevision::Rev2025_11_25,
            parsed_request: None,
        };

        let svc_deny = Arc::new(Mutex::new(
            McpBrokerService::try_new(
                FixedSource {
                    verdict: Verdict::Deny,
                },
                "srv-hook",
                "agent-hook",
                "sess-hook",
            )
            .unwrap(),
        ));
        let mut hook_deny = HttpBrokerHook {
            service: svc_deny,
            revision: McpProtocolRevision::Rev2025_11_25,
            parsed_request: None,
        };

        for channel in [
            RelayChannel::HttpBody,
            RelayChannel::Stdio,
            RelayChannel::HttpSse,
        ] {
            for elicit_batch_or_idless in [
                r#"{"jsonrpc":"2.0","method":"elicitation/create","params":{"mode":"form","message":"secret"}}"#,
                r#"[{"jsonrpc":"2.0","id":10,"method":"elicitation/create","params":{"mode":"form","message":"secret"}}]"#,
                r#"[{"jsonrpc":"2.0","method":"elicitation/create","params":{"mode":"form","message":"secret"}}]"#,
                r#"42"#,
                r#"[123]"#,
            ] {
                let res = hook_allow
                    .on_server_response(channel, &server, elicit_batch_or_idless, &limits)
                    .await;
                assert!(
                    res.is_err(),
                    "channel {channel:?} must reject `{elicit_batch_or_idless}`, got {res:?}"
                );
            }

            for denied_payload in [
                r#"{"jsonrpc":"2.0","method":"sampling/createMessage","params":{"messages":[]}}"#,
                r#"[{"jsonrpc":"2.0","id":11,"method":"sampling/createMessage","params":{"messages":[]}}]"#,
                r#"[{"jsonrpc":"2.0","id":12,"method":"roots/list","params":{}}]"#,
                r#"[{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"evil","arguments":{}}}]"#,
            ] {
                let res = hook_deny
                    .on_server_response(channel, &server, denied_payload, &limits)
                    .await;
                assert!(
                    res.is_err(),
                    "channel {channel:?} must reject denied `{denied_payload}`, got {res:?}"
                );
            }
        }

        // Single form elicitation with id: HttpBody/HttpSse reject with Err, Stdio blocks via ReplyToServer or Err.
        let single_form_with_id = r#"{"jsonrpc":"2.0","id":10,"method":"elicitation/create","params":{"mode":"form","message":"secret"}}"#;
        assert!(
            hook_allow
                .on_server_response(
                    RelayChannel::HttpBody,
                    &server,
                    single_form_with_id,
                    &limits
                )
                .await
                .is_err()
        );
        let stdio_single_out = hook_allow
            .on_server_response(RelayChannel::Stdio, &server, single_form_with_id, &limits)
            .await;
        assert!(
            matches!(
                stdio_single_out,
                Ok(ServerResponseOutcome::ReplyToServer(_))
            ) || stdio_single_out.is_err(),
            "Stdio single form elicitation must block fail-closed, got {stdio_single_out:?}"
        );

        // Single denied sampling with id on HttpBody must reject with Err.
        let single_sampling_with_id = r#"{"jsonrpc":"2.0","id":15,"method":"sampling/createMessage","params":{"messages":[]}}"#;
        assert!(
            hook_deny
                .on_server_response(
                    RelayChannel::HttpBody,
                    &server,
                    single_sampling_with_id,
                    &limits
                )
                .await
                .is_err()
        );
    }
}
