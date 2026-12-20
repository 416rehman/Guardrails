// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Streamable HTTP router and stdio broker service hooking policy into `grdr-mcp-relay`.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::post;
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncWrite};
use tokio::sync::Mutex;
use uuid::Uuid;

use grdr_broker::BrokerOutcome;
use grdr_core::policy::control_point_caps_without_hold;
use grdr_mcp_proto::{
    McpAttemptContext, McpMethod, McpRequest, McpResponse, ToolDescriptor,
    is_progressive_read_tool, parse_mcp_request, parse_wire_tools_strict, progressive_read_tools,
};
use grdr_mcp_relay::{
    ClientRequestOutcome, HookFuture, McpRelayError, McpRelayHook, McpServerIdentity, RelayChannel,
    ServerResponseOutcome, run_stdio_relay,
};
use grdr_model::{CompiledFloorTable, ControlPoint, McpTransport, TrustedKeyInfo, Verdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_schema::limits::{EndpointMcpLimits, load_embedded_limits};

use crate::McpBrokerError;
use crate::decision::{
    AsyncDecisionSource, MediationEnv, denies_unapproved_tool, mediate_mcp_request_with_controls,
    synthetic_floor_receipt,
};
use crate::egress_controls::McpRuntimeControls;
use crate::http_upstream::{
    HttpUpstreamConfig, handle_http_mcp_delete, handle_http_mcp_get, handle_http_mcp_post,
};
use crate::oauth::{OAuthIssuerPinRegistry, TokenDigestRegistry};
use crate::pinning::PinRegistry;
use crate::revisions::{McpProtocolRevision, McpSessionStore, format_mediated_method_response};
use crate::sse_filter::mediate_server_payload;

pub struct McpBrokerService<S> {
    pub source: S,
    pub pins: PinRegistry,
    pub sessions: McpSessionStore,
    pub server_name: String,
    pub server_argv: Vec<String>,
    pub agent_name: String,
    pub session_id: String,
    pub default_revision: McpProtocolRevision,
    pub mcp_limits: EndpointMcpLimits,
    pub descriptors: BTreeMap<String, ToolDescriptor>,
    pub floor: Option<(CompiledFloorTable, Vec<TrustedKeyInfo>)>,
    pub degraded: bool,
    pub expected_http_port: Option<u16>,
    pub upstream: Option<HttpUpstreamConfig>,
    pub tokens: TokenDigestRegistry,
    pub issuer_pins: OAuthIssuerPinRegistry,
    pub include_progressive_tools: bool,
    pub controls: McpRuntimeControls,
}

impl<S: AsyncDecisionSource> McpBrokerService<S> {
    pub fn try_new(
        source: S,
        server_name: impl Into<String>,
        agent_name: impl Into<String>,
        session_id: impl Into<String>,
    ) -> Result<Self, McpBrokerError> {
        let server_name_str = server_name.into();
        let mcp_limits = load_embedded_limits()
            .map_err(|e| McpBrokerError::FailClosed(format!("embedded limits.toml invalid: {e}")))?
            .endpoint
            .mcp;
        let controls =
            McpRuntimeControls::try_new(control_point_caps_without_hold(ControlPoint::McpBroker))?;
        Ok(Self {
            source,
            pins: PinRegistry::new(),
            sessions: McpSessionStore::new(),
            server_argv: vec![server_name_str.clone()],
            server_name: server_name_str,
            agent_name: agent_name.into(),
            session_id: session_id.into(),
            default_revision: McpProtocolRevision::Rev2025_11_25,
            mcp_limits,
            descriptors: BTreeMap::new(),
            floor: None,
            degraded: false,
            expected_http_port: None,
            upstream: None,
            tokens: TokenDigestRegistry::new(),
            issuer_pins: OAuthIssuerPinRegistry::new(),
            include_progressive_tools: false,
            controls,
        })
    }

    #[must_use]
    pub fn with_upstream(mut self, upstream: HttpUpstreamConfig) -> Self {
        self.upstream = Some(upstream);
        self
    }

    #[must_use]
    pub fn with_progressive_tools(mut self, enabled: bool) -> Self {
        self.include_progressive_tools = enabled;
        self
    }

    #[must_use]
    pub fn with_server_argv(mut self, argv: Vec<String>) -> Self {
        self.server_argv = argv;
        self
    }

    pub fn record_tools_list(&mut self, tools: &[ToolDescriptor]) -> Result<Value, McpBrokerError> {
        let mut combined = tools.to_vec();
        if self.include_progressive_tools {
            for ptool in progressive_read_tools() {
                if !combined.iter().any(|t| t.name == ptool.name) {
                    combined.push(ptool);
                }
            }
        }
        let inspected = self.pins.inspect_tools_list(&self.server_name, &combined)?;
        for tool in &inspected.allowed_tools {
            self.descriptors.insert(tool.name.clone(), tool.clone());
        }
        Ok(serde_json::json!({
            "tools": inspected.allowed_tools,
            "_meta": {
                "grdr/manifest_hash": inspected.manifest_hash,
                "grdr/manifest_pinned": inspected.manifest_pinned,
                "grdr/blocked_count": inspected.blocked_tools.len()
            }
        }))
    }

    pub async fn handle_jsonrpc_request(
        &mut self,
        raw_line: &str,
        revision: McpProtocolRevision,
    ) -> Result<Option<McpResponse>, McpBrokerError> {
        let req = parse_mcp_request(
            raw_line,
            self.mcp_limits.max_frame_bytes,
            self.mcp_limits.json_max_depth,
        )
        .map_err(|e| McpBrokerError::Transport(e.to_string()))?;
        self.handle_parsed_request(&req, revision).await
    }

    pub async fn handle_parsed_request(
        &mut self,
        req: &McpRequest,
        revision: McpProtocolRevision,
    ) -> Result<Option<McpResponse>, McpBrokerError> {
        let ctx = self.attempt_context()?;
        if self.include_progressive_tools
            && req.method == McpMethod::ToolsCall
            && req
                .tool_name
                .as_deref()
                .is_some_and(is_progressive_read_tool)
        {
            self.ensure_progressive_descriptors();
        }
        let desc = req
            .tool_name
            .as_deref()
            .and_then(|name| self.descriptors.get(name));
        let floor_ref = self
            .floor
            .as_ref()
            .map(|(table, keys)| (table, keys.as_slice()));

        let env = MediationEnv {
            transport: self.transport(),
            floor: floor_ref,
            controls: Some(&self.controls),
        };
        match mediate_mcp_request_with_controls(&self.source, &self.pins, req, desc, &ctx, env)
            .await
        {
            Ok(res) => {
                self.degraded = res.degraded;
                match res.outcome {
                    BrokerOutcome::Forward => Ok(None),
                    BrokerOutcome::Ask { receipt, .. } | BrokerOutcome::Block { receipt, .. } => {
                        Ok(Some(format_mediated_method_response(
                            req.id.clone(),
                            &req.method,
                            revision,
                            &receipt,
                            res.manifest_pinned,
                            res.degraded,
                        )))
                    }
                }
            }
            Err(err) => {
                let attempt = grdr_mcp_proto::mcp_call_to_attempt(req, &ctx)
                    .map_err(|e| McpBrokerError::Transport(e.to_string()))?;
                let receipt = synthetic_floor_receipt(
                    &attempt,
                    Verdict::Deny,
                    Some("mcp.broker-error"),
                    &err.to_string(),
                );
                Ok(Some(format_mediated_method_response(
                    req.id.clone(),
                    &req.method,
                    revision,
                    &receipt,
                    false,
                    self.degraded,
                )))
            }
        }
    }

    fn attempt_context(&self) -> Result<McpAttemptContext, McpBrokerError> {
        let now = SystemClock::new()
            .now_wall()
            .map_err(|e| McpBrokerError::FailClosed(format!("wall clock unavailable: {e}")))?;
        Ok(McpAttemptContext {
            attempt_id: format!("att_{}", Uuid::now_v7().simple()),
            session_id: self.session_id.clone(),
            device_id: "dev-local".into(),
            device_name: "local-host".into(),
            agent_name: self.agent_name.clone(),
            server_name: self.server_name.clone(),
            timestamp: now,
        })
    }

    fn transport(&self) -> McpTransport {
        if self.upstream.is_some() {
            McpTransport::Http
        } else {
            McpTransport::Stdio
        }
    }

    /// Removes tools outside the approved manifest from a recorded `tools/list` result when
    /// policy denies calling them, so the agent is offered only what it may use.
    async fn hide_denied_unapproved_tools(&self, result: &mut Value) -> Result<(), McpBrokerError> {
        let Some(tools) = result.get("tools").and_then(Value::as_array) else {
            return Ok(());
        };
        let is_unapproved = |tool: &Value| {
            tool.get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| !self.pins.is_tool_approved(&self.server_name, name))
        };
        let Some(sample) = tools
            .iter()
            .find(|tool| is_unapproved(tool))
            .and_then(|tool| tool.get("name"))
            .and_then(Value::as_str)
        else {
            return Ok(());
        };
        let ctx = self.attempt_context()?;
        if !denies_unapproved_tool(&self.source, &self.pins, &ctx, self.transport(), sample).await {
            return Ok(());
        }
        let Some(tools) = result.get_mut("tools").and_then(Value::as_array_mut) else {
            return Ok(());
        };
        let before = tools.len();
        tools.retain(|tool| !is_unapproved(tool));
        let hidden = before.saturating_sub(tools.len());
        if let Some(meta) = result.get_mut("_meta").and_then(Value::as_object_mut) {
            meta.insert("grdr/unapproved_hidden_count".into(), hidden.into());
        }
        Ok(())
    }

    fn ensure_progressive_descriptors(&mut self) {
        for tool in progressive_read_tools() {
            self.descriptors.entry(tool.name.clone()).or_insert(tool);
        }
    }
}

impl<S: AsyncDecisionSource> McpRelayHook for McpBrokerService<S> {
    fn on_client_request<'a>(
        &'a mut self,
        _server: &'a McpServerIdentity,
        raw_frame: &'a str,
        _limits: &'a EndpointMcpLimits,
    ) -> HookFuture<'a, Result<ClientRequestOutcome, McpRelayError>> {
        Box::pin(async move {
            let trimmed = raw_frame.trim();
            if trimmed.is_empty() {
                return Ok(ClientRequestOutcome::Forward);
            }
            let rev = self.default_revision;
            match self.handle_jsonrpc_request(trimmed, rev).await {
                Ok(Some(reply)) => Ok(ClientRequestOutcome::Reply(Box::new(reply))),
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
            let rev = self.default_revision;
            mediate_server_payload(self, channel, raw_frame, rev, limits).await
        })
    }
}

pub async fn mediate_stdio_lines<S, R1, W1, R2, W2>(
    service: &mut McpBrokerService<S>,
    client_in: R1,
    client_out: W1,
    child_in: W2,
    child_out: R2,
) -> Result<(), McpBrokerError>
where
    S: AsyncDecisionSource,
    R1: AsyncBufRead + Unpin,
    W1: AsyncWrite + Unpin,
    R2: AsyncBufRead + Unpin,
    W2: AsyncWrite + Unpin,
{
    let server = McpServerIdentity::stdio(&service.server_name, &service.server_argv);
    let limits = service.mcp_limits.clone();
    run_stdio_relay(
        service, &server, &limits, client_in, client_out, child_in, child_out,
    )
    .await
    .map_err(|e| McpBrokerError::Transport(e.to_string()))
}

pub(crate) async fn filter_tools_list_rpc_value<S: AsyncDecisionSource>(
    service: &mut McpBrokerService<S>,
    val: &mut Value,
) -> Result<bool, McpBrokerError> {
    let Some(tools_val) = val.get("result").and_then(|r| r.get("tools")) else {
        return Ok(false);
    };
    let tools = parse_wire_tools_strict(tools_val).map_err(|e| {
        McpBrokerError::Transport(format!("malformed tools/list descriptor payload: {e}"))
    })?;

    let mut filtered_result = service.record_tools_list(&tools)?;
    service
        .hide_denied_unapproved_tools(&mut filtered_result)
        .await?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("result".into(), filtered_result);
    }
    Ok(true)
}

pub fn build_http_router<S: AsyncDecisionSource + 'static>(
    service: Arc<Mutex<McpBrokerService<S>>>,
) -> Router {
    let body_limit = service
        .try_lock()
        .ok()
        .map(|g| g.mcp_limits.http_body_max_bytes)
        .unwrap_or_else(|| {
            load_embedded_limits().map_or(0, |limits| limits.endpoint.mcp.http_body_max_bytes)
        });
    Router::new()
        .route(
            "/mcp",
            post(handle_http_mcp_post::<S>)
                .get(handle_http_mcp_get::<S>)
                .delete(handle_http_mcp_delete::<S>),
        )
        .layer(DefaultBodyLimit::max(body_limit))
        .with_state(service)
}
