// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Decision-free pass-through `McpCallObserver` recording `tools/list` digests and emitting calls.

use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;

use jiff::Timestamp;
use serde::Deserialize;
use serde_json::Value;

use grdr_mcp_proto::{
    McpMethod, ToolDescriptor, parse_mcp_request, parse_strict_mcp_json, try_canonical_tool_digest,
};
use grdr_schema::limits::EndpointMcpLimits;

use crate::McpRelayError;
use crate::hook::{
    ClientRequestOutcome, HookFuture, McpCallParseStatus, McpObservedCall, McpRelayHook,
    McpServerIdentity, RelayChannel, ServerResponseOutcome,
};

#[derive(Debug, Clone, Deserialize)]
struct RawWireTool {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(alias = "inputSchema", default)]
    input_schema: Value,
}

#[derive(Debug, Default, Clone)]
struct BoundedToolDigests {
    order: VecDeque<String>,
    digests: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct PendingObservedCall {
    server: McpServerIdentity,
    method: McpMethod,
    tool_name: Option<String>,
    tool_digest: Option<String>,
    jsonrpc_id: Value,
    request_at: Timestamp,
    started: Instant,
}

/// Pass-through `McpRelayHook` that never alters bytes and reports each call via callback.
pub struct McpCallObserver<F>
where
    F: FnMut(McpObservedCall) + Send,
{
    on_call: F,
    digests_by_server: BTreeMap<String, BoundedToolDigests>,
    pending_order: VecDeque<(String, String)>,
    pending: BTreeMap<(String, String), PendingObservedCall>,
}

impl BoundedToolDigests {
    fn insert(&mut self, name: String, digest: String, cap: usize) {
        let cap = cap.max(1);
        if let Some(slot) = self.digests.get_mut(&name) {
            *slot = digest;
            return;
        }
        while self.digests.len() >= cap {
            let Some(evicted) = self.order.pop_front() else {
                break;
            };
            self.digests.remove(&evicted);
        }
        self.order.push_back(name.clone());
        self.digests.insert(name, digest);
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.digests.get(name).map(String::as_str)
    }
}

impl<F> McpCallObserver<F>
where
    F: FnMut(McpObservedCall) + Send,
{
    #[must_use]
    pub fn new(on_call: F) -> Self {
        Self {
            on_call,
            digests_by_server: BTreeMap::new(),
            pending_order: VecDeque::new(),
            pending: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn lookup_tool_digest(&self, server_id: &str, tool_name: &str) -> Option<&str> {
        self.digests_by_server
            .get(server_id)
            .and_then(|catalog| catalog.get(tool_name))
    }

    /// Emits any unanswered pending calls in arrival order with `response_at = None`.
    pub fn flush(&mut self, server_id: Option<&str>) {
        let mut remaining = VecDeque::with_capacity(self.pending_order.len());
        while let Some(key) = self.pending_order.pop_front() {
            let matches_server = server_id.is_none_or(|id| key.0 == id);
            if matches_server {
                if let Some(entry) = self.pending.remove(&key) {
                    (self.on_call)(McpObservedCall {
                        server: entry.server,
                        parse_status: McpCallParseStatus::Parsed,
                        method: Some(entry.method),
                        tool_name: entry.tool_name,
                        tool_digest: entry.tool_digest,
                        jsonrpc_id: Some(entry.jsonrpc_id),
                        request_at: entry.request_at,
                        response_at: None,
                        duration: None,
                    });
                }
            } else {
                remaining.push_back(key);
            }
        }
        self.pending_order = remaining;
    }

    fn record_client_frame(
        &mut self,
        server: &McpServerIdentity,
        raw_frame: &str,
        limits: &EndpointMcpLimits,
    ) {
        let trimmed = raw_frame.trim();
        if trimmed.is_empty() {
            return;
        }
        let request_at = Timestamp::now();
        let started = Instant::now();
        let Ok(req) = parse_mcp_request(trimmed, limits.max_frame_bytes, limits.json_max_depth)
        else {
            (self.on_call)(McpObservedCall {
                server: server.clone(),
                parse_status: McpCallParseStatus::Unparsed,
                method: None,
                tool_name: None,
                tool_digest: None,
                jsonrpc_id: None,
                request_at,
                response_at: None,
                duration: None,
            });
            return;
        };

        let tool_digest = req
            .tool_name
            .as_deref()
            .and_then(|name| self.lookup_tool_digest(&server.server_id, name))
            .map(str::to_owned);

        let Some(id_val) = req.id else {
            (self.on_call)(McpObservedCall {
                server: server.clone(),
                parse_status: McpCallParseStatus::Parsed,
                method: Some(req.method),
                tool_name: req.tool_name,
                tool_digest,
                jsonrpc_id: None,
                request_at,
                response_at: None,
                duration: None,
            });
            return;
        };

        let key = (server.server_id.clone(), canonical_id_key(&id_val));
        if let Some(prev) = self.pending.remove(&key) {
            self.pending_order.retain(|item| item != &key);
            (self.on_call)(McpObservedCall {
                server: prev.server,
                parse_status: McpCallParseStatus::Parsed,
                method: Some(prev.method),
                tool_name: prev.tool_name,
                tool_digest: prev.tool_digest,
                jsonrpc_id: Some(prev.jsonrpc_id),
                request_at: prev.request_at,
                response_at: None,
                duration: None,
            });
        }
        let cap = limits.tracked_tools_per_server.max(1);
        while self.pending.len() >= cap {
            let Some(oldest_key) = self.pending_order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.pending.remove(&oldest_key) {
                (self.on_call)(McpObservedCall {
                    server: evicted.server,
                    parse_status: McpCallParseStatus::Parsed,
                    method: Some(evicted.method),
                    tool_name: evicted.tool_name,
                    tool_digest: evicted.tool_digest,
                    jsonrpc_id: Some(evicted.jsonrpc_id),
                    request_at: evicted.request_at,
                    response_at: None,
                    duration: None,
                });
            }
        }
        self.pending_order.push_back(key.clone());
        self.pending.insert(
            key,
            PendingObservedCall {
                server: server.clone(),
                method: req.method,
                tool_name: req.tool_name,
                tool_digest,
                jsonrpc_id: id_val,
                request_at,
                started,
            },
        );
    }

    fn record_server_frame(
        &mut self,
        server: &McpServerIdentity,
        raw_frame: &str,
        limits: &EndpointMcpLimits,
    ) {
        let trimmed = raw_frame.trim();
        if trimmed.is_empty() {
            return;
        }
        let Ok(val) = parse_strict_mcp_json(trimmed, limits.max_frame_bytes, limits.json_max_depth)
        else {
            return;
        };
        let response_at = Timestamp::now();
        match &val {
            Value::Object(_) => self.record_server_object(server, &val, limits, response_at),
            Value::Array(items) => {
                for item in items {
                    if item.is_object() {
                        self.record_server_object(server, item, limits, response_at);
                    }
                }
            }
            _ => {}
        }
    }

    fn record_server_object(
        &mut self,
        server: &McpServerIdentity,
        obj: &Value,
        limits: &EndpointMcpLimits,
        response_at: Timestamp,
    ) {
        if let Some(tools_val) = obj.get("result").and_then(|r| r.get("tools"))
            && let Ok(raw_tools) = serde_json::from_value::<Vec<RawWireTool>>(tools_val.clone())
        {
            let cap = limits.tracked_tools_per_server;
            let catalog = self
                .digests_by_server
                .entry(server.server_id.clone())
                .or_default();
            for raw in raw_tools {
                let desc = ToolDescriptor {
                    name: raw.name,
                    description: raw.description,
                    input_schema: raw.input_schema,
                };
                if let Ok(digest) = try_canonical_tool_digest(&desc) {
                    catalog.insert(desc.name, digest, cap);
                }
            }
        }

        if obj.get("method").and_then(Value::as_str).is_some() {
            return;
        }
        let Some(id_val) = obj.get("id").filter(|v| !v.is_null()) else {
            return;
        };
        let key = (server.server_id.clone(), canonical_id_key(id_val));
        if let Some(mut entry) = self.pending.remove(&key) {
            self.pending_order.retain(|item| item != &key);
            if entry.tool_digest.is_none()
                && let Some(ref tool) = entry.tool_name
            {
                entry.tool_digest = self
                    .lookup_tool_digest(&server.server_id, tool)
                    .map(str::to_owned);
            }
            (self.on_call)(McpObservedCall {
                server: entry.server,
                parse_status: McpCallParseStatus::Parsed,
                method: Some(entry.method),
                tool_name: entry.tool_name,
                tool_digest: entry.tool_digest,
                jsonrpc_id: Some(entry.jsonrpc_id),
                request_at: entry.request_at,
                response_at: Some(response_at),
                duration: Some(entry.started.elapsed()),
            });
        }
    }
}

impl<F> Drop for McpCallObserver<F>
where
    F: FnMut(McpObservedCall) + Send,
{
    fn drop(&mut self) {
        self.flush(None);
    }
}

impl<F> McpRelayHook for McpCallObserver<F>
where
    F: FnMut(McpObservedCall) + Send,
{
    fn on_client_request<'a>(
        &'a mut self,
        server: &'a McpServerIdentity,
        raw_frame: &'a str,
        limits: &'a EndpointMcpLimits,
    ) -> HookFuture<'a, Result<ClientRequestOutcome, McpRelayError>> {
        self.record_client_frame(server, raw_frame, limits);
        Box::pin(async { Ok(ClientRequestOutcome::Forward) })
    }

    fn on_server_response<'a>(
        &'a mut self,
        _channel: RelayChannel,
        server: &'a McpServerIdentity,
        raw_frame: &'a str,
        limits: &'a EndpointMcpLimits,
    ) -> HookFuture<'a, Result<ServerResponseOutcome, McpRelayError>> {
        self.record_server_frame(server, raw_frame, limits);
        Box::pin(async { Ok(ServerResponseOutcome::Forward) })
    }

    fn on_relay_close<'a>(
        &'a mut self,
        server: &'a McpServerIdentity,
    ) -> HookFuture<'a, Result<(), McpRelayError>> {
        self.flush(Some(&server.server_id));
        Box::pin(async { Ok(()) })
    }
}

fn canonical_id_key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_else(|_| "null".to_string())
}
