// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Relay hook trait, server identity types, and decision-free call observation records.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use grdr_mcp_proto::{McpMethod, McpResponse};
use grdr_model::eval::sha256_hex;
use grdr_schema::limits::EndpointMcpLimits;

use crate::McpRelayError;

const ARGV_DIGEST_DOMAIN: &[u8] = b"grdr.mcp.argv.v1\0";

pub type HookFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Transport-specific origin identifier paired with the configured server id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum McpTransportIdentity {
    Stdio { argv_digest: String },
    Http { upstream_url: String },
}

/// Server identity attached to every relayed frame and observed MCP call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerIdentity {
    pub server_id: String,
    pub transport: McpTransportIdentity,
}

/// Direction and framing channel on which a server payload arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayChannel {
    Stdio,
    HttpBody,
    HttpSse,
}

/// Whether the relayed client frame decoded cleanly as strict JSON-RPC 2.0 MCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum McpCallParseStatus {
    Parsed,
    Unparsed,
}

/// Decision-free call telemetry record containing zero tool arguments or result text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpObservedCall {
    pub server: McpServerIdentity,
    pub parse_status: McpCallParseStatus,
    pub method: Option<McpMethod>,
    pub tool_name: Option<String>,
    pub tool_digest: Option<String>,
    pub jsonrpc_id: Option<Value>,
    pub request_at: Timestamp,
    pub response_at: Option<Timestamp>,
    pub duration: Option<Duration>,
}

/// Decision returned by `McpRelayHook::on_client_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientRequestOutcome {
    Forward,
    Reply(Box<McpResponse>),
}

/// Decision returned by `McpRelayHook::on_server_response`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerResponseOutcome {
    Forward,
    Replace(String),
    ReplyToServer(Box<McpResponse>),
}

/// Extension point implemented by pass-through observers and enforcing MCP brokers.
pub trait McpRelayHook: Send {
    fn on_client_request<'a>(
        &'a mut self,
        server: &'a McpServerIdentity,
        raw_frame: &'a str,
        limits: &'a EndpointMcpLimits,
    ) -> HookFuture<'a, Result<ClientRequestOutcome, McpRelayError>>;

    fn on_server_response<'a>(
        &'a mut self,
        channel: RelayChannel,
        server: &'a McpServerIdentity,
        raw_frame: &'a str,
        limits: &'a EndpointMcpLimits,
    ) -> HookFuture<'a, Result<ServerResponseOutcome, McpRelayError>>;

    fn on_relay_close<'a>(
        &'a mut self,
        _server: &'a McpServerIdentity,
    ) -> HookFuture<'a, Result<(), McpRelayError>> {
        Box::pin(async { Ok(()) })
    }

    fn on_client_request_aborted(
        &mut self,
        _server: &McpServerIdentity,
        _raw_frame: &str,
        _limits: &EndpointMcpLimits,
    ) {
    }

    fn on_client_request_tracked<'a>(
        &'a mut self,
        server: &'a McpServerIdentity,
        raw_frame: &'a str,
        limits: &'a EndpointMcpLimits,
        _request_token: u64,
    ) -> HookFuture<'a, Result<ClientRequestOutcome, McpRelayError>> {
        self.on_client_request(server, raw_frame, limits)
    }

    fn on_client_request_aborted_tracked(
        &mut self,
        server: &McpServerIdentity,
        raw_frame: &str,
        limits: &EndpointMcpLimits,
        _request_token: u64,
    ) {
        self.on_client_request_aborted(server, raw_frame, limits);
    }

    fn on_relay_drop(&mut self, _server: &McpServerIdentity) {}
}

impl McpServerIdentity {
    #[must_use]
    pub fn stdio(server_id: impl Into<String>, argv: &[String]) -> Self {
        Self {
            server_id: server_id.into(),
            transport: McpTransportIdentity::Stdio {
                argv_digest: stdio_argv_digest(argv),
            },
        }
    }

    #[must_use]
    pub fn http(server_id: impl Into<String>, upstream_url: impl Into<String>) -> Self {
        Self {
            server_id: server_id.into(),
            transport: McpTransportIdentity::Http {
                upstream_url: upstream_url.into(),
            },
        }
    }
}

/// Computes a length-delimited domain-separated SHA-256 digest of wrapped stdio `argv`.
#[must_use]
pub fn stdio_argv_digest(argv: &[String]) -> String {
    let mut encoded = Vec::from(ARGV_DIGEST_DOMAIN);
    for arg in argv {
        let len_bytes = u64::try_from(arg.len()).unwrap_or(u64::MAX).to_le_bytes();
        encoded.extend_from_slice(&len_bytes);
        encoded.extend_from_slice(arg.as_bytes());
    }
    sha256_hex(&encoded)
}
