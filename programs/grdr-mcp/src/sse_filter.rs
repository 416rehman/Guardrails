// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared server-to-client JSON-RPC mediation across MCP stdio, HTTP body, and SSE streams.

use serde_json::{Value, json};

use grdr_core::analyze::mcp_content::scan_mcp_response_content;
use grdr_mcp_proto::{
    McpRequest, McpResponse, McpRpcError, McpServerPayloadHandler, MediationFuture,
    ServerMethodDecision, ServerPayloadError, ServerPayloadErrorKind, ServerPayloadOutcome,
    mediate_server_json_payload,
};
use grdr_mcp_relay::{McpRelayError, RelayChannel, ServerResponseOutcome};
use grdr_schema::limits::EndpointMcpLimits;

use crate::decision::AsyncDecisionSource;
use crate::response_scan::{McpResponseObservation, sanitize_source_label};
use crate::revisions::McpProtocolRevision;
use crate::transport::{McpBrokerService, filter_tools_list_rpc_value};

struct BrokerPayloadHandler<'s, S> {
    service: &'s mut McpBrokerService<S>,
    channel: RelayChannel,
    revision: McpProtocolRevision,
}

impl<S: AsyncDecisionSource> McpServerPayloadHandler for BrokerPayloadHandler<'_, S> {
    fn reject_non_url_elicitation(&mut self, req: &McpRequest) -> ServerMethodDecision {
        let reply = (self.channel == RelayChannel::Stdio)
            .then(|| req.id.clone())
            .flatten()
            .map(|id| Box::new(form_elicitation_reject_error(id)));
        ServerMethodDecision::Reject {
            reason: format!(
                "GRDR-MCP-0003: non-URL MCP elicitation/create rejected on {:?}",
                self.channel
            ),
            reply,
        }
    }

    fn mediate_server_request<'a>(
        &'a mut self,
        req: &'a McpRequest,
    ) -> MediationFuture<'a, Result<ServerMethodDecision, ServerPayloadError>> {
        Box::pin(async move {
            match self.service.handle_parsed_request(req, self.revision).await {
                Ok(None) => Ok(ServerMethodDecision::Forward),
                Ok(Some(blocked)) => {
                    let reply = (self.channel == RelayChannel::Stdio && req.id.is_some())
                        .then(|| Box::new(blocked));
                    Ok(ServerMethodDecision::Reject {
                        reason: format!(
                            "GRDR-MCP-0003: server-initiated MCP {:?} method {:?} denied by policy",
                            self.channel, req.method
                        ),
                        reply,
                    })
                }
                Err(err) => Err(ServerPayloadError::policy(format!(
                    "GRDR-MCP-0003: server-initiated MCP {:?} mediation failed: {err}",
                    self.channel
                ))),
            }
        })
    }

    fn filter_tools_list<'a>(
        &'a mut self,
        rpc_obj: &'a mut Value,
    ) -> MediationFuture<'a, Result<bool, ServerPayloadError>> {
        Box::pin(async move {
            filter_tools_list_rpc_value(self.service, rpc_obj)
                .map_err(|e| ServerPayloadError::malformed(e.to_string()))
        })
    }

    fn inspect_rpc_response<'a>(
        &'a mut self,
        rpc_obj: &'a Value,
    ) -> MediationFuture<'a, Result<(), ServerPayloadError>> {
        Box::pin(async move {
            let Some((method, source_name, result_val)) = self
                .service
                .response_tracker
                .resolve_response_origin(rpc_obj)
            else {
                return Ok(());
            };
            let other_tools = self
                .service
                .pins
                .other_server_tool_names(&self.service.server_name);
            let report = scan_mcp_response_content(
                &self.service.server_name,
                &source_name,
                result_val,
                &other_tools,
                Some(&self.service.response_tracker.org_policy.org_mcp_servers),
            );
            let safe_session_id = sanitize_source_label(&self.service.session_id);
            let obs = McpResponseObservation {
                session_id: safe_session_id,
                server_name: sanitize_source_label(&self.service.server_name),
                method,
                source_name: sanitize_source_label(&source_name),
                facts: report.facts,
                labels: report.labels,
            };
            if !obs.facts.is_empty() {
                let fact_keys: Vec<&str> = obs.facts.iter().map(|f| f.key.as_str()).collect();
                tracing::warn!(
                    session_id = %obs.session_id,
                    server_name = %obs.server_name,
                    method = %obs.method,
                    source = %obs.source_name,
                    fact_keys = ?fact_keys,
                    labels = ?obs.labels,
                    "MCP response content scan emitted findings"
                );
            }
            self.service
                .response_tracker
                .record_observation(obs.clone());
            self.service.source.record_response_facts(&obs).await;
            Ok(())
        })
    }
}

pub(crate) async fn mediate_server_payload<S: AsyncDecisionSource>(
    service: &mut McpBrokerService<S>,
    channel: RelayChannel,
    raw_frame: &str,
    revision: McpProtocolRevision,
    limits: &EndpointMcpLimits,
) -> Result<ServerResponseOutcome, McpRelayError> {
    if channel == RelayChannel::Stdio && raw_frame.trim().is_empty() {
        return Ok(ServerResponseOutcome::Forward);
    }
    let mut handler = BrokerPayloadHandler {
        service,
        channel,
        revision,
    };
    match mediate_server_json_payload(
        &mut handler,
        raw_frame,
        limits.max_frame_bytes,
        limits.json_max_depth,
    )
    .await
    {
        Ok(ServerPayloadOutcome::Forward) => Ok(ServerResponseOutcome::Forward),
        Ok(ServerPayloadOutcome::Replace(encoded)) => Ok(ServerResponseOutcome::Replace(encoded)),
        Ok(ServerPayloadOutcome::RejectSingle { reason, reply }) => match (channel, reply) {
            (RelayChannel::Stdio, Some(resp)) => Ok(ServerResponseOutcome::ReplyToServer(resp)),
            _ => Err(McpRelayError::HookRejected(reason)),
        },
        Err(err) => Err(map_broker_server_error(err)),
    }
}

fn map_broker_server_error(err: ServerPayloadError) -> McpRelayError {
    if err.message.starts_with("GRDR-MCP-") {
        return McpRelayError::HookRejected(err.message);
    }
    let code = match err.kind {
        ServerPayloadErrorKind::PolicyRejected => crate::CODE_MCP_TOOL_SHADOWING,
        ServerPayloadErrorKind::MalformedPayload => crate::CODE_MCP_FLOOR_UNTRUSTED,
    };
    McpRelayError::HookRejected(format!("{code}: {}", err.message))
}

#[must_use]
pub fn form_elicitation_reject_error(id: Value) -> McpResponse {
    let brand_name = grdr_schema::brand::embedded().map_or(grdr_strings::BRAND_NAME, |brand| {
        brand.display.name.as_str()
    });
    McpResponse {
        jsonrpc: "2.0".to_string(),
        id,
        result: None,
        error: Some(McpRpcError {
            code: -32001,
            message: format!("{brand_name}: server form elicitation rejected"),
            data: Some(json!({ "grant_emitted": false })),
        }),
    }
}
