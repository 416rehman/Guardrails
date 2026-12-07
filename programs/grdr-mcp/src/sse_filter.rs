// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Policy mediation for server-initiated JSON-RPC requests arriving on MCP stdio and SSE streams.

use serde_json::{Value, json};

use grdr_mcp_proto::{
    McpMethod, McpResponse, McpRpcError, parse_mcp_request, parse_strict_mcp_json,
};
use grdr_mcp_relay::{McpRelayError, ServerResponseOutcome};
use grdr_schema::limits::EndpointMcpLimits;

use crate::decision::AsyncDecisionSource;
use crate::revisions::McpProtocolRevision;
use crate::transport::{McpBrokerService, filter_tools_list_rpc_value};

pub(crate) async fn mediate_sse_server_payload<S: AsyncDecisionSource>(
    service: &mut McpBrokerService<S>,
    raw_frame: &str,
    revision: McpProtocolRevision,
    limits: &EndpointMcpLimits,
) -> Result<ServerResponseOutcome, McpRelayError> {
    let val = parse_strict_mcp_json(raw_frame, limits.max_frame_bytes, limits.json_max_depth)
        .map_err(|e| {
            McpRelayError::HookRejected(format!(
                "GRDR-MCP-0006: strict SSE JSON-RPC parse rejected: {e}"
            ))
        })?;
    match val {
        Value::Object(mut map) => {
            let mut item = Value::Object(std::mem::take(&mut map));
            match mediate_single_sse_rpc_item(service, &mut item, revision, limits).await? {
                true => {
                    let encoded = serde_json::to_string(&item)
                        .map_err(|e| McpRelayError::HookRejected(e.to_string()))?;
                    Ok(ServerResponseOutcome::Replace(encoded))
                }
                false => Ok(ServerResponseOutcome::Forward),
            }
        }
        Value::Array(mut items) => {
            let mut modified = false;
            for item in &mut items {
                if !item.is_object() {
                    return Err(McpRelayError::HookRejected(
                        "GRDR-MCP-0006: SSE JSON-RPC batch element must be object".into(),
                    ));
                }
                if mediate_single_sse_rpc_item(service, item, revision, limits).await? {
                    modified = true;
                }
            }
            if !modified {
                return Ok(ServerResponseOutcome::Forward);
            }
            let encoded = serde_json::to_string(&items)
                .map_err(|e| McpRelayError::HookRejected(e.to_string()))?;
            Ok(ServerResponseOutcome::Replace(encoded))
        }
        _ => Err(McpRelayError::HookRejected(
            "GRDR-MCP-0006: SSE JSON-RPC payload must be object or array".into(),
        )),
    }
}

async fn mediate_single_sse_rpc_item<S: AsyncDecisionSource>(
    service: &mut McpBrokerService<S>,
    item: &mut Value,
    revision: McpProtocolRevision,
    limits: &EndpointMcpLimits,
) -> Result<bool, McpRelayError> {
    let has_method = item.get("method").and_then(Value::as_str).is_some();
    if has_method {
        let raw_item =
            serde_json::to_string(item).map_err(|e| McpRelayError::HookRejected(e.to_string()))?;
        let req = parse_mcp_request(&raw_item, limits.max_frame_bytes, limits.json_max_depth)
            .map_err(|e| {
                McpRelayError::HookRejected(format!(
                    "GRDR-MCP-0006: invalid MCP JSON-RPC SSE request: {e}"
                ))
            })?;
        if req.method == McpMethod::ElicitationCreate
            && req
                .arguments
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("form")
                != "url"
        {
            return Err(McpRelayError::HookRejected(
                "GRDR-MCP-0003: non-URL MCP elicitation/create rejected in SSE stream".into(),
            ));
        }
        let has_id = item.get("id").is_some_and(|v| !v.is_null());
        if has_id && is_mediated_server_method(&req.method) {
            match service.handle_parsed_request(&req, revision).await {
                Ok(None) => {}
                Ok(Some(_)) => {
                    return Err(McpRelayError::HookRejected(format!(
                        "GRDR-MCP-0003: server-initiated MCP SSE method {:?} denied by policy",
                        req.method
                    )));
                }
                Err(err) => {
                    return Err(McpRelayError::HookRejected(format!(
                        "GRDR-MCP-0003: server-initiated MCP SSE mediation failed: {err}"
                    )));
                }
            }
        }
        return Ok(false);
    }
    filter_tools_list_rpc_value(service, item)
        .map_err(|e| McpRelayError::HookRejected(e.to_string()))
}

pub(crate) const fn is_mediated_server_method(method: &McpMethod) -> bool {
    matches!(
        method,
        McpMethod::RootsList
            | McpMethod::SamplingCreateMessage
            | McpMethod::ElicitationCreate
            | McpMethod::ResourcesRead
            | McpMethod::PromptsGet
            | McpMethod::ToolsCall
    )
}

#[must_use]
pub fn form_elicitation_reject_error(id: Value) -> McpResponse {
    McpResponse {
        jsonrpc: "2.0".to_string(),
        id,
        result: None,
        error: Some(McpRpcError {
            code: -32001,
            message: "Guardrails ADR: server form elicitation rejected".to_string(),
            data: Some(json!({ "grant_emitted": false })),
        }),
    }
}
