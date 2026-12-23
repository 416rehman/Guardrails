// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared recursive mediation for server-to-client MCP JSON-RPC payloads.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use serde_json::Value;

use crate::{McpMethod, McpRequest, McpResponse, parse_mcp_request_value, parse_strict_mcp_json};

pub type MediationFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerPayloadErrorKind {
    MalformedPayload,
    PolicyRejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerPayloadError {
    pub kind: ServerPayloadErrorKind,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMethodDecision {
    Forward,
    Reject {
        reason: String,
        reply: Option<Box<McpResponse>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerPayloadOutcome {
    Forward,
    Replace(String),
    RejectSingle {
        reason: String,
        reply: Option<Box<McpResponse>>,
    },
}

pub trait McpServerPayloadHandler: Send {
    fn reject_non_url_elicitation(&mut self, req: &McpRequest) -> ServerMethodDecision;

    fn mediate_server_request<'a>(
        &'a mut self,
        req: &'a McpRequest,
    ) -> MediationFuture<'a, Result<ServerMethodDecision, ServerPayloadError>>;

    fn filter_tools_list<'a>(
        &'a mut self,
        rpc_obj: &'a mut Value,
    ) -> MediationFuture<'a, Result<bool, ServerPayloadError>>;

    fn inspect_rpc_response<'a>(
        &'a mut self,
        _rpc_obj: &'a Value,
    ) -> MediationFuture<'a, Result<(), ServerPayloadError>> {
        Box::pin(async { Ok(()) })
    }
}

impl ServerPayloadError {
    #[must_use]
    pub fn malformed(message: impl Into<String>) -> Self {
        Self {
            kind: ServerPayloadErrorKind::MalformedPayload,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn policy(message: impl Into<String>) -> Self {
        Self {
            kind: ServerPayloadErrorKind::PolicyRejected,
            message: message.into(),
        }
    }
}

impl fmt::Display for ServerPayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ServerPayloadError {}

#[must_use]
pub const fn is_mediated_server_method(method: &McpMethod) -> bool {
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
pub fn is_non_url_elicitation(req: &McpRequest) -> bool {
    req.method == McpMethod::ElicitationCreate
        && req
            .arguments
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("form")
            != "url"
}

pub async fn mediate_server_json_payload<H: McpServerPayloadHandler>(
    handler: &mut H,
    raw_frame: &str,
    max_frame_bytes: usize,
    json_max_depth: usize,
) -> Result<ServerPayloadOutcome, ServerPayloadError> {
    let mut val = parse_strict_mcp_json(raw_frame, max_frame_bytes, json_max_depth)
        .map_err(|e| ServerPayloadError::malformed(e.to_string()))?;
    mediate_server_json_value(handler, &mut val).await
}

pub async fn mediate_server_json_value<H: McpServerPayloadHandler>(
    handler: &mut H,
    val: &mut Value,
) -> Result<ServerPayloadOutcome, ServerPayloadError> {
    match val {
        Value::Object(_) => {
            if let Some(decision) = mediate_object_request(handler, val).await? {
                return Ok(match decision {
                    ServerMethodDecision::Forward => ServerPayloadOutcome::Forward,
                    ServerMethodDecision::Reject { reason, reply } => {
                        ServerPayloadOutcome::RejectSingle { reason, reply }
                    }
                });
            }
            if !handler.filter_tools_list(val).await? {
                handler.inspect_rpc_response(val).await?;
                return Ok(ServerPayloadOutcome::Forward);
            }
            let encoded = serde_json::to_string(val)
                .map_err(|e| ServerPayloadError::malformed(e.to_string()))?;
            Ok(ServerPayloadOutcome::Replace(encoded))
        }
        Value::Array(items) => {
            for item in items.iter() {
                if !item.is_object() {
                    return Err(ServerPayloadError::malformed(
                        "JSON-RPC batch element must be an object",
                    ));
                }
                if let Some(ServerMethodDecision::Reject { reason, .. }) =
                    mediate_object_request(handler, item).await?
                {
                    return Err(ServerPayloadError::policy(reason));
                }
            }
            let mut modified = false;
            for item in items.iter_mut() {
                if item.get("method").is_none() {
                    if handler.filter_tools_list(item).await? {
                        modified = true;
                    } else {
                        handler.inspect_rpc_response(item).await?;
                    }
                }
            }
            if !modified {
                return Ok(ServerPayloadOutcome::Forward);
            }
            let encoded = serde_json::to_string(val)
                .map_err(|e| ServerPayloadError::malformed(e.to_string()))?;
            Ok(ServerPayloadOutcome::Replace(encoded))
        }
        _ => Err(ServerPayloadError::malformed(
            "MCP JSON-RPC payload must be object or array",
        )),
    }
}

async fn mediate_object_request<H: McpServerPayloadHandler>(
    handler: &mut H,
    obj: &Value,
) -> Result<Option<ServerMethodDecision>, ServerPayloadError> {
    if obj.get("method").is_none() {
        return Ok(None);
    }
    if obj.get("result").is_some() || obj.get("error").is_some() {
        return Err(ServerPayloadError::malformed(
            "JSON-RPC object cannot combine method with result or error",
        ));
    }
    let req =
        parse_mcp_request_value(obj).map_err(|e| ServerPayloadError::malformed(e.to_string()))?;
    if is_non_url_elicitation(&req) {
        let decision = match handler.reject_non_url_elicitation(&req) {
            reject @ ServerMethodDecision::Reject { .. } => reject,
            ServerMethodDecision::Forward => ServerMethodDecision::Reject {
                reason: "non-URL MCP elicitation/create rejected".into(),
                reply: None,
            },
        };
        return Ok(Some(decision));
    }
    if is_mediated_server_method(&req.method) {
        return handler.mediate_server_request(&req).await.map(Some);
    }
    Ok(Some(ServerMethodDecision::Forward))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubHandler {
        allow_requests: bool,
        mediated_calls: usize,
        filter_calls: usize,
    }

    impl McpServerPayloadHandler for StubHandler {
        fn reject_non_url_elicitation(&mut self, req: &McpRequest) -> ServerMethodDecision {
            ServerMethodDecision::Reject {
                reason: "non-URL elicitation rejected".into(),
                reply: req.id.clone().map(|id| {
                    Box::new(McpResponse {
                        jsonrpc: "2.0".into(),
                        id,
                        result: None,
                        error: None,
                    })
                }),
            }
        }

        fn mediate_server_request<'a>(
            &'a mut self,
            req: &'a McpRequest,
        ) -> MediationFuture<'a, Result<ServerMethodDecision, ServerPayloadError>> {
            Box::pin(async move {
                self.mediated_calls = self.mediated_calls.saturating_add(1);
                if self.allow_requests {
                    Ok(ServerMethodDecision::Forward)
                } else {
                    Ok(ServerMethodDecision::Reject {
                        reason: format!("denied {:?}", req.method),
                        reply: req.id.clone().map(|id| {
                            Box::new(McpResponse {
                                jsonrpc: "2.0".into(),
                                id,
                                result: None,
                                error: None,
                            })
                        }),
                    })
                }
            })
        }

        fn filter_tools_list<'a>(
            &'a mut self,
            rpc_obj: &'a mut Value,
        ) -> MediationFuture<'a, Result<bool, ServerPayloadError>> {
            Box::pin(async move {
                self.filter_calls = self.filter_calls.saturating_add(1);
                if rpc_obj.get("result").and_then(|r| r.get("tools")).is_none() {
                    return Ok(false);
                }
                if let Some(res) = rpc_obj.get_mut("result").and_then(Value::as_object_mut) {
                    res.insert("tools".into(), serde_json::json!([]));
                }
                Ok(true)
            })
        }
    }

    fn run_async<F: Future>(fut: F) -> F::Output {
        use std::task::{Context, Waker};
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pinned = std::pin::pin!(fut);
        loop {
            if let std::task::Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    #[test]
    fn rejects_non_url_elicitation_and_protocol_confusion_and_non_objects() {
        let mut handler = StubHandler {
            allow_requests: true,
            mediated_calls: 0,
            filter_calls: 0,
        };
        for payload in [
            r#"{"jsonrpc":"2.0","method":"elicitation/create","params":{"mode":"form"}}"#,
            r#"[{"jsonrpc":"2.0","id":1,"method":"elicitation/create","params":{"mode":"form"}}]"#,
            r#"[{"jsonrpc":"2.0","id":1,"result":{"tools":[]}},{"jsonrpc":"2.0","method":"elicitation/create","params":{"mode":"form"}}]"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"notifications/ping","result":{"tools":[]}}"#,
            r#"42"#,
            r#"[123]"#,
            r#"[[{"jsonrpc":"2.0","id":1,"result":{"ok":true}}]]"#,
        ] {
            let out = run_async(mediate_server_json_payload(
                &mut handler,
                payload,
                65_536,
                64,
            ));
            let rejected = matches!(out, Err(_) | Ok(ServerPayloadOutcome::RejectSingle { .. }));
            assert!(
                rejected,
                "payload `{payload}` must be rejected, got {out:?}"
            );
        }
        assert_eq!(handler.filter_calls, 0);
    }

    #[test]
    fn mediates_all_server_methods_with_or_without_id_and_filters_tools_in_batches() {
        let mut deny_handler = StubHandler {
            allow_requests: false,
            mediated_calls: 0,
            filter_calls: 0,
        };
        for method in [
            "sampling/createMessage",
            "roots/list",
            "tools/call",
            "resources/read",
            "prompts/get",
        ] {
            let params = if method == "tools/call" {
                r#"{"name":"t","arguments":{}}"#
            } else {
                "{}"
            };
            let idless_batch =
                format!(r#"[{{"jsonrpc":"2.0","method":"{method}","params":{params}}}]"#);
            let res = run_async(mediate_server_json_payload(
                &mut deny_handler,
                &idless_batch,
                65_536,
                64,
            ));
            assert!(res.is_err(), "idless batch `{method}` must be denied");
        }
        assert_eq!(deny_handler.mediated_calls, 5);

        let mut allow_handler = StubHandler {
            allow_requests: true,
            mediated_calls: 0,
            filter_calls: 0,
        };
        let batch = r#"[{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a"}]}},{"jsonrpc":"2.0","id":2,"method":"roots/list","params":{}}]"#;
        let out = run_async(mediate_server_json_payload(
            &mut allow_handler,
            batch,
            65_536,
            64,
        ))
        .unwrap();
        assert!(matches!(out, ServerPayloadOutcome::Replace(_)));
        assert_eq!(allow_handler.mediated_calls, 1);
        assert_eq!(allow_handler.filter_calls, 1);
    }
}
