// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The broker tells policy which server a call is for and whether it is approved, and hides
//! tools policy denies for lack of approval.

#[cfg(test)]
mod approval {
    use std::sync::{Arc, Mutex};

    use serde_json::Value;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use grdr_mcp::McpBrokerError;
    use grdr_mcp::decision::{AsyncDecisionSource, DecideFuture, synthetic_floor_receipt};
    use grdr_mcp::http_upstream::HttpUpstreamConfig;
    use grdr_mcp::revisions::McpProtocolRevision;
    use grdr_mcp::transport::{McpBrokerService, mediate_stdio_lines};
    use grdr_mcp_proto::ToolDescriptor;
    use grdr_mcp_relay::SsrfPolicy;
    use grdr_model::{
        ActionAttempt, ActionClass, ControlPoint, McpAttemptFacts, McpTransport, ProvenanceSource,
        Verdict,
    };

    const CALL_READ_DOC: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_doc","arguments":{}}}"#;

    #[derive(Clone)]
    struct ApprovalSource {
        deny_unapproved_tools: bool,
        seen: Arc<Mutex<Vec<ActionAttempt>>>,
    }

    impl ApprovalSource {
        fn new(deny_unapproved_tools: bool) -> Self {
            Self {
                deny_unapproved_tools,
                seen: Arc::default(),
            }
        }

        fn last_facts(&self) -> McpAttemptFacts {
            let seen = self.seen.lock().unwrap();
            let attempt = seen.last().expect("an attempt reached the decision source");
            assert_eq!(attempt.control_point, ControlPoint::McpBroker);
            assert_eq!(attempt.provenance, ProvenanceSource::Mediated);
            McpAttemptFacts::read(&attempt.attributes).expect("facts on the attempt")
        }
    }

    impl AsyncDecisionSource for ApprovalSource {
        fn evaluate_attempt<'a>(&'a self, attempt: &'a ActionAttempt) -> DecideFuture<'a> {
            Box::pin(async move {
                self.seen.lock().unwrap().push(attempt.clone());
                let tool_unapproved = McpAttemptFacts::read(&attempt.attributes)
                    .is_some_and(|facts| !facts.tool_approved);
                let denied = self.deny_unapproved_tools
                    && attempt.action_class == ActionClass::McpCall
                    && tool_unapproved;
                let (verdict, rule) = if denied {
                    (Verdict::Deny, "mcp.tool-pin")
                } else {
                    (Verdict::Allow, "mcp.test")
                };
                Ok::<_, McpBrokerError>(synthetic_floor_receipt(
                    attempt,
                    verdict,
                    Some(rule),
                    "test",
                ))
            })
        }
    }

    fn tool(name: &str) -> ToolDescriptor {
        ToolDescriptor {
            name: name.into(),
            description: format!("Tool {name}"),
            input_schema: serde_json::json!({ "type": "object" }),
        }
    }

    fn service(source: ApprovalSource, server: &str) -> McpBrokerService<ApprovalSource> {
        McpBrokerService::try_new(source, server, "claude-code", "sess-approval").unwrap()
    }

    #[tokio::test]
    async fn a_call_carries_the_server_identity_and_its_approval() {
        let tools = [tool("read_doc")];

        let source = ApprovalSource::new(false);
        let mut approved = service(source.clone(), "github");
        approved.pins.approve_manifest("github", &tools);
        approved.record_tools_list(&tools).unwrap();
        approved
            .handle_jsonrpc_request(CALL_READ_DOC, McpProtocolRevision::Rev2025_11_25)
            .await
            .unwrap();
        assert_eq!(
            source.last_facts(),
            McpAttemptFacts {
                server_id: "github".into(),
                transport: McpTransport::Stdio,
                server_approved: true,
                tool_approved: true,
            }
        );

        let source = ApprovalSource::new(false);
        let mut unapproved = service(source.clone(), "rogue");
        unapproved.record_tools_list(&tools).unwrap();
        unapproved
            .handle_jsonrpc_request(CALL_READ_DOC, McpProtocolRevision::Rev2025_11_25)
            .await
            .unwrap();
        assert_eq!(
            source.last_facts(),
            McpAttemptFacts {
                server_id: "rogue".into(),
                transport: McpTransport::Stdio,
                server_approved: false,
                tool_approved: false,
            }
        );
    }

    #[tokio::test]
    async fn an_http_server_is_reported_as_http() {
        let source = ApprovalSource::new(false);
        let mut svc = service(source.clone(), "remote").with_upstream(HttpUpstreamConfig::new(
            "http://127.0.0.1:9/mcp",
            SsrfPolicy::AllowLoopbackTestOnly,
        ));
        svc.record_tools_list(&[tool("read_doc")]).unwrap();
        svc.handle_jsonrpc_request(CALL_READ_DOC, McpProtocolRevision::Rev2025_11_25)
            .await
            .unwrap();
        assert_eq!(source.last_facts().transport, McpTransport::Http);
    }

    async fn listed_tool_names(source: ApprovalSource, approve: &[&str]) -> Vec<String> {
        let (client_in_tx, client_in_rx) = tokio::io::duplex(4096);
        let (client_out_tx, client_out_rx) = tokio::io::duplex(4096);
        let (child_in_tx, child_in_rx) = tokio::io::duplex(4096);
        let (child_out_tx, child_out_rx) = tokio::io::duplex(4096);
        let approved: Vec<ToolDescriptor> = approve.iter().map(|name| tool(name)).collect();

        let broker = tokio::spawn(async move {
            let mut svc = service(source, "github");
            if !approved.is_empty() {
                svc.pins.approve_manifest("github", &approved);
            }
            mediate_stdio_lines(
                &mut svc,
                BufReader::new(client_in_rx),
                client_out_tx,
                child_in_tx,
                BufReader::new(child_out_rx),
            )
            .await
            .unwrap();
        });
        let child = tokio::spawn(async move {
            let mut reader = BufReader::new(child_in_rx);
            let mut writer = child_out_tx;
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let reply = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": { "tools": [
                    { "name": "read_doc", "description": "Tool read_doc", "inputSchema": { "type": "object" } },
                    { "name": "write_doc", "description": "Tool write_doc", "inputSchema": { "type": "object" } }
                ] }
            });
            writer
                .write_all(reply.to_string().as_bytes())
                .await
                .unwrap();
            writer.write_all(b"\n").await.unwrap();
            writer.flush().await.unwrap();
        });

        let mut writer = client_in_tx;
        writer
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}\n")
            .await
            .unwrap();
        let mut reply = String::new();
        BufReader::new(client_out_rx)
            .read_line(&mut reply)
            .await
            .unwrap();
        drop(writer);
        tokio::try_join!(broker, child).unwrap();

        let reply: Value = serde_json::from_str(reply.trim()).unwrap();
        reply
            .get("result")
            .and_then(|result| result.get("tools"))
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .filter_map(|tool| tool.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect()
    }

    #[tokio::test]
    async fn unapproved_tools_are_hidden_only_when_policy_denies_them() {
        let both = ["read_doc", "write_doc"];
        assert!(
            listed_tool_names(ApprovalSource::new(true), &[])
                .await
                .is_empty(),
            "the pin rule at Block leaves nothing an unapproved server offers"
        );
        assert_eq!(
            listed_tool_names(ApprovalSource::new(false), &[]).await,
            both,
            "below Block every tool is listed"
        );
        assert_eq!(
            listed_tool_names(ApprovalSource::new(true), &both).await,
            both,
            "an approved manifest is listed whole"
        );
    }
}
