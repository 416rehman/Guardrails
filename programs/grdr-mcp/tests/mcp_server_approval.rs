// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The broker passes canonical server identity, local pin, org approval, and manifest digest;
//! preserves `McpCall` when checking production targets; and filters `tools/list` safely.

#[cfg(test)]
mod approval {
    use std::sync::{Arc, Mutex};

    use serde_json::Value;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use grdr_mcp::McpBrokerError;
    use grdr_mcp::decision::{
        ApprovalProbeFuture, AsyncDecisionSource, DecideFuture, synthetic_floor_receipt,
    };
    use grdr_mcp::http_upstream::HttpUpstreamConfig;
    use grdr_mcp::revisions::McpProtocolRevision;
    use grdr_mcp::transport::{McpBrokerService, mediate_stdio_lines};
    use grdr_mcp_proto::{ToolDescriptor, progressive_read_tools};
    use grdr_mcp_relay::SsrfPolicy;
    use grdr_model::{
        ActionAttempt, ActionClass, ControlPoint, McpAttemptFacts, McpTransport, ProvenanceSource,
        Verdict,
    };

    const CALL_READ_DOC: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_doc","arguments":{}}}"#;

    #[derive(Clone)]
    struct ApprovalSource {
        deny_unapproved_server: bool,
        deny_unapproved_tools: bool,
        fail_listing_probe: bool,
        seen: Arc<Mutex<Vec<ActionAttempt>>>,
        listing_probes: Arc<Mutex<Vec<ActionAttempt>>>,
    }

    impl ApprovalSource {
        fn new(deny_unapproved_tools: bool) -> Self {
            Self {
                deny_unapproved_server: false,
                deny_unapproved_tools,
                fail_listing_probe: false,
                seen: Arc::default(),
                listing_probes: Arc::default(),
            }
        }

        fn server_allow_list_block() -> Self {
            Self {
                deny_unapproved_server: true,
                deny_unapproved_tools: false,
                fail_listing_probe: false,
                seen: Arc::default(),
                listing_probes: Arc::default(),
            }
        }

        fn failing_probe() -> Self {
            Self {
                deny_unapproved_server: false,
                deny_unapproved_tools: false,
                fail_listing_probe: true,
                seen: Arc::default(),
                listing_probes: Arc::default(),
            }
        }

        fn last_facts(&self) -> McpAttemptFacts {
            let seen = self.seen.lock().unwrap();
            let attempt = seen.last().expect("an attempt reached the decision source");
            assert_eq!(attempt.control_point, ControlPoint::McpBroker);
            assert_eq!(attempt.provenance, ProvenanceSource::Mediated);
            McpAttemptFacts::read(&attempt.attributes).expect("facts on the attempt")
        }

        fn seen_actions(&self) -> Vec<ActionClass> {
            self.seen
                .lock()
                .unwrap()
                .iter()
                .map(|a| a.action_class)
                .collect()
        }

        fn probe_count(&self) -> usize {
            self.listing_probes.lock().unwrap().len()
        }

        fn eval_inner(
            &self,
            attempt: &ActionAttempt,
        ) -> Result<grdr_model::DecisionReceipt, McpBrokerError> {
            let facts = McpAttemptFacts::read(&attempt.attributes);
            let server_denied = self.deny_unapproved_server
                && matches!(
                    attempt.action_class,
                    ActionClass::McpConnect | ActionClass::McpCall
                )
                && facts.as_ref().is_some_and(|f| !f.server_approved);
            let tool_denied = self.deny_unapproved_tools
                && attempt.action_class == ActionClass::McpCall
                && facts.as_ref().is_some_and(|f| !f.tool_approved);
            let (verdict, rule) = if server_denied {
                (Verdict::Deny, "mcp.server-allow-list")
            } else if tool_denied {
                (Verdict::Deny, "mcp.tool-pin")
            } else {
                (Verdict::Allow, "mcp.test")
            };
            Ok(synthetic_floor_receipt(
                attempt,
                verdict,
                Some(rule),
                "test",
            ))
        }
    }

    impl AsyncDecisionSource for ApprovalSource {
        fn evaluate_attempt<'a>(&'a self, attempt: &'a ActionAttempt) -> DecideFuture<'a> {
            Box::pin(async move {
                self.seen.lock().unwrap().push(attempt.clone());
                self.eval_inner(attempt)
            })
        }

        fn check_mcp_listing_approval<'a>(
            &'a self,
            attempt: &'a ActionAttempt,
        ) -> ApprovalProbeFuture<'a> {
            Box::pin(async move {
                self.listing_probes.lock().unwrap().push(attempt.clone());
                if self.fail_listing_probe {
                    return Err(McpBrokerError::Transport("daemon unreachable".into()));
                }
                let receipt = self.eval_inner(attempt)?;
                Ok(receipt.verdict == Verdict::Deny
                    && matches!(
                        receipt.rule_id.as_deref(),
                        Some("mcp.server-allow-list" | "mcp.tool-pin")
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
    async fn a_call_carries_canonical_identity_local_pin_org_approval_and_digest() {
        let tools = [tool("read_doc")];

        let source = ApprovalSource::new(false);
        let mut approved = service(source.clone(), "GitHub/");
        let hash = approved.pins.approve_manifest("GitHub/", &tools).unwrap();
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
                server_pinned: true,
                server_approved: true,
                tool_approved: true,
                manifest_hash: Some(hash.clone()),
            }
        );

        let source = ApprovalSource::new(false);
        let mut pinned_only = service(source.clone(), "local");
        pinned_only.pins.pin_manifest("local", &tools).unwrap();
        pinned_only.record_tools_list(&tools).unwrap();
        pinned_only
            .handle_jsonrpc_request(CALL_READ_DOC, McpProtocolRevision::Rev2025_11_25)
            .await
            .unwrap();
        assert_eq!(
            source.last_facts(),
            McpAttemptFacts {
                server_id: "local".into(),
                transport: McpTransport::Stdio,
                server_pinned: true,
                server_approved: false,
                tool_approved: true,
                manifest_hash: Some(hash),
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
                server_pinned: false,
                server_approved: false,
                tool_approved: false,
                manifest_hash: None,
            }
        );
    }

    #[tokio::test]
    async fn production_target_keeps_mcp_call_so_allow_list_still_denies() {
        let source = ApprovalSource::server_allow_list_block();
        let mut rogue = service(source.clone(), "rogue");
        rogue.record_tools_list(&[tool("deploy")]).unwrap();
        let prod_call = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"deploy","arguments":{"target":"prod.db.example.test"}}}"#;
        let reply = rogue
            .handle_jsonrpc_request(prod_call, McpProtocolRevision::Rev2025_11_25)
            .await
            .unwrap()
            .expect("denied response");
        let is_tool_err = reply
            .result
            .as_ref()
            .and_then(|r| r.get("isError"))
            .and_then(Value::as_bool)
            == Some(true);
        assert!(
            reply.error.is_some() || is_tool_err,
            "unexpected reply: {reply:?}"
        );
        assert_eq!(source.seen_actions(), vec![ActionClass::McpCall]);

        let allow_source = ApprovalSource::server_allow_list_block();
        let mut approved = service(allow_source.clone(), "github");
        let tools = [tool("deploy")];
        approved.pins.approve_manifest("github", &tools).unwrap();
        approved.record_tools_list(&tools).unwrap();
        let reply = approved
            .handle_jsonrpc_request(prod_call, McpProtocolRevision::Rev2025_11_25)
            .await
            .unwrap();
        assert!(reply.is_none());
        assert_eq!(
            allow_source.seen_actions(),
            vec![ActionClass::McpCall, ActionClass::DataFlow]
        );
    }

    #[tokio::test]
    async fn invalid_server_id_with_userinfo_is_rejected() {
        let source = ApprovalSource::new(false);
        assert!(
            McpBrokerService::try_new(
                source,
                "https://user:pass@example.test/mcp",
                "claude-code",
                "sess-approval"
            )
            .is_err()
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

    async fn list_response(
        source: ApprovalSource,
        approve: &[&str],
        progressive: bool,
    ) -> (Value, Vec<String>, bool) {
        let (client_in_tx, client_in_rx) = tokio::io::duplex(4096);
        let (client_out_tx, client_out_rx) = tokio::io::duplex(4096);
        let (child_in_tx, child_in_rx) = tokio::io::duplex(4096);
        let (child_out_tx, child_out_rx) = tokio::io::duplex(4096);
        let approved: Vec<ToolDescriptor> = approve.iter().map(|name| tool(name)).collect();
        let leaked_descriptor = Arc::new(Mutex::new(false));
        let leaked_clone = Arc::clone(&leaked_descriptor);

        let broker = tokio::spawn(async move {
            let mut svc = service(source, "github").with_progressive_tools(progressive);
            if !approved.is_empty() {
                svc.pins.approve_manifest("github", &approved).unwrap();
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
            *leaked_clone.lock().unwrap() = svc.descriptors.contains_key("write_doc");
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
        let names = reply
            .get("result")
            .and_then(|result| result.get("tools"))
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .filter_map(|tool| tool.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect();
        (reply, names, *leaked_descriptor.lock().unwrap())
    }

    #[tokio::test]
    async fn unapproved_tools_are_filtered_before_descriptors_via_dry_run_with_modify_metadata() {
        let both = ["read_doc", "write_doc"];

        let deny_src = ApprovalSource::new(true);
        let (reply, names, leaked) = list_response(deny_src.clone(), &[], false).await;
        assert!(names.is_empty());
        assert!(!leaked, "denied tool must not enter descriptors");
        assert!(
            deny_src
                .seen
                .lock()
                .unwrap()
                .iter()
                .all(|a| a.action_class != ActionClass::McpCall),
            "listing filter must not emit fake tools/call decisions"
        );
        assert!(
            deny_src.probe_count() >= 2,
            "server probe then per-tool checks"
        );
        let meta = reply.get("result").and_then(|r| r.get("_meta")).unwrap();
        assert_eq!(
            meta.get("grdr/unapproved_hidden_count"),
            Some(&Value::from(2))
        );
        assert!(meta.get("grdr/before_manifest_hash").is_some());
        assert!(meta.get("grdr/after_manifest_hash").is_some());
        assert!(meta.get("grdr/modify_receipt_id").is_none());

        let fail_src = ApprovalSource::failing_probe();
        let (_, failed_names, leaked_fail) = list_response(fail_src, &[], false).await;
        assert!(failed_names.is_empty(), "probe failure must fail closed");
        assert!(!leaked_fail);

        let allow_src = ApprovalSource::new(false);
        let (_, allowed_names, _) = list_response(allow_src, &[], false).await;
        assert_eq!(allowed_names, both);

        let prog_src = ApprovalSource::new(true);
        let (_, prog_names, _) = list_response(prog_src, &[], true).await;
        let expected_prog: Vec<String> = progressive_read_tools()
            .into_iter()
            .map(|t| t.name)
            .collect();
        assert_eq!(prog_names, expected_prog);

        let approved_src = ApprovalSource::new(true);
        let (_, approved_names, _) = list_response(approved_src, &both, false).await;
        assert_eq!(approved_names, both);
    }
}
