// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Integration and negative tests for `grdr-mcp-relay` and `McpCallObserver`.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex as StdMutex};

use axum::Router;
use axum::body::Body;
use axum::extract::Request as AxumRequest;
use axum::http::StatusCode;
use axum::routing::post;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;

use grdr_mcp_proto::{McpMethod, ToolDescriptor, canonical_tool_digest};
use grdr_mcp_relay::{
    CODE_MCPRELAY_FRAME_LIMIT, HttpRelayConfig, McpCallObserver, McpCallParseStatus,
    McpObservedCall, McpRelayError, McpServerIdentity, McpTransportIdentity, RelayHttpState,
    SsrfPolicy, build_relay_http_router, resolve_and_vet_upstream, run_stdio_relay,
    stdio_argv_digest,
};
use grdr_schema::limits::load_embedded_limits;

#[tokio::test]
async fn stdio_relay_forwards_bytes_unchanged_and_observes_digests_and_timing() {
    let limits = load_embedded_limits()
        .expect("embedded limits.toml must parse cleanly")
        .endpoint
        .mcp;
    let argv = vec!["node".into(), "server.js".into(), "--stdio".into()];
    let server = McpServerIdentity::stdio("srv-local", &argv);
    assert_eq!(
        server.transport,
        McpTransportIdentity::Stdio {
            argv_digest: stdio_argv_digest(&argv),
        }
    );

    let tool = ToolDescriptor {
        name: "read_file".into(),
        description: "Read repository file".into(),
        input_schema: json!({
            "type": "object",
            "properties": { "path": { "type": "string" } },
            "required": ["path"]
        }),
    };
    let expected_digest = canonical_tool_digest(&tool);

    let observed = Arc::new(StdMutex::new(Vec::<McpObservedCall>::new()));
    let obs_cap = Arc::clone(&observed);
    let mut observer = McpCallObserver::new(move |call| {
        obs_cap.lock().expect("lock observed").push(call);
    });

    // Non-canonical whitespace intentionally preserved end-to-end.
    let req_list = "  { \"jsonrpc\" : \"2.0\" , \"id\" : 1 , \"method\" : \"tools/list\" } \r\n";
    let req_call = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"SECRET_ARG_TEXT\"}}}\n";
    let sent_to_server = format!("{req_list}{req_call}");

    let resp_list = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"read_file\",\"description\":\"Read repository file\",\"inputSchema\":{\"required\":[\"path\"],\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}}}}]}}\r\n".to_owned();
    let resp_call = "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"SECRET_RESULT_TEXT\"}]}}\n";
    let sent_to_client = format!("{resp_list}{resp_call}");

    let (client_in_tx, client_in_rx) = tokio::io::duplex(4096);
    let (client_out_tx, mut client_out_rx) = tokio::io::duplex(4096);
    let (child_in_tx, mut child_in_rx) = tokio::io::duplex(4096);
    let (child_out_tx, child_out_rx) = tokio::io::duplex(4096);

    let client_task = tokio::spawn({
        let req_list = req_list.to_owned();
        let req_call = req_call.to_owned();
        let resp_list = resp_list.clone();
        let resp_call = resp_call.to_owned();
        async move {
            let mut client_in_tx = client_in_tx;
            let mut child_out_tx = child_out_tx;

            // Exchange tools/list request & response first so tool digest is indexed before tools/call.
            client_in_tx.write_all(req_list.as_bytes()).await.unwrap();
            client_in_tx.flush().await.unwrap();
            let mut buf = vec![0_u8; req_list.len()];
            child_in_rx.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, req_list.as_bytes());

            child_out_tx.write_all(resp_list.as_bytes()).await.unwrap();
            child_out_tx.flush().await.unwrap();
            let mut rbuf = vec![0_u8; resp_list.len()];
            client_out_rx.read_exact(&mut rbuf).await.unwrap();
            assert_eq!(rbuf, resp_list.as_bytes());

            // Exchange tools/call request & response.
            client_in_tx.write_all(req_call.as_bytes()).await.unwrap();
            client_in_tx.flush().await.unwrap();
            let mut cbuf = vec![0_u8; req_call.len()];
            child_in_rx.read_exact(&mut cbuf).await.unwrap();
            assert_eq!(cbuf, req_call.as_bytes());

            child_out_tx.write_all(resp_call.as_bytes()).await.unwrap();
            child_out_tx.flush().await.unwrap();
            let mut crbuf = vec![0_u8; resp_call.len()];
            client_out_rx.read_exact(&mut crbuf).await.unwrap();
            assert_eq!(crbuf, resp_call.as_bytes());

            drop(client_in_tx);
            drop(child_out_tx);
            (child_in_rx, client_out_rx)
        }
    });

    run_stdio_relay(
        &mut observer,
        &server,
        &limits,
        BufReader::new(client_in_rx),
        client_out_tx,
        child_in_tx,
        BufReader::new(child_out_rx),
    )
    .await
    .expect("stdio relay succeeds");

    let (mut child_in_rx, mut client_out_rx) = client_task.await.unwrap();
    let mut rem_server = Vec::new();
    child_in_rx.read_to_end(&mut rem_server).await.unwrap();
    assert!(rem_server.is_empty());
    let mut rem_client = Vec::new();
    client_out_rx.read_to_end(&mut rem_client).await.unwrap();
    assert!(rem_client.is_empty());
    assert!(!sent_to_server.is_empty() && !sent_to_client.is_empty());

    let calls = observed.lock().expect("lock observed");
    assert_eq!(calls.len(), 2);

    assert_eq!(calls[0].server, server);
    assert_eq!(calls[0].parse_status, McpCallParseStatus::Parsed);
    assert_eq!(calls[0].method, Some(McpMethod::ToolsList));
    assert_eq!(calls[0].tool_name, None);
    assert_eq!(calls[0].tool_digest, None);
    assert_eq!(calls[0].jsonrpc_id, Some(json!(1)));
    assert!(calls[0].response_at.is_some());
    assert!(calls[0].duration.is_some());

    assert_eq!(calls[1].server, server);
    assert_eq!(calls[1].parse_status, McpCallParseStatus::Parsed);
    assert_eq!(calls[1].method, Some(McpMethod::ToolsCall));
    assert_eq!(calls[1].tool_name.as_deref(), Some("read_file"));
    assert_eq!(
        calls[1].tool_digest.as_deref(),
        Some(expected_digest.as_str())
    );
    assert_eq!(calls[1].jsonrpc_id, Some(json!(2)));
    assert!(calls[1].response_at.is_some());
    assert!(calls[1].duration.is_some());

    let serialized = serde_json::to_string(&calls[1]).expect("serialize observed call");
    assert!(!serialized.contains("SECRET_ARG_TEXT"));
    assert!(!serialized.contains("SECRET_RESULT_TEXT"));
    let obj = serde_json::to_value(&calls[1])
        .unwrap()
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>();
    assert_eq!(
        obj,
        BTreeSet::from([
            "duration".into(),
            "jsonrpc_id".into(),
            "method".into(),
            "parse_status".into(),
            "request_at".into(),
            "response_at".into(),
            "server".into(),
            "tool_digest".into(),
            "tool_name".into(),
        ])
    );
}

#[tokio::test]
async fn http_relay_sse_forwards_bytes_unchanged_and_observes_calls() {
    let limits = load_embedded_limits()
        .expect("embedded limits.toml must parse cleanly")
        .endpoint
        .mcp;
    let tool = ToolDescriptor {
        name: "query_docs".into(),
        description: "Search internal documentation".into(),
        input_schema: json!({ "type": "object", "properties": { "q": { "type": "string" } } }),
    };
    let expected_digest = canonical_tool_digest(&tool);

    let captured_server_bytes = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let server_cap = Arc::clone(&captured_server_bytes);

    let sse_list_wire = concat!(
        ": upstream keepalive\r\n",
        "\r\n",
        "event: message\r\n",
        "id: ev-1\r\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":10,\"result\":{\"tools\":[{\"name\":\"query_docs\",\"description\":\"Search internal documentation\",\"inputSchema\":{\"properties\":{\"q\":{\"type\":\"string\"}},\"type\":\"object\"}}]}}\r\n",
        "\r\n",
        "data: [DONE]\n\n",
    );
    let sse_call_wire = concat!(
        "event: message\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":11,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"SENSITIVE_OUTPUT\"}]}}\n",
        "\n",
    );

    let up_app = Router::new().route(
        "/mcp",
        post(move |req: AxumRequest| {
            let server_cap = Arc::clone(&server_cap);
            async move {
                let raw = axum::body::to_bytes(req.into_body(), 65_536)
                    .await
                    .unwrap()
                    .to_vec();
                let text = String::from_utf8_lossy(&raw).into_owned();
                server_cap.lock().await.push(raw);
                if text.contains("tools/list") {
                    (
                        StatusCode::OK,
                        [("content-type", "text/event-stream")],
                        sse_list_wire.to_owned(),
                    )
                } else {
                    (
                        StatusCode::OK,
                        [("content-type", "text/event-stream")],
                        sse_call_wire.to_owned(),
                    )
                }
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, up_app).await;
    });

    let upstream_url = format!("http://127.0.0.1:{up_port}/mcp");
    let observed = Arc::new(StdMutex::new(Vec::<McpObservedCall>::new()));
    let obs_cap = Arc::clone(&observed);
    let observer = McpCallObserver::new(move |call| {
        obs_cap.lock().expect("lock observed").push(call);
    });

    let router = build_relay_http_router(RelayHttpState {
        hook: Arc::new(Mutex::new(observer)),
        config: HttpRelayConfig::new(
            "srv-http",
            upstream_url.clone(),
            SsrfPolicy::AllowLoopbackTestOnly,
            limits,
        ),
        expected_port: Some(18090),
    });

    let list_req_bytes = b"{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/list\"}  ".to_vec();
    let list_resp = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("host", "127.0.0.1:18090")
                .body(Body::from(list_req_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_body = axum::body::to_bytes(list_resp.into_body(), 65_536)
        .await
        .unwrap();
    assert_eq!(list_body.as_ref(), sse_list_wire.as_bytes());

    let call_req_bytes = b"{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/call\",\"params\":{\"name\":\"query_docs\",\"arguments\":{\"q\":\"PRIVATE_QUERY\"}}}".to_vec();
    let call_resp = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("host", "127.0.0.1:18090")
                .body(Body::from(call_req_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(call_resp.status(), StatusCode::OK);
    let call_body = axum::body::to_bytes(call_resp.into_body(), 65_536)
        .await
        .unwrap();
    assert_eq!(call_body.as_ref(), sse_call_wire.as_bytes());

    let server_seen = captured_server_bytes.lock().await;
    assert_eq!(server_seen.as_slice(), &[list_req_bytes, call_req_bytes]);

    let calls = observed.lock().expect("lock observed");
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].server,
        McpServerIdentity::http("srv-http", &upstream_url)
    );
    assert_eq!(calls[0].method, Some(McpMethod::ToolsList));
    assert_eq!(calls[0].jsonrpc_id, Some(json!(10)));
    assert!(calls[0].response_at.is_some());

    assert_eq!(
        calls[1].server,
        McpServerIdentity::http("srv-http", &upstream_url)
    );
    assert_eq!(calls[1].method, Some(McpMethod::ToolsCall));
    assert_eq!(calls[1].tool_name.as_deref(), Some("query_docs"));
    assert_eq!(
        calls[1].tool_digest.as_deref(),
        Some(expected_digest.as_str())
    );
    assert_eq!(calls[1].jsonrpc_id, Some(json!(11)));
    assert!(calls[1].response_at.is_some());

    let serialized = serde_json::to_string(&calls[1]).expect("serialize observed call");
    assert!(!serialized.contains("PRIVATE_QUERY"));
    assert!(!serialized.contains("SENSITIVE_OUTPUT"));
}

#[tokio::test]
async fn malformed_json_forwards_unchanged_and_reports_unparsed_never_dropped() {
    let limits = load_embedded_limits()
        .expect("embedded limits.toml must parse cleanly")
        .endpoint
        .mcp;
    let observed = Arc::new(StdMutex::new(Vec::<McpObservedCall>::new()));
    let obs_cap = Arc::clone(&observed);
    let mut observer = McpCallObserver::new(move |call| {
        obs_cap.lock().expect("lock observed").push(call);
    });
    let server = McpServerIdentity::stdio("srv-malformed", &["cat".into()]);
    let malformed = "{not valid json at all\n";

    let (client_in_tx, client_in_rx) = tokio::io::duplex(512);
    let (client_out_tx, _client_out_rx) = tokio::io::duplex(512);
    let (child_in_tx, mut child_in_rx) = tokio::io::duplex(512);
    let (child_out_tx, child_out_rx) = tokio::io::duplex(512);

    let io_task = tokio::spawn(async move {
        let mut client_in_tx = client_in_tx;
        client_in_tx.write_all(malformed.as_bytes()).await.unwrap();
        client_in_tx.shutdown().await.unwrap();
        drop(child_out_tx);
        let mut received = Vec::new();
        child_in_rx.read_to_end(&mut received).await.unwrap();
        received
    });

    run_stdio_relay(
        &mut observer,
        &server,
        &limits,
        BufReader::new(client_in_rx),
        client_out_tx,
        child_in_tx,
        BufReader::new(child_out_rx),
    )
    .await
    .expect("malformed line is forwarded unchanged by observer");

    let forwarded = io_task.await.unwrap();
    assert_eq!(forwarded, malformed.as_bytes());

    let calls = observed.lock().expect("lock observed");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].parse_status, McpCallParseStatus::Unparsed);
    assert_eq!(calls[0].method, None);
    assert_eq!(calls[0].tool_name, None);
    assert_eq!(calls[0].tool_digest, None);
    assert_eq!(calls[0].jsonrpc_id, None);
}

#[tokio::test]
async fn one_byte_over_stdio_and_http_limits_fail_closed_with_coded_errors() {
    let mut limits = load_embedded_limits()
        .expect("embedded limits.toml must parse cleanly")
        .endpoint
        .mcp;
    limits.stdio_line_max_bytes = 32;
    limits.http_body_max_bytes = 64;

    let observed = Arc::new(StdMutex::new(Vec::<McpObservedCall>::new()));
    let mut observer = McpCallObserver::new(move |c| {
        observed.lock().expect("lock").push(c);
    });
    let server = McpServerIdentity::stdio("srv-bound", &["echo".into()]);

    let oversized_line = format!("{}\n", "x".repeat(limits.stdio_line_max_bytes));
    assert_eq!(oversized_line.len(), limits.stdio_line_max_bytes + 1);
    let (mut client_in_tx, client_in_rx) = tokio::io::duplex(512);
    let (client_out_tx, _client_out_rx) = tokio::io::duplex(512);
    let (child_in_tx, _child_in_rx) = tokio::io::duplex(512);
    let (_child_out_tx, child_out_rx) = tokio::io::duplex(512);
    client_in_tx
        .write_all(oversized_line.as_bytes())
        .await
        .unwrap();

    let stdio_err = run_stdio_relay(
        &mut observer,
        &server,
        &limits,
        BufReader::new(client_in_rx),
        client_out_tx,
        child_in_tx,
        BufReader::new(child_out_rx),
    )
    .await
    .expect_err("1 byte over stdio limit must fail");
    assert!(matches!(
        stdio_err,
        McpRelayError::FrameLimitExceeded {
            kind: "stdio_line",
            max_bytes: 32
        }
    ));
    assert!(stdio_err.to_string().contains(CODE_MCPRELAY_FRAME_LIMIT));

    let too_large_body = vec![b'a'; limits.http_body_max_bytes + 1];
    let up_app = Router::new().route(
        "/mcp",
        post(move || {
            let big = too_large_body.clone();
            async move { (StatusCode::OK, big) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, up_app).await;
    });

    let router = build_relay_http_router(RelayHttpState {
        hook: Arc::new(Mutex::new(McpCallObserver::new(|_| {}))),
        config: HttpRelayConfig::new(
            "srv-http-bound",
            format!("http://127.0.0.1:{up_port}/mcp"),
            SsrfPolicy::AllowLoopbackTestOnly,
            limits.clone(),
        ),
        expected_port: Some(18090),
    });

    let req_over = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("host", "127.0.0.1:18090")
                .body(Body::from("x".repeat(limits.http_body_max_bytes + 1)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(req_over.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let resp_over = router
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("host", "127.0.0.1:18090")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_over.status(), StatusCode::BAD_GATEWAY);
    let err_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_over.into_body(), 4096)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        err_json["error"]
            .as_str()
            .unwrap_or_default()
            .contains(CODE_MCPRELAY_FRAME_LIMIT)
    );

    assert!(
        resolve_and_vet_upstream("https://169.254.169.254/mcp", SsrfPolicy::StrictPublicOnly)
            .await
            .is_err()
    );
}
