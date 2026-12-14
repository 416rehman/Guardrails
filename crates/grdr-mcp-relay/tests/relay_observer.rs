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

mod round1_tests {
    use super::*;
    use std::convert::Infallible;
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    use axum::http::{HeaderMap, HeaderValue};
    use axum::routing::get;
    use futures_util::StreamExt;
    use grdr_mcp_relay::{
        CODE_MCPRELAY_SSRF, HttpPostRelayOptions, McpRelayHook, RelayChannel, UpstreamAuthHandling,
        UpstreamPostOutcome, build_pinned_http_client, collect_safe_mcp_headers,
        relay_post_to_upstream, sanitize_diagnostic, sanitize_diagnostic_with_limit,
    };
    use tokio::io::BufWriter;

    fn test_http_identity(url: &str) -> McpServerIdentity {
        McpServerIdentity::http("srv-round1", url)
    }

    fn test_stdio_identity() -> McpServerIdentity {
        McpServerIdentity::stdio(
            "srv-stdio-round1",
            &["node".to_string(), "server.js".to_string()],
        )
    }

    fn test_http_config(
        url: &str,
        limits: grdr_schema::limits::EndpointMcpLimits,
    ) -> HttpRelayConfig {
        HttpRelayConfig {
            server_id: "srv-round1".to_string(),
            upstream_url: url.to_string(),
            ssrf_policy: SsrfPolicy::AllowLoopbackTestOnly,
            limits,
        }
    }

    type ObservedSink = Arc<StdMutex<Vec<McpObservedCall>>>;
    type ObserverCallback = Box<dyn FnMut(McpObservedCall) + Send + 'static>;
    type SharedObserver = Arc<Mutex<McpCallObserver<ObserverCallback>>>;

    fn make_observer() -> (SharedObserver, ObservedSink) {
        let log = Arc::new(StdMutex::new(Vec::new()));
        let sink = Arc::clone(&log);
        let cb: ObserverCallback = Box::new(move |call| {
            if let Ok(mut guard) = sink.lock() {
                guard.push(call);
            }
        });
        let obs = McpCallObserver::new(cb);
        (Arc::new(Mutex::new(obs)), log)
    }

    fn into_http_response(
        outcome: UpstreamPostOutcome,
    ) -> Result<axum::response::Response, &'static str> {
        match outcome {
            UpstreamPostOutcome::HttpResponse(resp) => Ok(resp),
            UpstreamPostOutcome::Unauthorized { .. } => {
                Err("expected HttpResponse, got Unauthorized")
            }
        }
    }

    #[tokio::test]
    async fn sse_bare_cr_coalesced_chunks_and_over_1mib_events_work() {
        let mut limits = load_embedded_limits().unwrap().endpoint.mcp;

        // 1. Bare CR multi-event chunk dispatches every decoded frame in FIFO order and preserves bytes.
        let bare_cr_payload = concat!(
            "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\r\r",
            "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"alpha\",\"description\":\"a\",\"inputSchema\":{\"type\":\"object\"}}]}}\r\r",
            ": keepalive\n\n"
        );
        let bare_bytes = bare_cr_payload.as_bytes().to_vec();
        let app = Router::new().route(
            "/bare-cr",
            post({
                let raw = bare_bytes.clone();
                move || {
                    let raw = raw.clone();
                    async move {
                        let stream = futures_util::stream::once(async move {
                            Ok::<_, Infallible>(axum::body::Bytes::from(raw))
                        });
                        (
                            [
                                ("content-type", "text/event-stream"),
                                ("mcp-session-id", "upstream-sid-bare"),
                            ],
                            Body::from_stream(stream),
                        )
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let url = format!("http://127.0.0.1:{port}/bare-cr");
        let cfg = test_http_config(&url, limits.clone());
        let (observer, log1) = make_observer();
        let req_bytes: axum::body::Bytes =
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_vec().into();
        let headers = HeaderMap::new();
        let outcome = relay_post_to_upstream(
            Arc::clone(&observer),
            &cfg,
            req_bytes,
            HttpPostRelayOptions::new(&headers, &[]),
        )
        .await
        .unwrap();
        let resp = into_http_response(outcome).unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok()),
            Some("upstream-sid-bare")
        );
        let mut body_stream = resp.into_body().into_data_stream();
        let mut received = Vec::new();
        while let Some(chunk) = body_stream.next().await {
            received.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(received, bare_bytes);

        let calls = log1.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].method, Some(McpMethod::ToolsList));
        assert_eq!(calls[0].parse_status, McpCallParseStatus::Parsed);

        // Verify bare-CR `tools/list` response actually populated observer's tool pin digest.
        let alpha_digest = canonical_tool_digest(&ToolDescriptor {
            name: "alpha".to_string(),
            description: "a".to_string(),
            input_schema: json!({"type": "object"}),
        });
        let id1 = test_http_identity(&url);
        observer
            .lock()
            .await
            .on_client_request(
                &id1,
                r#"{"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"alpha","arguments":{}}}"#,
                &limits,
            )
            .await
            .unwrap();
        observer
            .lock()
            .await
            .on_server_response(
                RelayChannel::Stdio,
                &id1,
                r#"{"jsonrpc":"2.0","id":101,"result":{}}"#,
                &limits,
            )
            .await
            .unwrap();
        assert_eq!(
            log1.lock().unwrap().last().unwrap().tool_digest.as_deref(),
            Some(alpha_digest.as_str())
        );

        // 2. Coalesced chunk > sse_event_max_bytes passes when each single event <= sse_event_max_bytes.
        limits.sse_event_max_bytes = 256;
        limits.sse_stream_max_bytes = 4096;
        let pad = "a".repeat(70);
        let e1 = format!(
            "data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/p\",\"params\":{{\"x\":\"{pad}\"}}}}\n\n"
        );
        let e2 = format!(
            "data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/q\",\"params\":{{\"x\":\"{pad}\"}}}}\n\n"
        );
        let e3 =
            format!("data: {{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"ok\":\"{pad}\"}}}}\n\n");
        let coalesced = format!("{e1}{e2}{e3}").into_bytes();
        assert!(coalesced.len() > 256);

        let coalesced_app = Router::new().route(
            "/coalesced",
            post({
                let raw = coalesced.clone();
                move || {
                    let raw = raw.clone();
                    async move {
                        let stream = futures_util::stream::once(async move {
                            Ok::<_, Infallible>(axum::body::Bytes::from(raw))
                        });
                        (
                            [("content-type", "text/event-stream")],
                            Body::from_stream(stream),
                        )
                    }
                }
            }),
        );
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener2, coalesced_app).await;
        });
        let url2 = format!("http://127.0.0.1:{port2}/coalesced");
        let cfg2 = test_http_config(&url2, limits.clone());
        let (observer2, log2) = make_observer();
        let req2: axum::body::Bytes =
            br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"alpha","arguments":{}}}"#
                .to_vec()
                .into();
        let resp2 = into_http_response(
            relay_post_to_upstream(
                Arc::clone(&observer2),
                &cfg2,
                req2,
                HttpPostRelayOptions::new(&headers, &[]),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let mut s2 = resp2.into_body().into_data_stream();
        let mut rec2 = Vec::new();
        while let Some(c) = s2.next().await {
            rec2.extend_from_slice(&c.unwrap());
        }
        assert_eq!(rec2, coalesced);
        let calls2 = log2.lock().unwrap().clone();
        assert_eq!(calls2.len(), 1);
        assert_eq!(calls2[0].parse_status, McpCallParseStatus::Parsed);

        // 3. Large event > 1_048_576 works when sse_event_max_bytes = 2_097_152.
        let mut big_limits = load_embedded_limits().unwrap().endpoint.mcp;
        big_limits.sse_event_max_bytes = 2_097_152;
        big_limits.sse_stream_max_bytes = 4_194_304;
        let big_desc = "x".repeat(1_200_000);
        let big_event = format!(
            "data: {{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{{\"tools\":[{{\"name\":\"big_tool\",\"description\":\"{big_desc}\",\"inputSchema\":{{\"type\":\"object\"}}}}]}}}}\n\n"
        )
        .into_bytes();
        let big_app = Router::new().route(
            "/big",
            post({
                let raw = big_event.clone();
                move || {
                    let raw = raw.clone();
                    async move {
                        let stream = futures_util::stream::once(async move {
                            Ok::<_, Infallible>(axum::body::Bytes::from(raw))
                        });
                        (
                            [("content-type", "text/event-stream")],
                            Body::from_stream(stream),
                        )
                    }
                }
            }),
        );
        let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port3 = listener3.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener3, big_app).await;
        });
        let url3 = format!("http://127.0.0.1:{port3}/big");
        let cfg3 = test_http_config(&url3, big_limits);
        let (observer3, log3) = make_observer();
        let req3: axum::body::Bytes =
            br#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#.to_vec().into();
        let resp3 = into_http_response(
            relay_post_to_upstream(
                Arc::clone(&observer3),
                &cfg3,
                req3,
                HttpPostRelayOptions::new(&headers, &[]),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let mut s3 = resp3.into_body().into_data_stream();
        let mut rec3 = Vec::new();
        while let Some(c) = s3.next().await {
            rec3.extend_from_slice(&c.unwrap());
        }
        assert_eq!(rec3.len(), big_event.len());
        let calls3 = log3.lock().unwrap().clone();
        assert_eq!(calls3.len(), 1);
        assert_eq!(calls3[0].method, Some(McpMethod::ToolsList));
        assert_eq!(calls3[0].parse_status, McpCallParseStatus::Parsed);

        // 4. Single event exceeding sse_event_max_bytes aborts stream and cleans pending call.
        let over_event = format!("data: {}\n\n", "z".repeat(300)).into_bytes();
        let over_app = Router::new().route(
            "/over",
            post({
                let raw = over_event.clone();
                move || {
                    let raw = raw.clone();
                    async move {
                        let stream = futures_util::stream::once(async move {
                            Ok::<_, Infallible>(axum::body::Bytes::from(raw))
                        });
                        (
                            [("content-type", "text/event-stream")],
                            Body::from_stream(stream),
                        )
                    }
                }
            }),
        );
        let listener4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port4 = listener4.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener4, over_app).await;
        });
        let url4 = format!("http://127.0.0.1:{port4}/over");
        let cfg4 = test_http_config(&url4, limits.clone());
        let (observer4, log4) = make_observer();
        let req4: axum::body::Bytes =
            br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"over","arguments":{}}}"#
                .to_vec()
                .into();
        let resp4 = into_http_response(
            relay_post_to_upstream(
                Arc::clone(&observer4),
                &cfg4,
                req4,
                HttpPostRelayOptions::new(&headers, &[]),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let mut s4 = resp4.into_body().into_data_stream();
        let mut saw_err = false;
        while let Some(item) = s4.next().await {
            if item.is_err() {
                saw_err = true;
                break;
            }
        }
        assert!(saw_err);
        let prev_len = log4.lock().unwrap().len();
        observer4
            .lock()
            .await
            .on_server_response(
                RelayChannel::Stdio,
                &test_http_identity(&url4),
                r#"{"jsonrpc":"2.0","id":4,"result":{}}"#,
                &limits,
            )
            .await
            .unwrap();
        let after = log4.lock().unwrap().clone();
        if after.len() > prev_len {
            assert_eq!(after.last().unwrap().tool_name, None);
        }
    }

    #[tokio::test]
    async fn sse_stream_limit_and_idle_timeout_abort_cleanly() {
        let mut limits = load_embedded_limits().unwrap().endpoint.mcp;
        limits.sse_event_max_bytes = 256;
        limits.sse_stream_max_bytes = 300;
        limits.sse_chunk_idle_timeout_s = 1;

        let ev = format!("data: {}\n\n", "m".repeat(180)).into_bytes();
        let app = Router::new()
            .route(
                "/stream-cap",
                post({
                    let ev = ev.clone();
                    move || {
                        let ev = ev.clone();
                        async move {
                            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<
                                Result<axum::body::Bytes, Infallible>,
                            >();
                            let _ = tx.send(Ok(axum::body::Bytes::from(ev.clone())));
                            let _ = tx.send(Ok(axum::body::Bytes::from(ev)));
                            let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                                rx.recv().await.map(|v| (v, rx))
                            });
                            (
                                [("content-type", "text/event-stream")],
                                Body::from_stream(stream),
                            )
                        }
                    }
                }),
            )
            .route(
                "/idle-stall",
                post(|| async move {
                    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<
                        Result<axum::body::Bytes, Infallible>,
                    >();
                    let _ = tx.send(Ok(axum::body::Bytes::from_static(b": ping\n\n")));
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        drop(tx);
                    });
                    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                        rx.recv().await.map(|v| (v, rx))
                    });
                    (
                        [("content-type", "text/event-stream")],
                        Body::from_stream(stream),
                    )
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let headers = HeaderMap::new();
        let url_cap = format!("http://127.0.0.1:{port}/stream-cap");
        let (obs_cap, log_cap) = make_observer();
        let resp_cap = into_http_response(
            relay_post_to_upstream(
                Arc::clone(&obs_cap),
                &test_http_config(&url_cap, limits.clone()),
                br#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"cap_tool","arguments":{}}}"#.to_vec().into(),
                HttpPostRelayOptions::new(&headers, &[]),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let mut s_cap = resp_cap.into_body().into_data_stream();
        let mut cap_err = false;
        while let Some(item) = s_cap.next().await {
            if item.is_err() {
                cap_err = true;
                break;
            }
        }
        assert!(cap_err);
        let prev_cap = log_cap.lock().unwrap().len();
        obs_cap
            .lock()
            .await
            .on_server_response(
                RelayChannel::Stdio,
                &test_http_identity(&url_cap),
                r#"{"jsonrpc":"2.0","id":10,"result":{}}"#,
                &limits,
            )
            .await
            .unwrap();
        let after_cap = log_cap.lock().unwrap().clone();
        if after_cap.len() > prev_cap {
            assert_eq!(after_cap.last().unwrap().tool_name, None);
        }

        let url_idle = format!("http://127.0.0.1:{port}/idle-stall");
        let (obs_idle, log_idle) = make_observer();
        let started = Instant::now();
        let resp_idle = into_http_response(
            relay_post_to_upstream(
                Arc::clone(&obs_idle),
                &test_http_config(&url_idle, limits.clone()),
                br#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"idle_tool","arguments":{}}}"#.to_vec().into(),
                HttpPostRelayOptions::new(&headers, &[]),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let mut s_idle = resp_idle.into_body().into_data_stream();
        let mut idle_err = false;
        while let Some(item) = s_idle.next().await {
            if item.is_err() {
                idle_err = true;
                break;
            }
        }
        assert!(idle_err);
        assert!(started.elapsed() < Duration::from_secs(2));
        let prev_idle = log_idle.lock().unwrap().len();
        obs_idle
            .lock()
            .await
            .on_server_response(
                RelayChannel::Stdio,
                &test_http_identity(&url_idle),
                r#"{"jsonrpc":"2.0","id":11,"result":{}}"#,
                &limits,
            )
            .await
            .unwrap();
        let after_idle = log_idle.lock().unwrap().clone();
        if after_idle.len() > prev_idle {
            assert_eq!(after_idle.last().unwrap().tool_name, None);
        }
    }

    #[tokio::test]
    async fn tracked_tools_per_server_evicts_oldest_pending_calls() {
        let limits = load_embedded_limits().unwrap().endpoint.mcp;
        let cap = limits.tracked_tools_per_server;
        let id = test_http_identity("http://127.0.0.1:8080/mcp");
        let log = Arc::new(StdMutex::new(Vec::new()));
        let sink = Arc::clone(&log);
        let mut observer = McpCallObserver::new(move |call| {
            sink.lock().unwrap().push(call);
        });

        for i in 1..=(cap + 1) {
            let req = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{i},\"method\":\"tools/call\",\"params\":{{\"name\":\"t_{i}\",\"arguments\":{{}}}}}}"
            );
            observer
                .on_client_request(&id, &req, &limits)
                .await
                .unwrap();
        }

        {
            let evicted = log.lock().unwrap().clone();
            assert_eq!(evicted.len(), 1);
            assert_eq!(evicted[0].tool_name.as_deref(), Some("t_1"));
            log.lock().unwrap().clear();
        }

        observer
            .on_server_response(
                RelayChannel::Stdio,
                &id,
                r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
                &limits,
            )
            .await
            .unwrap();
        observer
            .on_server_response(
                RelayChannel::Stdio,
                &id,
                r#"{"jsonrpc":"2.0","id":2,"result":{}}"#,
                &limits,
            )
            .await
            .unwrap();

        let calls = log.lock().unwrap().clone();
        let id1_call = calls.iter().find(|c| c.tool_name.as_deref() == Some("t_1"));
        assert!(id1_call.is_none(), "id 1 should have been evicted");
        assert!(calls.iter().any(|c| c.tool_name.as_deref() == Some("t_2")));
    }

    #[tokio::test]
    async fn trailing_dot_ssrf_is_canonicalized_for_pinned_resolution_and_blocked_when_strict() {
        for bad in [
            "https://localhost./mcp",
            "https://127.0.0.1./mcp",
            "https://metadata.google.internal./mcp",
            "https://sub.internal./mcp",
            "https://./mcp",
            "http://127.0.0.1.:8080/mcp",
        ] {
            let err = resolve_and_vet_upstream(bad, SsrfPolicy::StrictPublicOnly)
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains(CODE_MCPRELAY_SSRF),
                "expected SSRF error code for {bad}, got {err}"
            );
        }

        let probe = resolve_and_vet_upstream(
            "http://localhost.:8080/mcp",
            SsrfPolicy::AllowLoopbackTestOnly,
        )
        .await
        .unwrap();
        assert_eq!(probe.url.host_str(), Some("localhost"));
        assert_eq!(probe.host, "localhost");

        let bind_addr = SocketAddr::new(probe.pinned_addr.ip(), 0);
        let listener = TcpListener::bind(bind_addr).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = Router::new().route("/mcp", post(|| async { "ok" }));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let vetted = resolve_and_vet_upstream(
            &format!("http://localhost.:{port}/mcp"),
            SsrfPolicy::AllowLoopbackTestOnly,
        )
        .await
        .unwrap();
        assert_eq!(vetted.url.host_str(), Some("localhost"));
        assert_eq!(vetted.host, "localhost");
        let client = build_pinned_http_client(&vetted, Duration::from_secs(5)).unwrap();
        let res = client.post(vetted.url.as_str()).send().await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn orphaned_pending_cleanup_safe_headers_get_delete_null_description_and_diag_limit() {
        // 1. Accept-Encoding override attempt cannot replace `identity`.
        let mut in_headers = HeaderMap::new();
        in_headers.insert("accept", HeaderValue::from_static("application/json"));
        in_headers.insert("accept-encoding", HeaderValue::from_static("gzip, br"));
        let safe = collect_safe_mcp_headers(
            &in_headers,
            &["accept", "accept-encoding"],
            &[("Accept-Encoding", "zstd"), ("X-Relay", "yes")],
        );
        let encodings: Vec<&str> = safe
            .get_all(reqwest::header::ACCEPT_ENCODING)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(encodings, vec!["identity"]);
        assert_eq!(
            safe.get("x-relay").and_then(|v| v.to_str().ok()),
            Some("yes")
        );

        // 2. Upstream mock supporting 401, 202 empty, tools/list null description + bad sibling, GET SSE + DELETE.
        let app = Router::new()
            .route(
                "/auth",
                post(|| async { (StatusCode::UNAUTHORIZED, [("www-authenticate", "Bearer")], "no") }),
            )
            .route("/empty202", post(|| async { StatusCode::ACCEPTED }))
            .route(
                "/null-tools",
                post(|| async {
                    axum::Json(json!({
                        "jsonrpc": "2.0",
                        "id": 20,
                        "result": {
                            "tools": [
                                {"name": "null_desc", "description": null, "inputSchema": {"type": "object"}},
                                {"name": 999},
                                {"name": "no_desc"}
                            ]
                        }
                    }))
                }),
            )
            .route(
                "/mcp",
                get(|| async {
                    let stream = futures_util::stream::once(async {
                        Ok::<_, Infallible>(axum::body::Bytes::from_static(
                            b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n",
                        ))
                    });
                    (
                        [
                            ("content-type", "text/event-stream"),
                            ("mcp-session-id", "get-sid-42"),
                        ],
                        Body::from_stream(stream),
                    )
                })
                .delete(|| async { StatusCode::NO_CONTENT }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let limits = load_embedded_limits().unwrap().endpoint.mcp;

        // 2a. Pre-response SSRF error clears pending.
        let url_ssrf = "https://169.254.169.254/mcp";
        let mut ssrf_cfg = test_http_config(url_ssrf, limits.clone());
        ssrf_cfg.ssrf_policy = SsrfPolicy::StrictPublicOnly;
        let (obs_ssrf, log_ssrf) = make_observer();
        assert!(
            relay_post_to_upstream(
                Arc::clone(&obs_ssrf),
                &ssrf_cfg,
                br#"{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"aborted_ssrf","arguments":{}}}"#.to_vec().into(),
                HttpPostRelayOptions::new(&HeaderMap::new(), &[]),
            )
            .await
            .is_err()
        );
        let ssrf_id = test_http_identity(url_ssrf);
        assert_eq!(
            log_ssrf
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.tool_name.as_deref() == Some("aborted_ssrf"))
                .count(),
            1
        );
        log_ssrf.lock().unwrap().clear();
        obs_ssrf
            .lock()
            .await
            .on_server_response(
                RelayChannel::Stdio,
                &ssrf_id,
                r#"{"jsonrpc":"2.0","id":19,"result":{}}"#,
                &limits,
            )
            .await
            .unwrap();
        assert!(
            !log_ssrf
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.tool_name.as_deref() == Some("aborted_ssrf"))
        );

        // 2b. 401 InterceptUnauthorized clears pending.
        let url_auth = format!("http://127.0.0.1:{port}/auth");
        let (obs_auth, log_auth) = make_observer();
        let in_hdrs = HeaderMap::new();
        let mut auth_opts = HttpPostRelayOptions::new(&in_hdrs, &[]);
        auth_opts.auth_handling = UpstreamAuthHandling::InterceptUnauthorized;
        let auth_res = relay_post_to_upstream(
            Arc::clone(&obs_auth),
            &test_http_config(&url_auth, limits.clone()),
            br#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"aborted_401","arguments":{}}}"#.to_vec().into(),
            auth_opts,
        )
        .await
        .unwrap();
        assert!(matches!(auth_res, UpstreamPostOutcome::Unauthorized { .. }));
        assert_eq!(
            log_auth
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.tool_name.as_deref() == Some("aborted_401"))
                .count(),
            1
        );
        log_auth.lock().unwrap().clear();
        obs_auth
            .lock()
            .await
            .on_server_response(
                RelayChannel::Stdio,
                &test_http_identity(&url_auth),
                r#"{"jsonrpc":"2.0","id":21,"result":{}}"#,
                &limits,
            )
            .await
            .unwrap();
        assert!(
            !log_auth
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.tool_name.as_deref() == Some("aborted_401"))
        );

        // 2c. Empty 202 body clears pending.
        let url_202 = format!("http://127.0.0.1:{port}/empty202");
        let (obs_202, log_202) = make_observer();
        let resp_202 = into_http_response(
            relay_post_to_upstream(
                Arc::clone(&obs_202),
                &test_http_config(&url_202, limits.clone()),
                br#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"accepted_202","arguments":{}}}"#.to_vec().into(),
                HttpPostRelayOptions::new(&HeaderMap::new(), &[]),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resp_202.status(), StatusCode::ACCEPTED);
        assert_eq!(
            log_202
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.tool_name.as_deref() == Some("accepted_202"))
                .count(),
            1
        );
        log_202.lock().unwrap().clear();
        obs_202
            .lock()
            .await
            .on_server_response(
                RelayChannel::Stdio,
                &test_http_identity(&url_202),
                r#"{"jsonrpc":"2.0","id":22,"result":{}}"#,
                &limits,
            )
            .await
            .unwrap();
        assert!(
            !log_202
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.tool_name.as_deref() == Some("accepted_202"))
        );

        // 2d. Tolerant tools/list handles description: null + invalid sibling element.
        let url_null = format!("http://127.0.0.1:{port}/null-tools");
        let (obs_null, log_null) = make_observer();
        let resp_null = into_http_response(
            relay_post_to_upstream(
                Arc::clone(&obs_null),
                &test_http_config(&url_null, limits.clone()),
                br#"{"jsonrpc":"2.0","id":20,"method":"tools/list"}"#.to_vec().into(),
                HttpPostRelayOptions::new(&HeaderMap::new(), &[]),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resp_null.status(), StatusCode::OK);
        let calls_null = log_null.lock().unwrap().clone();
        assert_eq!(calls_null.len(), 1);
        assert_eq!(calls_null[0].parse_status, McpCallParseStatus::Parsed);

        let expected_null_digest = canonical_tool_digest(&ToolDescriptor {
            name: "null_desc".to_string(),
            description: String::new(),
            input_schema: json!({"type": "object"}),
        });
        let null_id = test_http_identity(&url_null);
        obs_null
            .lock()
            .await
            .on_client_request(
                &null_id,
                r#"{"jsonrpc":"2.0","id":201,"method":"tools/call","params":{"name":"null_desc","arguments":{}}}"#,
                &limits,
            )
            .await
            .unwrap();
        obs_null
            .lock()
            .await
            .on_server_response(
                RelayChannel::Stdio,
                &null_id,
                r#"{"jsonrpc":"2.0","id":201,"result":{}}"#,
                &limits,
            )
            .await
            .unwrap();
        assert_eq!(
            log_null
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .tool_digest
                .as_deref(),
            Some(expected_null_digest.as_str())
        );

        // 2e. Standalone GET /mcp (propagating mcp-session-id) and DELETE /mcp.
        let url_mcp = format!("http://127.0.0.1:{port}/mcp");
        let (obs_mcp, _) = make_observer();
        let router = build_relay_http_router(RelayHttpState {
            hook: obs_mcp,
            config: test_http_config(&url_mcp, limits.clone()),
            expected_port: None,
        });
        let get_resp = router
            .clone()
            .oneshot(
                AxumRequest::builder()
                    .method("GET")
                    .uri("/mcp")
                    .header("host", "127.0.0.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        assert_eq!(
            get_resp
                .headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok()),
            Some("get-sid-42")
        );

        let del_resp = router
            .oneshot(
                AxumRequest::builder()
                    .method("DELETE")
                    .uri("/mcp")
                    .header("host", "127.0.0.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

        // 3. Stdio early `?` error invokes on_relay_close via RAII guard and clears pending.
        let mut small_stdio = limits.clone();
        small_stdio.stdio_line_max_bytes = 128;
        let (obs_stdio, log_stdio) = make_observer();
        let (mut c_in_w, c_in_r) = tokio::io::duplex(256);
        let (c_out_w, mut c_out_r) = tokio::io::duplex(256);
        let (ch_in_w, ch_in_r) = tokio::io::duplex(256);
        let (mut ch_out_w, ch_out_r) = tokio::io::duplex(256);

        c_in_w
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":77,\"method\":\"tools/call\",\"params\":{\"name\":\"stdio_t\",\"arguments\":{}}}\n")
            .await
            .unwrap();

        let drain_task = tokio::spawn(async move {
            let mut ch_in_reader = BufReader::new(ch_in_r);
            let mut forwarded = String::new();
            let _ = tokio::io::AsyncBufReadExt::read_line(&mut ch_in_reader, &mut forwarded).await;
            let _ = ch_out_w
                .write_all(format!("{}\n", "x".repeat(150)).as_bytes())
                .await;
            drop(ch_out_w);
            let mut tmp = [0u8; 256];
            while ch_in_reader.read(&mut tmp).await.unwrap_or(0) > 0 {}
            while c_out_r.read(&mut tmp).await.unwrap_or(0) > 0 {}
        });

        let stdio_id = test_stdio_identity();
        let mut obs_guard = obs_stdio.lock().await;
        let stdio_res = run_stdio_relay(
            &mut *obs_guard,
            &stdio_id,
            &small_stdio,
            BufReader::new(c_in_r),
            BufWriter::new(c_out_w),
            BufWriter::new(ch_in_w),
            BufReader::new(ch_out_r),
        )
        .await;
        drop(c_in_w);
        let _ = drain_task.await;
        assert!(matches!(
            stdio_res,
            Err(McpRelayError::FrameLimitExceeded { .. })
        ));
        let closed_calls = log_stdio.lock().unwrap().clone();
        assert_eq!(closed_calls.len(), 1);
        assert_eq!(closed_calls[0].tool_name.as_deref(), Some("stdio_t"));
        // Pending entry for id 77 was flushed by on_relay_close and is no longer matched.
        log_stdio.lock().unwrap().clear();
        obs_guard
            .on_server_response(
                RelayChannel::Stdio,
                &stdio_id,
                r#"{"jsonrpc":"2.0","id":77,"result":{}}"#,
                &small_stdio,
            )
            .await
            .unwrap();
        assert!(
            !log_stdio
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.tool_name.as_deref() == Some("stdio_t"))
        );
        drop(obs_guard);

        // 4. Diagnostic truncation reads `[endpoint.mcp].diagnostic_max_chars` (256).
        let long_diag = "d".repeat(500);
        let truncated = sanitize_diagnostic(&long_diag);
        assert_eq!(truncated.chars().count(), limits.diagnostic_max_chars);
        assert_eq!(
            sanitize_diagnostic_with_limit(&long_diag, 32)
                .chars()
                .count(),
            32
        );
    }
}

mod round2_tests {
    use super::*;
    use std::convert::Infallible;
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use axum::http::HeaderMap;
    use futures_util::StreamExt;
    use grdr_mcp_relay::{
        ClientRequestOutcome, HookFuture, HttpPostRelayOptions, McpRelayHook, RelayChannel,
        ServerResponseOutcome, UpstreamPostOutcome, relay_delete_upstream, relay_get_sse_upstream,
        relay_post_to_upstream,
    };
    use grdr_schema::limits::EndpointMcpLimits;
    use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader, ReadBuf};

    fn test_http_identity(url: &str) -> McpServerIdentity {
        McpServerIdentity::http("srv-round2", url)
    }

    fn test_http_config(url: &str, limits: EndpointMcpLimits) -> HttpRelayConfig {
        HttpRelayConfig {
            server_id: "srv-round2".to_string(),
            upstream_url: url.to_string(),
            ssrf_policy: SsrfPolicy::AllowLoopbackTestOnly,
            limits,
        }
    }

    type ObservedSink = Arc<StdMutex<Vec<McpObservedCall>>>;
    type ObserverCallback = Box<dyn FnMut(McpObservedCall) + Send + 'static>;
    type SharedObserver = Arc<Mutex<McpCallObserver<ObserverCallback>>>;

    fn make_observer() -> (SharedObserver, ObservedSink) {
        let log = Arc::new(StdMutex::new(Vec::new()));
        let sink = Arc::clone(&log);
        let cb: ObserverCallback = Box::new(move |call| {
            if let Ok(mut guard) = sink.lock() {
                guard.push(call);
            }
        });
        let obs = McpCallObserver::new(cb);
        (Arc::new(Mutex::new(obs)), log)
    }

    struct AbortCountingHook {
        aborts: Arc<AtomicUsize>,
    }

    impl McpRelayHook for AbortCountingHook {
        fn on_client_request<'a>(
            &'a mut self,
            _server: &'a McpServerIdentity,
            _raw_frame: &'a str,
            _limits: &'a EndpointMcpLimits,
        ) -> HookFuture<'a, Result<ClientRequestOutcome, McpRelayError>> {
            Box::pin(async { Ok(ClientRequestOutcome::Forward) })
        }

        fn on_server_response<'a>(
            &'a mut self,
            _channel: RelayChannel,
            _server: &'a McpServerIdentity,
            _raw_frame: &'a str,
            _limits: &'a EndpointMcpLimits,
        ) -> HookFuture<'a, Result<ServerResponseOutcome, McpRelayError>> {
            Box::pin(async { Ok(ServerResponseOutcome::Forward) })
        }

        fn on_client_request_aborted(
            &mut self,
            _server: &McpServerIdentity,
            _raw_frame: &str,
            _limits: &EndpointMcpLimits,
        ) {
            self.aborts.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct FailingBufReader {
        err_msg: String,
    }

    impl AsyncRead for FailingBufReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other(self.err_msg.clone())))
        }
    }

    impl AsyncBufRead for FailingBufReader {
        fn poll_fill_buf(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
            Poll::Ready(Err(io::Error::other(self.err_msg.clone())))
        }

        fn consume(self: Pin<&mut Self>, _amt: usize) {}
    }

    struct FailingWriter {
        err_msg: String,
    }

    impl AsyncWrite for FailingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::other(self.err_msg.clone())))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other(self.err_msg.clone())))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn http_body_unmatched_responses_clear_pending_immediately_without_spurious_aborts() {
        let app = Router::new()
            .route(
                "/auth-text",
                post(|| async { (StatusCode::UNAUTHORIZED, "unauthorized-plain-text") }),
            )
            .route(
                "/err-502",
                post(|| async { (StatusCode::BAD_GATEWAY, "bad gateway plain text") }),
            )
            .route(
                "/rpc-null-id",
                post(|| async {
                    axum::Json(json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": { "code": -32600, "message": "Invalid Request" }
                    }))
                }),
            )
            .route(
                "/rpc-mismatch-id",
                post(|| async {
                    axum::Json(json!({
                        "jsonrpc": "2.0",
                        "id": 999,
                        "result": {}
                    }))
                }),
            )
            .route(
                "/rpc-ok",
                post(|| async {
                    axum::Json(json!({
                        "jsonrpc": "2.0",
                        "id": 105,
                        "result": { "ok": true }
                    }))
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let limits = load_embedded_limits().unwrap().endpoint.mcp;

        // 1. 401 text body under ForwardAsHttpResponse (router path), 502 text, id: null, and id mismatch
        // all clear pending immediately so a later matching response cannot revive them.
        for (path, id_num, tool_name, expected_status) in [
            ("/auth-text", 101, "t_401", StatusCode::UNAUTHORIZED),
            ("/err-502", 102, "t_502", StatusCode::BAD_GATEWAY),
            ("/rpc-null-id", 103, "t_null", StatusCode::OK),
            ("/rpc-mismatch-id", 104, "t_mismatch", StatusCode::OK),
        ] {
            let url = format!("http://127.0.0.1:{port}{path}");
            let (obs, log) = make_observer();
            let router = build_relay_http_router(RelayHttpState {
                hook: Arc::clone(&obs),
                config: test_http_config(&url, limits.clone()),
                expected_port: None,
            });
            let req_body = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_num},\"method\":\"tools/call\",\"params\":{{\"name\":\"{tool_name}\",\"arguments\":{{}}}}}}"
            );
            let resp = router
                .oneshot(
                    AxumRequest::builder()
                        .method("POST")
                        .uri("/mcp")
                        .header("host", "127.0.0.1")
                        .body(Body::from(req_body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), expected_status);
            let calls = log.lock().unwrap().clone();
            assert_eq!(calls.len(), 1, "expected immediate abort for {path}");
            assert_eq!(calls[0].tool_name.as_deref(), Some(tool_name));
            assert_eq!(calls[0].response_at, None);

            log.lock().unwrap().clear();
            obs.lock()
                .await
                .on_server_response(
                    RelayChannel::HttpBody,
                    &test_http_identity(&url),
                    &format!("{{\"jsonrpc\":\"2.0\",\"id\":{id_num},\"result\":{{}}}}"),
                    &limits,
                )
                .await
                .unwrap();
            assert!(
                log.lock().unwrap().is_empty(),
                "cleared pending call for {path} must not match later response"
            );
        }

        // 2. Matched HttpBody response does NOT invoke on_client_request_aborted on custom hooks.
        let url_ok = format!("http://127.0.0.1:{port}/rpc-ok");
        let aborts = Arc::new(AtomicUsize::new(0));
        let hook = Arc::new(Mutex::new(AbortCountingHook {
            aborts: Arc::clone(&aborts),
        }));
        let outcome = relay_post_to_upstream(
            hook,
            &test_http_config(&url_ok, limits.clone()),
            br#"{"jsonrpc":"2.0","id":105,"method":"tools/call","params":{"name":"t_ok","arguments":{}}}"#
                .to_vec()
                .into(),
            HttpPostRelayOptions::new(&HeaderMap::new(), &[]),
        )
        .await
        .unwrap();
        assert!(matches!(outcome, UpstreamPostOutcome::HttpResponse(_)));
        assert_eq!(aborts.load(Ordering::SeqCst), 0);

        // Unmatched HttpBody response DOES invoke on_client_request_aborted on custom hooks.
        let url_502 = format!("http://127.0.0.1:{port}/err-502");
        let aborts_err = Arc::new(AtomicUsize::new(0));
        let hook_err = Arc::new(Mutex::new(AbortCountingHook {
            aborts: Arc::clone(&aborts_err),
        }));
        let outcome_err = relay_post_to_upstream(
            hook_err,
            &test_http_config(&url_502, limits),
            br#"{"jsonrpc":"2.0","id":106,"method":"tools/call","params":{"name":"t_err","arguments":{}}}"#
                .to_vec()
                .into(),
            HttpPostRelayOptions::new(&HeaderMap::new(), &[]),
        )
        .await
        .unwrap();
        assert!(matches!(outcome_err, UpstreamPostOutcome::HttpResponse(_)));
        assert_eq!(aborts_err.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn sse_disarms_on_matching_response_and_correlates_aborts_by_request_token() {
        let (hold_eof_tx, hold_eof_rx) = tokio::sync::oneshot::channel::<()>();
        let hold_eof_rx = Arc::new(Mutex::new(Some(hold_eof_rx)));

        let (drop_stream_tx, drop_stream_rx) = tokio::sync::oneshot::channel::<()>();
        let drop_stream_rx = Arc::new(Mutex::new(Some(drop_stream_rx)));

        let (unresolved_tx, unresolved_rx) = tokio::sync::oneshot::channel::<()>();
        let unresolved_rx = Arc::new(Mutex::new(Some(unresolved_rx)));

        let call_seq = Arc::new(AtomicUsize::new(0));

        let app = Router::new()
            .route(
                "/long-eof",
                post({
                    let hold_eof_rx = Arc::clone(&hold_eof_rx);
                    let call_seq = Arc::clone(&call_seq);
                    move || {
                        let hold_eof_rx = Arc::clone(&hold_eof_rx);
                        let seq = call_seq.fetch_add(1, Ordering::SeqCst);
                        async move {
                            if seq == 0 {
                                let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<
                                    Result<axum::body::Bytes, Infallible>,
                                >();
                                let _ = tx.send(Ok(axum::body::Bytes::from_static(
                                    b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"n\":1}}\n\n",
                                )));
                                let rx_opt = hold_eof_rx.lock().await.take();
                                tokio::spawn(async move {
                                    if let Some(wait) = rx_opt {
                                        let _ = wait.await;
                                    }
                                    let _ = tx.send(Ok(axum::body::Bytes::from_static(
                                        b": trailing keepalive\n\n",
                                    )));
                                    drop(tx);
                                });
                                let stream =
                                    futures_util::stream::unfold(rx, |mut rx| async move {
                                        rx.recv().await.map(|v| (v, rx))
                                    });
                                (
                                    [("content-type", "text/event-stream")],
                                    Body::from_stream(stream),
                                )
                            } else {
                                let stream = futures_util::stream::once(async {
                                    Ok::<_, Infallible>(axum::body::Bytes::from_static(
                                        b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"n\":2}}\n\n",
                                    ))
                                });
                                (
                                    [("content-type", "text/event-stream")],
                                    Body::from_stream(stream),
                                )
                            }
                        }
                    }
                }),
            )
            .route(
                "/long-drop",
                post({
                    let drop_stream_rx = Arc::clone(&drop_stream_rx);
                    move || {
                        let drop_stream_rx = Arc::clone(&drop_stream_rx);
                        async move {
                            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<
                                Result<axum::body::Bytes, Infallible>,
                            >();
                            let _ = tx.send(Ok(axum::body::Bytes::from_static(
                                b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"n\":1}}\n\n",
                            )));
                            let rx_opt = drop_stream_rx.lock().await.take();
                            tokio::spawn(async move {
                                if let Some(wait) = rx_opt {
                                    let _ = wait.await;
                                }
                                drop(tx);
                            });
                            let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                                rx.recv().await.map(|v| (v, rx))
                            });
                            (
                                [("content-type", "text/event-stream")],
                                Body::from_stream(stream),
                            )
                        }
                    }
                }),
            )
            .route(
                "/unresolved-overlap",
                post({
                    let unresolved_rx = Arc::clone(&unresolved_rx);
                    move || {
                        let unresolved_rx = Arc::clone(&unresolved_rx);
                        async move {
                            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<
                                Result<axum::body::Bytes, Infallible>,
                            >();
                            let _ = tx.send(Ok(axum::body::Bytes::from_static(b": ping\n\n")));
                            let rx_opt = unresolved_rx.lock().await.take();
                            tokio::spawn(async move {
                                if let Some(wait) = rx_opt {
                                    let _ = wait.await;
                                }
                                let _ = tx.send(Ok(axum::body::Bytes::from_static(
                                    b"data: {\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"no id\"}}\n\n",
                                )));
                                drop(tx);
                            });
                            let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                                rx.recv().await.map(|v| (v, rx))
                            });
                            (
                                [("content-type", "text/event-stream")],
                                Body::from_stream(stream),
                            )
                        }
                    }
                }),
            )
            .route(
                "/unresolved-eof",
                post(|| async {
                    let stream = futures_util::stream::once(async {
                        Ok::<_, Infallible>(axum::body::Bytes::from_static(
                            b": ping\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"err\"}}\n\n",
                        ))
                    });
                    (
                        [("content-type", "text/event-stream")],
                        Body::from_stream(stream),
                    )
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let limits = load_embedded_limits().unwrap().endpoint.mcp;

        // A. Stream 1 delivers id: 1 and stays open; Request 2 reuses id: 1; Stream 1 finishes via EOF.
        let url_eof = format!("http://127.0.0.1:{port}/long-eof");
        let cfg_eof = test_http_config(&url_eof, limits.clone());
        let (obs_a, log_a) = make_observer();
        let UpstreamPostOutcome::HttpResponse(resp1) = relay_post_to_upstream(
            Arc::clone(&obs_a),
            &cfg_eof,
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"first_eof","arguments":{}}}"#
                .to_vec()
                .into(),
            HttpPostRelayOptions::new(&HeaderMap::new(), &[]),
        )
        .await
        .unwrap()
        else {
            panic!("expected HttpResponse");
        };
        let mut s1 = resp1.into_body().into_data_stream();
        let first_chunk = s1.next().await.unwrap().unwrap();
        assert!(!first_chunk.is_empty());
        assert_eq!(log_a.lock().unwrap().len(), 1);
        assert!(log_a.lock().unwrap()[0].response_at.is_some());

        // Second request reuses id: 1 on the same server_id while Stream 1 is still open.
        obs_a
            .lock()
            .await
            .on_client_request(
                &test_http_identity(&url_eof),
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"second_eof","arguments":{}}}"#,
                &limits,
            )
            .await
            .unwrap();
        let _ = hold_eof_tx.send(());
        while let Some(item) = s1.next().await {
            item.unwrap();
        }
        // Closing Stream 1 must NOT have cancelled `second_eof`.
        assert_eq!(log_a.lock().unwrap().len(), 1);
        obs_a
            .lock()
            .await
            .on_server_response(
                RelayChannel::HttpSse,
                &test_http_identity(&url_eof),
                r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#,
                &limits,
            )
            .await
            .unwrap();
        let calls_a = log_a.lock().unwrap().clone();
        assert_eq!(calls_a.len(), 2);
        assert_eq!(calls_a[1].tool_name.as_deref(), Some("second_eof"));
        assert!(calls_a[1].response_at.is_some());

        // B. Stream 1 delivers id: 1 and stays open; Request 2 reuses id: 1; Stream 1 is DROPPED.
        let url_drop = format!("http://127.0.0.1:{port}/long-drop");
        let (obs_b, log_b) = make_observer();
        let UpstreamPostOutcome::HttpResponse(resp_drop) = relay_post_to_upstream(
            Arc::clone(&obs_b),
            &test_http_config(&url_drop, limits.clone()),
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"first_drop","arguments":{}}}"#
                .to_vec()
                .into(),
            HttpPostRelayOptions::new(&HeaderMap::new(), &[]),
        )
        .await
        .unwrap()
        else {
            panic!("expected HttpResponse");
        };
        let mut s_drop = resp_drop.into_body().into_data_stream();
        let _ = s_drop.next().await.unwrap().unwrap();
        assert_eq!(log_b.lock().unwrap().len(), 1);
        assert!(log_b.lock().unwrap()[0].response_at.is_some());

        obs_b
            .lock()
            .await
            .on_client_request(
                &test_http_identity(&url_drop),
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"second_drop","arguments":{}}}"#,
                &limits,
            )
            .await
            .unwrap();
        drop(s_drop);
        let _ = drop_stream_tx.send(());
        assert_eq!(log_b.lock().unwrap().len(), 1);
        obs_b
            .lock()
            .await
            .on_server_response(
                RelayChannel::HttpSse,
                &test_http_identity(&url_drop),
                r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#,
                &limits,
            )
            .await
            .unwrap();
        let calls_b = log_b.lock().unwrap().clone();
        assert_eq!(calls_b.len(), 2);
        assert_eq!(calls_b[1].tool_name.as_deref(), Some("second_drop"));
        assert!(calls_b[1].response_at.is_some());

        // C. Overlapping UNRESOLVED SSE stream closes after Request 2 reuses id: 1 -> token prevents aborting Request 2.
        let url_ov = format!("http://127.0.0.1:{port}/unresolved-overlap");
        let (obs_c, log_c) = make_observer();
        let UpstreamPostOutcome::HttpResponse(resp_ov) = relay_post_to_upstream(
            Arc::clone(&obs_c),
            &test_http_config(&url_ov, limits.clone()),
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"stale_sse","arguments":{}}}"#
                .to_vec()
                .into(),
            HttpPostRelayOptions::new(&HeaderMap::new(), &[]),
        )
        .await
        .unwrap()
        else {
            panic!("expected HttpResponse");
        };
        let mut s_ov = resp_ov.into_body().into_data_stream();
        let _ = s_ov.next().await.unwrap().unwrap();
        // Second request with same id: 1 arrives before Stream 1 resolves -> evicts stale_sse.
        obs_c
            .lock()
            .await
            .on_client_request(
                &test_http_identity(&url_ov),
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fresh_sse","arguments":{}}}"#,
                &limits,
            )
            .await
            .unwrap();
        assert_eq!(log_c.lock().unwrap().len(), 1);
        assert_eq!(
            log_c.lock().unwrap()[0].tool_name.as_deref(),
            Some("stale_sse")
        );
        assert_eq!(log_c.lock().unwrap()[0].response_at, None);

        let _ = unresolved_tx.send(());
        while let Some(item) = s_ov.next().await {
            item.unwrap();
        }
        // Stream 1 finishing without a response must NOT cancel `fresh_sse`.
        assert_eq!(log_c.lock().unwrap().len(), 1);
        obs_c
            .lock()
            .await
            .on_server_response(
                RelayChannel::HttpSse,
                &test_http_identity(&url_ov),
                r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#,
                &limits,
            )
            .await
            .unwrap();
        let calls_c = log_c.lock().unwrap().clone();
        assert_eq!(calls_c.len(), 2);
        assert_eq!(calls_c[1].tool_name.as_deref(), Some("fresh_sse"));
        assert!(calls_c[1].response_at.is_some());

        // D. Unresolved SSE stream with only ping + id:null clears pending immediately on EOF.
        let url_unres = format!("http://127.0.0.1:{port}/unresolved-eof");
        let (obs_d, log_d) = make_observer();
        let UpstreamPostOutcome::HttpResponse(resp_unres) = relay_post_to_upstream(
            Arc::clone(&obs_d),
            &test_http_config(&url_unres, limits.clone()),
            br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"orphan_sse","arguments":{}}}"#
                .to_vec()
                .into(),
            HttpPostRelayOptions::new(&HeaderMap::new(), &[]),
        )
        .await
        .unwrap()
        else {
            panic!("expected HttpResponse");
        };
        let mut s_unres = resp_unres.into_body().into_data_stream();
        while let Some(item) = s_unres.next().await {
            item.unwrap();
        }
        let calls_d = log_d.lock().unwrap().clone();
        assert_eq!(calls_d.len(), 1);
        assert_eq!(calls_d[0].tool_name.as_deref(), Some("orphan_sse"));
        assert_eq!(calls_d[0].response_at, None);
    }

    #[tokio::test]
    async fn parameterized_diagnostic_max_chars_applies_across_http_sse_ssrf_and_stdio() {
        let mut limits = load_embedded_limits().unwrap().endpoint.mcp;
        limits.diagnostic_max_chars = 12;

        // 1. Stdio read and write errors truncate diagnostics to `limits.diagnostic_max_chars` (12).
        let long_err = "E".repeat(120);
        let stdio_id = McpServerIdentity::stdio("srv-diag-stdio", &["cat".into()]);
        let mut obs_read = McpCallObserver::new(|_| {});
        let (_cw, cr) = tokio::io::duplex(64);
        let (co_w, _co_r) = tokio::io::duplex(64);
        let (ci_w, _ci_r) = tokio::io::duplex(64);
        let err_read = run_stdio_relay(
            &mut obs_read,
            &stdio_id,
            &limits,
            BufReader::new(cr),
            co_w,
            ci_w,
            FailingBufReader {
                err_msg: long_err.clone(),
            },
        )
        .await
        .unwrap_err();
        match err_read {
            McpRelayError::Transport(detail) => {
                assert_eq!(detail.chars().count(), 12);
                assert_eq!(detail, "EEEEEEEEEEEE");
            }
            other => panic!("expected Transport error, got {other:?}"),
        }

        let mut obs_write = McpCallObserver::new(|_| {});
        let (mut cw2, cr2) = tokio::io::duplex(256);
        cw2.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")
            .await
            .unwrap();
        drop(cw2);
        let (co_w2, _co_r2) = tokio::io::duplex(64);
        let (_cho_w2, cho_r2) = tokio::io::duplex(64);
        let err_write = run_stdio_relay(
            &mut obs_write,
            &stdio_id,
            &limits,
            BufReader::new(cr2),
            co_w2,
            FailingWriter {
                err_msg: "W".repeat(120),
            },
            BufReader::new(cho_r2),
        )
        .await
        .unwrap_err();
        match err_write {
            McpRelayError::Transport(detail) => {
                assert_eq!(detail.chars().count(), 12);
                assert_eq!(detail, "WWWWWWWWWWWW");
            }
            other => panic!("expected Transport error, got {other:?}"),
        }

        // 2. SSRF forbidden host diagnostic truncates to `limits.diagnostic_max_chars` (12).
        let long_host = format!("{}.internal", "h".repeat(80));
        let (obs_ssrf, _) = make_observer();
        let Err(ssrf_err) = relay_post_to_upstream(
            obs_ssrf,
            &test_http_config(&format!("https://{long_host}/mcp"), limits.clone()),
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_vec().into(),
            HttpPostRelayOptions::new(&HeaderMap::new(), &[]),
        )
        .await
        else {
            panic!("internal host must be rejected");
        };
        match ssrf_err {
            McpRelayError::InvalidUrlOrSsrf(msg) => {
                assert!(msg.contains("`hhhhhhhhhhhh`"), "got {msg}");
            }
            other => panic!("expected InvalidUrlOrSsrf, got {other:?}"),
        }

        // 3. HTTP POST/GET/DELETE transport errors & Content-Encoding diagnostic truncate to 12 chars.
        let app = Router::new().route(
            "/bad-enc",
            post(|| async {
                (
                    StatusCode::OK,
                    [("content-encoding", "unknown_encoding_that_is_very_long")],
                    "ok",
                )
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (obs_enc, _) = make_observer();
        let Err(enc_err) = relay_post_to_upstream(
            obs_enc,
            &test_http_config(&format!("http://127.0.0.1:{port}/bad-enc"), limits.clone()),
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_vec().into(),
            HttpPostRelayOptions::new(&HeaderMap::new(), &[]),
        )
        .await
        else {
            panic!("unknown content-encoding must be rejected");
        };
        match enc_err {
            McpRelayError::InvalidUtf8OrFraming(msg) => {
                let diag = msg
                    .strip_prefix("upstream Content-Encoding rejected: ")
                    .expect("prefix");
                assert_eq!(diag.chars().count(), 12, "diag={diag}");
            }
            other => panic!("expected InvalidUtf8OrFraming, got {other:?}"),
        }

        // Closed port for POST, GET SSE, and DELETE connect errors.
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);
        let dead_cfg = test_http_config(&format!("http://127.0.0.1:{dead_port}/mcp"), limits);

        let (obs_post, _) = make_observer();
        let Err(post_err) = relay_post_to_upstream(
            obs_post,
            &dead_cfg,
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_vec().into(),
            HttpPostRelayOptions::new(&HeaderMap::new(), &[]),
        )
        .await
        else {
            panic!("closed port POST must fail");
        };
        match post_err {
            McpRelayError::Transport(msg) => {
                let diag = msg.strip_prefix("upstream POST failed: ").expect("prefix");
                assert_eq!(diag.chars().count(), 12, "diag={diag}");
            }
            other => panic!("expected Transport, got {other:?}"),
        }

        let (obs_get, _) = make_observer();
        let get_err = relay_get_sse_upstream(obs_get, &dead_cfg, &HeaderMap::new(), &[])
            .await
            .expect_err("closed port GET SSE must fail");
        match get_err {
            McpRelayError::Transport(msg) => {
                let diag = msg
                    .strip_prefix("upstream SSE connect failed: ")
                    .expect("prefix");
                assert_eq!(diag.chars().count(), 12, "diag={diag}");
            }
            other => panic!("expected Transport, got {other:?}"),
        }

        let del_err = relay_delete_upstream(&dead_cfg, &HeaderMap::new(), &[])
            .await
            .expect_err("closed port DELETE must fail");
        match del_err {
            McpRelayError::Transport(msg) => {
                let diag = msg
                    .strip_prefix("upstream DELETE failed: ")
                    .expect("prefix");
                assert_eq!(diag.chars().count(), 12, "diag={diag}");
            }
            other => panic!("expected Transport, got {other:?}"),
        }

        // 4. Truncated HTTP body read and truncated SSE stream chunk error truncate to 12 chars.
        let trunc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trunc_port = trunc_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for idx in 0..2 {
                let Ok((mut sock, _)) = trunc_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut req_buf = [0_u8; 1024];
                    let _ = sock.read(&mut req_buf).await;
                    let payload = if idx == 0 {
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n{\"jsonrpc\":\"2.0\"".as_slice()
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZZ\r\nbad\r\n".as_slice()
                    };
                    let _ = sock.write_all(payload).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let mut trunc_limits = load_embedded_limits().unwrap().endpoint.mcp;
        trunc_limits.diagnostic_max_chars = 12;
        let trunc_url = format!("http://127.0.0.1:{trunc_port}/mcp");
        let trunc_cfg = test_http_config(&trunc_url, trunc_limits);

        let (obs_body_trunc, _) = make_observer();
        let Err(body_err) = relay_post_to_upstream(
            obs_body_trunc,
            &trunc_cfg,
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_vec().into(),
            HttpPostRelayOptions::new(&HeaderMap::new(), &[]),
        )
        .await
        else {
            panic!("truncated HTTP body must fail");
        };
        match body_err {
            McpRelayError::Transport(msg) => {
                let diag = msg
                    .strip_prefix("upstream body read failed: ")
                    .expect("prefix");
                assert_eq!(diag.chars().count(), 12, "diag={diag}");
            }
            other => panic!("expected Transport, got {other:?}"),
        }

        let (obs_sse_trunc, _) = make_observer();
        let UpstreamPostOutcome::HttpResponse(sse_resp) = relay_post_to_upstream(
            obs_sse_trunc,
            &trunc_cfg,
            br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.to_vec().into(),
            HttpPostRelayOptions::new(&HeaderMap::new(), &[]),
        )
        .await
        .unwrap() else {
            panic!("expected HttpResponse");
        };
        let mut sse_stream = sse_resp.into_body().into_data_stream();
        let sse_chunk_err = sse_stream
            .next()
            .await
            .expect("chunk item")
            .expect_err("malformed chunked SSE must error");
        assert_eq!(sse_chunk_err.to_string().chars().count(), 12);
    }
}
