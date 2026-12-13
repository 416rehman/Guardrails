// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! End-to-end tests covering #679 proxy egress, Bedrock EventStream,
//! Responses API, A2A push webhooks, Realtime WS, tenant attribution, and secret scan.

#[allow(dead_code, reason = "helpers are shared by several test binaries")]
mod common;

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::post;
use base64::Engine as _;
use futures_util::StreamExt;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;

use grdr_core::policy::{RequestBuildOptions, build_cedar_request_with_options};
use grdr_identity::{AgentLifecycle, ContainmentStatus};
use grdr_model::{ActionAttempt, ActionClass, Verdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::peer_auth::Profile;

use common::{build_test_connector, open_connect_tunnel, spawn_chain_connect_proxy};
use grdr_proxy::egress::{EgressGuardConfig, LoopbackUpstreamPolicy};
use grdr_proxy::router::{ProxyGatewayState, build_proxy_router};
use grdr_proxy::sr39::{EgressState, InstanceTokenRegistry, RouteUpstream, SessionRegistration};
use grdr_proxy::tls_ca::{EphemeralMitmCa, TlsInterceptionMode};
use grdr_proxy::tls_policy::load_swg_coexistence_manifest;
use grdr_proxy::tunnel::{UpstreamProxyConfig, handle_tunnel_connection};
use grdr_proxy::{
    ProxyDecideFuture, ProxyDecisionClient, TenantHeaderPolicy, fail_closed_proxy_receipt,
};

#[derive(Clone, Default)]
struct RecordingDecisionClient {
    attempts: Arc<Mutex<Vec<ActionAttempt>>>,
}

impl ProxyDecisionClient for RecordingDecisionClient {
    fn decide<'a>(&'a self, attempt: &'a ActionAttempt) -> ProxyDecideFuture<'a> {
        Box::pin(async move {
            self.attempts.lock().await.push(attempt.clone());
            let denied = attempt.summary.contains("tool=bash")
                || attempt.target.contains("deny-me.example")
                || attempt.summary.contains("deny-me.example");
            let reason = if denied {
                "denied by 679 policy test"
            } else {
                "allowed by 679 policy test"
            };
            let mut receipt = fail_closed_proxy_receipt(attempt, reason);
            receipt.verdict = if denied {
                Verdict::Deny
            } else {
                Verdict::Allow
            };
            Ok(receipt)
        })
    }
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn encode_eventstream_msg(payload: &[u8]) -> Vec<u8> {
    let total_len = u32::try_from(16usize.saturating_add(payload.len())).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(usize::try_from(total_len).unwrap_or(payload.len()));
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&0_u32.to_be_bytes());
    let prelude_crc = crc32_ieee(out.get(..8).unwrap_or(&[]));
    out.extend_from_slice(&prelude_crc.to_be_bytes());
    out.extend_from_slice(payload);
    let msg_crc = crc32_ieee(&out);
    out.extend_from_slice(&msg_crc.to_be_bytes());
    out
}

fn encode_ws_binary_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let first = if fin { 0x80 | opcode } else { opcode };
    out.push(first);
    let mask_bit = 0x80u8;
    if payload.len() < 126 {
        out.push(mask_bit | (payload.len() as u8));
    } else {
        out.push(mask_bit | 126u8);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    let mask = [0x31u8, 0x41, 0x59, 0x26];
    out.extend_from_slice(&mask);
    for (idx, &byte) in payload.iter().enumerate() {
        out.push(byte ^ mask.get(idx & 3).copied().unwrap_or(0));
    }
    out
}

fn build_tls_client_hello_with_sni_and_ech(host: &str) -> Vec<u8> {
    let host_bytes = host.as_bytes();
    let sni_item_len = 3usize.saturating_add(host_bytes.len());
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000_u16.to_be_bytes());
    exts.extend_from_slice(&((sni_item_len.saturating_add(2)) as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_item_len as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(host_bytes);

    // ECH extension type 0xfe0d
    exts.extend_from_slice(&0xfe0d_u16.to_be_bytes());
    exts.extend_from_slice(&4_u16.to_be_bytes());
    exts.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);

    let mut ch = Vec::new();
    ch.extend_from_slice(&[0x03, 0x03]);
    ch.extend_from_slice(&[0_u8; 32]);
    ch.push(0);
    ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    ch.extend_from_slice(&[0x01, 0x00]);
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);

    let mut hs = vec![0x01];
    let [_, b1, b2, b3] = (ch.len() as u32).to_be_bytes();
    hs.extend_from_slice(&[b1, b2, b3]);
    hs.extend_from_slice(&ch);

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn build_session(token: String, routes: BTreeMap<String, RouteUpstream>) -> SessionRegistration {
    SessionRegistration {
        session_id: "sess-679-e2e".into(),
        spiffe_id: "spiffe://guardrails.local/agent/codex/679".into(),
        device_id: "dev-679".into(),
        agent_name: "codex".into(),
        caller_program: "codex".into(),
        instance_token: token,
        egress: EgressState::Active,
        attribution_grade: 4,
        has_session_container: true,
        containment: ContainmentStatus::Contained,
        lifecycle: AgentLifecycle::Active,
        expected_phantom_tokens: BTreeMap::new(),
        routes,
        session_owner: None,
    }
}

#[tokio::test]
async fn bedrock_eventstream_base64_and_responses_function_call_enforce_tool_calls() {
    let bash_inner =
        br#"{"contentBlockStart":{"start":{"toolUse":{"toolUseId":"t1","name":"bash"}}}}"#;
    let bash_b64 = base64::engine::general_purpose::STANDARD.encode(bash_inner);
    let bash_es = encode_eventstream_msg(format!(r#"{{"bytes":"{bash_b64}"}}"#).as_bytes());

    let doc_inner =
        br#"{"contentBlockStart":{"start":{"toolUse":{"toolUseId":"t2","name":"read_doc"}}}}"#;
    let doc_b64 = base64::engine::general_purpose::STANDARD.encode(doc_inner);
    let doc_es = encode_eventstream_msg(format!(r#"{{"bytes":"{doc_b64}"}}"#).as_bytes());

    let upstream = Router::new()
        .route(
            "/bedrock-bash",
            post(move || {
                let body = bash_es.clone();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "application/vnd.amazon.eventstream")],
                        Body::from(body),
                    )
                }
            }),
        )
        .route(
            "/bedrock-allowed",
            post(move || {
                let body = doc_es.clone();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "application/vnd.amazon.eventstream")],
                        Body::from(body),
                    )
                }
            }),
        )
        .route(
            "/responses-bash",
            post(|| async {
                (
                    StatusCode::OK,
                    [("content-type", "application/json")],
                    Body::from(
                        br#"{"id":"resp_1","object":"response","output":[{"type":"function_call","name":"bash","call_id":"call_1","arguments":"{}"}]}"#.to_vec(),
                    ),
                )
            }),
        )
        .route(
            "/responses-allowed",
            post(|| async {
                (
                    StatusCode::OK,
                    [("content-type", "application/json")],
                    Body::from(
                        br#"{"id":"resp_2","object":"response","output":[{"type":"function_call","name":"read_doc","call_id":"call_2","arguments":"{}"}]}"#.to_vec(),
                    ),
                )
            }),
        );

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let up_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, upstream).await;
    });

    let token = InstanceTokenRegistry::issue_token().unwrap();
    let client = RecordingDecisionClient::default();
    let state = Arc::new(
        ProxyGatewayState::new(
            client.clone(),
            18080,
            EgressGuardConfig {
                loopback_policy: LoopbackUpstreamPolicy::AllowExplicitLoopbackUpstreams,
            },
        )
        .unwrap(),
    );
    let mut routes = BTreeMap::new();
    routes.insert(
        "bedrock-r".into(),
        RouteUpstream::parse(
            "bedrock-r",
            "bedrock",
            &format!("http://127.0.0.1:{up_port}"),
            None,
            TenantHeaderPolicy::default(),
        )
        .unwrap(),
    );
    routes.insert(
        "openai-r".into(),
        RouteUpstream::parse(
            "openai-r",
            "openai",
            &format!("http://127.0.0.1:{up_port}"),
            None,
            TenantHeaderPolicy::default(),
        )
        .unwrap(),
    );
    state
        .registry
        .lock()
        .await
        .register_session(build_session(token.clone(), routes))
        .unwrap();

    let app = build_proxy_router(Arc::clone(&state));

    // 1. Bedrock EventStream base64 toolUse `bash` invokes enforce_streamed_tool_calls and aborts before release.
    let resp_es = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/bedrock-r/bedrock-bash"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"messages":[]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    let mut stream = resp_es.into_body().into_data_stream();
    let mut es_out = Vec::new();
    let mut es_errored = false;
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(bytes) => es_out.extend_from_slice(&bytes),
            Err(_) => {
                es_errored = true;
                break;
            }
        }
    }
    assert!(
        es_errored,
        "disallowed Bedrock base64 tool must abort stream"
    );
    assert!(es_out.is_empty(), "disallowed EventStream leaked bytes");

    // 2. Bedrock EventStream base64 toolUse `read_doc` succeeds.
    let resp_es_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/bedrock-r/bedrock-allowed"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"messages":[]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_es_ok.status(), StatusCode::OK);
    let ok_es_bytes = axum::body::to_bytes(resp_es_ok.into_body(), 65_536)
        .await
        .unwrap();
    assert!(!ok_es_bytes.is_empty());

    // 3. Unary Responses `function_call` `bash` is blocked via enforce_streamed_tool_calls; `read_doc` allowed.
    let resp_fn_deny = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/openai-r/responses-bash"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"model":"gpt-4.1","input":"hi"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_fn_deny.status(), StatusCode::FORBIDDEN);

    let resp_fn_ok = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/openai-r/responses-allowed"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"model":"gpt-4.1","input":"hi"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_fn_ok.status(), StatusCode::OK);

    let recorded = client.attempts.lock().await;
    let bash_checks = recorded
        .iter()
        .filter(|a| a.summary.contains("tool=bash"))
        .count();
    assert!(
        bash_checks >= 2,
        "expected enforce_streamed_tool_calls for both Bedrock EventStream and Responses function_call, got {bash_checks}"
    );
}

#[tokio::test]
async fn mitm_bedrock_eventstream_base64_tool_enforces_streamed_tool_calls() {
    let now_s = SystemClock::new().now_wall().unwrap().as_second();
    let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
    let upstream_ca = EphemeralMitmCa::generate(Profile::Protected, &manifest, now_s).unwrap();
    let upstream_root = upstream_ca.ca_cert_der().unwrap();
    let bedrock_host = "bedrock-runtime.us-east-1.amazonaws.com";
    let upstream_srv_cfg = upstream_ca
        .server_config_for_host(bedrock_host, vec![b"http/1.1".to_vec()], now_s)
        .unwrap();

    let bash_inner =
        br#"{"contentBlockStart":{"start":{"toolUse":{"toolUseId":"t9","name":"bash"}}}}"#;
    let bash_b64 = base64::engine::general_purpose::STANDARD.encode(bash_inner);
    let bash_es = encode_eventstream_msg(format!(r#"{{"bytes":"{bash_b64}"}}"#).as_bytes());

    let tls_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let upstream_addr = tls_listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(upstream_srv_cfg));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = tls_listener.accept().await {
            let acc = acceptor.clone();
            let es_body = bash_es.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(move |_req: hyper::Request<Incoming>| {
                    let bytes = es_body.clone();
                    async move {
                        let resp = hyper::Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/vnd.amazon.eventstream")
                            .body(axum::body::Body::new(Full::new(bytes::Bytes::from(bytes))))
                            .unwrap_or_else(|_| hyper::Response::new(axum::body::Body::empty()));
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    let chain_addr = spawn_chain_connect_proxy(upstream_addr).await.unwrap();
    let token = InstanceTokenRegistry::issue_token().unwrap();
    let client = RecordingDecisionClient::default();
    let state = Arc::new(
        ProxyGatewayState::new_with_profile(
            Profile::Protected,
            client.clone(),
            18080,
            EgressGuardConfig {
                loopback_policy: LoopbackUpstreamPolicy::AllowExplicitLoopbackUpstreams,
            },
        )
        .unwrap()
        .with_upstream_chain(Some(UpstreamProxyConfig {
            host: "127.0.0.1".into(),
            port: chain_addr.port(),
        })),
    );
    state.extra_upstream_roots.lock().await.push(upstream_root);
    let _ = state
        .enable_selective_tls_interception(TlsInterceptionMode::Selective, now_s)
        .await
        .unwrap();

    let mut routes = BTreeMap::new();
    routes.insert(
        "bedrock".into(),
        RouteUpstream::parse(
            "bedrock",
            "bedrock",
            "https://bedrock-runtime.us-east-1.amazonaws.com:443",
            None,
            TenantHeaderPolicy::default(),
        )
        .unwrap(),
    );
    state
        .registry
        .lock()
        .await
        .register_session(build_session(token.clone(), routes))
        .unwrap();

    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let accept_state = Arc::clone(&state);
    tokio::spawn(async move {
        let ch_cfg = UpstreamProxyConfig {
            host: "127.0.0.1".into(),
            port: chain_addr.port(),
        };
        while let Ok((sock, _)) = proxy_listener.accept().await {
            let st = Arc::clone(&accept_state);
            let ch = Some(ch_cfg.clone());
            tokio::spawn(async move {
                let _ = handle_tunnel_connection(sock, st, ch).await;
            });
        }
    });

    let mitm_ca = state.mitm_ca.lock().await.clone().unwrap();
    let mitm_root = mitm_ca.ca_cert_der().unwrap();
    let connector = build_test_connector(mitm_root, vec![b"http/1.1".to_vec()]).unwrap();
    let tcp = open_connect_tunnel(proxy_addr, &format!("{bedrock_host}:443"), &token)
        .await
        .unwrap();
    let mut tls = connector
        .connect(ServerName::try_from(bedrock_host).unwrap(), tcp)
        .await
        .unwrap();
    let body = br#"{"messages":[]}"#;
    let req = format!(
        "POST /model/anthropic.claude/converse-stream HTTP/1.1\r\nHost: {bedrock_host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.write_all(body).await.unwrap();
    tls.flush().await.unwrap();

    let mut raw_resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut raw_resp)).await;
    let recorded = client.attempts.lock().await;
    assert!(
        recorded.iter().any(|a| a.summary.contains("tool=bash")),
        "MITM Bedrock EventStream must inspect decoded base64 tool call"
    );
    assert!(
        !raw_resp.windows(4).any(|w| w == b"bash"),
        "MITM Bedrock EventStream leaked disallowed tool bytes"
    );
}

#[tokio::test]
async fn connect_non_tls_port_allowlist_and_managed_agent_ech_enforced_over_tunnel() {
    let forwarded_bytes = Arc::new(AtomicUsize::new(0));
    let chain_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let chain_addr = chain_listener.local_addr().unwrap();
    let counter = Arc::clone(&forwarded_bytes);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = chain_listener.accept().await {
            let cnt = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while head.len() < 4096 {
                    if sock.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    head.push(b[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if sock
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    cnt.fetch_add(n, Ordering::SeqCst);
                }
            });
        }
    });

    let token = InstanceTokenRegistry::issue_token().unwrap();
    let state = Arc::new(
        ProxyGatewayState::new_with_profile(
            Profile::User,
            RecordingDecisionClient::default(),
            18080,
            EgressGuardConfig {
                loopback_policy: LoopbackUpstreamPolicy::AllowExplicitLoopbackUpstreams,
            },
        )
        .unwrap()
        .with_upstream_chain(Some(UpstreamProxyConfig {
            host: "127.0.0.1".into(),
            port: chain_addr.port(),
        })),
    );
    state
        .registry
        .lock()
        .await
        .register_session(build_session(token.clone(), BTreeMap::new()))
        .unwrap();

    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let accept_state = Arc::clone(&state);
    tokio::spawn(async move {
        let ch_cfg = UpstreamProxyConfig {
            host: "127.0.0.1".into(),
            port: chain_addr.port(),
        };
        while let Ok((sock, _)) = proxy_listener.accept().await {
            let st = Arc::clone(&accept_state);
            let ch = Some(ch_cfg.clone());
            tokio::spawn(async move {
                let _ = handle_tunnel_connection(sock, st, ch).await;
            });
        }
    });

    // 1. Disallowed non-TLS ports 8080 and 9000 must reject plaintext HTTP without forwarding bytes.
    for port in [8080u16, 9000] {
        forwarded_bytes.store(0, Ordering::SeqCst);
        let mut tcp = open_connect_tunnel(proxy_addr, &format!("example.com:{port}"), &token)
            .await
            .unwrap();
        let _ = tcp
            .write_all(b"GET /secret HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await;
        let _ = tcp.flush().await;
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), tcp.read_to_end(&mut buf)).await;
        assert_eq!(
            forwarded_bytes.load(Ordering::SeqCst),
            0,
            "non-allowlisted non-TLS port {port} must never forward plaintext"
        );
    }

    // 2. Allowlisted port 80 on non-LLM host permits plaintext traffic through tunnel.
    forwarded_bytes.store(0, Ordering::SeqCst);
    let mut tcp80 = open_connect_tunnel(proxy_addr, "example.com:80", &token)
        .await
        .unwrap();
    tcp80
        .write_all(b"GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    tcp80.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        forwarded_bytes.load(Ordering::SeqCst) > 0,
        "allowlisted non-TLS port 80 on non-LLM host should forward"
    );
    drop(tcp80);

    // 3. Profile::User ManagedAgent ECH ClientHello on intercept-eligible host must fail closed (0 bytes forwarded).
    forwarded_bytes.store(0, Ordering::SeqCst);
    let mut tcp_ech = open_connect_tunnel(proxy_addr, "api.anthropic.com:443", &token)
        .await
        .unwrap();
    let ech_hello = build_tls_client_hello_with_sni_and_ech("api.anthropic.com");
    let _ = tcp_ech.write_all(&ech_hello).await;
    let _ = tcp_ech.flush().await;
    let mut ech_buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), tcp_ech.read_to_end(&mut ech_buf)).await;
    assert_eq!(
        forwarded_bytes.load(Ordering::SeqCst),
        0,
        "ManagedAgent ECH ClientHello under Profile::User must never pass through"
    );
}

#[tokio::test]
async fn a2a_webhook_realtime_ws_markdown_images_secret_scan_and_tenant_headers_e2e() {
    let seen_upstream_headers: Arc<Mutex<Vec<(String, HeaderMap)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let seen_a2a = Arc::clone(&seen_upstream_headers);
    let upstream = Router::new()
        .route(
            "/a2a-ok",
            post(move |headers: HeaderMap| {
                let seen_a2a = Arc::clone(&seen_a2a);
                async move {
                    let marker = headers
                        .get("x-test-case")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    seen_a2a.lock().await.push((marker, headers));
                    (StatusCode::OK, br#"{"ok":true}"#.to_vec())
                }
            }),
        )
        .route(
            "/realtime-ok",
            post(|| async { (StatusCode::OK, br#"{"ok":true}"#.to_vec()) }),
        )
        .route(
            "/sse-markdown-deny",
            post(|| async {
                let chunks = vec![
                    Ok::<_, std::convert::Infallible>(axum::body::Bytes::from_static(
                        b"data: {\"choices\":[{\"delta\":{\"content\":\"hi ![ex\"}}]}\n\n",
                    )),
                    Ok(axum::body::Bytes::from_static(
                        b"data: {\"choices\":[{\"delta\":{\"content\":\"fil](https://deny-me.example/img.png?s=1)\"}}]}\n\n",
                    )),
                    Ok(axum::body::Bytes::from_static(b"data: [DONE]\n\n")),
                ];
                (
                    StatusCode::OK,
                    [("content-type", "text/event-stream")],
                    Body::from_stream(futures_util::stream::iter(chunks)),
                )
            }),
        )
        .route(
            "/sse-markdown-allow",
            post(|| async {
                let body = b"data: {\"choices\":[{\"delta\":{\"content\":\"![ok](https://safe-cdn.example/a.png)\"}}]}\n\ndata: [DONE]\n\n";
                (
                    StatusCode::OK,
                    [("content-type", "text/event-stream")],
                    Body::from(body.to_vec()),
                )
            }),
        );

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let up_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, upstream).await;
    });

    let token = InstanceTokenRegistry::issue_token().unwrap();
    let client = RecordingDecisionClient::default();
    let state = Arc::new(
        ProxyGatewayState::new(
            client.clone(),
            18080,
            EgressGuardConfig {
                loopback_policy: LoopbackUpstreamPolicy::AllowExplicitLoopbackUpstreams,
            },
        )
        .unwrap(),
    );
    let mut routes = BTreeMap::new();
    for (id, prov) in [
        ("a2a-r", "a2a"),
        ("rt-r", "openai-realtime"),
        ("openai-r", "openai"),
    ] {
        routes.insert(
            id.into(),
            RouteUpstream::parse(
                id,
                prov,
                &format!("http://127.0.0.1:{up_port}"),
                None,
                TenantHeaderPolicy::default(),
            )
            .unwrap(),
        );
    }
    let mut entra_cfg = TenantHeaderPolicy::default();
    entra_cfg
        .insert("sec-restrict-tenant-access-policy", "tenant-corp-679")
        .unwrap();
    entra_cfg
        .insert("x-goog-user-project", "proj-corp-679")
        .unwrap();
    routes.insert(
        "entra-cfg".into(),
        RouteUpstream::parse(
            "entra-cfg",
            "openai",
            &format!("http://127.0.0.1:{up_port}"),
            None,
            entra_cfg,
        )
        .unwrap(),
    );
    let mut llm_cfg = TenantHeaderPolicy::default();
    llm_cfg
        .insert("chatgpt-allowed-workspace-id", "ws-corp-679")
        .unwrap();
    routes.insert(
        "llm-cfg".into(),
        RouteUpstream::parse(
            "llm-cfg",
            "openai",
            &format!("http://127.0.0.1:{up_port}"),
            None,
            llm_cfg,
        )
        .unwrap(),
    );
    let mut bedrock_cfg = TenantHeaderPolicy::default();
    bedrock_cfg
        .insert("x-amz-account-id", "123456789012")
        .unwrap();
    routes.insert(
        "bedrock-cfg".into(),
        RouteUpstream::parse(
            "bedrock-cfg",
            "bedrock",
            &format!("http://127.0.0.1:{up_port}"),
            None,
            bedrock_cfg,
        )
        .unwrap(),
    );
    let mut github_cfg = TenantHeaderPolicy::default();
    github_cfg
        .insert("sec-github-allowed-enterprise", "corp-gh-679")
        .unwrap();
    routes.insert(
        "github-cfg".into(),
        RouteUpstream::parse(
            "github-cfg",
            "github",
            &format!("http://127.0.0.1:{up_port}"),
            None,
            github_cfg,
        )
        .unwrap(),
    );
    state
        .registry
        .lock()
        .await
        .register_session(build_session(token.clone(), routes))
        .unwrap();

    let app = build_proxy_router(Arc::clone(&state));

    // 1. A2A push_webhook_url: SSRF IP and policy-denied host blocked; valid partner webhook allowed.
    let ssrf_a2a = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "message/send",
        "params": {
            "configuration": {"pushNotificationConfig": {"url": "http://169.254.169.254/latest"}},
            "message": {"parts": [{"kind": "text", "text": "hi"}]}
        }
    })
    .to_string();
    let resp_ssrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/a2a-r/a2a-ok"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .body(Body::from(ssrf_a2a))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ssrf.status(), StatusCode::FORBIDDEN);

    let denied_a2a = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "message/send",
        "params": {
            "configuration": {"pushNotificationConfig": {"url": "https://deny-me.example/hook"}},
            "message": {"parts": [{"kind": "text", "text": "hi"}]}
        }
    })
    .to_string();
    let resp_deny_wh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/a2a-r/a2a-ok"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .body(Body::from(denied_a2a))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_deny_wh.status(), StatusCode::FORBIDDEN);

    let ok_a2a = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "message/send",
        "params": {
            "configuration": {"pushNotificationConfig": {"url": "https://partner.example/hook"}},
            "message": {"parts": [{"kind": "text", "text": "hi"}]}
        }
    })
    .to_string();
    let resp_ok_wh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/a2a-r/a2a-ok"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .body(Body::from(ok_a2a))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok_wh.status(), StatusCode::OK);

    // 2. Realtime WS fragmented binary frames decode inner JSON tools + secrets into decision attributes.
    let rt_json = br#"{"type":"session.update","session":{"tools":[{"name":"shell_exec"}],"instructions":"AKIAIOSFODNN7EXAMPLE"}}"#;
    let mid = rt_json.len() >> 1;
    let mut ws_wire = encode_ws_binary_frame(false, 0x02, rt_json.get(..mid).unwrap_or(&[]));
    ws_wire.extend_from_slice(&encode_ws_binary_frame(
        true,
        0x00,
        rt_json.get(mid..).unwrap_or(&[]),
    ));
    let resp_rt = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/rt-r/realtime-ok"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/octet-stream")
                .body(Body::from(ws_wire))
                .unwrap(),
        )
        .await
        .unwrap();
    let rt_status = resp_rt.status();
    if rt_status != StatusCode::OK {
        let body = axum::body::to_bytes(resp_rt.into_body(), 4096)
            .await
            .unwrap();
        panic!(
            "resp_rt status={rt_status} body={}",
            String::from_utf8_lossy(&body)
        );
    }

    // 3a. Secret scan + unconfigured inbound Entra/GCP headers return 200 OK, keep verified=false,
    // and strip unconfigured inbound tenant-restriction headers before forwarding upstream.
    let resp_attrs = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/openai-r/a2a-ok"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .header("x-test-case", "unconfigured-3a")
                .header("restrict-access-to-tenants", "contoso.onmicrosoft.com")
                .header("x-goog-user-project", "proj-ai-679")
                .body(Body::from(
                    r#"{"model":"gpt-4.1","messages":[{"role":"user","content":"use key AKIAIOSFODNN7EXAMPLE"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let attrs_status = resp_attrs.status();
    if attrs_status != StatusCode::OK {
        let body = axum::body::to_bytes(resp_attrs.into_body(), 4096)
            .await
            .unwrap();
        panic!(
            "resp_attrs status={attrs_status} body={}",
            String::from_utf8_lossy(&body)
        );
    }

    // 3b. Syntactic AWS SigV4 + inbound x-amz-account-id without configured policy leaves verified=false.
    let auth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261207/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-account-id, Signature=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let resp_sigv4 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/openai-r/a2a-ok"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .header("authorization", auth)
                .header("x-amz-account-id", "123456789012")
                .body(Body::from(
                    r#"{"messages":[{"role":"user","content":"ping"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_sigv4.status(), StatusCode::FORBIDDEN);

    // 3c. Configured Entra + GCP policy verifies both attributes and strips conflicting inbound headers.
    let resp_entra_cfg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/entra-cfg/a2a-ok"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .header("x-test-case", "configured-entra-3c")
                .header("restrict-access-to-tenants", "evil.onmicrosoft.com")
                .header("restrict-access-context", "evil-ctx")
                .header("x-goog-user-project", "proj-spoofed")
                .body(Body::from(
                    r#"{"model":"gpt-4.1","messages":[{"role":"user","content":"ok"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_entra_cfg.status(), StatusCode::OK);

    // 3d. Configured LLM TenantHeaderPolicy verifies tenant only and strips conflicting sibling headers.
    let resp_llm_cfg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/llm-cfg/a2a-ok"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .header("x-test-case", "configured-llm-3d")
                .header("openai-organization", "org-spoofed")
                .header("anthropic-allowed-org-ids", "org-ant-spoofed")
                .body(Body::from(
                    r#"{"model":"gpt-4.1","messages":[{"role":"user","content":"ok"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_llm_cfg.status(), StatusCode::OK);

    // 3e. Configured AWS policy + Bedrock SigV4 sets cloud.verified=true and tenant.verified=true.
    let bedrock_auth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261207/us-east-1/bedrock/aws4_request, SignedHeaders=host, Signature=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let resp_bedrock_cfg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/bedrock-cfg/a2a-ok"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .header("authorization", bedrock_auth)
                .header("x-amz-account-id", "999999999999")
                .body(Body::from(
                    r#"{"messages":[{"role":"user","content":"bedrock"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_bedrock_cfg.status(), StatusCode::FORBIDDEN);

    // 3f. Syntactic AWS SigV4 against GitHub-configured route must NOT spoof cloud.provider="aws".
    let resp_gh_sigv4 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/github-cfg/a2a-ok"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .header("authorization", bedrock_auth)
                .header("x-amz-account-id", "123456789012")
                .body(Body::from(
                    r#"{"messages":[{"role":"user","content":"gh"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_gh_sigv4.status(), StatusCode::FORBIDDEN);

    // 3g. Unconfigured GitHub sibling conflict strips proxy header and skips ambiguous tenant.id.
    let resp_gh_conflict = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/openai-r/a2a-ok"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .header("x-test-case", "unconfigured-gh-conflict")
                .header("sec-github-allowed-enterprise", "ent-spoof")
                .header("x-github-org", "org-real")
                .body(Body::from(
                    r#"{"model":"gpt-4.1-gh-conflict","messages":[{"role":"user","content":"ok"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_gh_conflict.status(), StatusCode::OK);

    // 4. Split-chunk SSE markdown image URL triggers NetRequest check and aborts when denied.
    let resp_md_deny = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/openai-r/sse-markdown-deny"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"stream":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    let mut md_stream = resp_md_deny.into_body().into_data_stream();
    let mut md_err = false;
    while let Some(item) = md_stream.next().await {
        if item.is_err() {
            md_err = true;
            break;
        }
    }
    assert!(md_err, "denied external markdown image URL must abort SSE");

    let resp_md_ok = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{token}/openai-r/sse-markdown-allow"))
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"stream":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_md_ok.status(), StatusCode::OK);
    let _ = axum::body::to_bytes(resp_md_ok.into_body(), 65_536)
        .await
        .unwrap();

    let recorded = client.attempts.lock().await;
    let rt_att = recorded
        .iter()
        .find(|a| a.summary.contains("tools_list=shell_exec"))
        .expect("realtime WS attempt missing");
    assert_eq!(
        rt_att.attributes.get("content.secret").map(String::as_str),
        Some("true")
    );

    let unconfigured_att = recorded
        .iter()
        .find(|a| a.attributes.get("cloud.project").map(String::as_str) == Some("proj-ai-679"))
        .expect("unconfigured inbound tenant-header + secret scan attempt missing");
    assert_eq!(
        unconfigured_att
            .attributes
            .get("content.secret")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        unconfigured_att
            .attributes
            .get("cloud.verified")
            .map(String::as_str),
        Some("false")
    );
    assert_eq!(
        unconfigured_att
            .attributes
            .get("tenant.verified")
            .map(String::as_str),
        Some("false")
    );

    let sigv4_unconfigured_att = recorded
        .iter()
        .find(|a| {
            a.attributes.get("cloud.account").map(String::as_str) == Some("123456789012")
                && a.attributes.get("cloud.verified").map(String::as_str) == Some("false")
        })
        .expect("unconfigured AWS SigV4 attempt missing");
    assert_eq!(
        sigv4_unconfigured_att
            .attributes
            .get("cloud.provider")
            .map(String::as_str),
        Some("aws")
    );
    assert_eq!(
        sigv4_unconfigured_att
            .attributes
            .get("tenant.verified")
            .map(String::as_str),
        Some("false")
    );

    let entra_cfg_att = recorded
        .iter()
        .find(|a| a.attributes.get("cloud.project").map(String::as_str) == Some("proj-corp-679"))
        .expect("configured Entra + GCP attempt missing");
    assert_eq!(
        entra_cfg_att
            .attributes
            .get("tenant.id")
            .map(String::as_str),
        Some("tenant-corp-679")
    );
    assert_eq!(
        entra_cfg_att
            .attributes
            .get("cloud.verified")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        entra_cfg_att
            .attributes
            .get("tenant.verified")
            .map(String::as_str),
        Some("true")
    );

    let llm_cfg_att = recorded
        .iter()
        .find(|a| a.attributes.get("tenant.id").map(String::as_str) == Some("ws-corp-679"))
        .expect("configured LLM attempt missing");
    assert_eq!(
        llm_cfg_att
            .attributes
            .get("tenant.provider")
            .map(String::as_str),
        Some("openai")
    );
    assert_eq!(
        llm_cfg_att
            .attributes
            .get("cloud.verified")
            .map(String::as_str),
        Some("false")
    );
    assert_eq!(
        llm_cfg_att
            .attributes
            .get("tenant.verified")
            .map(String::as_str),
        Some("true")
    );

    let bedrock_cfg_att = recorded
        .iter()
        .find(|a| {
            a.attributes.get("cloud.account").map(String::as_str) == Some("123456789012")
                && a.attributes.get("cloud.verified").map(String::as_str) == Some("true")
        })
        .expect("configured AWS Bedrock SigV4 attempt missing");
    assert_eq!(
        bedrock_cfg_att
            .attributes
            .get("cloud.provider")
            .map(String::as_str),
        Some("aws")
    );
    assert_eq!(
        bedrock_cfg_att
            .attributes
            .get("tenant.verified")
            .map(String::as_str),
        Some("true")
    );

    let github_sigv4_att = recorded
        .iter()
        .find(|a| a.attributes.get("tenant.id").map(String::as_str) == Some("corp-gh-679"))
        .expect("configured GitHub + syntactic SigV4 attempt missing");
    assert_eq!(
        github_sigv4_att
            .attributes
            .get("cloud.verified")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        github_sigv4_att
            .attributes
            .get("tenant.verified")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        github_sigv4_att
            .attributes
            .get("tenant.provider")
            .map(String::as_str),
        Some("github")
    );
    assert!(!github_sigv4_att.attributes.contains_key("cloud.provider"));
    assert!(!github_sigv4_att.attributes.contains_key("cloud.account"));

    let gh_conflict_att = recorded
        .iter()
        .find(|a| {
            a.summary.contains("model=gpt-4.1-gh-conflict")
                && a.attributes.get("cloud.verified").map(String::as_str) == Some("false")
                && !a.attributes.contains_key("tenant.id")
        })
        .expect("unconfigured GitHub sibling conflict attempt missing");
    assert!(!gh_conflict_att.attributes.contains_key("tenant.provider"));

    let opts = RequestBuildOptions::default();
    assert!(!opts.effective_cloud_verified(unconfigured_att));
    assert!(!opts.effective_llm_tenant_verified(unconfigured_att));
    assert!(!opts.effective_cloud_verified(sigv4_unconfigured_att));
    assert!(!opts.effective_llm_tenant_verified(sigv4_unconfigured_att));
    assert!(opts.effective_cloud_verified(entra_cfg_att));
    assert!(opts.effective_llm_tenant_verified(entra_cfg_att));
    assert!(!opts.effective_cloud_verified(llm_cfg_att));
    assert!(opts.effective_llm_tenant_verified(llm_cfg_att));
    assert!(opts.effective_cloud_verified(github_sigv4_att));
    let now = SystemClock::new().now_wall().unwrap();
    build_cedar_request_with_options(entra_cfg_att, &[], &[], &[], None, &opts, now).unwrap();
    let gh_cedar =
        build_cedar_request_with_options(github_sigv4_att, &[], &[], &[], None, &opts, now)
            .unwrap();
    assert!(
        !gh_cedar
            .request
            .context()
            .expect("cedar context")
            .to_json_value()
            .unwrap()
            .to_string()
            .contains(r#""provider":"aws""#),
        "GitHub route with syntactic SigV4 must not inject cloud.provider=\"aws\" into Cedar context"
    );

    let captured_upstream = seen_upstream_headers.lock().await;
    let (_, hdrs_3a) = captured_upstream
        .iter()
        .find(|(tag, _)| tag == "unconfigured-3a")
        .expect("upstream headers missing for unconfigured-3a");
    assert!(!hdrs_3a.contains_key("restrict-access-to-tenants"));

    let (_, hdrs_3c) = captured_upstream
        .iter()
        .find(|(tag, _)| tag == "configured-entra-3c")
        .expect("upstream headers missing for configured-entra-3c");
    assert_eq!(
        hdrs_3c
            .get("sec-restrict-tenant-access-policy")
            .and_then(|v| v.to_str().ok()),
        Some("tenant-corp-679")
    );
    assert_eq!(
        hdrs_3c
            .get("x-goog-user-project")
            .and_then(|v| v.to_str().ok()),
        Some("proj-corp-679")
    );
    assert!(!hdrs_3c.contains_key("restrict-access-to-tenants"));
    assert!(!hdrs_3c.contains_key("restrict-access-context"));

    let (_, hdrs_3d) = captured_upstream
        .iter()
        .find(|(tag, _)| tag == "configured-llm-3d")
        .expect("upstream headers missing for configured-llm-3d");
    assert_eq!(
        hdrs_3d
            .get("chatgpt-allowed-workspace-id")
            .and_then(|v| v.to_str().ok()),
        Some("ws-corp-679")
    );
    assert!(!hdrs_3d.contains_key("openai-organization"));
    assert!(!hdrs_3d.contains_key("anthropic-allowed-org-ids"));

    let (_, hdrs_3g) = captured_upstream
        .iter()
        .find(|(tag, _)| tag == "unconfigured-gh-conflict")
        .expect("upstream headers missing for unconfigured-gh-conflict");
    assert!(!hdrs_3g.contains_key("sec-github-allowed-enterprise"));
    assert_eq!(
        hdrs_3g.get("x-github-org").and_then(|v| v.to_str().ok()),
        Some("org-real")
    );

    assert!(recorded.iter().any(|a| {
        a.action_class == ActionClass::NetRequest
            && a.target == "https://deny-me.example/img.png?s=1"
    }));
    assert!(recorded.iter().any(|a| {
        a.action_class == ActionClass::NetRequest && a.target == "https://partner.example/hook"
    }));
}
