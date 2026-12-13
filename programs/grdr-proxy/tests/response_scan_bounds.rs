// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Regression tests for bounded response markdown scanning, URL caps, and >64 KiB unary JSON
//! inspection across base-URL and selective TLS MITM response paths.

#[allow(dead_code, reason = "helpers are shared by several test binaries")]
mod common;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{Request, Response, StatusCode};
use axum::routing::post;
use base64::Engine as _;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use grdr_identity::{AgentLifecycle, ContainmentStatus};
use grdr_model::{ActionAttempt, ActionClass, Verdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::peer_auth::Profile;

use common::{
    build_test_connector, open_connect_tunnel, setup_protected_mitm_proxy,
    spawn_chain_connect_proxy,
};
use grdr_proxy::egress::{EgressGuardConfig, LoopbackUpstreamPolicy};
use grdr_proxy::router::{ProxyGatewayState, build_proxy_router};
use grdr_proxy::sr39::{EgressState, InstanceTokenRegistry, RouteUpstream, SessionRegistration};
use grdr_proxy::tls_ca::EphemeralMitmCa;
use grdr_proxy::tls_policy::load_swg_coexistence_manifest;
use grdr_proxy::{
    ProxyDecideFuture, ProxyDecisionClient, TenantHeaderPolicy, fail_closed_proxy_receipt,
};

#[derive(Clone, Default)]
struct PolicyRecordingClient {
    attempts: Arc<Mutex<Vec<ActionAttempt>>>,
}

impl ProxyDecisionClient for PolicyRecordingClient {
    fn decide<'a>(&'a self, attempt: &'a ActionAttempt) -> ProxyDecideFuture<'a> {
        Box::pin(async move {
            self.attempts.lock().await.push(attempt.clone());
            let denied = attempt.target.contains("deny-me.example")
                || attempt.summary.contains("deny-me.example");
            let reason = if denied {
                "denied external markdown target"
            } else {
                "allowed"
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

fn encode_bedrock_text_frame(text: &str) -> Vec<u8> {
    let inner = serde_json::json!({
        "contentBlockDelta": {
            "contentBlockIndex": 0,
            "delta": { "text": text }
        }
    })
    .to_string();
    let encoded = base64::engine::general_purpose::STANDARD.encode(inner.as_bytes());
    let outer = format!(r#"{{"bytes":"{encoded}"}}"#);
    encode_eventstream_msg(outer.as_bytes())
}

fn encode_bedrock_thinking_frame(thinking: &str) -> Vec<u8> {
    let inner = serde_json::json!({
        "type": "content_block_delta",
        "index": 0,
        "delta": { "type": "thinking_delta", "thinking": thinking }
    })
    .to_string();
    let encoded = base64::engine::general_purpose::STANDARD.encode(inner.as_bytes());
    let outer = format!(r#"{{"bytes":"{encoded}"}}"#);
    encode_eventstream_msg(outer.as_bytes())
}

#[derive(Debug)]
struct StreamOutcome {
    bytes: Vec<u8>,
    error_kind: Option<std::io::ErrorKind>,
    error_message: Option<String>,
}

fn build_session(token: String, routes: BTreeMap<String, RouteUpstream>) -> SessionRegistration {
    SessionRegistration {
        session_id: "sess-scan-bounds".into(),
        spiffe_id: "spiffe://guardrails.local/agent/codex/scan-bounds".into(),
        device_id: "dev-scan-bounds".into(),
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

async fn read_stream_outcome(resp: axum::response::Response) -> StreamOutcome {
    let mut stream = resp.into_body().into_data_stream();
    let mut bytes = Vec::new();
    let mut error_kind = None;
    let mut error_message = None;
    while let Some(item) = stream.next().await {
        match item {
            Ok(chunk) => bytes.extend_from_slice(&chunk),
            Err(err) => {
                error_message = Some(err.to_string());
                let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&err);
                while let Some(cause) = source {
                    if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
                        error_kind = Some(io_err.kind());
                        break;
                    }
                    source = cause.source();
                }
                break;
            }
        }
    }
    StreamOutcome {
        bytes,
        error_kind,
        error_message,
    }
}

fn assert_stream_policy_denied(outcome: &StreamOutcome, context: &str) {
    assert_eq!(
        outcome.error_kind,
        Some(std::io::ErrorKind::PermissionDenied),
        "{context}: expected PermissionDenied, got {:?} ({:?})",
        outcome.error_kind,
        outcome.error_message
    );
    assert!(
        outcome
            .error_message
            .as_deref()
            .is_some_and(|msg| msg.contains("GRDR-PROXY-0003")),
        "{context}: expected GRDR-PROXY-0003 in {:?}",
        outcome.error_message
    );
}

#[tokio::test]
async fn base_url_scans_large_sse_eventstream_unary_json_and_fails_closed_over_url_cap() {
    let pad_20k = "x".repeat(20 * 1024);
    let pad_70k = "y".repeat(70 * 1024);

    let sse_large_deny_payload = serde_json::json!({
        "choices": [{
            "delta": {
                "content": format!("![head](https://deny-me.example/sse-20k.png) {pad_20k}")
            }
        }]
    })
    .to_string();
    let sse_large_deny = format!("data: {sse_large_deny_payload}\n\ndata: [DONE]\n\n");

    let sse_large_allow_payload = serde_json::json!({
        "choices": [{
            "delta": {
                "content": format!("![head](https://safe.example/sse-20k.png) {pad_20k}")
            }
        }]
    })
    .to_string();
    let sse_large_allow = format!("data: {sse_large_allow_payload}\n\ndata: [DONE]\n\n");

    let mut urls_256 = String::new();
    for idx in 0..256 {
        urls_256.push_str(&format!("![u{idx}](https://safe.example/s/{idx}.png) "));
    }
    let sse_at_cap = format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        serde_json::json!({"choices": [{"delta": {"content": urls_256}}]}),
        serde_json::json!({"choices": [{"delta": {"content": "![dup](https://safe.example/s/0.png)"}}]}),
    );
    let sse_over_cap_c1 = format!(
        "data: {}\n\n",
        serde_json::json!({"choices": [{"delta": {"content": urls_256}}]}),
    );
    let sse_over_cap_c2 = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        serde_json::json!({"choices": [{"delta": {"content": "![extra](https://safe.example/s/256.png)"}}]}),
    );

    let es_large_deny = encode_bedrock_text_frame(&format!(
        "![head](https://deny-me.example/es-20k.png) {pad_20k}"
    ));
    let mut es_over_64k_deny = encode_bedrock_text_frame(&pad_70k);
    es_over_64k_deny.extend_from_slice(&encode_bedrock_text_frame(
        "![late](https://deny-me.example/es-70k.png)",
    ));
    let es_large_allow =
        encode_bedrock_text_frame(&format!("![ok](https://safe.example/es-20k.png) {pad_20k}"));
    let mut es_over_cap = encode_bedrock_text_frame(&urls_256);
    es_over_cap.extend_from_slice(&encode_bedrock_text_frame(
        "![extra](https://safe.example/s/256.png)",
    ));

    let json_70k_deny = serde_json::json!({
        "choices": [{
            "message": {
                "content": format!("{pad_70k} ![late](https://deny-me.example/unary-70k.png)")
            }
        }]
    })
    .to_string();
    let json_70k_tp_deny = serde_json::json!({
        "output": [
            { "type": "output_text", "text": pad_70k },
            { "type": "note", "reasoning_content": "![late](https://deny-me.example/tp-70k.png)" }
        ]
    })
    .to_string();
    let json_70k_allow = serde_json::json!({
        "choices": [{
            "message": {
                "content": format!("{pad_70k} ![ok](https://safe.example/unary-70k.png)")
            }
        }]
    })
    .to_string();
    let mut urls_257 = urls_256;
    urls_257.push_str("![extra](https://safe.example/s/256.png)");
    let json_over_cap = serde_json::json!({
        "choices": [{ "message": { "content": urls_257 } }]
    })
    .to_string();

    let upstream = Router::new()
        .route(
            "/sse-large-deny",
            post(move || {
                let body = sse_large_deny.clone();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "text/event-stream")],
                        body,
                    )
                }
            }),
        )
        .route(
            "/sse-large-allow",
            post(move || {
                let body = sse_large_allow.clone();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "text/event-stream")],
                        body,
                    )
                }
            }),
        )
        .route(
            "/sse-at-cap",
            post(move || {
                let body = sse_at_cap.clone();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "text/event-stream")],
                        body,
                    )
                }
            }),
        )
        .route(
            "/sse-over-cap",
            post(move || {
                let c1 = sse_over_cap_c1.clone();
                let c2 = sse_over_cap_c2.clone();
                async move {
                    let chunks = vec![Ok::<_, Infallible>(Bytes::from(c1)), Ok(Bytes::from(c2))];
                    (
                        StatusCode::OK,
                        [("content-type", "text/event-stream")],
                        Body::from_stream(futures_util::stream::iter(chunks)),
                    )
                }
            }),
        )
        .route(
            "/es-large-deny",
            post(move || {
                let body = es_large_deny.clone();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "application/vnd.amazon.eventstream")],
                        body,
                    )
                }
            }),
        )
        .route(
            "/es-over-64k-deny",
            post(move || {
                let body = es_over_64k_deny.clone();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "application/vnd.amazon.eventstream")],
                        body,
                    )
                }
            }),
        )
        .route(
            "/es-large-allow",
            post(move || {
                let body = es_large_allow.clone();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "application/vnd.amazon.eventstream")],
                        body,
                    )
                }
            }),
        )
        .route(
            "/es-over-cap",
            post(move || {
                let body = es_over_cap.clone();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "application/vnd.amazon.eventstream")],
                        body,
                    )
                }
            }),
        )
        .route(
            "/json-70k-deny",
            post(move || {
                let body = json_70k_deny.clone();
                async move { (StatusCode::OK, [("content-type", "application/json")], body) }
            }),
        )
        .route(
            "/json-70k-tp-deny",
            post(move || {
                let body = json_70k_tp_deny.clone();
                async move { (StatusCode::OK, [("content-type", "text/plain")], body) }
            }),
        )
        .route(
            "/json-70k-allow",
            post(move || {
                let body = json_70k_allow.clone();
                async move { (StatusCode::OK, [("content-type", "application/json")], body) }
            }),
        )
        .route(
            "/json-over-cap",
            post(move || {
                let body = json_over_cap.clone();
                async move { (StatusCode::OK, [("content-type", "application/json")], body) }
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
    let client = PolicyRecordingClient::default();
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
    for (id, prov) in [("openai-r", "openai"), ("bedrock-r", "bedrock")] {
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
    state
        .registry
        .lock()
        .await
        .register_session(build_session(token.clone(), routes))
        .unwrap();

    let app = build_proxy_router(Arc::clone(&state));
    let call_route = |route_id: &str, path: &str| {
        let req = Request::builder()
            .method("POST")
            .uri(format!("/t/{token}/{route_id}{path}"))
            .header("host", "127.0.0.1:18080")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"messages":[]}"#))
            .unwrap();
        app.clone().oneshot(req)
    };

    // 1. >16 KiB SSE chunk with denied prefix URL aborts with zero leaked bytes.
    let sse_deny =
        read_stream_outcome(call_route("openai-r", "/sse-large-deny").await.unwrap()).await;
    assert_stream_policy_denied(&sse_deny, "sse-large-deny");
    assert!(sse_deny.bytes.is_empty());

    // 2. >16 KiB SSE chunk with allowed URL completes cleanly.
    let sse_allow_resp = call_route("openai-r", "/sse-large-allow").await.unwrap();
    assert_eq!(sse_allow_resp.status(), StatusCode::OK);
    let sse_allow = read_stream_outcome(sse_allow_resp).await;
    assert!(sse_allow.error_message.is_none());
    assert!(String::from_utf8_lossy(&sse_allow.bytes).contains("sse-20k.png"));

    // 3. 256 distinct URLs + duplicate succeeds; 257 distinct URLs fails closed.
    let sse_cap_ok = call_route("openai-r", "/sse-at-cap").await.unwrap();
    let cap_ok = read_stream_outcome(sse_cap_ok).await;
    assert!(cap_ok.error_message.is_none());
    assert!(String::from_utf8_lossy(&cap_ok.bytes).contains("[DONE]"));

    let over_cap =
        read_stream_outcome(call_route("openai-r", "/sse-over-cap").await.unwrap()).await;
    assert_stream_policy_denied(&over_cap, "sse-over-cap");
    assert!(!String::from_utf8_lossy(&over_cap.bytes).contains("256.png"));

    // 4. >16 KiB and >64 KiB Bedrock EventStream chunks abort with zero leaked bytes; allowed succeeds.
    let es_deny =
        read_stream_outcome(call_route("bedrock-r", "/es-large-deny").await.unwrap()).await;
    assert_stream_policy_denied(&es_deny, "es-large-deny");
    assert!(es_deny.bytes.is_empty());

    let es_64k =
        read_stream_outcome(call_route("bedrock-r", "/es-over-64k-deny").await.unwrap()).await;
    assert_stream_policy_denied(&es_64k, "es-over-64k-deny");
    assert!(es_64k.bytes.is_empty());

    let es_cap = read_stream_outcome(call_route("bedrock-r", "/es-over-cap").await.unwrap()).await;
    assert_stream_policy_denied(&es_cap, "es-over-cap");
    assert!(es_cap.bytes.is_empty());

    let es_allow =
        read_stream_outcome(call_route("bedrock-r", "/es-large-allow").await.unwrap()).await;
    assert!(es_allow.error_message.is_none());
    assert!(!es_allow.bytes.is_empty());

    // 5. >64 KiB unary JSON (application/json and sniffed text/plain) and >256 URL unary JSON.
    let resp_70k_deny = call_route("openai-r", "/json-70k-deny").await.unwrap();
    assert_eq!(resp_70k_deny.status(), StatusCode::FORBIDDEN);
    let deny_70k_bytes = axum::body::to_bytes(resp_70k_deny.into_body(), 65_536)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&deny_70k_bytes).contains(&pad_70k));

    let tp_70k =
        read_stream_outcome(call_route("openai-r", "/json-70k-tp-deny").await.unwrap()).await;
    assert_stream_policy_denied(&tp_70k, "json-70k-tp-deny");
    assert!(tp_70k.bytes.is_empty());

    let resp_json_cap = call_route("openai-r", "/json-over-cap").await.unwrap();
    assert_eq!(resp_json_cap.status(), StatusCode::FORBIDDEN);
    let cap_body = axum::body::to_bytes(resp_json_cap.into_body(), 65_536)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&cap_body).contains("GRDR-PROXY-0003"));

    let resp_70k_allow = call_route("openai-r", "/json-70k-allow").await.unwrap();
    assert_eq!(resp_70k_allow.status(), StatusCode::OK);
    let allow_70k_bytes = axum::body::to_bytes(resp_70k_allow.into_body(), 256 * 1024)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&allow_70k_bytes).contains("unary-70k.png"));

    let recorded = client.attempts.lock().await;
    for expected in [
        "https://deny-me.example/sse-20k.png",
        "https://deny-me.example/es-20k.png",
        "https://deny-me.example/es-70k.png",
        "https://deny-me.example/unary-70k.png",
        "https://deny-me.example/tp-70k.png",
    ] {
        assert!(
            recorded
                .iter()
                .any(|a| a.action_class == ActionClass::NetRequest && a.target == expected),
            "missing policy check for {expected}"
        );
    }
}

#[tokio::test]
async fn mitm_http1_scans_large_sse_eventstream_and_unary_json_past_64k() {
    let now_s = SystemClock::new().now_wall().unwrap().as_second();
    let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
    let upstream_ca = EphemeralMitmCa::generate(Profile::Protected, &manifest, now_s).unwrap();
    let upstream_root = upstream_ca.ca_cert_der().unwrap();
    let upstream_srv_cfg = upstream_ca
        .server_config_for_host("api.anthropic.com", vec![b"http/1.1".to_vec()], now_s)
        .unwrap();

    let pad_20k = "m".repeat(20 * 1024);
    let pad_70k = "n".repeat(70 * 1024);
    let mitm_sse = format!(
        "event: content_block_delta\ndata: {}\n\n",
        serde_json::json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": {
                "type": "text_delta",
                "text": format!("![head](https://deny-me.example/mitm-sse-20k.png) {pad_20k}")
            }
        })
    );
    let mitm_es = encode_bedrock_text_frame(&format!(
        "![head](https://deny-me.example/mitm-es-20k.png) {pad_20k}"
    ));
    let mitm_json = serde_json::json!({
        "content": [
            { "type": "text", "text": pad_70k },
            { "type": "text", "text": "![late](https://deny-me.example/mitm-70k.png)" }
        ]
    })
    .to_string();
    let mut mitm_urls_257 = String::new();
    for idx in 0..=256 {
        mitm_urls_257.push_str(&format!("![m{idx}](https://safe.example/mitm/{idx}.png) "));
    }
    let mitm_json_over_cap = serde_json::json!({
        "content": [{ "type": "text", "text": mitm_urls_257 }]
    })
    .to_string();
    let mitm_sse_over_cap = format!(
        "event: content_block_delta\ndata: {}\n\nevent: content_block_delta\ndata: {}\n\n",
        serde_json::json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": {
                "type": "text_delta",
                "text": (0..256).map(|i| format!("![u{i}](https://safe.example/ms/{i}.png) ")).collect::<String>()
            }
        }),
        serde_json::json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": {
                "type": "text_delta",
                "text": "![overflow](https://safe.example/ms/256.png)"
            }
        }),
    );
    let mitm_straddle_tag = format!(
        "{}![{}](https://deny-me.example/mitm-straddle-4k.png)",
        "q".repeat(12_285),
        "a".repeat(4_080)
    );
    let mitm_json_straddle = serde_json::json!({
        "content": [{ "type": "text", "text": mitm_straddle_tag }]
    })
    .to_string();

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(upstream_srv_cfg));
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let sse_body = mitm_sse.clone();
            let es_body = mitm_es.clone();
            let json_body = mitm_json.clone();
            let json_over_cap_body = mitm_json_over_cap.clone();
            let sse_over_cap_body = mitm_sse_over_cap.clone();
            let json_straddle_body = mitm_json_straddle.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(sock).await else {
                    return;
                };
                let svc = service_fn(move |req: hyper::Request<Incoming>| {
                    let path = req.uri().path().to_owned();
                    let sse_body = sse_body.clone();
                    let es_body = es_body.clone();
                    let json_body = json_body.clone();
                    let json_over_cap_body = json_over_cap_body.clone();
                    let sse_over_cap_body = sse_over_cap_body.clone();
                    let json_straddle_body = json_straddle_body.clone();
                    async move {
                        let _ = req.into_body().collect().await;
                        let resp = match path.as_str() {
                            "/v1/messages-sse-large" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .body(axum::body::Body::new(Full::new(Bytes::from(sse_body))))
                                .unwrap_or_else(|_| Response::new(axum::body::Body::empty())),
                            "/v1/messages-sse-over-cap" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .body(axum::body::Body::new(Full::new(Bytes::from(
                                    sse_over_cap_body,
                                ))))
                                .unwrap_or_else(|_| Response::new(axum::body::Body::empty())),
                            "/v1/es-large" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/vnd.amazon.eventstream")
                                .body(axum::body::Body::new(Full::new(Bytes::from(es_body))))
                                .unwrap_or_else(|_| Response::new(axum::body::Body::empty())),
                            "/v1/json-over-cap" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(axum::body::Body::new(Full::new(Bytes::from(
                                    json_over_cap_body,
                                ))))
                                .unwrap_or_else(|_| Response::new(axum::body::Body::empty())),
                            "/v1/json-straddle" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(axum::body::Body::new(Full::new(Bytes::from(
                                    json_straddle_body,
                                ))))
                                .unwrap_or_else(|_| Response::new(axum::body::Body::empty())),
                            _ => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(axum::body::Body::new(Full::new(Bytes::from(json_body))))
                                .unwrap_or_else(|_| Response::new(axum::body::Body::empty())),
                        };
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    let chain_addr = spawn_chain_connect_proxy(upstream_addr).await.unwrap();
    let (proxy_addr, state, token, phantom, _real) =
        setup_protected_mitm_proxy(chain_addr, upstream_root, now_s)
            .await
            .unwrap();
    let mitm_ca = state.mitm_ca.lock().await.clone().unwrap();
    let connector =
        build_test_connector(mitm_ca.ca_cert_der().unwrap(), vec![b"http/1.1".to_vec()]).unwrap();
    let sn = ServerName::try_from("api.anthropic.com").unwrap();
    let req_body = br#"{"model":"claude-3","messages":[{"role":"user","content":"hi"}]}"#;

    for path in [
        "/v1/messages-sse-large",
        "/v1/messages-sse-over-cap",
        "/v1/es-large",
        "/v1/json-large",
        "/v1/json-over-cap",
        "/v1/json-straddle",
    ] {
        let tcp = open_connect_tunnel(proxy_addr, "api.anthropic.com:443", &token)
            .await
            .unwrap();
        let mut tls = connector.connect(sn.clone(), tcp).await.unwrap();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: {phantom}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            req_body.len()
        );
        tls.write_all(req.as_bytes()).await.unwrap();
        tls.write_all(req_body).await.unwrap();
        tls.flush().await.unwrap();
        let mut raw = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut raw)).await;
        let out = String::from_utf8_lossy(&raw);
        assert!(
            !out.contains("mmmmmmmm") && !out.contains("nnnnnnnn") && !out.contains("qqqqqqqq"),
            "denied payload leaked on MITM path {path}: {out}"
        );
        if path == "/v1/messages-sse-over-cap" {
            assert!(
                !out.contains("256.png"),
                "overflow SSE URL leaked on MITM path: {out}"
            );
        }
        if matches!(
            path,
            "/v1/json-large" | "/v1/json-over-cap" | "/v1/json-straddle"
        ) {
            assert!(out.contains("403") && out.contains("GRDR-PROXY-0003"));
        }
    }

    let recorded = state.decision_client.recorded.lock().await;
    for expected in [
        "https://deny-me.example/mitm-sse-20k.png",
        "https://deny-me.example/mitm-es-20k.png",
        "https://deny-me.example/mitm-70k.png",
        "https://deny-me.example/mitm-straddle-4k.png",
    ] {
        assert!(
            recorded
                .iter()
                .any(|(cls, target, _)| *cls == ActionClass::NetRequest && target == expected),
            "missing MITM policy check for {expected}"
        );
    }
}

#[tokio::test]
async fn base_url_scans_straddling_4k_tags_cross_window_refs_and_thinking_eventstream() {
    let straddle_alt_sse = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        serde_json::json!({
            "choices": [{
                "delta": {
                    "content": format!("{}![{}](https://deny-me.example/sse-4k-alt.png)", "x".repeat(12_285), "a".repeat(4_080))
                }
            }]
        })
    );
    let long_url = format!("https://deny-me.example/{}", "p".repeat(4_071));
    let es_straddle_url =
        encode_bedrock_text_frame(&format!("{}![a]({long_url})", "x".repeat(12_285)));
    let sse_cross_ref = format!(
        "data: {}\n\ndata: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        serde_json::json!({"choices": [{"delta": {"content": "Look ![img][ref_sse]\n"}}]}),
        serde_json::json!({"choices": [{"delta": {"content": "y".repeat(24 * 1024)}}]}),
        serde_json::json!({"choices": [{"delta": {"content": "\n[ref_sse]: https://deny-me.example/sse-cross-ref.png"}}]}),
    );
    let mut es_cross_ref =
        encode_bedrock_thinking_frame("[ref_es]: https://deny-me.example/es-thinking-ref.png\n");
    es_cross_ref.extend_from_slice(&encode_bedrock_text_frame(&"z".repeat(24 * 1024)));
    es_cross_ref.extend_from_slice(&encode_bedrock_text_frame("![img][ref_es]"));

    let json_cross_ref = serde_json::json!({
        "choices": [{
            "message": {
                "content": format!(
                    "![img][jref]\n{}\n[jref]: https://deny-me.example/json-cross-ref.png",
                    "w".repeat(70 * 1024)
                )
            }
        }]
    })
    .to_string();

    let upstream = Router::new()
        .route(
            "/sse-4k-alt",
            post(move || {
                let body = straddle_alt_sse.clone();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "text/event-stream")],
                        body,
                    )
                }
            }),
        )
        .route(
            "/es-4k-url",
            post(move || {
                let body = es_straddle_url.clone();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "application/vnd.amazon.eventstream")],
                        body,
                    )
                }
            }),
        )
        .route(
            "/sse-cross-ref",
            post(move || {
                let body = sse_cross_ref.clone();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "text/event-stream")],
                        body,
                    )
                }
            }),
        )
        .route(
            "/es-cross-ref",
            post(move || {
                let body = es_cross_ref.clone();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "application/vnd.amazon.eventstream")],
                        body,
                    )
                }
            }),
        )
        .route(
            "/json-cross-ref",
            post(move || {
                let body = json_cross_ref.clone();
                async move { (StatusCode::OK, [("content-type", "application/json")], body) }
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
    let client = PolicyRecordingClient::default();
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
    for (id, prov) in [("openai-r", "openai"), ("bedrock-r", "bedrock")] {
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
    state
        .registry
        .lock()
        .await
        .register_session(build_session(token.clone(), routes))
        .unwrap();

    let app = build_proxy_router(Arc::clone(&state));
    let call_route = |route_id: &str, path: &str| {
        let req = Request::builder()
            .method("POST")
            .uri(format!("/t/{token}/{route_id}{path}"))
            .header("host", "127.0.0.1:18080")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"messages":[]}"#))
            .unwrap();
        app.clone().oneshot(req)
    };

    for (route_id, path) in [
        ("openai-r", "/sse-4k-alt"),
        ("bedrock-r", "/es-4k-url"),
        ("openai-r", "/sse-cross-ref"),
        ("bedrock-r", "/es-cross-ref"),
    ] {
        let outcome = read_stream_outcome(call_route(route_id, path).await.unwrap()).await;
        assert_stream_policy_denied(&outcome, path);
    }

    let json_resp = call_route("openai-r", "/json-cross-ref").await.unwrap();
    assert_eq!(json_resp.status(), StatusCode::FORBIDDEN);
    let json_body = axum::body::to_bytes(json_resp.into_body(), 65_536)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&json_body).contains("GRDR-PROXY-0003"));

    let recorded = client.attempts.lock().await;
    for expected in [
        "https://deny-me.example/sse-4k-alt.png",
        &long_url,
        "https://deny-me.example/sse-cross-ref.png",
        "https://deny-me.example/es-thinking-ref.png",
        "https://deny-me.example/json-cross-ref.png",
    ] {
        assert!(
            recorded
                .iter()
                .any(|a| a.action_class == ActionClass::NetRequest && a.target == expected),
            "missing policy check for {expected}"
        );
    }
}

#[tokio::test]
async fn response_paths_catch_trim_nested_brackets_escapes_nested_bang_and_trailing_ref_cap() {
    let nested_trim_alt = format!(
        "![a[{}]{}](https://deny-me.example/nested-trim-bypass.png)",
        "c".repeat(12_284),
        "d".repeat(4_100)
    );
    let esc_trim_alt = format!(
        "![a{}\\]{}](https://deny-me.example/escape-trim-bypass.png)",
        "c".repeat(12_284),
        "d".repeat(4_100)
    );
    let angle_unclosed =
        "![fake](<https://safe.example/x ![real](https://deny-me.example/angle-unclosed.png)";
    let angle_invalid_scheme =
        "![fake](<not_a_scheme ![real](https://deny-me.example/angle-invalid.png)>";
    let bare_nested_bang = "![fake](https://safe.example/bare-outer![real](https://deny-me.example/bare-nested.png) end";

    let sse_delta = |text: &str| {
        format!(
            "data: {}\n\ndata: [DONE]\n\n",
            serde_json::json!({"choices": [{"delta": {"content": text}}]})
        )
        .into_bytes()
    };
    let json_msg = |text: &str| {
        serde_json::json!({ "choices": [{ "message": { "content": text } }] })
            .to_string()
            .into_bytes()
    };

    let static_routes: [(&str, &str, Vec<u8>); 13] = [
        (
            "/sse-nested-trim",
            "text/event-stream",
            sse_delta(&nested_trim_alt),
        ),
        (
            "/sse-esc-trim",
            "text/event-stream",
            sse_delta(&esc_trim_alt),
        ),
        (
            "/sse-angle-unclosed",
            "text/event-stream",
            sse_delta(angle_unclosed),
        ),
        (
            "/sse-angle-invalid",
            "text/event-stream",
            sse_delta(angle_invalid_scheme),
        ),
        (
            "/sse-bare-nested",
            "text/event-stream",
            sse_delta(bare_nested_bang),
        ),
        (
            "/es-nested-trim",
            "application/vnd.amazon.eventstream",
            encode_bedrock_text_frame(&nested_trim_alt),
        ),
        (
            "/es-esc-trim",
            "application/vnd.amazon.eventstream",
            encode_bedrock_text_frame(&esc_trim_alt),
        ),
        (
            "/es-angle-unclosed",
            "application/vnd.amazon.eventstream",
            encode_bedrock_text_frame(angle_unclosed),
        ),
        (
            "/es-angle-invalid",
            "application/vnd.amazon.eventstream",
            encode_bedrock_text_frame(angle_invalid_scheme),
        ),
        (
            "/es-bare-nested",
            "application/vnd.amazon.eventstream",
            encode_bedrock_text_frame(bare_nested_bang),
        ),
        (
            "/json-nested-trim",
            "application/json",
            json_msg(&nested_trim_alt),
        ),
        (
            "/json-esc-trim",
            "application/json",
            json_msg(&esc_trim_alt),
        ),
        (
            "/json-paren-bypasses",
            "application/json",
            json_msg(&format!(
                "{angle_unclosed}\n{angle_invalid_scheme}\n{bare_nested_bang}"
            )),
        ),
    ];

    let sse_trailing_dedup_c1 = format!(
        "data: {}\n\n",
        serde_json::json!({"choices": [{"delta": {"content": "![img][r]\n[r]: https://safe.example/trail-dedup.png"}}]})
    );
    let sse_trailing_dedup_c2 = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        serde_json::json!({"choices": [{"delta": {"content": "\n"}}]})
    );

    let mut trailing_cap_chunks = vec![format!(
        "data: {}\n\n",
        serde_json::json!({"choices": [{"delta": {"content": "![img][r]\n[r]: https://safe.example/cap-stream?"}}]})
    )];
    for _ in 1..257 {
        trailing_cap_chunks.push(format!(
            "data: {}\n\n",
            serde_json::json!({"choices": [{"delta": {"content": "1"}}]})
        ));
    }
    trailing_cap_chunks.push("data: [DONE]\n\n".to_owned());

    let mut upstream = Router::new();
    for (path, content_type, body) in static_routes {
        upstream = upstream.route(
            path,
            post(move || {
                let body = body.clone();
                async move { (StatusCode::OK, [("content-type", content_type)], body) }
            }),
        );
    }
    upstream = upstream
        .route(
            "/sse-trailing-dedup",
            post(move || {
                let c1 = sse_trailing_dedup_c1.clone();
                let c2 = sse_trailing_dedup_c2.clone();
                async move {
                    let chunks = vec![Ok::<_, Infallible>(Bytes::from(c1)), Ok(Bytes::from(c2))];
                    (
                        StatusCode::OK,
                        [("content-type", "text/event-stream")],
                        Body::from_stream(futures_util::stream::iter(chunks)),
                    )
                }
            }),
        )
        .route(
            "/sse-trailing-cap",
            post(move || {
                let chunks: Vec<Result<Bytes, Infallible>> = trailing_cap_chunks
                    .iter()
                    .cloned()
                    .map(|c| Ok(Bytes::from(c)))
                    .collect();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "text/event-stream")],
                        Body::from_stream(futures_util::stream::iter(chunks)),
                    )
                }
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
    let client = PolicyRecordingClient::default();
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
    for (id, prov) in [("openai-r", "openai"), ("bedrock-r", "bedrock")] {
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
    state
        .registry
        .lock()
        .await
        .register_session(build_session(token.clone(), routes))
        .unwrap();

    let app = build_proxy_router(Arc::clone(&state));
    let call_route = |route_id: &str, path: &str| {
        let req = Request::builder()
            .method("POST")
            .uri(format!("/t/{token}/{route_id}{path}"))
            .header("host", "127.0.0.1:18080")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"messages":[]}"#))
            .unwrap();
        app.clone().oneshot(req)
    };

    for (route_id, path) in [
        ("openai-r", "/sse-nested-trim"),
        ("openai-r", "/sse-esc-trim"),
        ("openai-r", "/sse-angle-unclosed"),
        ("openai-r", "/sse-angle-invalid"),
        ("openai-r", "/sse-bare-nested"),
        ("bedrock-r", "/es-nested-trim"),
        ("bedrock-r", "/es-esc-trim"),
        ("bedrock-r", "/es-angle-unclosed"),
        ("bedrock-r", "/es-angle-invalid"),
        ("bedrock-r", "/es-bare-nested"),
    ] {
        let outcome = read_stream_outcome(call_route(route_id, path).await.unwrap()).await;
        assert_stream_policy_denied(&outcome, path);
        assert!(outcome.bytes.is_empty(), "leaked bytes on {path}");
    }

    for path in [
        "/json-nested-trim",
        "/json-esc-trim",
        "/json-paren-bypasses",
    ] {
        let resp = call_route("openai-r", path).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 on {path}"
        );
        let body = axum::body::to_bytes(resp.into_body(), 65_536)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("GRDR-PROXY-0003"));
    }

    let dedup =
        read_stream_outcome(call_route("openai-r", "/sse-trailing-dedup").await.unwrap()).await;
    assert!(dedup.error_message.is_none());
    assert!(String::from_utf8_lossy(&dedup.bytes).contains("[DONE]"));

    let cap_outcome =
        read_stream_outcome(call_route("openai-r", "/sse-trailing-cap").await.unwrap()).await;
    assert_stream_policy_denied(&cap_outcome, "sse-trailing-cap");

    let recorded = client.attempts.lock().await;
    for expected in [
        "https://deny-me.example/nested-trim-bypass.png",
        "https://deny-me.example/escape-trim-bypass.png",
        "https://deny-me.example/angle-unclosed.png",
        "https://deny-me.example/angle-invalid.png",
        "https://deny-me.example/bare-nested.png",
        "https://safe.example/bare-outer",
    ] {
        assert!(
            recorded
                .iter()
                .any(|a| a.action_class == ActionClass::NetRequest && a.target == expected),
            "missing policy check for {expected}"
        );
    }
    let dedup_count = recorded
        .iter()
        .filter(|a| {
            a.action_class == ActionClass::NetRequest
                && a.target == "https://safe.example/trail-dedup.png"
        })
        .count();
    assert_eq!(
        dedup_count, 1,
        "trailing ref def should be checked exactly once across chunk boundary"
    );
    let cap_stream_count = recorded
        .iter()
        .filter(|a| {
            a.action_class == ActionClass::NetRequest
                && a.target.starts_with("https://safe.example/cap-stream?")
        })
        .count();
    assert_eq!(
        cap_stream_count, 256,
        "trailing ref stream should stop at MAX_CHECKED_MARKDOWN_URLS (256)"
    );
}
