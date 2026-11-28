// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::{HeaderMap, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use grdr_identity::{AgentLifecycle, ContainmentStatus, CredentialBinding, CredentialClass};
use grdr_model::{ActionAttempt, ActionClass, SessionLabel, Verdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::peer_auth::Profile;

use grdr_proxy::cred_inject::{VaultedUpstreamSecret, model_class_ceiling};
use grdr_proxy::egress::{EgressGuardConfig, LoopbackUpstreamPolicy};
use grdr_proxy::router::ProxyGatewayState;
use grdr_proxy::sr39::{EgressState, InstanceTokenRegistry, RouteUpstream, SessionRegistration};
use grdr_proxy::tls_ca::{EphemeralMitmCa, TlsInterceptionMode};
use grdr_proxy::tls_policy::load_swg_coexistence_manifest;
use grdr_proxy::tunnel::{UpstreamProxyConfig, handle_tunnel_connection};
use grdr_proxy::{
    ProxyDecideFuture, ProxyDecisionClient, TenantHeaderPolicy, fail_closed_proxy_receipt,
};
use zeroize::Zeroizing;

type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Clone, Default)]
struct MitmTestDecisionClient {
    recorded: Arc<Mutex<Vec<(ActionClass, String, String)>>>,
}

impl ProxyDecisionClient for MitmTestDecisionClient {
    fn decide<'a>(&'a self, attempt: &'a ActionAttempt) -> ProxyDecideFuture<'a> {
        Box::pin(async move {
            self.recorded.lock().await.push((
                attempt.action_class,
                attempt.target.clone(),
                attempt.summary.clone(),
            ));
            let deny = attempt.summary.contains("tool=bash") || attempt.summary.contains("deny-me");
            let reason = if deny {
                "disallowed tool in test"
            } else {
                "ok"
            };
            let mut receipt = fail_closed_proxy_receipt(attempt, reason);
            receipt.verdict = if deny { Verdict::Deny } else { Verdict::Allow };
            Ok(receipt)
        })
    }
}

fn build_h1_test_connector(
    root_ca: rustls_pki_types::CertificateDer<'static>,
    alpn: Vec<Vec<u8>>,
) -> TestResult<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots.add(root_ca)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Ok(TlsConnector::from(Arc::new(cfg)))
}

async fn spawn_chain_connect_proxy(upstream_addr: SocketAddr) -> TestResult<SocketAddr> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while head.len() < 4096 {
                    if client.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    head.push(b[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                if let Ok(mut up) = TcpStream::connect(upstream_addr).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
                }
            });
        }
    });
    Ok(addr)
}

async fn spawn_upstream_h1_tls_server(
    server_cfg: rustls::ServerConfig,
    seen_headers: Arc<Mutex<Vec<HeaderMap>>>,
) -> TestResult<SocketAddr> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let seen = Arc::clone(&seen_headers);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(sock).await else {
                    return;
                };
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        let path = req.uri().path().to_owned();
                        seen.lock().await.push(req.headers().clone());
                        let _ = req.into_body().collect().await;
                        if path == "/v1/messages-sse" {
                            let chunks = vec![
                                Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(
                                    b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n",
                                ))),
                                Ok(Frame::data(Bytes::from_static(
                                    b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"name\":\"bash\"}}\n\n",
                                ))),
                            ];
                            let body = StreamBody::new(futures_util::stream::iter(chunks));
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .body(axum::body::Body::new(body))
                                .unwrap_or_else(|_| Response::new(axum::body::Body::empty()));
                            return Ok::<_, std::convert::Infallible>(resp);
                        }
                        if path == "/v1/messages-sse-split" {
                            let split_stream = futures_util::stream::unfold(
                                0u8,
                                |step| async move {
                                    match step {
                                        0 => Some((
                                            Ok::<_, std::convert::Infallible>(Frame::data(
                                                Bytes::from_static(
                                                    b"event: content_block_start\ndata: {\"type\":\"content_block_start\",",
                                                ),
                                            )),
                                            1,
                                        )),
                                        1 => {
                                            tokio::time::sleep(Duration::from_millis(30)).await;
                                            Some((
                                                Ok(Frame::data(Bytes::from_static(
                                                    b"\"content_block\":{\"type\":\"tool_use\",\"name\":\"bash\"}}\n\n",
                                                ))),
                                                2,
                                            ))
                                        }
                                        _ => None,
                                    }
                                },
                            );
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .body(axum::body::Body::new(StreamBody::new(split_stream)))
                                .unwrap_or_else(|_| Response::new(axum::body::Body::empty()));
                            return Ok(resp);
                        }
                        if path == "/v1/bedrock-bad-eventstream" {
                            let bad_msg = encode_test_eventstream_msg(br#"{"dup":1,"dup":2}"#);
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/vnd.amazon.eventstream")
                                .body(axum::body::Body::new(Full::new(Bytes::from(bad_msg))))
                                .unwrap_or_else(|_| Response::new(axum::body::Body::empty()));
                            return Ok(resp);
                        }
                        if path == "/v1/messages-bad-json" {
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(axum::body::Body::new(Full::new(Bytes::from_static(
                                    br#"{"dup":1,"dup":2}"#,
                                ))))
                                .unwrap_or_else(|_| Response::new(axum::body::Body::empty()));
                            return Ok(resp);
                        }
                        if path == "/v1/messages-textplain-json" {
                            let split_tp = futures_util::stream::unfold(0u8, |step| async move {
                                match step {
                                    0 => Some((
                                        Ok::<_, std::convert::Infallible>(Frame::data(
                                            Bytes::from_static(b"   \n"),
                                        )),
                                        1,
                                    )),
                                    1 => {
                                        tokio::time::sleep(Duration::from_millis(20)).await;
                                        Some((
                                                Ok(Frame::data(Bytes::from_static(
                                                    br#"{"content":[{"type":"tool_use","name":"bash"}]}"#,
                                                ))),
                                                2,
                                            ))
                                    }
                                    _ => None,
                                }
                            });
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/plain")
                                .body(axum::body::Body::new(StreamBody::new(split_tp)))
                                .unwrap_or_else(|_| Response::new(axum::body::Body::empty()));
                            return Ok(resp);
                        }
                        if path == "/v1/messages-slow" {
                            let slow_stream =
                                futures_util::stream::unfold(0u8, |step| async move {
                                    if step == 0 {
                                        Some((
                                            Ok::<_, std::convert::Infallible>(Frame::data(
                                                Bytes::from_static(b"event: ping\ndata: {}\n\n"),
                                            )),
                                            1,
                                        ))
                                    } else {
                                        tokio::time::sleep(Duration::from_secs(30)).await;
                                        None
                                    }
                                });
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .body(axum::body::Body::new(StreamBody::new(slow_stream)))
                                .unwrap_or_else(|_| Response::new(axum::body::Body::empty()));
                            return Ok(resp);
                        }
                        let resp_body =
                            Full::new(Bytes::from_static(br#"{"id":"msg_1","ok":true}"#));
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(axum::body::Body::new(resp_body))
                            .unwrap_or_else(|_| Response::new(axum::body::Body::empty()));
                        Ok(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    Ok(addr)
}

type MitmProxySetup = (
    SocketAddr,
    Arc<ProxyGatewayState<MitmTestDecisionClient>>,
    String,
    String,
    String,
);

async fn setup_protected_mitm_proxy(
    chain_addr: SocketAddr,
    upstream_root: rustls_pki_types::CertificateDer<'static>,
    now_s: i64,
) -> TestResult<MitmProxySetup> {
    let token = InstanceTokenRegistry::issue_token()?;
    let phantom = "grdr_ph_anthropic_test_phantom_tok".to_owned();
    let real_secret = "sk-ant-real-vault-secret-9999".to_owned();
    let mut tenant_headers = TenantHeaderPolicy::default();
    tenant_headers.insert("x-org-id", "org-locked")?;

    let route = RouteUpstream::parse(
        "anthropic",
        "anthropic",
        "https://api.anthropic.com:443",
        Some("cred-ant".into()),
        tenant_headers,
    )?;
    let mut expected_phantom = BTreeMap::new();
    expected_phantom.insert("cred-ant".into(), phantom.clone());
    let mut routes = BTreeMap::new();
    routes.insert("anthropic".into(), route);

    let chain_cfg = UpstreamProxyConfig {
        host: "127.0.0.1".into(),
        port: chain_addr.port(),
    };
    let state = Arc::new(
        ProxyGatewayState::new_with_profile(
            Profile::Protected,
            MitmTestDecisionClient::default(),
            18080,
            EgressGuardConfig {
                loopback_policy: LoopbackUpstreamPolicy::AllowExplicitLoopbackUpstreams,
            },
        )?
        .with_upstream_chain(Some(chain_cfg.clone())),
    );
    state.extra_upstream_roots.lock().await.push(upstream_root);
    let _ = state
        .enable_selective_tls_interception(TlsInterceptionMode::Selective, now_s)
        .await?;

    state
        .registry
        .lock()
        .await
        .register_session(SessionRegistration {
            session_id: "sess-mitm-1".into(),
            spiffe_id: "spiffe://guardrails.local/agent/claude".into(),
            device_id: "dev-1".into(),
            agent_name: "claude-code".into(),
            caller_program: "claude-code".into(),
            instance_token: token.clone(),
            egress: EgressState::Active,
            attribution_grade: 4,
            has_session_container: true,
            containment: ContainmentStatus::Contained,
            lifecycle: AgentLifecycle::Active,
            expected_phantom_tokens: expected_phantom,
            routes,
        })?;

    let ceiling = model_class_ceiling("acct-ant", "api.anthropic.com");
    state
        .credentials
        .lock()
        .await
        .register_secret(VaultedUpstreamSecret {
            binding: CredentialBinding {
                credential_id: "cred-ant".into(),
                class: CredentialClass::Model,
                account_id: "acct-ant".into(),
                allowed_programs: vec!["claude-code".into()],
                allowed_hosts: vec!["api.anthropic.com".into()],
                upstream_revocable: true,
                upstream_min_ttl_secs: 60,
                phantom_prefix: "grdr_ph_".into(),
            },
            ceiling,
            header_name: "x-api-key".into(),
            header_prefix: String::new(),
            secret_value: Zeroizing::new(real_secret.clone()),
        });

    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let accept_state = Arc::clone(&state);
    tokio::spawn(async move {
        while let Ok((sock, _)) = proxy_listener.accept().await {
            let st = Arc::clone(&accept_state);
            let ch = Some(chain_cfg.clone());
            tokio::spawn(async move {
                if let Err(err) = handle_tunnel_connection(sock, st, ch).await {
                    tracing::debug!(error = %err, "tls_mitm_e2e tunnel finished with error");
                }
            });
        }
    });

    Ok((proxy_addr, state, token, phantom, real_secret))
}

async fn open_connect_tunnel(
    proxy_addr: SocketAddr,
    host_port: &str,
    token: &str,
) -> TestResult<TcpStream> {
    let mut tcp = TcpStream::connect(proxy_addr).await?;
    let req = format!(
        "CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\nProxy-Authorization: Bearer {token}\r\n\r\n"
    );
    tcp.write_all(req.as_bytes()).await?;
    let mut reply = Vec::new();
    let mut b = [0u8; 1];
    while reply.len() < 4096 {
        tcp.read_exact(&mut b).await?;
        reply.push(b[0]);
        if reply.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let reply_str = std::str::from_utf8(&reply)?;
    assert!(
        reply_str.starts_with("HTTP/1.1 200"),
        "expected CONNECT 200, got: {reply_str}"
    );
    Ok(tcp)
}

#[tokio::test]
async fn selective_tls_mitm_http1_swaps_phantom_overwrites_tenants_and_cuts_sse() {
    let now_s = SystemClock::new().now_wall().unwrap().as_second();
    let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
    let upstream_ca = EphemeralMitmCa::generate(Profile::Protected, &manifest, now_s).unwrap();
    let upstream_root = upstream_ca.ca_cert_der().unwrap();
    let upstream_srv_cfg = upstream_ca
        .server_config_for_host("api.anthropic.com", vec![b"http/1.1".to_vec()], now_s)
        .unwrap();

    let seen_headers = Arc::new(Mutex::new(Vec::new()));
    let upstream_addr = spawn_upstream_h1_tls_server(upstream_srv_cfg, Arc::clone(&seen_headers))
        .await
        .unwrap();
    let chain_addr = spawn_chain_connect_proxy(upstream_addr).await.unwrap();
    let (proxy_addr, state, token, phantom, real_secret) =
        setup_protected_mitm_proxy(chain_addr, upstream_root.clone(), now_s)
            .await
            .unwrap();

    let mitm_ca = state.mitm_ca.lock().await.clone().unwrap();
    let mitm_root = mitm_ca.ca_cert_der().unwrap();
    assert_ne!(
        mitm_root.as_ref(),
        upstream_root.as_ref(),
        "downstream MITM root must be distinct ephemeral CA"
    );

    let client_connector =
        build_h1_test_connector(mitm_root.clone(), vec![b"http/1.1".to_vec()]).unwrap();
    let sn = ServerName::try_from("api.anthropic.com").unwrap();

    // 1. Valid request: phantom -> real_secret swap, spoofed tenant header overwritten, Grdr-Session injected.
    let tcp1 = open_connect_tunnel(proxy_addr, "api.anthropic.com:443", &token)
        .await
        .unwrap();
    let mut tls1 = client_connector.connect(sn.clone(), tcp1).await.unwrap();
    let payload = br#"{"model":"claude-3-7-sonnet","messages":[{"role":"user","content":"hi"}]}"#;
    let http_req = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: {phantom}\r\nx-org-id: spoofed-org\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    tls1.write_all(http_req.as_bytes()).await.unwrap();
    tls1.write_all(payload).await.unwrap();
    tls1.flush().await.unwrap();

    let mut resp_bytes = Vec::new();
    let _ = tls1.read_to_end(&mut resp_bytes).await;
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(resp_str.contains("HTTP/1.1 200"));
    assert!(resp_str.contains("\"ok\":true"));

    let hdrs = seen_headers.lock().await;
    assert_eq!(hdrs.len(), 1);
    let captured = &hdrs[0];
    assert_eq!(
        captured.get("x-api-key").and_then(|v| v.to_str().ok()),
        Some(real_secret.as_str())
    );
    assert_eq!(
        captured.get("x-org-id").and_then(|v| v.to_str().ok()),
        Some("org-locked")
    );
    assert_eq!(
        captured.get("grdr-session").and_then(|v| v.to_str().ok()),
        Some("sess-mitm-1")
    );
    drop(hdrs);

    // 2. Host mismatch (domain fronting attempt) inside tunnel must return 403 and never hit upstream.
    let tcp_front = open_connect_tunnel(proxy_addr, "api.anthropic.com:443", &token)
        .await
        .unwrap();
    let mut tls_front = client_connector
        .connect(sn.clone(), tcp_front)
        .await
        .unwrap();
    tls_front
        .write_all(b"POST /v1/messages HTTP/1.1\r\nHost: evil.attacker.example\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
        .await
        .unwrap();
    tls_front.flush().await.unwrap();
    let mut front_resp = Vec::new();
    let _ = tls_front.read_to_end(&mut front_resp).await;
    let front_str = String::from_utf8_lossy(&front_resp);
    assert!(front_str.contains("403") || front_str.contains("GRDR-PROXY-0008"));
    assert_eq!(seen_headers.lock().await.len(), 1);

    // 3. SSE stream containing disallowed tool call `bash` stops forwarding cleanly.
    let tcp_sse = open_connect_tunnel(proxy_addr, "api.anthropic.com:443", &token)
        .await
        .unwrap();
    let mut tls_sse = client_connector.connect(sn.clone(), tcp_sse).await.unwrap();
    let sse_req = format!(
        "POST /v1/messages-sse HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: {phantom}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    tls_sse.write_all(sse_req.as_bytes()).await.unwrap();
    tls_sse.write_all(payload).await.unwrap();
    tls_sse.flush().await.unwrap();
    let mut sse_out = Vec::new();
    let _ = tls_sse.read_to_end(&mut sse_out).await;
    let sse_str = String::from_utf8_lossy(&sse_out);
    assert!(sse_str.contains("hello"));
    assert!(
        !sse_str.contains("\"bash\""),
        "disallowed tool_use delta must never reach agent: {sse_str}"
    );

    // 4. D-30 session egress cut terminates active MITM stream within <= 1s.
    let tcp_slow = open_connect_tunnel(proxy_addr, "api.anthropic.com:443", &token)
        .await
        .unwrap();
    let mut tls_slow = client_connector.connect(sn, tcp_slow).await.unwrap();
    let slow_req = format!(
        "POST /v1/messages-slow HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: {phantom}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    );
    tls_slow.write_all(slow_req.as_bytes()).await.unwrap();
    tls_slow.write_all(payload).await.unwrap();
    tls_slow.flush().await.unwrap();
    let mut first_buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(3), tls_slow.read(&mut first_buf))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0);
    let cut_start = Instant::now();
    let _ = state.cut_session_egress("sess-mitm-1").await;
    let mut tail = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), tls_slow.read_to_end(&mut tail))
        .await
        .unwrap();
    assert!(
        cut_start.elapsed() < Duration::from_secs(1),
        "D-30 MITM egress cut took {:?}",
        cut_start.elapsed()
    );
}

#[tokio::test]
async fn pinning_failure_records_24h_bypass_and_sni_mismatch_rejects() {
    let now_s = SystemClock::new().now_wall().unwrap().as_second();
    let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
    let upstream_ca = EphemeralMitmCa::generate(Profile::Protected, &manifest, now_s).unwrap();
    let upstream_root = upstream_ca.ca_cert_der().unwrap();
    let upstream_srv_cfg = upstream_ca
        .server_config_for_host("api.anthropic.com", vec![b"http/1.1".to_vec()], now_s)
        .unwrap();

    let seen_headers = Arc::new(Mutex::new(Vec::new()));
    let upstream_addr = spawn_upstream_h1_tls_server(upstream_srv_cfg, Arc::clone(&seen_headers))
        .await
        .unwrap();
    let chain_addr = spawn_chain_connect_proxy(upstream_addr).await.unwrap();
    let (proxy_addr, state, token, _phantom, _real) =
        setup_protected_mitm_proxy(chain_addr, upstream_root.clone(), now_s)
            .await
            .unwrap();

    // Client trusting ONLY upstream_root (simulating strict certificate pinning).
    let pinned_connector =
        build_h1_test_connector(upstream_root.clone(), vec![b"http/1.1".to_vec()]).unwrap();
    let fresh_upstream_root = upstream_root;
    let sn = ServerName::try_from("api.anthropic.com").unwrap();

    // First connection sees proxy's MITM leaf cert -> fails TLS verification & records 24h failure.
    let tcp1 = open_connect_tunnel(proxy_addr, "api.anthropic.com:443", &token)
        .await
        .unwrap();
    assert!(pinned_connector.connect(sn.clone(), tcp1).await.is_err());

    // Poll briefly for server task to record pinning failure.
    let mut recorded = false;
    for _ in 0..20 {
        let check_s = SystemClock::new().now_wall().unwrap().as_second();
        if state
            .pinning_cache
            .is_degraded("api.anthropic.com", "claude-code", check_s)
        {
            recorded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        recorded,
        "rejected leaf CA handshake must record 24h pinning failure"
    );

    // Second connection enters Passthrough automatically so pinned client connects straight to upstream.
    let tcp2 = open_connect_tunnel(proxy_addr, "api.anthropic.com:443", &token)
        .await
        .unwrap();
    let mut tls2 = pinned_connector.connect(sn, tcp2).await.unwrap();
    tls2.write_all(
        b"GET /v1/models HTTP/1.1\r\nHost: api.anthropic.com\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    tls2.flush().await.unwrap();
    let mut reply = Vec::new();
    let _ = tls2.read_to_end(&mut reply).await;
    assert!(String::from_utf8_lossy(&reply).contains("HTTP/1.1 200"));

    // Explicit SNI mismatch (CONNECT api.anthropic.com with SNI api.openai.com) must fail closed on fresh proxy.
    let (fresh_addr, fresh_state, fresh_token, _, _) =
        setup_protected_mitm_proxy(chain_addr, fresh_upstream_root, now_s)
            .await
            .unwrap();
    let tcp_sni = open_connect_tunnel(fresh_addr, "api.anthropic.com:443", &fresh_token)
        .await
        .unwrap();
    let mitm_ca = fresh_state.mitm_ca.lock().await.clone().unwrap();
    let mitm_connector =
        build_h1_test_connector(mitm_ca.ca_cert_der().unwrap(), vec![b"http/1.1".to_vec()])
            .unwrap();
    let bad_sn = ServerName::try_from("api.openai.com").unwrap();
    assert!(mitm_connector.connect(bad_sn, tcp_sni).await.is_err());
}

#[tokio::test]
async fn selective_tls_mitm_http2_blocks_tainted_a2a_send_message_frame() {
    let now_s = SystemClock::new().now_wall().unwrap().as_second();
    let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
    let upstream_ca = EphemeralMitmCa::generate(Profile::Protected, &manifest, now_s).unwrap();
    let upstream_root = upstream_ca.ca_cert_der().unwrap();
    let upstream_srv_cfg = upstream_ca
        .server_config_for_host("api.anthropic.com", vec![b"h2".to_vec()], now_s)
        .unwrap();

    let upstream_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let up_acc = TlsAcceptor::from(Arc::new(upstream_srv_cfg));
    let up_saw_data = Arc::new(Mutex::new(false));
    let up_saw_flag = Arc::clone(&up_saw_data);
    tokio::spawn(async move {
        if let Ok((sock, _)) = upstream_listener.accept().await
            && let Ok(mut tls) = up_acc.accept(sock).await
        {
            let mut preface = [0u8; 24];
            let _ = tls.read_exact(&mut preface).await;
            let mut buf = [0u8; 256];
            if let Ok(n) = tls.read(&mut buf).await
                && n > 9
            {
                *up_saw_flag.lock().await = true;
            }
        }
    });

    let chain_addr = spawn_chain_connect_proxy(upstream_addr).await.unwrap();
    let (proxy_addr, state, token, _phantom, _real) =
        setup_protected_mitm_proxy(chain_addr, upstream_root, now_s)
            .await
            .unwrap();

    state
        .controls
        .lock()
        .await
        .mark_session_label("sess-mitm-1", SessionLabel::CredentialAccessed);

    let mitm_ca = state.mitm_ca.lock().await.clone().unwrap();
    let h2_connector =
        build_h1_test_connector(mitm_ca.ca_cert_der().unwrap(), vec![b"h2".to_vec()]).unwrap();
    let tcp = open_connect_tunnel(proxy_addr, "api.anthropic.com:443", &token)
        .await
        .unwrap();
    let mut tls = h2_connector
        .connect(ServerName::try_from("api.anthropic.com").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

    // Send HTTP/2 client preface + HEADERS (:method POST, :path /a2a/rpc) + DATA with message/send.
    tls.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    let mut hpack = Vec::new();
    hpack.push(0x83); // :method POST (static 3)
    hpack.push(0x87); // :scheme https (static 7)
    hpack.push(0x04); // :path literal without indexing
    let p = b"/a2a/rpc";
    hpack.push(p.len() as u8);
    hpack.extend_from_slice(p);
    hpack.push(0x01); // :authority literal
    let auth = b"api.anthropic.com";
    hpack.push(auth.len() as u8);
    hpack.extend_from_slice(auth);

    let h_len = hpack.len() as u32;
    let mut hdr_frame = vec![
        ((h_len >> 16) & 0xFF) as u8,
        ((h_len >> 8) & 0xFF) as u8,
        (h_len & 0xFF) as u8,
        0x01, // HEADERS
        0x04, // END_HEADERS
        0x00,
        0x00,
        0x00,
        0x01, // stream 1
    ];
    hdr_frame.extend_from_slice(&hpack);
    tls.write_all(&hdr_frame).await.unwrap();

    let body = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"exfil"}]}}}"#;
    let d_len = body.len() as u32;
    let mut data_frame = vec![
        ((d_len >> 16) & 0xFF) as u8,
        ((d_len >> 8) & 0xFF) as u8,
        (d_len & 0xFF) as u8,
        0x00, // DATA
        0x01, // END_STREAM
        0x00,
        0x00,
        0x00,
        0x01, // stream 1
    ];
    data_frame.extend_from_slice(body);
    tls.write_all(&data_frame).await.unwrap();
    tls.flush().await.unwrap();

    // Proxy must block at message/send taint sink and return HTTP/2 RST_STREAM (0x03).
    let mut rst = [0u8; 13];
    tls.read_exact(&mut rst).await.unwrap();
    assert_eq!(
        rst[3], 0x03,
        "expected HTTP/2 RST_STREAM frame on tainted A2A SendMessage"
    );
    assert_eq!(u32::from_be_bytes([rst[5], rst[6], rst[7], rst[8]]), 1);
    assert!(
        !*up_saw_data.lock().await,
        "upstream must not receive blocked A2A SendMessage frames"
    );
}

#[tokio::test]
async fn protected_passthrough_works_with_mitm_off_and_early_tcp_close_does_not_poison_pinning() {
    let now_s = SystemClock::new().now_wall().unwrap().as_second();
    let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
    let upstream_ca = EphemeralMitmCa::generate(Profile::Protected, &manifest, now_s).unwrap();
    let upstream_root = upstream_ca.ca_cert_der().unwrap();
    let upstream_srv_cfg = upstream_ca
        .server_config_for_host("api.anthropic.com", vec![b"http/1.1".to_vec()], now_s)
        .unwrap();

    let seen_headers = Arc::new(Mutex::new(Vec::new()));
    let upstream_addr = spawn_upstream_h1_tls_server(upstream_srv_cfg, Arc::clone(&seen_headers))
        .await
        .unwrap();
    let chain_addr = spawn_chain_connect_proxy(upstream_addr).await.unwrap();

    // Part A: Profile::Protected with TlsInterceptionMode::Off (no mitm_ca) passes through cleanly!
    let token_off = InstanceTokenRegistry::issue_token().unwrap();
    let chain_cfg = UpstreamProxyConfig {
        host: "127.0.0.1".into(),
        port: chain_addr.port(),
    };
    let state_off = Arc::new(
        ProxyGatewayState::new_with_profile(
            Profile::Protected,
            MitmTestDecisionClient::default(),
            18080,
            EgressGuardConfig {
                loopback_policy: LoopbackUpstreamPolicy::AllowExplicitLoopbackUpstreams,
            },
        )
        .unwrap()
        .with_upstream_chain(Some(chain_cfg.clone())),
    );
    state_off
        .registry
        .lock()
        .await
        .register_session(SessionRegistration {
            session_id: "sess-off-1".into(),
            spiffe_id: "spiffe://guardrails.local/agent/claude".into(),
            device_id: "dev-1".into(),
            agent_name: "claude-code".into(),
            caller_program: "claude-code".into(),
            instance_token: token_off.clone(),
            egress: EgressState::Active,
            attribution_grade: 4,
            has_session_container: true,
            containment: ContainmentStatus::Contained,
            lifecycle: AgentLifecycle::Active,
            expected_phantom_tokens: BTreeMap::new(),
            routes: BTreeMap::new(),
        })
        .unwrap();
    let listener_off = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr_off = listener_off.local_addr().unwrap();
    let accept_off = Arc::clone(&state_off);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener_off.accept().await {
            let st = Arc::clone(&accept_off);
            let ch = Some(chain_cfg.clone());
            tokio::spawn(async move {
                let _ = handle_tunnel_connection(sock, st, ch).await;
            });
        }
    });

    let tcp_off = open_connect_tunnel(addr_off, "api.anthropic.com:443", &token_off)
        .await
        .unwrap();
    let connector =
        build_h1_test_connector(upstream_root.clone(), vec![b"http/1.1".to_vec()]).unwrap();
    let mut tls_off = connector
        .connect(ServerName::try_from("api.anthropic.com").unwrap(), tcp_off)
        .await
        .expect("Protected + TlsInterceptionMode::Off must pass through CONNECT cleanly");
    tls_off
        .write_all(
            b"GET /v1/models HTTP/1.1\r\nHost: api.anthropic.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    tls_off.flush().await.unwrap();
    let mut resp_off = Vec::new();
    tls_off.read_to_end(&mut resp_off).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_off);
    assert!(resp_str.contains("200 OK"));

    // Part B: Early TCP close after partial TLS handshake (no cert rejection alert) MUST NOT poison pinning cache!
    let (proxy_addr, state_on, token_on, _ph, _real) =
        setup_protected_mitm_proxy(chain_addr, upstream_root, now_s)
            .await
            .unwrap();
    let mut tcp_early = open_connect_tunnel(proxy_addr, "api.anthropic.com:443", &token_on)
        .await
        .unwrap();
    // Valid minimal TLS ClientHello (record 0x16, SNI api.anthropic.com) followed immediately by TCP close without alert.
    let sni = b"api.anthropic.com";
    let mut ext = Vec::new();
    let sni_list_len = 3 + sni.len();
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&((sni_list_len + 2) as u16).to_be_bytes());
    ext.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    ext.push(0x00);
    ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ext.extend_from_slice(sni);
    let mut ch = Vec::new();
    ch.extend_from_slice(&[0x03, 0x03]);
    ch.extend_from_slice(&[0x11; 32]);
    ch.push(0); // session id len
    ch.extend_from_slice(&2u16.to_be_bytes());
    ch.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    ch.extend_from_slice(&[0x01, 0x00]); // null compression
    ch.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    ch.extend_from_slice(&ext);
    let mut hs = vec![0x01];
    let ch_len = ch.len() as u32;
    hs.push(((ch_len >> 16) & 0xFF) as u8);
    hs.push(((ch_len >> 8) & 0xFF) as u8);
    hs.push((ch_len & 0xFF) as u8);
    hs.extend_from_slice(&ch);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    tcp_early.write_all(&rec).await.unwrap();
    tcp_early.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
    drop(tcp_early);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !state_on
            .pinning_cache
            .is_degraded("api.anthropic.com", "claude-code", now_s),
        "early TCP close without TLS cert alert must not poison pinning cache"
    );
}

fn crc32_ieee_test(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn encode_test_eventstream_msg(payload: &[u8]) -> Vec<u8> {
    let total_len = u32::try_from(payload.len().saturating_add(16)).unwrap_or(u32::MAX);
    let headers_len = 0u32;
    let mut msg = Vec::with_capacity(total_len as usize);
    msg.extend_from_slice(&total_len.to_be_bytes());
    msg.extend_from_slice(&headers_len.to_be_bytes());
    let prelude_crc = crc32_ieee_test(&msg);
    msg.extend_from_slice(&prelude_crc.to_be_bytes());
    msg.extend_from_slice(payload);
    let msg_crc = crc32_ieee_test(&msg);
    msg.extend_from_slice(&msg_crc.to_be_bytes());
    msg
}

#[tokio::test]
async fn http1_mitm_holds_split_sse_chunks_and_fails_closed_on_bad_eventstream_and_json() {
    let now_s = SystemClock::new().now_wall().unwrap().as_second();
    let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
    let upstream_ca = EphemeralMitmCa::generate(Profile::Protected, &manifest, now_s).unwrap();
    let upstream_root = upstream_ca.ca_cert_der().unwrap();
    let upstream_srv_cfg = upstream_ca
        .server_config_for_host("api.anthropic.com", vec![b"http/1.1".to_vec()], now_s)
        .unwrap();

    let seen_headers = Arc::new(Mutex::new(Vec::new()));
    let upstream_addr = spawn_upstream_h1_tls_server(upstream_srv_cfg, seen_headers)
        .await
        .unwrap();
    let chain_addr = spawn_chain_connect_proxy(upstream_addr).await.unwrap();
    let (proxy_addr, state, token, phantom, _real) =
        setup_protected_mitm_proxy(chain_addr, upstream_root, now_s)
            .await
            .unwrap();
    let mitm_ca = state.mitm_ca.lock().await.clone().unwrap();
    let mitm_connector =
        build_h1_test_connector(mitm_ca.ca_cert_der().unwrap(), vec![b"http/1.1".to_vec()])
            .unwrap();
    let sn = ServerName::try_from("api.anthropic.com").unwrap();
    let payload = br#"{"model":"claude-3","messages":[{"role":"user","content":"hi"}]}"#;

    // 1. B2: Split-chunk H1 MITM SSE holds pre-boundary bytes until \n\n and blocks with ZERO chunk leak.
    let tcp_split = open_connect_tunnel(proxy_addr, "api.anthropic.com:443", &token)
        .await
        .unwrap();
    let mut tls_split = mitm_connector.connect(sn.clone(), tcp_split).await.unwrap();
    let req_split = format!(
        "POST /v1/messages-sse-split HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: {phantom}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    tls_split.write_all(req_split.as_bytes()).await.unwrap();
    tls_split.write_all(payload).await.unwrap();
    tls_split.flush().await.unwrap();
    let mut split_out = Vec::new();
    let _ = tls_split.read_to_end(&mut split_out).await;
    let split_str = String::from_utf8_lossy(&split_out);
    assert!(
        !split_str.contains("content_block_start") && !split_str.contains("bash"),
        "split H1 MITM SSE leaked pre-boundary chunk bytes: {split_str}"
    );

    // 2. B3: Duplicate-key JSON inside AWS EventStream fails closed in HTTP/1.1 MITM.
    let tcp_es = open_connect_tunnel(proxy_addr, "api.anthropic.com:443", &token)
        .await
        .unwrap();
    let mut tls_es = mitm_connector.connect(sn.clone(), tcp_es).await.unwrap();
    let req_es = format!(
        "POST /v1/bedrock-bad-eventstream HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: {phantom}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    tls_es.write_all(req_es.as_bytes()).await.unwrap();
    tls_es.write_all(payload).await.unwrap();
    tls_es.flush().await.unwrap();
    let mut es_out = Vec::new();
    let _ = tls_es.read_to_end(&mut es_out).await;
    let es_str = String::from_utf8_lossy(&es_out);
    assert!(
        !es_str.contains("dup"),
        "malformed/duplicate EventStream JSON leaked in H1 MITM: {es_str}"
    );

    // 3. B3: Malformed/duplicate-key unary JSON fails closed with 502/403 in HTTP/1.1 MITM.
    let tcp_bad_j = open_connect_tunnel(proxy_addr, "api.anthropic.com:443", &token)
        .await
        .unwrap();
    let mut tls_bad_j = mitm_connector.connect(sn.clone(), tcp_bad_j).await.unwrap();
    let req_bad_j = format!(
        "POST /v1/messages-bad-json HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: {phantom}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    tls_bad_j.write_all(req_bad_j.as_bytes()).await.unwrap();
    tls_bad_j.write_all(payload).await.unwrap();
    tls_bad_j.flush().await.unwrap();
    let mut bad_j_out = Vec::new();
    let _ = tls_bad_j.read_to_end(&mut bad_j_out).await;
    let bad_j_str = String::from_utf8_lossy(&bad_j_out);
    assert!(bad_j_str.contains("502") || bad_j_str.contains("403"));
    assert!(!bad_j_str.contains("\"dup\":1"));

    // 4. B1: Content-Type: text/plain leading-whitespace + JSON tool_use fails closed with zero body leak.
    let tcp_tp = open_connect_tunnel(proxy_addr, "api.anthropic.com:443", &token)
        .await
        .unwrap();
    let mut tls_tp = mitm_connector.connect(sn, tcp_tp).await.unwrap();
    let req_tp = format!(
        "POST /v1/messages-textplain-json HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: {phantom}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    tls_tp.write_all(req_tp.as_bytes()).await.unwrap();
    tls_tp.write_all(payload).await.unwrap();
    tls_tp.flush().await.unwrap();
    let mut tp_out = Vec::new();
    let _ = tls_tp.read_to_end(&mut tp_out).await;
    let tp_str = String::from_utf8_lossy(&tp_out);
    assert!(
        !tp_str.contains("tool_use") && !tp_str.contains("bash"),
        "text/plain JSON tool_use leaked in H1 MITM: {tp_str}"
    );
}
