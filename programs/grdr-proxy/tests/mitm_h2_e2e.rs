// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Selective TLS MITM over HTTP/2 with real `h2` peers on both legs.

#[allow(dead_code, reason = "helpers are shared by several test binaries")]
mod common;

use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::{Request, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http2::SendRequest;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls_pki_types::ServerName;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use grdr_model::SessionLabel;
use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::peer_auth::Profile;

use grdr_proxy::mitm_budget::MitmBudgetConfig;
use grdr_proxy::router::ProxyGatewayState;
use grdr_proxy::tls_ca::EphemeralMitmCa;
use grdr_proxy::tls_policy::load_swg_coexistence_manifest;

use common::{
    MitmTestDecisionClient, TestResult, build_test_connector, connect_reply,
    embedded_budget_config, gzip_json_run, gzip_of_zeros, gzip_stored, open_connect_tunnel,
    register_session_like, setup_protected_mitm_proxy_with_budget, spawn_chain_connect_proxy,
};

const HOST: &str = "api.anthropic.com";
const LARGE_BODY_BYTES: usize = 3 * 1024 * 1024;
const GZIP_BIG_RUN: usize = 12 * 1024 * 1024 - 10;
const FLOOD_EVENT: &[u8] = b"event: ping\ndata: {}\n\n";
static FLOOD_BYTES: AtomicUsize = AtomicUsize::new(0);
const EVENTS_PER_CHUNK: usize = 700;
/// Small enough that a client which stops reading leaves most of a body queued in the proxy.
const CLIENT_STREAM_WINDOW: u32 = 64 * 1024;
const FINITE_EVENTS: usize = 68;

type ReqBody = UnsyncBoxBody<Bytes, Infallible>;

struct H2Harness {
    state: Arc<ProxyGatewayState<MitmTestDecisionClient>>,
    client: SendRequest<ReqBody>,
    proxy_addr: SocketAddr,
    token: String,
    upstream_requests: Arc<AtomicUsize>,
    upstream_body_bytes: Arc<AtomicUsize>,
}

async fn upstream_response(
    req: Request<Incoming>,
    requests: Arc<AtomicUsize>,
    body_bytes: Arc<AtomicUsize>,
) -> Result<Response<axum::body::Body>, std::convert::Infallible> {
    requests.fetch_add(1, Ordering::SeqCst);
    let path = req.uri().path().to_owned();
    if path == "/v1/hold" {
        let _unread = req;
        tokio::time::sleep(Duration::from_secs(30)).await;
        return Ok(Response::new(axum::body::Body::empty()));
    }
    let received = req
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes().len())
        .unwrap_or(0);
    body_bytes.fetch_add(received, Ordering::SeqCst);
    let resp = match path.as_str() {
        "/v1/gzip-big" => Response::builder()
            .header("content-type", "application/json")
            .header("content-encoding", "gzip")
            .body(axum::body::Body::new(Full::new(Bytes::from(
                gzip_json_run(GZIP_BIG_RUN, 3).0,
            )))),
        "/v1/gzip-3to1" => Response::builder()
            .header("content-type", "application/json")
            .header("content-encoding", "gzip")
            .body(axum::body::Body::new(Full::new(Bytes::from(
                gzip_json_run(GZIP_BIG_RUN, 127).0,
            )))),
        "/v1/sse-flood" => {
            let flood = futures_util::stream::unfold((), |()| async {
                let events = Bytes::from(FLOOD_EVENT.repeat(EVENTS_PER_CHUNK));
                FLOOD_BYTES.fetch_add(events.len(), Ordering::SeqCst);
                Some((Ok::<_, Infallible>(Frame::data(events)), ()))
            });
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(axum::body::Body::new(StreamBody::new(flood)))
        }
        "/v1/sse-finite" => {
            let events = futures_util::stream::unfold(0usize, |sent| async move {
                (sent < FINITE_EVENTS).then(|| {
                    let events = Bytes::from(FLOOD_EVENT.repeat(EVENTS_PER_CHUNK));
                    (Ok::<_, Infallible>(Frame::data(events)), sent + 1)
                })
            });
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(axum::body::Body::new(StreamBody::new(events)))
        }
        "/v1/octet-json-400k" => Response::builder()
            .header("content-type", "application/octet-stream")
            .body(axum::body::Body::new(Full::new(Bytes::from(json_pad(
                400 * 1024,
            ))))),
        "/v1/json-2m" => Response::builder()
            .header("content-type", "application/json")
            .body(axum::body::Body::new(Full::new(Bytes::from(
                plain_json_2m(),
            )))),
        "/v1/gzip" => Response::builder()
            .header("content-type", "application/json")
            .header("content-encoding", "gzip")
            .body(axum::body::Body::new(Full::new(Bytes::from(gzip_stored(
                gzip_json_payload().as_bytes(),
            ))))),
        "/v1/upload" => Response::builder()
            .header("content-type", "application/octet-stream")
            .body(axum::body::Body::new(Full::new(Bytes::from(vec![
                b'B';
                LARGE_BODY_BYTES
            ])))),
        "/v1/sse" => {
            let chunks = vec![Ok::<_, std::convert::Infallible>(Frame::data(
                Bytes::from_static(
                    b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n",
                ),
            ))];
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(axum::body::Body::new(StreamBody::new(
                    futures_util::stream::iter(chunks),
                )))
        }
        "/v1/sse-slow" => {
            let slow = futures_util::stream::unfold(0u8, |step| async move {
                if step == 0 {
                    Some((
                        Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(
                            b"event: ping\ndata: {}\n\n",
                        ))),
                        1,
                    ))
                } else {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    None
                }
            });
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(axum::body::Body::new(StreamBody::new(slow)))
        }
        _ => Response::builder()
            .header("content-type", "application/json")
            .body(axum::body::Body::new(Full::new(Bytes::from_static(
                br#"{"ok":true}"#,
            )))),
    };
    Ok(resp.unwrap_or_else(|_| Response::new(axum::body::Body::empty())))
}

async fn spawn_upstream_h2_server(
    server_cfg: rustls::ServerConfig,
    requests: Arc<AtomicUsize>,
    body_bytes: Arc<AtomicUsize>,
) -> TestResult<SocketAddr> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let requests = Arc::clone(&requests);
            let body_bytes = Arc::clone(&body_bytes);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(sock).await else {
                    return;
                };
                let svc = service_fn(move |req| {
                    upstream_response(req, Arc::clone(&requests), Arc::clone(&body_bytes))
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    Ok(addr)
}

async fn harness() -> TestResult<H2Harness> {
    harness_with_budget(None).await
}

async fn connect_client(
    state: &ProxyGatewayState<MitmTestDecisionClient>,
    proxy_addr: SocketAddr,
    token: &str,
) -> TestResult<SendRequest<ReqBody>> {
    let mitm_root = state
        .mitm_ca
        .lock()
        .await
        .clone()
        .ok_or("selective interception must publish a CA")?
        .ca_cert_der()?;
    let connector = build_test_connector(mitm_root, vec![b"h2".to_vec()])?;
    let tcp = open_connect_tunnel(proxy_addr, &format!("{HOST}:443"), token).await?;
    let tls = connector.connect(ServerName::try_from(HOST)?, tcp).await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

    let (client, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(CLIENT_STREAM_WINDOW)
        .initial_connection_window_size(2 * 1024 * 1024)
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(client)
}

async fn harness_with_budget(budget: Option<MitmBudgetConfig>) -> TestResult<H2Harness> {
    let now_s = SystemClock::new().now_wall()?.as_second();
    let manifest = load_swg_coexistence_manifest(Profile::Protected)?;
    let upstream_ca = EphemeralMitmCa::generate(Profile::Protected, &manifest, now_s)?;
    let upstream_root = upstream_ca.ca_cert_der()?;
    let upstream_cfg = upstream_ca.server_config_for_host(HOST, vec![b"h2".to_vec()], now_s)?;

    let upstream_requests = Arc::new(AtomicUsize::new(0));
    let upstream_body_bytes = Arc::new(AtomicUsize::new(0));
    let upstream_addr = spawn_upstream_h2_server(
        upstream_cfg,
        Arc::clone(&upstream_requests),
        Arc::clone(&upstream_body_bytes),
    )
    .await?;
    let chain_addr = spawn_chain_connect_proxy(upstream_addr).await?;
    let (proxy_addr, state, token, _phantom, _real) =
        setup_protected_mitm_proxy_with_budget(chain_addr, upstream_root, now_s, budget).await?;
    let client = connect_client(&state, proxy_addr, &token).await?;
    Ok(H2Harness {
        state,
        client,
        proxy_addr,
        token,
        upstream_requests,
        upstream_body_bytes,
    })
}

fn post(
    authority: &str,
    path: &str,
    content_type: &str,
    body: Bytes,
) -> TestResult<Request<ReqBody>> {
    request_with_body(
        authority,
        path,
        content_type,
        Full::new(body).boxed_unsync(),
    )
}

fn request_with_body(
    authority: &str,
    path: &str,
    content_type: &str,
    body: ReqBody,
) -> TestResult<Request<ReqBody>> {
    Ok(Request::builder()
        .method("POST")
        .uri(format!("https://{authority}{path}"))
        .header("content-type", content_type)
        .body(body)?)
}

/// A body that sends `first_chunk` bytes and then never sends or ends anything more.
fn stalled_body(first_chunk: usize) -> ReqBody {
    let chunks = futures_util::stream::unfold(false, move |sent| async move {
        if sent {
            std::future::pending::<()>().await;
            None
        } else {
            let frame = Frame::data(Bytes::from(vec![b'A'; first_chunk]));
            Some((Ok::<_, Infallible>(frame), true))
        }
    });
    StreamBody::new(chunks).boxed_unsync()
}

#[tokio::test]
async fn http2_bodies_above_one_mebibyte_cross_the_mitm_in_both_directions() {
    let mut h = harness().await.unwrap();
    let prompt = "A".repeat(LARGE_BODY_BYTES);
    let json = format!(
        r#"{{"model":"claude-3-7-sonnet","messages":[{{"role":"user","content":"{prompt}"}}]}}"#
    );
    let sent_len = json.len();
    let body = Bytes::from(json);
    let resp = h
        .client
        .send_request(post(HOST, "/v1/upload", "application/json", body).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let received = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(received.len(), LARGE_BODY_BYTES);
    assert_eq!(h.upstream_body_bytes.load(Ordering::SeqCst), sent_len);
}

#[tokio::test]
async fn http2_tainted_a2a_send_message_is_denied_before_upstream() {
    let mut h = harness().await.unwrap();
    h.state
        .controls
        .lock()
        .await
        .mark_session_label("sess-mitm-1", SessionLabel::CredentialAccessed);
    let rpc = Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"exfil"}]}}}"#,
    );
    let resp = h
        .client
        .send_request(post(HOST, "/a2a/rpc", "application/json", rpc).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let denial = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&denial).contains("a2a.secret-read-sink-blocked"));
    assert_eq!(h.upstream_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn http2_authority_that_differs_from_connect_host_is_refused() {
    let mut h = harness().await.unwrap();
    let resp = h
        .client
        .send_request(
            post(
                "evil.attacker.example",
                "/v1/messages",
                "application/json",
                Bytes::from_static(b"{}"),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(h.upstream_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn http2_sse_streams_through_inspection_and_egress_cut_closes_it() {
    let mut h = harness().await.unwrap();
    let resp = h
        .client
        .send_request(
            post(
                HOST,
                "/v1/sse",
                "application/json",
                Bytes::from_static(b"{}"),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&text).contains("hello"));

    let mut slow = h
        .client
        .send_request(
            post(
                HOST,
                "/v1/sse-slow",
                "application/json",
                Bytes::from_static(b"{}"),
            )
            .unwrap(),
        )
        .await
        .unwrap()
        .into_body();
    let first = tokio::time::timeout(Duration::from_secs(3), slow.frame())
        .await
        .unwrap();
    assert!(first.is_some());
    let cut_start = Instant::now();
    let _ = h.state.cut_session_egress("sess-mitm-1").await;
    let _ = tokio::time::timeout(Duration::from_secs(2), slow.collect())
        .await
        .unwrap();
    assert!(
        cut_start.elapsed() < Duration::from_secs(1),
        "D-30 egress cut took {:?}",
        cut_start.elapsed()
    );
}

#[tokio::test]
async fn http2_a_body_larger_than_a_session_may_hold_is_refused_without_a_retry_hint() {
    let mut h = harness_with_budget(Some(budget(1024 * 1024, 1024 * 1024).unwrap()))
        .await
        .unwrap();
    let prompt = "A".repeat(2 * 1024 * 1024);
    let json = format!(r#"{{"model":"m","messages":[{{"role":"user","content":"{prompt}"}}]}}"#);
    let resp = h
        .client
        .send_request(post(HOST, "/v1/upload", "application/json", Bytes::from(json)).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(!resp.headers().contains_key("retry-after"));
    assert_eq!(h.upstream_requests.load(Ordering::SeqCst), 0);

    for _ in 0..50 {
        if h.state.mitm_body_budget.available_bytes() == 1024 * 1024 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(h.state.mitm_body_budget.available_bytes(), 1024 * 1024);
    let small = h
        .client
        .send_request(
            post(
                HOST,
                "/v1/other",
                "application/json",
                Bytes::from_static(b"{}"),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(small.status(), StatusCode::OK);
}

fn budget(total_bytes: usize, session_cap_bytes: usize) -> TestResult<MitmBudgetConfig> {
    Ok(MitmBudgetConfig {
        total_bytes,
        session_cap_bytes,
        ..embedded_budget_config()?
    })
}

fn gzip_json_payload() -> String {
    let prompt = "A".repeat(59_000);
    format!(r#"{{"model":"m","messages":[{{"role":"user","content":"{prompt}"}}]}}"#)
}

fn gzip_post(path: &str, compressed: Vec<u8>) -> TestResult<Request<ReqBody>> {
    Ok(Request::builder()
        .method("POST")
        .uri(format!("https://{HOST}{path}"))
        .header("content-type", "application/json")
        .header("content-encoding", "gzip")
        .body(Full::new(Bytes::from(compressed)).boxed_unsync())?)
}

async fn wait_for_available(h: &H2Harness, bytes: usize) {
    for _ in 0..700 {
        if h.state.mitm_body_budget.available_bytes() == bytes {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(h.state.mitm_body_budget.available_bytes(), bytes);
}

#[tokio::test]
async fn http2_a_stalled_request_body_is_dropped_after_the_idle_timeout_and_frees_its_budget() {
    let config = MitmBudgetConfig {
        read_idle: Duration::from_millis(300),
        read_deadline: Duration::from_secs(30),
        ..embedded_budget_config().unwrap()
    };
    let total = config.total_bytes;
    let mut h = harness_with_budget(Some(config)).await.unwrap();
    let started = Instant::now();
    let resp = h
        .client
        .send_request(
            request_with_body(
                HOST,
                "/v1/upload",
                "application/json",
                stalled_body(64 * 1024),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(h.upstream_requests.load(Ordering::SeqCst), 0);
    wait_for_available(&h, total).await;
}

#[tokio::test]
async fn http2_a_slow_trickle_cannot_outlast_the_overall_body_deadline() {
    let config = MitmBudgetConfig {
        read_idle: Duration::from_secs(5),
        read_deadline: Duration::from_millis(500),
        ..embedded_budget_config().unwrap()
    };
    let total = config.total_bytes;
    let mut h = harness_with_budget(Some(config)).await.unwrap();
    let trickle = futures_util::stream::unfold((), |()| async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        Some((
            Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"A"))),
            (),
        ))
    });
    let started = Instant::now();
    let resp = h
        .client
        .send_request(
            request_with_body(
                HOST,
                "/v1/upload",
                "application/json",
                StreamBody::new(trickle).boxed_unsync(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    assert!(started.elapsed() < Duration::from_secs(4));
    wait_for_available(&h, total).await;
}

#[tokio::test]
async fn http2_one_stalled_session_cannot_starve_another_session() {
    const TOTAL: usize = 4 * 1024 * 1024;
    const SESSION_CAP: usize = 2 * 1024 * 1024;
    let mut config = budget(TOTAL, SESSION_CAP).unwrap();
    config.read_idle = Duration::from_secs(60);
    config.read_deadline = Duration::from_secs(120);
    let h = harness_with_budget(Some(config)).await.unwrap();

    let stall = |client: SendRequest<ReqBody>| {
        let mut client = client;
        tokio::spawn(async move {
            let req = request_with_body(
                HOST,
                "/v1/upload",
                "application/json",
                stalled_body(1500 * 1024),
            )
            .unwrap();
            client.send_request(req).await.map(|resp| resp.status())
        })
    };
    let first = stall(h.client.clone());
    for _ in 0..250 {
        if h.state.mitm_body_budget.available_bytes() <= TOTAL - SESSION_CAP {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        h.state.mitm_body_budget.available_bytes(),
        TOTAL - SESSION_CAP
    );
    let second = tokio::time::timeout(Duration::from_secs(3), stall(h.client.clone()))
        .await
        .expect("a second stalled upload from the same session must be refused, not held");
    assert_eq!(second.unwrap().unwrap(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        h.state.mitm_body_budget.available_bytes(),
        TOTAL - SESSION_CAP
    );

    let token_b = register_session_like(&h.state, "sess-mitm-1", "sess-mitm-2")
        .await
        .unwrap();
    let mut client_b = connect_client(&h.state, h.proxy_addr, &token_b)
        .await
        .unwrap();
    let prompt = "B".repeat(100 * 1024);
    let json = format!(r#"{{"model":"m","messages":[{{"role":"user","content":"{prompt}"}}]}}"#);
    let other = client_b
        .send_request(post(HOST, "/v1/other", "application/json", Bytes::from(json)).unwrap())
        .await
        .unwrap();
    assert_eq!(other.status(), StatusCode::OK);
    assert!(h.state.mitm_body_budget.available_bytes() >= TOTAL - SESSION_CAP);
    first.abort();
}

#[tokio::test]
async fn http2_a_compressed_request_is_charged_for_its_decoded_size() {
    const TOTAL: usize = 100 * 1024;
    let mut h = harness_with_budget(Some(budget(TOTAL, TOTAL).unwrap()))
        .await
        .unwrap();
    let big = gzip_stored(gzip_json_payload().as_bytes());
    assert!(big.len() < TOTAL / 2 + TOTAL / 4);
    let refused = h
        .client
        .send_request(gzip_post("/v1/other", big).unwrap())
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(!refused.headers().contains_key("retry-after"));
    assert_eq!(h.upstream_requests.load(Ordering::SeqCst), 0);
    wait_for_available(&h, TOTAL).await;

    let small = gzip_stored(br#"{"model":"m"}"#);
    let accepted = h
        .client
        .send_request(gzip_post("/v1/other", small).unwrap())
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_eq!(h.upstream_requests.load(Ordering::SeqCst), 1);
    wait_for_available(&h, TOTAL).await;
}

#[tokio::test]
async fn http2_a_gzip_bomb_is_refused_without_reaching_upstream_and_the_budget_recovers() {
    let mut h = harness().await.unwrap();
    let total = h.state.mitm_body_budget.config().total_bytes;
    let bomb = gzip_of_zeros(2 * 1024 * 1024);
    let resp = h
        .client
        .send_request(gzip_post("/v1/other", bomb).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(h.upstream_requests.load(Ordering::SeqCst), 0);
    wait_for_available(&h, total).await;
}

#[tokio::test]
async fn http2_a_compressed_response_is_charged_for_its_decoded_size() {
    const TOTAL: usize = 100 * 1024;
    let mut tight = harness_with_budget(Some(budget(TOTAL, TOTAL).unwrap()))
        .await
        .unwrap();
    let refused = tight
        .client
        .send_request(
            post(
                HOST,
                "/v1/gzip",
                "application/json",
                Bytes::from_static(b"{}"),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::BAD_GATEWAY);
    wait_for_available(&tight, TOTAL).await;

    let mut roomy = harness().await.unwrap();
    let served = roomy
        .client
        .send_request(
            post(
                HOST,
                "/v1/gzip",
                "application/json",
                Bytes::from_static(b"{}"),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(served.status(), StatusCode::OK);
    let body = served.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.len(), gzip_json_payload().len());
}

fn json_pad(len: usize) -> String {
    format!(r#"{{"pad":"{}"}}"#, "A".repeat(len))
}

fn plain_json_2m() -> String {
    json_pad(2 * 1024 * 1024)
}

fn delivery_budget(deadline: Duration) -> TestResult<MitmBudgetConfig> {
    Ok(MitmBudgetConfig {
        response_delivery_deadline: deadline,
        upstream_request_deadline: deadline,
        ..embedded_budget_config()?
    })
}

#[tokio::test]
async fn http2_a_twelve_mebibyte_gzip_json_response_is_served_on_an_idle_proxy() {
    const TOTAL: usize = 30 * 1024 * 1024;
    let tight_session = budget(TOTAL, 13 * 1024 * 1024).unwrap();
    let mut h = harness_with_budget(Some(tight_session)).await.unwrap();
    let total = TOTAL;
    let resp = h
        .client
        .send_request(
            post(
                HOST,
                "/v1/gzip-big",
                "application/json",
                Bytes::from_static(b"{}"),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.len(), GZIP_BIG_RUN + 10);
    wait_for_available(&h, total).await;
}

#[tokio::test]
async fn http2_a_client_that_never_opens_its_window_stays_charged_until_the_deadline_cuts_it() {
    let config = delivery_budget(Duration::from_secs(4)).unwrap();
    let total = config.total_bytes;
    let mut h = harness_with_budget(Some(config)).await.unwrap();
    let resp = h
        .client
        .send_request(
            post(
                HOST,
                "/v1/json-2m",
                "application/json",
                Bytes::from_static(b"{}"),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let unread = resp.into_body();

    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(
        h.state.mitm_body_budget.available_bytes() <= total - 2 * 1024 * 1024,
        "an unflushed response must stay charged, available {}",
        h.state.mitm_body_budget.available_bytes()
    );

    wait_for_available(&h, total).await;
    let cut = tokio::time::timeout(Duration::from_secs(5), unread.collect())
        .await
        .expect("the cut connection must end the stalled read");
    assert!(cut.is_err(), "the response was cut, not delivered");
}

#[tokio::test]
async fn http2_an_upstream_that_never_reads_the_request_is_cut_at_the_upstream_deadline() {
    let config = delivery_budget(Duration::from_secs(4)).unwrap();
    let total = config.total_bytes;
    let h = harness_with_budget(Some(config)).await.unwrap();
    let prompt = "A".repeat(1024 * 1024);
    let json = format!(r#"{{"model":"m","messages":[{{"role":"user","content":"{prompt}"}}]}}"#);
    let mut client = h.client.clone();
    let sent = tokio::spawn(async move {
        client
            .send_request(post(HOST, "/v1/hold", "application/json", Bytes::from(json)).unwrap())
            .await
            .map(|resp| resp.status())
    });

    for _ in 0..400 {
        if h.upstream_requests.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(h.upstream_requests.load(Ordering::SeqCst), 1);
    assert!(
        h.state.mitm_body_budget.available_bytes() <= total - 1024 * 1024,
        "an unflushed request must stay charged, available {}",
        h.state.mitm_body_budget.available_bytes()
    );

    wait_for_available(&h, total).await;
    let outcome = tokio::time::timeout(Duration::from_secs(5), sent)
        .await
        .expect("the client must learn the connection was cut")
        .unwrap();
    assert!(outcome.is_err());
}

#[tokio::test]
async fn http2_a_full_budget_answers_503_with_a_retry_hint_when_the_body_could_fit_later() {
    const TOTAL: usize = 3 * 512 * 1024;
    const SESSION_CAP: usize = 1024 * 1024;
    let mut config = budget(TOTAL, SESSION_CAP).unwrap();
    config.read_idle = Duration::from_secs(60);
    config.read_deadline = Duration::from_secs(120);
    let h = harness_with_budget(Some(config)).await.unwrap();

    let mut holder = h.client.clone();
    let hold = tokio::spawn(async move {
        let stalled = request_with_body(
            HOST,
            "/v1/upload",
            "application/json",
            stalled_body(600 * 1024),
        )
        .unwrap();
        holder.send_request(stalled).await.map(|resp| resp.status())
    });
    for _ in 0..250 {
        if h.state.mitm_body_budget.available_bytes() <= TOTAL - SESSION_CAP {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let token_b = register_session_like(&h.state, "sess-mitm-1", "sess-mitm-2")
        .await
        .unwrap();
    let mut client_b = connect_client(&h.state, h.proxy_addr, &token_b)
        .await
        .unwrap();
    let prompt = "B".repeat(600 * 1024);
    let json = format!(r#"{{"model":"m","messages":[{{"role":"user","content":"{prompt}"}}]}}"#);
    let busy = client_b
        .send_request(post(HOST, "/v1/other", "application/json", Bytes::from(json)).unwrap())
        .await
        .unwrap();
    assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(busy.headers().contains_key("retry-after"));
    hold.abort();
}

#[tokio::test]
async fn http2_a_three_to_one_gzip_response_with_a_raw_body_over_four_mebibytes_is_served() {
    const TOTAL: usize = 64 * 1024 * 1024;
    let tight_session = budget(TOTAL, 17 * 1024 * 1024).unwrap();
    let mut h = harness_with_budget(Some(tight_session)).await.unwrap();
    let (raw, decoded) = gzip_json_run(GZIP_BIG_RUN, 127);
    assert!(
        raw.len() > 4 * 1024 * 1024,
        "raw body is {} bytes",
        raw.len()
    );
    assert_eq!(decoded, GZIP_BIG_RUN + 10);

    let resp = h
        .client
        .send_request(
            post(
                HOST,
                "/v1/gzip-3to1",
                "application/json",
                Bytes::from_static(b"{}"),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.len(), decoded);
    wait_for_available(&h, TOTAL).await;
}

#[tokio::test]
async fn http2_streams_whose_client_stops_reading_stay_charged_and_bounded_until_the_deadline() {
    const STREAMS: usize = 20;
    let config = delivery_budget(Duration::from_secs(8)).unwrap();
    let total = config.total_bytes;
    let flow = config.stream_flow_bytes();
    let window = usize::try_from(config.h2_stream_window).unwrap();
    let mut h = harness_with_budget(Some(config)).await.unwrap();
    FLOOD_BYTES.store(0, Ordering::SeqCst);

    let mut unread = Vec::new();
    for _ in 0..STREAMS {
        let resp = h
            .client
            .send_request(
                post(
                    HOST,
                    "/v1/sse-flood",
                    "application/json",
                    Bytes::from_static(b"{}"),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        unread.push(resp.into_body());
    }

    tokio::time::sleep(Duration::from_millis(700)).await;
    let charged = total - h.state.mitm_body_budget.available_bytes();
    assert!(
        charged >= STREAMS * flow,
        "every open stream must be charged its flow bytes: charged {charged}, wanted {}",
        STREAMS * flow
    );
    assert!(
        charged <= STREAMS * (flow + 2 * 1024 * 1024),
        "inspection buffers of idle SSE streams stay small: charged {charged}"
    );
    let ingested = FLOOD_BYTES.load(Ordering::SeqCst);
    let ceiling = STREAMS * (window + 512 * 1024);
    assert!(
        ingested <= ceiling,
        "flow control must stop the flood: {ingested} bytes pulled, ceiling {ceiling}"
    );

    wait_for_available(&h, total).await;
    for mut body in unread {
        let ended = tokio::time::timeout(Duration::from_secs(5), body.frame())
            .await
            .expect("a cut connection must end every stalled read");
        assert!(!matches!(ended, Some(Ok(_))) || ended.is_some());
    }
}

#[tokio::test]
async fn http2_a_tail_the_client_withholds_stays_charged_and_is_cut_at_the_deadline() {
    let config = delivery_budget(Duration::from_secs(4)).unwrap();
    let total = config.total_bytes;
    let flow = config.stream_flow_bytes();
    let mut h = harness_with_budget(Some(config)).await.unwrap();

    let resp = h
        .client
        .send_request(
            post(
                HOST,
                "/v1/sse-finite",
                "application/json",
                Bytes::from_static(b"{}"),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let whole = FINITE_EVENTS * EVENTS_PER_CHUNK * FLOOD_EVENT.len();
    let withheld = 150 * 1024;
    let mut read = 0usize;
    while read < whole - withheld {
        let frame = body.frame().await.unwrap().unwrap();
        read += frame.data_ref().map_or(0, Bytes::len);
    }

    tokio::time::sleep(Duration::from_millis(700)).await;
    let charged = total - h.state.mitm_body_budget.available_bytes();
    assert!(
        charged >= flow,
        "the queued tail must keep the stream charged: charged {charged}, flow {flow}"
    );

    wait_for_available(&h, total).await;
    let outcome = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(frame) = body.frame().await {
            frame?;
        }
        Ok::<(), hyper::Error>(())
    })
    .await
    .expect("the cut must end the stalled read");
    assert!(outcome.is_err(), "the withheld tail was cut, not delivered");
}

#[tokio::test]
async fn http2_a_sniffed_json_tail_stays_charged_for_its_whole_allocation_until_the_cut() {
    let config = delivery_budget(Duration::from_secs(4)).unwrap();
    let total = config.total_bytes;
    let flow = config.stream_flow_bytes();
    let mut h = harness_with_budget(Some(config)).await.unwrap();

    let resp = h
        .client
        .send_request(
            post(
                HOST,
                "/v1/octet-json-400k",
                "application/json",
                Bytes::from_static(b"{}"),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let unread = resp.into_body();

    tokio::time::sleep(Duration::from_millis(700)).await;
    let charged = total - h.state.mitm_body_budget.available_bytes();
    assert!(
        charged >= flow + 400 * 1024,
        "the whole buffered JSON allocation must stay charged: charged {charged}, flow {flow}"
    );

    wait_for_available(&h, total).await;
    drop(unread);
}

#[tokio::test]
async fn http2_one_session_cannot_use_up_the_tunnel_places_and_is_refused_not_queued() {
    const PER_SESSION: usize = 3;
    let config = MitmBudgetConfig {
        max_tunnels_per_session: PER_SESSION,
        ..embedded_budget_config().unwrap()
    };
    let h = harness_with_budget(Some(config)).await.unwrap();
    let target = format!("{HOST}:443");

    let mut held = Vec::new();
    for _ in 1..PER_SESSION {
        let (reply, tcp) = connect_reply(h.proxy_addr, &target, &h.token)
            .await
            .unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        held.push(tcp);
    }
    let started = Instant::now();
    let (refused, _) = connect_reply(h.proxy_addr, &target, &h.token)
        .await
        .unwrap();
    assert!(refused.starts_with("HTTP/1.1 429"), "{refused}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the refusal must be immediate"
    );

    let token_b = register_session_like(&h.state, "sess-mitm-1", "sess-mitm-2")
        .await
        .unwrap();
    let (other, _keep) = connect_reply(h.proxy_addr, &target, &token_b)
        .await
        .unwrap();
    assert!(
        other.starts_with("HTTP/1.1 200"),
        "another session is not affected: {other}"
    );

    held.pop();
    let mut reopened = false;
    for _ in 0..100 {
        let (reply, _tcp) = connect_reply(h.proxy_addr, &target, &h.token)
            .await
            .unwrap();
        if reply.starts_with("HTTP/1.1 200") {
            reopened = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(reopened, "a closed tunnel must free its place");
}
