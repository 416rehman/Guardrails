// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::routing::post;
use grdr_crypto::SigningKeypair;
use grdr_ports::OrgId;
use tokio::net::TcpListener;
use tower::ServiceExt as _;

use super::wire::fixtures::trace_request;
use crate::auth::{
    AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalIdentity, PrincipalKind,
    ServerSecurityConfig,
};
use crate::routes;
use crate::store::outbox::OutboxWorker;
use crate::store::outbox::bootstrap::open_journal_and_store;
use crate::store::outbox::dispatch::{OutboxDestinationSpec, OutboxSinkKind};
use crate::store::outbox::relay::OtlpSignal;
use crate::store::{AppState, StorageBackend};

const GATEWAY_TOKEN: &str = "otlp-gateway-token";
const READER_TOKEN: &str = "otlp-reader-token";
const PROTOBUF: &str = "application/x-protobuf";
const ALL_SIGNALS: [OtlpSignal; 3] = [OtlpSignal::Traces, OtlpSignal::Logs, OtlpSignal::Metrics];

#[derive(Debug, Clone)]
struct Delivered {
    path: String,
    content_type: String,
    body: Vec<u8>,
}

/// A collector that fails its first `failures` requests with 503 and records the rest.
struct Collector {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Delivered>>>,
}

impl Collector {
    async fn start(failures: u32) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        Self::serve(listener, addr, failures)
    }

    fn serve(listener: TcpListener, addr: SocketAddr, failures: u32) -> Self {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let hits = Arc::new(AtomicU32::new(0));
        let handler = {
            let seen = Arc::clone(&seen);
            move |uri: axum::http::Uri, headers: HeaderMap, body: Bytes| {
                let seen = Arc::clone(&seen);
                let hits = Arc::clone(&hits);
                async move {
                    if hits.fetch_add(1, Ordering::SeqCst) < failures {
                        return StatusCode::SERVICE_UNAVAILABLE;
                    }
                    seen.lock().expect("seen").push(Delivered {
                        path: uri.path().to_owned(),
                        content_type: headers
                            .get(header::CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_owned(),
                        body: body.to_vec(),
                    });
                    StatusCode::OK
                }
            }
        };
        let app = Router::new().fallback(post(handler));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { addr, seen }
    }

    fn delivered(&self) -> Vec<Delivered> {
        self.seen.lock().expect("seen").clone()
    }
}

fn relay_to(addr: SocketAddr, signals: &[OtlpSignal]) -> OutboxDestinationSpec {
    OutboxDestinationSpec {
        destination_id: "team-otel".to_owned(),
        endpoint_url: format!("http://{addr}/otel-token-xyz"),
        host_constraints: Vec::new(),
        sink_kind: OutboxSinkKind::OtlpRelay {
            signals: signals.iter().copied().collect::<BTreeSet<_>>(),
        },
        paused: false,
        feed: Default::default(),
    }
}

fn principal(id: &str, roles: &[&str]) -> PrincipalIdentity {
    PrincipalIdentity {
        principal_id: id.to_owned(),
        tenant_id: DEFAULT_TENANT.to_owned(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::ServiceAccount,
        roles: roles.iter().map(|r| (*r).to_owned()).collect(),
        assurance: ConfirmAssertion::ConfirmedIntent,
    }
}

fn router_for(state: &AppState) -> Router {
    routes::build_console_router_with_security(
        state.clone(),
        None,
        ServerSecurityConfig {
            api_token: Some("console-token".into()),
            operator_token: Some("operator-token".into()),
            principal_tokens: BTreeMap::from([
                (
                    GATEWAY_TOKEN.to_owned(),
                    principal("otel-gateway", &["gateway"]),
                ),
                (
                    READER_TOKEN.to_owned(),
                    principal("reader", &["provider-reader"]),
                ),
            ]),
            ..Default::default()
        },
    )
}

fn org() -> OrgId {
    OrgId::new(DEFAULT_TENANT).expect("org")
}

async fn send(
    router: &Router,
    path: &str,
    token: &str,
    content_type: &str,
    extra: &[(&str, &str)],
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::post(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, content_type);
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let response = router
        .clone()
        .oneshot(builder.body(Body::from(body)).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, bytes.to_vec())
}

/// A gzip stream made of stored (uncompressed) deflate blocks, which every gzip reader accepts.
fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    let mut blocks = data.chunks(usize::from(u16::MAX)).peekable();
    if blocks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(block) = blocks.next() {
        let len = u16::try_from(block.len()).expect("block fits");
        out.push(u8::from(blocks.peek().is_none()));
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(block);
    }
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&u32::try_from(data.len()).expect("small body").to_le_bytes());
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

async fn drain_until_delivered(worker: &OutboxWorker, collector: &Collector, want: usize) {
    for _ in 0..40 {
        worker.drain_once().await.expect("drain");
        if collector.delivered().len() >= want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
}

#[tokio::test]
async fn protobuf_traces_reach_the_collector_unchanged_and_are_counted() {
    let collector = Collector::start(0).await;
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    worker
        .register_local_destination(&org(), relay_to(collector.addr, &ALL_SIGNALS))
        .expect("register");
    let router = router_for(&state);
    let body = trace_request(&[&[2, 1], &[3]]);

    let (status, reply) = send(
        &router,
        "/v1/traces",
        GATEWAY_TOKEN,
        PROTOBUF,
        &[],
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(reply.is_empty(), "an empty ExportTraceServiceResponse");

    let summary = worker.drain_once().await.expect("drain");
    assert_eq!(summary.delivered, 1, "{summary:?}");
    let delivered = collector.delivered();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].path, "/otel-token-xyz/v1/traces");
    assert_eq!(delivered[0].content_type, PROTOBUF);
    assert_eq!(
        delivered[0].body, body,
        "the batch is forwarded byte for byte"
    );

    let status = state.otlp_fanout_status(DEFAULT_TENANT).await;
    assert!(status.enabled);
    assert_eq!(status.accepted_spans_24h, 6);
    assert_eq!(
        status.downstream_targets,
        vec![format!("http://{}", collector.addr)]
    );
}

#[tokio::test]
async fn json_logs_and_metrics_are_relayed_to_their_own_paths() {
    let collector = Collector::start(0).await;
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    worker
        .register_local_destination(&org(), relay_to(collector.addr, &ALL_SIGNALS))
        .expect("register");
    let router = router_for(&state);
    for (path, body) in [
        (
            "/v1/logs",
            br#"{"resourceLogs":[{"scopeLogs":[]}]}"#.to_vec(),
        ),
        ("/v1/metrics", br#"{"resourceMetrics":[]}"#.to_vec()),
    ] {
        let (status, reply) =
            send(&router, path, GATEWAY_TOKEN, "application/json", &[], body).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(reply, b"{}");
    }
    drain_until_delivered(&worker, &collector, 2).await;
    let paths: BTreeSet<String> = collector.delivered().into_iter().map(|d| d.path).collect();
    assert_eq!(
        paths,
        BTreeSet::from([
            "/otel-token-xyz/v1/logs".to_owned(),
            "/otel-token-xyz/v1/metrics".to_owned()
        ])
    );
    assert_eq!(
        state
            .otlp_fanout_status(DEFAULT_TENANT)
            .await
            .accepted_spans_24h,
        0,
        "only trace spans are counted"
    );
}

#[tokio::test]
async fn a_compressed_body_is_unpacked_before_it_is_forwarded() {
    let collector = Collector::start(0).await;
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    worker
        .register_local_destination(&org(), relay_to(collector.addr, &[OtlpSignal::Traces]))
        .expect("register");
    let router = router_for(&state);
    let body = trace_request(&[&[4]]);
    let (status, reply) = send(
        &router,
        "/v1/traces",
        GATEWAY_TOKEN,
        PROTOBUF,
        &[("content-encoding", "gzip")],
        gzip_stored(&body),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply)
    );
    drain_until_delivered(&worker, &collector, 1).await;
    assert_eq!(collector.delivered()[0].body, body);
    assert_eq!(
        state
            .otlp_fanout_status(DEFAULT_TENANT)
            .await
            .accepted_spans_24h,
        4
    );
}

#[tokio::test]
async fn nothing_is_accepted_or_counted_while_no_collector_is_declared() {
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let router = router_for(&state);
    let (status, _) = send(
        &router,
        "/v1/traces",
        GATEWAY_TOKEN,
        PROTOBUF,
        &[],
        trace_request(&[&[5]]),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let status = state.otlp_fanout_status(DEFAULT_TENANT).await;
    assert!(!status.enabled, "no collector, so fan-out reads as off");
    assert_eq!(status.accepted_spans_24h, 0);
    assert!(status.downstream_targets.is_empty());
}

#[tokio::test]
async fn a_collector_that_takes_other_signals_refuses_this_one() {
    let collector = Collector::start(0).await;
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    OutboxWorker::for_app_state(&state)
        .expect("worker")
        .register_local_destination(&org(), relay_to(collector.addr, &[OtlpSignal::Logs]))
        .expect("register");
    let router = router_for(&state);
    let (status, _) = send(
        &router,
        "/v1/traces",
        GATEWAY_TOKEN,
        PROTOBUF,
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_operator_can_turn_telemetry_export_off() {
    let collector = Collector::start(0).await;
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    OutboxWorker::for_app_state(&state)
        .expect("worker")
        .register_local_destination(&org(), relay_to(collector.addr, &ALL_SIGNALS))
        .expect("register");
    state.inner.write().await.otlp_config.enabled = false;
    let router = router_for(&state);
    let (status, _) = send(
        &router,
        "/v1/traces",
        GATEWAY_TOKEN,
        PROTOBUF,
        &[],
        trace_request(&[&[1]]),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let shown = state.otlp_fanout_status(DEFAULT_TENANT).await;
    assert!(!shown.enabled);
    assert_eq!(shown.accepted_spans_24h, 0);
}

#[tokio::test]
async fn bad_requests_are_refused_without_queueing_or_counting() {
    let collector = Collector::start(0).await;
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    worker
        .register_local_destination(&org(), relay_to(collector.addr, &ALL_SIGNALS))
        .expect("register");
    let router = router_for(&state);

    let truncated = {
        let mut body = trace_request(&[&[1]]);
        body.pop();
        body
    };
    for (path, token, content_type, extra, body, want) in [
        (
            "/v1/traces",
            GATEWAY_TOKEN,
            PROTOBUF,
            vec![],
            truncated,
            StatusCode::BAD_REQUEST,
        ),
        (
            "/v1/traces",
            GATEWAY_TOKEN,
            "text/plain",
            vec![],
            b"x".to_vec(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/v1/traces",
            GATEWAY_TOKEN,
            "application/json",
            vec![],
            b"[]".to_vec(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/v1/traces",
            GATEWAY_TOKEN,
            PROTOBUF,
            vec![("content-encoding", "gzip")],
            b"not gzip".to_vec(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/v1/traces",
            GATEWAY_TOKEN,
            PROTOBUF,
            vec![("content-encoding", "compress")],
            trace_request(&[&[1]]),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/v1/traces",
            READER_TOKEN,
            PROTOBUF,
            vec![],
            trace_request(&[&[1]]),
            StatusCode::FORBIDDEN,
        ),
        (
            "/v1/traces",
            "wrong-token",
            PROTOBUF,
            vec![],
            trace_request(&[&[1]]),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let (status, _) = send(&router, path, token, content_type, &extra, body).await;
        assert_eq!(status, want, "{path} {token} {content_type}");
    }
    let summary = worker.drain_once().await.expect("drain");
    assert_eq!(summary.processed, 0, "nothing was queued: {summary:?}");
    assert!(collector.delivered().is_empty());
    assert_eq!(
        state
            .otlp_fanout_status(DEFAULT_TENANT)
            .await
            .accepted_spans_24h,
        0
    );
}

#[tokio::test]
async fn a_batch_sent_twice_is_delivered_once() {
    let collector = Collector::start(0).await;
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    worker
        .register_local_destination(&org(), relay_to(collector.addr, &[OtlpSignal::Traces]))
        .expect("register");
    let router = router_for(&state);
    let body = trace_request(&[&[1]]);
    for _ in 0..2 {
        let (status, _) = send(
            &router,
            "/v1/traces",
            GATEWAY_TOKEN,
            PROTOBUF,
            &[],
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    worker.drain_once().await.expect("drain");
    worker.drain_once().await.expect("drain again");
    assert_eq!(collector.delivered().len(), 1);
}

#[tokio::test]
async fn a_collector_outage_delays_the_batch_instead_of_losing_it() {
    let collector = Collector::start(2).await;
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    worker
        .register_local_destination(&org(), relay_to(collector.addr, &[OtlpSignal::Traces]))
        .expect("register");
    let router = router_for(&state);
    let body = trace_request(&[&[1]]);
    let (status, _) = send(
        &router,
        "/v1/traces",
        GATEWAY_TOKEN,
        PROTOBUF,
        &[],
        body.clone(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "accepted while the collector is down"
    );

    let first = worker.drain_once().await.expect("first drain");
    assert_eq!((first.retried, first.delivered), (1, 0), "{first:?}");
    assert!(collector.delivered().is_empty());

    drain_until_delivered(&worker, &collector, 1).await;
    let delivered = collector.delivered();
    assert_eq!(delivered.len(), 1, "delivered once the collector recovered");
    assert_eq!(delivered[0].body, body);
}

#[tokio::test]
async fn a_queued_batch_survives_a_restart_and_is_delivered_when_the_collector_returns() {
    let dir =
        std::env::temp_dir().join(format!("grdr-otlp-relay-{}", uuid::Uuid::now_v7().simple()));
    let backend = StorageBackend::Disk(dir.clone());
    let key = SigningKeypair::generate().expect("key");
    let closed = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = closed.local_addr().expect("addr");
    let body = trace_request(&[&[3]]);

    {
        let state = AppState::init(backend.clone(), false).expect("state");
        let (journal, store) = open_journal_and_store(&backend).expect("open");
        let first = OutboxWorker::new("relay-1".to_owned(), journal, Arc::new(store), key.clone())
            .expect("worker");
        drop(closed);
        first
            .register_local_destination(&org(), relay_to(addr, &[OtlpSignal::Traces]))
            .expect("register");
        let batch = crate::store::outbox::relay::RelayedBatch::new(
            OtlpSignal::Traces,
            crate::store::outbox::relay::OtlpEncoding::Protobuf,
            &body,
        );
        first
            .enqueue_dispatch(
                "team-otel",
                "batch-1",
                DEFAULT_TENANT,
                crate::store::outbox::dispatch::OutboxDispatchPayload::OtlpRelay(batch),
            )
            .expect("enqueue");
        let summary = first.drain_once().await.expect("drain while offline");
        assert_eq!((summary.retried, summary.delivered), (1, 0), "{summary:?}");
        drop(first);
        drop(state);
    }

    let collector = {
        let listener = TcpListener::bind(addr).await.expect("rebind the same port");
        Collector::serve(listener, addr, 0)
    };
    let (journal, store) = open_journal_and_store(&backend).expect("reopen");
    let second = OutboxWorker::new("relay-2".to_owned(), journal, Arc::new(store), key)
        .expect("restarted worker");
    second
        .register_local_destination(&org(), relay_to(addr, &[OtlpSignal::Traces]))
        .expect("register again");
    drain_until_delivered(&second, &collector, 1).await;
    let delivered = collector.delivered();
    assert_eq!(
        delivered.len(),
        1,
        "the queued batch was delivered after the restart"
    );
    assert_eq!(delivered[0].body, body);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn json_batches_keep_their_json_content_type() {
    let collector = Collector::start(0).await;
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    worker
        .register_local_destination(&org(), relay_to(collector.addr, &[OtlpSignal::Traces]))
        .expect("register");
    let router = router_for(&state);
    let body = br#"{"resourceSpans":[{"scopeSpans":[{"spans":[{},{}]}]}]}"#.to_vec();
    let (status, _) = send(
        &router,
        "/v1/traces",
        GATEWAY_TOKEN,
        "application/json; charset=utf-8",
        &[],
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    drain_until_delivered(&worker, &collector, 1).await;
    let delivered = collector.delivered();
    assert_eq!(delivered[0].content_type, "application/json");
    assert_eq!(delivered[0].body, body);
    assert_eq!(
        state
            .otlp_fanout_status(DEFAULT_TENANT)
            .await
            .accepted_spans_24h,
        2
    );
}
