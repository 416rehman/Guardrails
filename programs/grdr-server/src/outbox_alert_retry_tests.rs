// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::routing::post;
use grdr_integrations::manifest::SecretRef;
use grdr_integrations::notifications::{
    ChatButtonPolicy, NotificationAlert, NotificationChannelKind, QuietHoursPolicy,
};
use grdr_model::{ApprovalGrade, FindingClass};
use grdr_ports::OrgId;
use jiff::Timestamp;
use tokio::net::TcpListener;

use super::OutboxWorker;
use super::dispatch::{OutboxDestinationSpec, OutboxDispatchPayload};
use super::sink_spec::SinkSpec;
use crate::store::{AppState, StorageBackend};

const CHANNELS: [(&str, NotificationChannelKind); 4] = [
    ("slack", NotificationChannelKind::Slack),
    ("teams", NotificationChannelKind::Teams),
    ("pagerduty", NotificationChannelKind::PagerDuty),
    ("alertmanager", NotificationChannelKind::Alertmanager),
];
const ROUTING_KEY_SECRET: &str = "pagerduty_routing_key";
const BACKOFF_SETTLE: Duration = Duration::from_millis(1_300);

struct Stub {
    addr: SocketAddr,
    hits: Arc<BTreeMap<&'static str, AtomicU32>>,
}

impl Stub {
    fn hits(&self, name: &str) -> u32 {
        self.hits.get(name).map_or(0, |n| n.load(Ordering::SeqCst))
    }
}

enum RetryHeader {
    None,
    Seconds(&'static str),
    HttpDateDeltaSecs(i64),
}

/// One route per channel. Each answers `first` on its first call, then 202.
async fn serve_stub(first: StatusCode, retry_after: RetryHeader) -> Stub {
    let hits: Arc<BTreeMap<&'static str, AtomicU32>> = Arc::new(
        CHANNELS
            .iter()
            .map(|(name, _)| (*name, AtomicU32::new(0)))
            .collect(),
    );
    let retry_after = Arc::new(retry_after);
    let mut app = Router::new();
    for (name, _) in CHANNELS {
        let hits = Arc::clone(&hits);
        let retry_after = Arc::clone(&retry_after);
        app = app.route(
            &format!("/{name}"),
            post(move || {
                let hits = Arc::clone(&hits);
                let retry_after = Arc::clone(&retry_after);
                async move {
                    let seen = hits
                        .get(name)
                        .map_or(0, |n| n.fetch_add(1, Ordering::SeqCst));
                    let mut headers = HeaderMap::new();
                    if seen > 0 {
                        return (StatusCode::ACCEPTED, headers, "ok");
                    }
                    match *retry_after {
                        RetryHeader::None => {}
                        RetryHeader::Seconds(wait) => {
                            headers.insert("retry-after", HeaderValue::from_static(wait));
                        }
                        RetryHeader::HttpDateDeltaSecs(delta) => {
                            let now = Timestamp::now();
                            let later = now
                                .checked_add(jiff::SignedDuration::from_secs(delta))
                                .expect("later");
                            let date = now.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string();
                            let retry = later.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string();
                            headers.insert("date", HeaderValue::from_str(&date).expect("date"));
                            headers.insert(
                                "retry-after",
                                HeaderValue::from_str(&retry).expect("retry-after"),
                            );
                        }
                    }
                    (first, headers, "answer")
                }
            }),
        );
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Stub { addr, hits }
}

fn alert(alert_id: &str) -> NotificationAlert {
    NotificationAlert {
        alert_id: alert_id.to_owned(),
        finding_class: FindingClass::Threat,
        severity_label: "high".to_owned(),
        title: "Threat".to_owned(),
        untrusted_summary: "details".to_owned(),
        console_url: "https://console.invalid/f/1".to_owned(),
        rule_id: "r1".to_owned(),
        rule_min_grade: ApprovalGrade::G1,
        author_principal_id: "u1".to_owned(),
        created_at: Timestamp::UNIX_EPOCH,
    }
}

fn register_alert_destinations(worker: &OutboxWorker, org: &OrgId, stub: &Stub) {
    worker
        .set_org_secret(org, ROUTING_KEY_SECRET, "routing-key".to_owned())
        .expect("secret");
    for (name, channel) in CHANNELS {
        let routing_key_secret =
            (channel == NotificationChannelKind::PagerDuty).then(|| SecretRef {
                key: ROUTING_KEY_SECRET.to_owned(),
                store: "env".to_owned(),
            });
        worker
            .register_local_destination(
                org,
                OutboxDestinationSpec {
                    destination_id: name.to_owned(),
                    endpoint_url: format!("http://{}/{name}", stub.addr),
                    host_constraints: Vec::new(),
                    sink_kind: SinkSpec::notification(channel, routing_key_secret, None),
                    paused: false,
                    feed: Default::default(),
                },
            )
            .expect("register");
        worker
            .enqueue_dispatch(
                name,
                &format!("alert-{name}"),
                org.as_str(),
                OutboxDispatchPayload::Notification {
                    alert: alert(&format!("alert-{name}")),
                    buttons: ChatButtonPolicy {
                        buttons_enabled: false,
                    },
                    quiet: QuietHoursPolicy {
                        enabled: false,
                        start_hour_utc: 0,
                        end_hour_utc: 0,
                        bypass_for_tamper: false,
                    },
                    brand_name: "Guardrails".to_owned(),
                },
            )
            .expect("enqueue");
    }
}

fn worker_for(org_name: &str) -> (Arc<OutboxWorker>, OrgId) {
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    (worker, OrgId::new(org_name).expect("org"))
}

#[tokio::test]
async fn chat_and_paging_alerts_are_retried_after_a_rate_limit() {
    let stub = serve_stub(StatusCode::TOO_MANY_REQUESTS, RetryHeader::Seconds("1")).await;
    let (worker, org) = worker_for("org_alert_429");
    register_alert_destinations(&worker, &org, &stub);

    let first = worker.drain_once().await.expect("drain 1");
    assert_eq!((first.retried, first.dead_lettered), (4, 0), "{first:?}");
    tokio::time::sleep(BACKOFF_SETTLE).await;
    let second = worker.drain_once().await.expect("drain 2");
    assert_eq!(
        (second.delivered, second.dead_lettered),
        (4, 0),
        "{second:?}"
    );
    for (name, _) in CHANNELS {
        assert_eq!(stub.hits(name), 2, "{name}");
    }
}

#[tokio::test]
async fn chat_and_paging_alerts_are_retried_after_too_early() {
    let stub = serve_stub(StatusCode::TOO_EARLY, RetryHeader::None).await;
    let (worker, org) = worker_for("org_alert_425");
    register_alert_destinations(&worker, &org, &stub);

    let first = worker.drain_once().await.expect("drain 1");
    assert_eq!((first.retried, first.dead_lettered), (4, 0), "{first:?}");
    tokio::time::sleep(BACKOFF_SETTLE).await;
    let second = worker.drain_once().await.expect("drain 2");
    assert_eq!(
        (second.delivered, second.dead_lettered),
        (4, 0),
        "{second:?}"
    );
    for (name, _) in CHANNELS {
        assert_eq!(stub.hits(name), 2, "{name}");
    }
}

#[tokio::test]
async fn chat_and_paging_alerts_are_retried_after_an_outage() {
    let stub = serve_stub(StatusCode::SERVICE_UNAVAILABLE, RetryHeader::None).await;
    let (worker, org) = worker_for("org_alert_503");
    register_alert_destinations(&worker, &org, &stub);

    let first = worker.drain_once().await.expect("drain 1");
    assert_eq!((first.retried, first.dead_lettered), (4, 0), "{first:?}");
    tokio::time::sleep(BACKOFF_SETTLE).await;
    let second = worker.drain_once().await.expect("drain 2");
    assert_eq!(second.delivered, 4, "{second:?}");
    for (name, _) in CHANNELS {
        assert_eq!(stub.hits(name), 2, "{name}");
    }
}

#[tokio::test]
async fn a_bad_alert_request_goes_to_dead_letter_on_the_first_attempt() {
    let stub = serve_stub(StatusCode::BAD_REQUEST, RetryHeader::None).await;
    let (worker, org) = worker_for("org_alert_400");
    register_alert_destinations(&worker, &org, &stub);

    let first = worker.drain_once().await.expect("drain");
    assert_eq!((first.retried, first.dead_lettered), (0, 4), "{first:?}");
    for (name, _) in CHANNELS {
        assert_eq!(stub.hits(name), 1, "{name}");
        assert_eq!(worker.snapshot_destination(&org, name).dead_letter_count, 1);
    }
}

#[tokio::test]
async fn retry_after_holds_the_alert_back_for_the_time_asked() {
    let stub = serve_stub(StatusCode::TOO_MANY_REQUESTS, RetryHeader::Seconds("2")).await;
    let (worker, org) = worker_for("org_alert_retry_after");
    register_alert_destinations(&worker, &org, &stub);

    let first = worker.drain_once().await.expect("drain 1");
    assert_eq!(first.retried, 4, "{first:?}");
    tokio::time::sleep(BACKOFF_SETTLE).await;
    let early = worker.drain_once().await.expect("drain early");
    assert_eq!(early.processed, 0, "retried before Retry-After: {early:?}");
    assert_eq!(stub.hits("slack"), 1);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let late = worker.drain_once().await.expect("drain late");
    assert_eq!(late.delivered, 4, "{late:?}");
}

#[tokio::test]
async fn retry_after_http_date_holds_the_alert_back_until_the_date() {
    let stub = serve_stub(
        StatusCode::TOO_MANY_REQUESTS,
        RetryHeader::HttpDateDeltaSecs(2),
    )
    .await;
    let (worker, org) = worker_for("org_alert_retry_after_date");
    register_alert_destinations(&worker, &org, &stub);

    let first = worker.drain_once().await.expect("drain 1");
    assert_eq!(first.retried, 4, "{first:?}");
    tokio::time::sleep(BACKOFF_SETTLE).await;
    let early = worker.drain_once().await.expect("drain early");
    assert_eq!(early.processed, 0, "retried before Retry-After: {early:?}");
    assert_eq!(stub.hits("slack"), 1);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let late = worker.drain_once().await.expect("drain late");
    assert_eq!(late.delivered, 4, "{late:?}");
}
