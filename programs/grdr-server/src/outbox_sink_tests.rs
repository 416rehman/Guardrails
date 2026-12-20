// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_export::signatures::{
    DEFAULT_WEBHOOK_TOLERANCE_SECS, WebhookSigningScheme, verify_standard_webhook_hmac,
};
use grdr_integrations::manifest::SecretRef;
use grdr_integrations::notifications::{NotificationSigningKeyRef, NotificationSigningKeys};
use grdr_ports::OrgId;
use jiff::Timestamp;
use serde_json::json;
use tokio::net::TcpListener;

use super::OutboxWorker;
use super::dispatch::{OutboxDestinationSpec, OutboxDispatchPayload};
use super::sink_auth::SinkAuth;
use super::sink_registry::{register_sink_manifests_text, sink_manifest};
use super::sink_spec::{SinkSettings, SinkSpec};
use crate::store::{AppState, StorageBackend};

const SECRET_VALUE: &str = "s3cr3t-value-0042";

type Request = (BTreeMap<String, String>, String);

#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<Request>>>);

impl Seen {
    fn all(&self) -> Vec<Request> {
        self.0.lock().expect("lock").clone()
    }
}

fn header_map(headers: &HeaderMap) -> BTreeMap<String, String> {
    headers
        .iter()
        .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_owned())))
        .collect()
}

async fn serve(app: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn receiver(status: StatusCode) -> (SocketAddr, Seen) {
    let seen = Seen::default();
    let log = seen.clone();
    let app = Router::new().route(
        "/in",
        post(move |headers: HeaderMap, body: String| {
            let log = log.clone();
            async move {
                log.0
                    .lock()
                    .expect("lock")
                    .push((header_map(&headers), body));
                status
            }
        }),
    );
    (serve(app).await, seen)
}

fn secret(key: &str) -> SecretRef {
    SecretRef {
        key: key.to_owned(),
        store: "env".to_owned(),
    }
}

fn destination(addr: SocketAddr, sink: SinkSpec) -> OutboxDestinationSpec {
    OutboxDestinationSpec {
        destination_id: "sink".to_owned(),
        endpoint_url: format!("http://{addr}/in"),
        host_constraints: Vec::new(),
        sink_kind: sink,
        paused: false,
        feed: Default::default(),
    }
}

fn worker_for(org: &str) -> (Arc<OutboxWorker>, OrgId) {
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    (worker, OrgId::new(org).expect("org"))
}

fn no_envelopes() -> OutboxDispatchPayload {
    OutboxDispatchPayload::ExportEnvelopes {
        envelopes: Vec::new(),
    }
}

async fn deliver_one(
    org_name: &str,
    sink: SinkSpec,
    status: StatusCode,
    payload: OutboxDispatchPayload,
) -> (Seen, Arc<OutboxWorker>, OrgId) {
    let (addr, seen) = receiver(status).await;
    let (worker, org) = worker_for(org_name);
    worker
        .register_local_destination(&org, destination(addr, sink))
        .expect("register");
    worker
        .set_org_secret(&org, "cred", SECRET_VALUE.to_owned())
        .expect("secret");
    worker
        .enqueue_dispatch("sink", "dedup-1", org.as_str(), payload)
        .expect("enqueue");
    worker.drain_once().await.expect("drain");
    (seen, worker, org)
}

#[tokio::test]
async fn a_sink_kind_registered_at_run_time_delivers_with_no_code_change() {
    register_sink_manifests_text(
        r#"
        [[sink]]
        kind = "runtime_otlp_vendor"
        transport = "http_post"
        codec = "otlp_json"
        response = "otlp_partial_success"
        streams = ["decision"]

        [sink.headers]
        x-vendor-region = "eu1"

        [sink.auth]
        schemes = ["header"]
        "#,
    )
    .expect("register manifest");
    let spec: SinkSpec = serde_json::from_value(json!({
        "kind": "runtime_otlp_vendor",
        "auth": {"scheme": "header", "name": "X-Vendor-Key", "secret_ref": {"key": "cred", "store": "env"}},
    }))
    .expect("destination sink");

    let (seen, worker, org) =
        deliver_one("org_runtime_kind", spec, StatusCode::OK, no_envelopes()).await;

    assert_eq!(worker.snapshot_destination(&org, "sink").delivered_count, 1);
    let requests = seen.all();
    let (headers, body) = requests.first().expect("one request");
    assert_eq!(
        headers.get("x-vendor-key").map(String::as_str),
        Some(SECRET_VALUE)
    );
    assert_eq!(
        headers.get("x-vendor-region").map(String::as_str),
        Some("eu1")
    );
    assert!(body.contains("resourceLogs"), "{body}");
}

#[tokio::test]
async fn an_elastic_destination_sends_its_api_key_and_an_otlp_destination_its_header() {
    let bulk = SinkSpec::elastic_bulk("grdr").with_auth(SinkAuth::ApiKey {
        secret_ref: secret("cred"),
    });
    let (seen, ..) = deliver_one(
        "org_elastic_key",
        bulk,
        StatusCode::OK,
        OutboxDispatchPayload::ElasticBulk {
            ndjson_body: "{\"index\":{}}\n{}\n".to_owned(),
        },
    )
    .await;
    let requests = seen.all();
    let (headers, _) = requests.first().expect("elastic request");
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some(format!("ApiKey {SECRET_VALUE}").as_str())
    );

    let otlp = SinkSpec::otlp_http_json().with_auth(SinkAuth::Header {
        name: "x-honeycomb-team".to_owned(),
        secret_ref: secret("cred"),
    });
    let (seen, ..) = deliver_one("org_otlp_header", otlp, StatusCode::OK, no_envelopes()).await;
    let requests = seen.all();
    let (headers, _) = requests.first().expect("otlp request");
    assert_eq!(
        headers.get("x-honeycomb-team").map(String::as_str),
        Some(SECRET_VALUE)
    );
}

#[tokio::test]
async fn basic_and_bearer_schemes_build_their_authorization_header() {
    let basic = SinkSpec::otlp_http_json().with_auth(SinkAuth::Basic {
        username: "ingest".to_owned(),
        secret_ref: secret("cred"),
    });
    let (seen, ..) = deliver_one("org_basic", basic, StatusCode::OK, no_envelopes()).await;
    let expected = format!(
        "Basic {}",
        STANDARD.encode(format!("ingest:{SECRET_VALUE}"))
    );
    assert_eq!(
        seen.all()[0].0.get("authorization").map(String::as_str),
        Some(expected.as_str())
    );

    let bearer = SinkSpec::otlp_http_json().with_auth(SinkAuth::Bearer {
        secret_ref: secret("cred"),
    });
    let (seen, ..) = deliver_one("org_bearer", bearer, StatusCode::OK, no_envelopes()).await;
    assert_eq!(
        seen.all()[0].0.get("authorization").map(String::as_str),
        Some(format!("Bearer {SECRET_VALUE}").as_str())
    );
}

#[tokio::test]
async fn a_credential_never_reaches_the_route_fingerprint_the_record_or_the_error() {
    let sink = SinkSpec::elastic_bulk("grdr").with_auth(SinkAuth::ApiKey {
        secret_ref: secret("cred"),
    });
    let (_, worker, org) = deliver_one(
        "org_secret_leak",
        sink.clone(),
        StatusCode::BAD_REQUEST,
        OutboxDispatchPayload::ElasticBulk {
            ndjson_body: "{\"index\":{}}\n{}\n".to_owned(),
        },
    )
    .await;
    let dead = serde_json::to_string(&worker.list_dead_letters(&org)).expect("encode");
    assert!(!dead.is_empty() && !dead.contains(SECRET_VALUE), "{dead}");
    let snapshot = worker.snapshot_destination(&org, "sink");
    assert!(
        !format!("{snapshot:?}").contains(SECRET_VALUE),
        "{snapshot:?}"
    );

    let addr: SocketAddr = "127.0.0.1:9".parse().expect("addr");
    let base = destination(addr, sink.clone()).route_fingerprint();
    let other_secret = destination(
        addr,
        sink.clone().with_auth(SinkAuth::ApiKey {
            secret_ref: secret("another-credential"),
        }),
    );
    assert_eq!(other_secret.route_fingerprint(), base);
    assert!(
        !serde_json::to_string(&other_secret)
            .expect("encode")
            .contains(SECRET_VALUE)
    );
    let other_scheme = destination(
        addr,
        sink.with_auth(SinkAuth::Bearer {
            secret_ref: secret("cred"),
        }),
    );
    assert_ne!(other_scheme.route_fingerprint(), base);
}

#[test]
fn headers_the_transport_owns_are_refused_at_registration() {
    let addr: SocketAddr = "127.0.0.1:9".parse().expect("addr");
    for name in [
        "Host",
        "webhook-signature",
        "Webhook-Id",
        "Content-Length",
        "transfer-encoding",
        "proxy-authorization",
        "bad header",
    ] {
        let sink = SinkSpec::otlp_http_json().with_auth(SinkAuth::Header {
            name: name.to_owned(),
            secret_ref: secret("cred"),
        });
        assert!(
            destination(addr, sink).validate().is_err(),
            "{name} was accepted"
        );
    }
    let fixed = register_sink_manifests_text(
        r#"
        [[sink]]
        kind = "fixed_header_refused"
        transport = "http_post"
        codec = "otlp_json"
        [sink.headers]
        webhook-signature = "forged"
        [sink.auth]
        schemes = ["none"]
        "#,
    );
    assert!(fixed.is_err());
}

#[test]
fn a_destination_must_match_its_kinds_declaration() {
    let addr: SocketAddr = "127.0.0.1:9".parse().expect("addr");
    let splunk = SinkSpec::splunk_hec(secret("cred"), "main", false);
    assert!(destination(addr, splunk.clone()).validate().is_ok());
    let wrong_auth = splunk.clone().with_auth(SinkAuth::ApiKey {
        secret_ref: secret("cred"),
    });
    assert!(destination(addr, wrong_auth).validate().is_err());
    let no_index = splunk.clone().with_settings(SinkSettings::default());
    assert!(destination(addr, no_index).validate().is_err());
    let extra = splunk.with_settings(SinkSettings {
        index: Some("main".to_owned()),
        port: Some(514),
        ..SinkSettings::default()
    });
    assert!(destination(addr, extra).validate().is_err());
    let unknown = SinkSpec::of("no_such_kind");
    let err = destination(addr, unknown)
        .validate()
        .expect_err("unknown kind");
    assert!(err.message.contains("no_such_kind"), "{}", err.message);
    assert!(err.next_step.contains("splunk_hec"), "{}", err.next_step);
}

#[test]
fn unknown_settings_are_refused_when_a_destination_is_read() {
    assert!(
        serde_json::from_value::<SinkSpec>(json!({"kind": "webhook_ed25519", "bogus": 1})).is_err()
    );
    let spec: SinkSpec = serde_json::from_value(json!({
        "kind": "splunk_hec",
        "index": "main",
        "useACK": true,
        "auth": {"scheme": "bearer", "secret_ref": {"key": "k", "store": "env"}},
    }))
    .expect("alias");
    assert_eq!(spec.settings.use_ack, Some(true));
    let round_trip: SinkSpec =
        serde_json::from_str(&serde_json::to_string(&spec).expect("encode")).expect("decode");
    assert_eq!(round_trip, spec);
}

#[test]
fn a_declared_kind_cannot_replace_a_built_in_or_differ_from_itself() {
    let clash = r#"
        [[sink]]
        kind = "splunk_hec"
        transport = "http_post"
        codec = "otlp_json"
        [sink.auth]
        schemes = ["none"]
    "#;
    assert!(register_sink_manifests_text(clash).is_err());
    let first = r#"
        [[sink]]
        kind = "declared_twice"
        transport = "http_post"
        codec = "otlp_json"
        [sink.auth]
        schemes = ["none"]
    "#;
    register_sink_manifests_text(first).expect("first");
    register_sink_manifests_text(first).expect("the same declaration again");
    let changed = first.replace("otlp_json", "otlp_protobuf");
    assert!(register_sink_manifests_text(&changed).is_err());
}

#[test]
fn a_manifest_must_fit_its_transport() {
    for body in [
        "transport = \"http_post\"\ncodec = \"syslog_cef\"\n[sink.auth]\nschemes = [\"none\"]",
        "transport = \"http_post\"\n[sink.auth]\nschemes = [\"none\"]",
        "transport = \"syslog\"\ncodec = \"syslog_cef\"\n[sink.auth]\nschemes = [\"bearer\"]",
        "transport = \"http_post\"\ncodec = \"otlp_json\"\n[sink.auth]\nschemes = []",
        "transport = \"http_post\"\ncodec = \"otlp_json\"\nacknowledgement = \"splunk_indexer\"\n[sink.auth]\nschemes = [\"none\"]",
        "transport = \"http_post\"\ncodec = \"otlp_json\"\nrequired_settings = [\"index\"]\n[sink.auth]\nschemes = [\"none\"]",
        "transport = \"http_post\"\ncodec = \"otlp_json\"\n[sink.auth]\nschemes = [\"none\"]\nauthorization_word = \"Token\"",
        "transport = \"http_post\"\ncodec = \"otlp_json\"\nfeed_preferences = \"email\"\n[sink.auth]\nschemes = [\"none\"]",
    ] {
        let text = format!("[[sink]]\nkind = \"misfit_kind\"\n{body}\n");
        assert!(register_sink_manifests_text(&text).is_err(), "{body}");
    }
    assert!(sink_manifest("misfit_kind").is_err());
}

#[tokio::test]
async fn sentinel_logs_authenticate_with_one_cached_client_credentials_token() {
    let token_calls = Arc::new(AtomicUsize::new(0));
    let token_forms: Arc<Mutex<Vec<String>>> = Arc::default();
    let (calls, forms) = (Arc::clone(&token_calls), Arc::clone(&token_forms));
    let ingestion = Seen::default();
    let log = ingestion.clone();
    let app = Router::new()
        .route(
            "/token",
            post(move |body: String| {
                let (calls, forms) = (Arc::clone(&calls), Arc::clone(&forms));
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    forms.lock().expect("lock").push(body);
                    (
                        StatusCode::OK,
                        r#"{"access_token":"entra-token-1","token_type":"Bearer","expires_in":3600}"#,
                    )
                }
            }),
        )
        .route(
            "/in",
            post(move |headers: HeaderMap, body: String| {
                let log = log.clone();
                async move {
                    log.0
                        .lock()
                        .expect("lock")
                        .push((header_map(&headers), body));
                    StatusCode::NO_CONTENT
                }
            }),
        );
    let addr = serve(app).await;
    let (worker, org) = worker_for("org_sentinel");
    let sink = SinkSpec::of("sentinel_logs").with_auth(SinkAuth::Oauth2ClientCredentials {
        token_url: format!("http://{addr}/token"),
        client_id: "app-1".to_owned(),
        secret_ref: secret("cred"),
        scope: Some("https://monitor.azure.com//.default".to_owned()),
    });
    worker
        .register_local_destination(&org, destination(addr, sink))
        .expect("register");
    worker
        .set_org_secret(&org, "cred", SECRET_VALUE.to_owned())
        .expect("secret");
    for key in ["rows-1", "rows-2"] {
        worker
            .enqueue_dispatch(
                "sink",
                key,
                org.as_str(),
                OutboxDispatchPayload::JsonBatch {
                    body_json: r#"[{"EventUid":"r1"}]"#.to_owned(),
                },
            )
            .expect("enqueue");
    }
    let summary = worker.drain_once().await.expect("drain");

    assert_eq!(summary.delivered, 2, "{summary:?}");
    assert_eq!(token_calls.load(Ordering::SeqCst), 1);
    let form = token_forms.lock().expect("lock")[0].clone();
    for part in [
        "grant_type=client_credentials",
        "client_id=app-1",
        &format!("client_secret={SECRET_VALUE}"),
        "scope=https%3A%2F%2Fmonitor.azure.com%2F%2F.default",
    ] {
        assert!(form.contains(part), "{part} missing from {form}");
    }
    let sent = ingestion.all();
    assert_eq!(sent.len(), 2);
    for (headers, body) in sent {
        assert_eq!(
            headers.get("authorization").map(String::as_str),
            Some("Bearer entra-token-1")
        );
        assert_eq!(body, r#"[{"EventUid":"r1"}]"#);
    }
}

#[tokio::test]
async fn a_token_endpoint_refusal_is_a_failure_and_names_no_secret() {
    let app = Router::new().route(
        "/token",
        post(|| async { (StatusCode::UNAUTHORIZED, r#"{"error":"invalid_client"}"#) }),
    );
    let addr = serve(app).await;
    let (worker, org) = worker_for("org_token_refused");
    let sink = SinkSpec::of("sentinel_logs").with_auth(SinkAuth::Oauth2ClientCredentials {
        token_url: format!("http://{addr}/token"),
        client_id: "app-2".to_owned(),
        secret_ref: secret("cred"),
        scope: None,
    });
    worker
        .register_local_destination(&org, destination(addr, sink))
        .expect("register");
    worker
        .set_org_secret(&org, "cred", SECRET_VALUE.to_owned())
        .expect("secret");
    worker
        .enqueue_dispatch(
            "sink",
            "rows-1",
            org.as_str(),
            OutboxDispatchPayload::JsonBatch {
                body_json: "[]".to_owned(),
            },
        )
        .expect("enqueue");
    let summary = worker.drain_once().await.expect("drain");
    assert_eq!(summary.delivered, 0, "{summary:?}");
    let dead = serde_json::to_string(&worker.list_dead_letters(&org)).expect("encode");
    assert!(!dead.contains(SECRET_VALUE), "{dead}");
}

#[tokio::test]
async fn an_hmac_webhook_is_signed_with_the_destinations_own_secret() {
    let secret_bytes = b"hmac webhook secret";
    let (addr, seen) = receiver(StatusCode::OK).await;
    let (worker, org) = worker_for("org_hmac_webhook");
    let sink = SinkSpec::of("webhook_hmac").with_settings(SinkSettings {
        signing: Some(NotificationSigningKeys {
            primary: NotificationSigningKeyRef {
                scheme: WebhookSigningScheme::V1HmacSha256,
                secret_ref: secret("cred"),
            },
            previous: None,
        }),
        ..SinkSettings::default()
    });
    worker
        .register_local_destination(&org, destination(addr, sink))
        .expect("register");
    worker
        .set_org_secret(
            &org,
            "cred",
            format!("whsec_{}", STANDARD.encode(secret_bytes)),
        )
        .expect("secret");
    worker
        .enqueue_dispatch("sink", "dedup-hmac", org.as_str(), no_envelopes())
        .expect("enqueue");
    worker.drain_once().await.expect("drain");

    let requests = seen.all();
    let (headers, body) = requests.first().expect("one request");
    let timestamp: i64 = headers["webhook-timestamp"].parse().expect("timestamp");
    verify_standard_webhook_hmac(
        &headers["webhook-id"],
        timestamp,
        &headers["webhook-signature"],
        body,
        secret_bytes,
        Timestamp::now().as_second(),
        DEFAULT_WEBHOOK_TOLERANCE_SECS,
    )
    .expect("a receiver that checks Standard Webhooks v1 verifies it");
    assert!(headers["webhook-signature"].starts_with("v1,"));
}

#[test]
fn every_built_in_kind_is_declared_and_valid() {
    for kind in [
        "webhook_ed25519",
        "webhook_hmac",
        "splunk_hec",
        "otlp_http_json",
        "otlp_http_protobuf",
        "otlp_relay",
        "chronicle_udm",
        "elastic_bulk",
        "sentinel_logs",
        "syslog_rfc5425",
        "syslog_leef",
        "object_storage",
        "notification",
        "smtp_smart_host",
    ] {
        let manifest = sink_manifest(kind).expect(kind);
        manifest.validate().expect(kind);
        assert_eq!(manifest.kind, kind);
    }
}

#[test]
fn setting_names_match_their_wire_names() {
    use super::sink_spec::SettingName;
    for name in [
        SettingName::Index,
        SettingName::UseAck,
        SettingName::Port,
        SettingName::UseTls,
        SettingName::Channel,
        SettingName::RoutingKeySecret,
        SettingName::Signing,
        SettingName::Config,
        SettingName::Signals,
    ] {
        assert_eq!(json!(name), json!(name.to_string()));
    }
}
