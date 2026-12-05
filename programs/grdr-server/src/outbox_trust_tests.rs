// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::post;
use grdr_integrations::manifest::SecretRef;
use grdr_ports::OrgId;
use tokio::net::TcpListener;

use super::OutboxWorker;
use super::bootstrap::read_trusted_destinations_file;
use super::dispatch::{OutboxDestinationSpec, OutboxDispatchPayload, OutboxSinkKind};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion};
use crate::store::{AppState, StorageBackend};

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let path = crate::boot_config::private_test_base_dir().join(format!(
            "grdr-outbox-trust-{tag}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;

            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("private scratch directory");
        }
        #[cfg(not(unix))]
        grdr_peer_os::fs_open::create_private_dir_all(&path).expect("private scratch directory");
        Self(path)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn webhook(url: String, paused: bool) -> OutboxDestinationSpec {
    OutboxDestinationSpec {
        destination_id: "hook".to_owned(),
        endpoint_url: url,
        host_constraints: Vec::new(),
        sink_kind: OutboxSinkKind::WebhookEd25519,
        paused,
        feed: Default::default(),
    }
}

fn empty_batch() -> OutboxDispatchPayload {
    OutboxDispatchPayload::ExportEnvelopes {
        envelopes: Vec::new(),
    }
}

#[test]
fn destinations_file_accepts_a_small_regular_file() {
    let dir = ScratchDir::new("ok");
    let path = dir.0.join("destinations.json");
    std::fs::write(&path, "[]").expect("write");
    assert_eq!(read_trusted_destinations_file(&path).expect("read"), "[]");
}

#[test]
fn destinations_file_refuses_missing_and_oversized_files() {
    let dir = ScratchDir::new("size");
    assert!(read_trusted_destinations_file(&dir.0.join("absent.json")).is_err());
    let big = dir.0.join("big.json");
    std::fs::write(&big, vec![b' '; 262_145]).expect("write");
    let err = read_trusted_destinations_file(&big).expect_err("oversized");
    assert!(err.message.contains("larger than"), "{}", err.message);
}

#[cfg(unix)]
#[test]
fn destinations_file_refuses_symlinks_and_writable_files() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let dir = ScratchDir::new("unix");
    let real = dir.0.join("real.json");
    std::fs::write(&real, "[]").expect("write");
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(read_trusted_destinations_file(&real).is_ok());

    let link = dir.0.join("link.json");
    symlink(&real, &link).expect("symlink");
    assert!(read_trusted_destinations_file(&link).is_err());

    for mode in [0o620, 0o602, 0o666] {
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(mode)).expect("chmod");
        assert!(
            read_trusted_destinations_file(&real).is_err(),
            "mode {mode:o} must be refused"
        );
    }
}

async fn reject_server() -> std::net::SocketAddr {
    let app = Router::new().route(
        "/hook",
        post(|| async { (StatusCode::BAD_REQUEST, "rejected") }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

#[tokio::test]
async fn dead_letters_follow_only_an_unchanged_route() {
    let addr = reject_server().await;
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = OrgId::new("org_requeue").expect("org");
    let url = format!("http://{addr}/hook");
    worker
        .register_local_destination(&org, webhook(url.clone(), false))
        .expect("register");
    worker
        .enqueue_dispatch("hook", "evidence-1", org.as_str(), empty_batch())
        .expect("enqueue");
    let drained = worker.drain_once().await.expect("drain");
    assert_eq!(drained.dead_lettered, 1, "{drained:?}");

    let other = format!("http://{addr}/elsewhere");
    worker
        .register_local_destination(&org, webhook(other.clone(), false))
        .expect("route A to route B");
    assert_eq!(
        worker.list_dead_letters(&org).len(),
        1,
        "a new endpoint must not receive old alerts"
    );

    worker
        .register_local_destination(&org, webhook(other, true))
        .expect("route B toggled to B-prime");
    assert_eq!(
        worker.list_dead_letters(&org).len(),
        1,
        "a later non-route change on the new endpoint must not release alerts made for the old one"
    );

    worker
        .register_local_destination(&org, webhook(url, true))
        .expect("back to route A with another setting");
    assert!(
        worker.list_dead_letters(&org).is_empty(),
        "alerts return to the route they were made for"
    );
}

#[tokio::test]
async fn unprovisioned_secret_defers_without_burning_attempts_or_dead_lettering() {
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = OrgId::new("org_secret").expect("org");
    worker
        .register_local_destination(
            &org,
            OutboxDestinationSpec {
                destination_id: "siem".to_owned(),
                endpoint_url: "https://hec.siem.invalid/event".to_owned(),
                host_constraints: Vec::new(),
                sink_kind: OutboxSinkKind::SplunkHec {
                    secret_ref: SecretRef {
                        key: "hec-token".to_owned(),
                        store: "keystore".to_owned(),
                    },
                    index: "main".to_owned(),
                    use_ack: false,
                },
                paused: false,
                feed: Default::default(),
            },
        )
        .expect("register");
    worker
        .enqueue_dispatch("siem", "batch-1", org.as_str(), empty_batch())
        .expect("enqueue");

    let summary = worker.drain_once().await.expect("drain");
    assert_eq!(summary.deferred, 1, "{summary:?}");
    assert_eq!(summary.dead_lettered, 0);
    assert_eq!(summary.retried, 0);
    let snap = worker.snapshot_destination(&org, "siem");
    assert_eq!(snap.queued_count, 1);
    assert!(
        snap.last_error
            .is_some_and(|e| e.contains("hec-token") && e.contains("not provisioned"))
    );
    assert!(worker.pending_attempt_counts(&org).iter().all(|n| *n == 0));
}

#[tokio::test]
async fn grc_push_to_a_splunk_destination_is_rejected_as_a_mismatch() {
    let mut state = AppState::init(StorageBackend::Memory, true).expect("state");
    state.ephemeral_outbox = true;
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = OrgId::new("org_mismatch").expect("org");
    worker
        .register_local_destination(
            &org,
            OutboxDestinationSpec {
                destination_id: "ciso-assistant".to_owned(),
                endpoint_url: "https://hec.siem.invalid/event".to_owned(),
                host_constraints: Vec::new(),
                sink_kind: OutboxSinkKind::SplunkHec {
                    secret_ref: SecretRef {
                        key: "hec-token".to_owned(),
                        store: "keystore".to_owned(),
                    },
                    index: "main".to_owned(),
                    use_ack: false,
                },
                paused: false,
                feed: Default::default(),
            },
        )
        .expect("register");
    let mut auth = AuthContext {
        principal_id: "op-admin".to_owned(),
        tenant_id: "org_mismatch".to_owned(),
        plane: AuthPlane::Operator,
        kind: crate::auth::PrincipalKind::ServiceAccount,
        roles: crate::access::all_builtin_roles(grdr_schema::access::Realm::Console),
        token_scopes: vec![],
        confirmation: ConfirmAssertion::ConfirmedIntent,
    };
    let err = state
        .push_grc_evidence("ciso-assistant", &auth)
        .await
        .expect_err("operator cannot export tenant evidence");
    assert_eq!(err.code, grdr_model::error::CODE_POLICY_DENIED);
    let err = state
        .export_compliance_artifact("json", &auth)
        .await
        .expect_err("operator cannot download tenant evidence");
    let response = crate::connect_error::encode_connect_error(
        crate::connect_error::WireEncoding::Json,
        "outbox-realm-test",
        &crate::connect_error::ApiError::from_coded(err),
    );
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(worker.pending_attempt_counts(&org).is_empty());

    auth.plane = AuthPlane::Console;
    auth.principal_id = "console-admin".to_owned();
    state
        .push_grc_evidence("ciso-assistant", &auth)
        .await
        .expect("push");
    let summary = worker.drain_once().await.expect("drain");
    assert_eq!(summary.dead_lettered, 1, "{summary:?}");
    let dead = worker.list_dead_letters(&org);
    assert!(dead[0].reason.contains("mismatched"), "{}", dead[0].reason);
}

#[test]
fn destinations_naming_an_unknown_secret_store_are_rejected_when_parsed() {
    let text = r#"{"destinations": [{"organisation_id": "org_a", "destination_id": "siem",
        "endpoint_url": "https://hec.siem.invalid/event",
        "host_constraints": [],
        "sink_kind": {"kind": "splunk_hec", "secret_ref": {"key": "tok", "store": "vault-typo"}, "index": "main"},
        "paused": false}]}"#;
    let err = super::bootstrap::parse_declared_outbox(text).expect_err("unknown store");
    assert!(err.message.contains("vault-typo"), "{}", err.message);
}

#[tokio::test]
async fn queued_items_are_held_when_the_route_changes_before_delivery() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let app = Router::new().route(
        "/new-route",
        post(move || {
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = OrgId::new("org_pinned").expect("org");
    worker
        .register_local_destination(&org, webhook(format!("http://{addr}/old-route"), false))
        .expect("route A");
    worker
        .enqueue_dispatch("hook", "alert-1", org.as_str(), empty_batch())
        .expect("enqueue under route A");
    worker
        .register_local_destination(&org, webhook(format!("http://{addr}/new-route"), false))
        .expect("route B");

    let summary = worker.drain_once().await.expect("drain");
    assert_eq!(summary.dead_lettered, 1, "{summary:?}");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the old alert must not reach route B"
    );
    let held = worker.list_dead_letters(&org);
    assert!(held[0].reason.contains("held for explicit replay"));

    worker
        .retry_dead_letter(&org, &held[0].item_id)
        .expect("explicit replay to the current route");
    let replay = worker.drain_once().await.expect("drain replay");
    assert_eq!(replay.delivered, 1, "{replay:?}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}
