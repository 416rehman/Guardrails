// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use grdr_crypto::SigningKeypair;
use grdr_export::signatures::{DEFAULT_WEBHOOK_TOLERANCE_SECS, verify_standard_webhook_ed25519};
use grdr_integrations::manifest::SecretRef;
use grdr_integrations::notifications::{
    ChatButtonPolicy, NotificationAlert, NotificationChannelKind, QuietHoursPolicy,
};
use grdr_integrations::outbox::CircuitState;
use grdr_model::{ApprovalGrade, FindingClass};
use grdr_ports::{OrgId, SingleCtx};
use jiff::Timestamp;
use tokio::net::TcpListener;

use super::OutboxWorker;
use super::bootstrap::{open_journal_and_store, resolve_org_id};
use super::dispatch::{OutboxDestinationSpec, OutboxDispatchPayload, OutboxSinkKind};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion};
use crate::store::{AppState, StorageBackend};

#[tokio::test]
async fn local_evidence_excludes_records_owned_by_another_organisation() {
    let state = AppState::init(StorageBackend::Memory, true).expect("seeded store");
    let mut data = state.inner.write().await;
    let foreign = OrgId::new("org-foreign").expect("foreign org");
    let local = OrgId::new(crate::auth::DEFAULT_TENANT).expect("local org");
    let device = data.devices.first().expect("seeded device").id.clone();
    data.respond
        .device_orgs
        .insert(device.clone(), foreign.to_string());

    let local_data = super::super::tenant_evidence(&data, &SingleCtx::new(local), true);
    assert!(
        !local_data
            .devices
            .iter()
            .any(|candidate| candidate.id == device)
    );
    assert!(
        !local_data
            .receipts
            .iter()
            .any(|receipt| receipt.device_id == device)
    );

    let foreign_data = super::super::tenant_evidence(&data, &SingleCtx::new(foreign), true);
    assert_eq!(foreign_data.devices.len(), 1);
    assert_eq!(
        foreign_data.devices.first().expect("owned device").id,
        device
    );
}

#[tokio::test]
async fn live_outbox_delivers_signed_grc_webhook_and_handles_dead_letters() {
    let received: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&received);

    let app = Router::new()
        .route(
            "/grc-hook",
            post({
                let cap = Arc::clone(&cap);
                move |hdrs: HeaderMap, body: String| async move {
                    let sig = hdrs
                        .get("webhook-signature")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let wh_id = hdrs
                        .get("webhook-id")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let ts = hdrs
                        .get("webhook-timestamp")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    cap.lock()
                        .expect("lock")
                        .push((format!("{wh_id}|{ts}|{sig}"), body));
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/grc-reject",
            post(|| async { (StatusCode::BAD_REQUEST, "invalid schema") }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut state = AppState::init(StorageBackend::Memory, true).expect("init state");
    state.ephemeral_outbox = true;
    let org_id = OrgId::new("org_default").expect("org");
    let auth = AuthContext {
        principal_id: "console-admin".to_owned(),
        tenant_id: "org_default".to_owned(),
        plane: AuthPlane::Console,
        kind: crate::auth::PrincipalKind::ServiceAccount,
        roles: crate::access::builtin_roles_without_response(),
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::ConfirmedIntent,
    };
    let worker = OutboxWorker::for_app_state(&state).expect("worker");

    worker
        .register_local_destination(
            &org_id,
            OutboxDestinationSpec {
                destination_id: "ciso-assistant".to_owned(),
                endpoint_url: format!("http://{addr}/grc-hook"),
                host_constraints: Vec::new(),
                sink_kind: OutboxSinkKind::WebhookEd25519,
                paused: false,
                feed: Default::default(),
            },
        )
        .expect("register");

    let resp = state
        .push_grc_evidence("ciso-assistant", &auth)
        .await
        .expect("push grc");
    assert_eq!(resp.outbox_state, "queued");
    let drained = worker.drain_once().await.expect("drain");
    assert_eq!(drained.delivered, 1, "{drained:?}");

    let owner = state.get_compliance_workspace(org_id.as_str()).await;
    let foreign = state.get_compliance_workspace("org_unrelated").await;
    let owner_connector = owner
        .connectors
        .iter()
        .find(|entry| entry.id == "ciso-assistant")
        .expect("owner connector");
    let foreign_connector = foreign
        .connectors
        .iter()
        .find(|entry| entry.id == "ciso-assistant")
        .expect("other connector");
    assert_eq!(owner_connector.delivered_items, 1);
    assert!(owner_connector.last_delivery_at.is_some());
    assert_eq!(foreign_connector.delivered_items, 0);
    assert!(foreign_connector.last_delivery_at.is_none());

    {
        let captured = received.lock().expect("lock");
        assert_eq!(captured.len(), 1);
        let (meta, body) = &captured[0];
        let mut parts = meta.split('|');
        let wh_id = parts.next().expect("id");
        let ts: i64 = parts.next().expect("ts").parse().expect("parse ts");
        let sig = parts.next().expect("sig");
        assert!(
            verify_standard_webhook_ed25519(
                wh_id,
                ts,
                sig,
                body,
                &state.signing_key.public_key_bytes(),
                Timestamp::now().as_second(),
                DEFAULT_WEBHOOK_TOLERANCE_SECS,
            )
            .is_ok()
        );
    }

    worker
        .register_local_destination(
            &org_id,
            OutboxDestinationSpec {
                destination_id: "probo".to_owned(),
                endpoint_url: format!("http://{addr}/grc-reject"),
                host_constraints: Vec::new(),
                sink_kind: OutboxSinkKind::WebhookEd25519,
                paused: false,
                feed: Default::default(),
            },
        )
        .expect("register probo");

    let rej_resp = state
        .push_grc_evidence("probo", &auth)
        .await
        .expect("push probo");
    assert_eq!(rej_resp.outbox_state, "queued");
    let rejected = worker.drain_once().await.expect("drain probo");
    assert_eq!(rejected.dead_lettered, 1, "{rejected:?}");
    let dlq = worker.list_dead_letters(&org_id);
    assert_eq!(dlq.len(), 1);
    assert_eq!(dlq[0].destination_id, "probo");
    let snap = worker.snapshot_destination(&org_id, "ciso-assistant");
    assert_eq!(snap.delivered_count, 1);
    assert!(matches!(snap.circuit_state, CircuitState::Closed { .. }));

    worker
        .register_local_destination(
            &org_id,
            OutboxDestinationSpec {
                destination_id: "probo".to_owned(),
                endpoint_url: format!("http://{addr}/grc-hook"),
                host_constraints: Vec::new(),
                sink_kind: OutboxSinkKind::WebhookEd25519,
                paused: false,
                feed: Default::default(),
            },
        )
        .expect("re-register probo");
    assert_eq!(
        worker.list_dead_letters(&org_id).len(),
        1,
        "a changed route keeps its dead letters for an explicit replay"
    );
    worker
        .retry_dead_letter(&org_id, &dlq[0].item_id)
        .expect("retry dlq");
    let _ = worker.drain_once().await.expect("drain retried");
    assert!(worker.list_dead_letters(&org_id).is_empty());
    assert_eq!(received.lock().expect("lock").len(), 2);
}

#[tokio::test]
async fn outbox_enforces_tenant_isolation_sqlite_restart_secret_refs_and_quiet_hours() {
    assert!(resolve_org_id("").is_err());
    assert!(resolve_org_id("invalid org!").is_err());

    let dir = std::env::temp_dir().join(format!(
        "grdr-outbox-test-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let backend = StorageBackend::Disk(dir.clone());
    let org_a = OrgId::new("org_alpha").expect("org a");
    let org_b = OrgId::new("org_beta").expect("org b");
    let kp = SigningKeypair::generate().expect("kp");

    let seen_headers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&seen_headers);
    let app = Router::new()
        .route(
            "/splunk",
            post({
                let cap = Arc::clone(&cap);
                move |hdrs: HeaderMap| async move {
                    if let Some(auth) = hdrs.get("authorization").and_then(|v| v.to_str().ok()) {
                        cap.lock().expect("lock").push(auth.to_owned());
                    }
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/flaky",
            post(|| async { (StatusCode::SERVICE_UNAVAILABLE, "busy") }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    {
        let (journal, store) = open_journal_and_store(&backend).expect("open 1");
        let w1 =
            OutboxWorker::new("w1".to_owned(), journal, Arc::new(store), kp.clone()).expect("w1");
        w1.register_local_destination(
            &org_a,
            OutboxDestinationSpec {
                destination_id: "siem".to_owned(),
                endpoint_url: format!("http://{addr}/splunk"),
                host_constraints: Vec::new(),
                sink_kind: OutboxSinkKind::SplunkHec {
                    secret_ref: SecretRef {
                        key: "hec_tok".to_owned(),
                        store: "env".to_owned(),
                    },
                    index: "main".to_owned(),
                    use_ack: false,
                },
                paused: true,
                feed: Default::default(),
            },
        )
        .expect("reg a");
        w1.set_org_secret(&org_a, "hec_tok", "super-secret-hec-token".to_owned())
            .expect("set org a secret");
        w1.enqueue_dispatch(
            "siem",
            "dedup-1",
            org_a.as_str(),
            OutboxDispatchPayload::ExportEnvelopes {
                envelopes: Vec::new(),
            },
        )
        .expect("enq a");
        // Org B must not see Org A destination or queued job.
        assert!(!w1.has_configured_destination(&org_b, "siem"));
        assert_eq!(w1.snapshot_destination(&org_b, "siem").queued_count, 0);
        assert_eq!(w1.snapshot_destination(&org_a, "siem").queued_count, 1);

        assert_eq!(
            w1.enqueue_dispatch(
                "siem",
                "other",
                org_b.as_str(),
                OutboxDispatchPayload::ExportEnvelopes {
                    envelopes: Vec::new()
                },
            )
            .expect_err("embedded delivery rejects a second organisation")
            .code,
            grdr_ports::CODE_TENANT_SCOPE_MISMATCH,
        );

        // Quiet hours defer the notification without counting an attempt or a breaker failure.
        w1.register_local_destination(
            &org_a,
            OutboxDestinationSpec {
                destination_id: "slack-quiet".to_owned(),
                endpoint_url: format!("http://{addr}/splunk"),
                host_constraints: Vec::new(),
                sink_kind: OutboxSinkKind::Notification {
                    channel: NotificationChannelKind::Slack,
                    routing_key_secret: None,
                    signing: None,
                },
                paused: false,
                feed: Default::default(),
            },
        )
        .expect("reg b");
        let now_h =
            u8::try_from(Timestamp::now().as_second().rem_euclid(86_400) / 3_600).unwrap_or(0);
        w1.enqueue_dispatch(
            "slack-quiet",
            "alert-quiet-now",
            org_a.as_str(),
            OutboxDispatchPayload::Notification {
                alert: NotificationAlert {
                    alert_id: "al-q2".to_owned(),
                    finding_class: FindingClass::Threat,
                    severity_label: "high".to_owned(),
                    title: "Threat".to_owned(),
                    untrusted_summary: "details".to_owned(),
                    console_url: "https://app.guardrailshq.com/f/2".to_owned(),
                    rule_id: "r1".to_owned(),
                    rule_min_grade: ApprovalGrade::G1,
                    author_principal_id: "u1".to_owned(),
                    created_at: Timestamp::UNIX_EPOCH,
                },
                buttons: ChatButtonPolicy {
                    buttons_enabled: false,
                },
                quiet: QuietHoursPolicy {
                    enabled: true,
                    start_hour_utc: now_h,
                    end_hour_utc: (now_h + 1) % 24,
                    bypass_for_tamper: false,
                },
                brand_name: "Guardrails".to_owned(),
            },
        )
        .expect("enq b2");
        let drain1 = w1.drain_once().await.expect("drain1");
        assert!(drain1.deferred >= 1);
        assert_eq!(drain1.retried, 0);
        assert_eq!(
            w1.snapshot_destination(&org_a, "slack-quiet")
                .delivered_count,
            0
        );
    }

    // Reopen persistent SQLite worker after restart: Org A job and destination reload cleanly,
    // secret stays out of SQLite payload, and providing secret_ref delivers the queued job.
    {
        for fname in ["outbox-jobs.sqlite3", "outbox-jobs.sqlite3-wal"] {
            if let Ok(bytes) = std::fs::read(dir.join(fname)) {
                let text = String::from_utf8_lossy(&bytes);
                assert!(!text.contains("super-secret-hec-token"));
            }
        }

        let (journal2, store2) = open_journal_and_store(&backend).expect("open 2");
        let w2 = OutboxWorker::new("w2".to_owned(), journal2, Arc::new(store2), kp).expect("w2");
        assert_eq!(w2.snapshot_destination(&org_a, "siem").queued_count, 1);
        w2.register_local_destination(
            &org_a,
            OutboxDestinationSpec {
                destination_id: "siem".to_owned(),
                endpoint_url: format!("http://{addr}/splunk"),
                host_constraints: Vec::new(),
                sink_kind: OutboxSinkKind::SplunkHec {
                    secret_ref: SecretRef {
                        key: "hec_tok".to_owned(),
                        store: "env".to_owned(),
                    },
                    index: "main".to_owned(),
                    use_ack: false,
                },
                paused: false,
                feed: Default::default(),
            },
        )
        .expect("unpause a");
        assert!(w2.has_configured_destination(&org_a, "siem"));
        w2.set_org_secret(&org_a, "hec_tok", "super-secret-hec-token".to_owned())
            .expect("set secret");
        let drain2 = w2.drain_once().await.expect("drain2");
        assert_eq!(drain2.delivered, 1);
        assert_eq!(w2.snapshot_destination(&org_a, "siem").delivered_count, 1);
        assert_eq!(
            seen_headers.lock().expect("lock").as_slice(),
            &["Splunk super-secret-hec-token".to_owned()]
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn outbox_memory_multi_retry_and_org_scoped_sync_work() {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    let hits = Arc::new(AtomicU32::new(0));
    let hits_srv = Arc::clone(&hits);
    let app = Router::new().route(
        "/retry-then-ok",
        post(move || {
            let hits_srv = Arc::clone(&hits_srv);
            async move {
                let n = hits_srv.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                if n < 3 {
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        [("retry-after", "1")],
                        "slow down",
                    )
                } else {
                    (StatusCode::OK, [("retry-after", "0")], "ok")
                }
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
    let org = OrgId::new("org_mem_retry").expect("org");
    worker
        .register_local_destination(
            &org,
            OutboxDestinationSpec {
                destination_id: "mem-dest".to_owned(),
                endpoint_url: format!("http://{addr}/retry-then-ok"),
                host_constraints: Vec::new(),
                sink_kind: OutboxSinkKind::WebhookEd25519,
                paused: false,
                feed: Default::default(),
            },
        )
        .expect("register");
    worker
        .enqueue_dispatch(
            "mem-dest",
            "k-retry",
            org.as_str(),
            OutboxDispatchPayload::ExportEnvelopes {
                envelopes: Vec::new(),
            },
        )
        .expect("enqueue");

    let d1 = worker.drain_once().await.expect("drain 1");
    assert_eq!(d1.retried, 1);
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    let d2 = worker.drain_once().await.expect("drain 2");
    assert_eq!(d2.retried, 1);
    tokio::time::sleep(Duration::from_millis(3_800)).await;
    let d3 = worker.drain_once().await.expect("drain 3");
    assert_eq!(d3.delivered, 1);
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[test]
fn signed_webhook_destination_requires_a_primary_secret_on_registration_and_update() {
    use grdr_export::signatures::WebhookSigningScheme;
    use grdr_integrations::CODE_WEBHOOK_SIGNING;
    use grdr_integrations::notifications::{NotificationSigningKeyRef, NotificationSigningKeys};

    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = OrgId::new("org-a").expect("organisation");
    let mut destination = OutboxDestinationSpec {
        destination_id: "paging".to_owned(),
        endpoint_url: "https://example.com/notification".to_owned(),
        host_constraints: Vec::new(),
        sink_kind: OutboxSinkKind::Notification {
            channel: NotificationChannelKind::SignedWebhook,
            routing_key_secret: None,
            signing: None,
        },
        paused: false,
        feed: Default::default(),
    };
    let missing_key = worker
        .register_destination(&org, destination.clone())
        .expect_err("key required");
    assert_eq!(missing_key.code, CODE_WEBHOOK_SIGNING);
    assert!(!worker.has_configured_destination(&org, "paging"));

    let invalid = destination.clone();
    let signing = NotificationSigningKeys {
        primary: NotificationSigningKeyRef {
            scheme: WebhookSigningScheme::V1aEd25519,
            secret_ref: SecretRef {
                key: "paging".to_owned(),
                store: "keystore".to_owned(),
            },
        },
        previous: None,
    };
    destination.sink_kind = OutboxSinkKind::Notification {
        channel: NotificationChannelKind::SignedWebhook,
        routing_key_secret: None,
        signing: Some(signing.clone()),
    };
    let encoded = serde_json::to_string(&destination).expect("encode manifest");
    let decoded: OutboxDestinationSpec = serde_json::from_str(&encoded).expect("decode manifest");
    worker
        .register_destination(&org, decoded)
        .expect("register");
    let update_error = worker
        .register_destination(&org, invalid)
        .expect_err("key stays required");
    assert_eq!(update_error.code, CODE_WEBHOOK_SIGNING);
    assert_eq!(
        worker
            .lock_engine()
            .expect("engine")
            .orgs
            .get(&org)
            .expect("organisation")
            .destinations
            .get("paging"),
        Some(&destination)
    );

    let mut rotated = destination.clone();
    rotated.sink_kind = OutboxSinkKind::Notification {
        channel: NotificationChannelKind::SignedWebhook,
        routing_key_secret: None,
        signing: Some(NotificationSigningKeys {
            primary: NotificationSigningKeyRef {
                secret_ref: SecretRef {
                    key: "paging_next".to_owned(),
                    store: "keystore".to_owned(),
                },
                ..signing.primary
            },
            previous: None,
        }),
    };
    assert_eq!(rotated.route_fingerprint(), destination.route_fingerprint());
    worker.register_destination(&org, rotated).expect("rotate");
}

#[test]
fn an_embedded_queue_refuses_declared_organisations_it_cannot_serve_without_binding() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-outbox-scope-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let (_, store) = open_journal_and_store(&StorageBackend::Disk(dir.clone())).expect("open");
    let org_a = OrgId::new("org_alpha").expect("org a");
    let org_b = OrgId::new("org_beta").expect("org b");

    let refused = store
        .check_serves([&org_a, &org_b])
        .expect_err("two organisations");
    assert_eq!(refused.code, grdr_ports::CODE_TENANT_SCOPE_MISMATCH);
    // The refused check bound nothing, so the queue can still serve org_b.
    store
        .check_serves([&org_b, &org_b])
        .expect("one organisation");

    store.bind_organisation(&org_a).expect("bind org a");
    assert!(store.check_serves([&org_b]).is_err());
    store
        .check_serves([&org_a])
        .expect("the bound organisation");
    drop(store);
    std::fs::remove_dir_all(dir).expect("remove");
}

#[test]
fn an_embedded_queue_refuses_poller_organisations_it_cannot_serve() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-outbox-poller-scope-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let (journal, store) =
        open_journal_and_store(&StorageBackend::Disk(dir.clone())).expect("open");
    let org_a = OrgId::new("org_alpha").expect("org a");
    let org_b = OrgId::new("org_beta").expect("org b");
    let opened = super::bootstrap::OpenedOutbox {
        journal,
        store,
        engine: Default::default(),
        openbao: None,
        env_grants: Default::default(),
        declared: super::bootstrap::DeclaredOutbox {
            organisations: vec![(org_a.clone(), Default::default())],
            destinations: Vec::new(),
        },
    };

    for pollers in [vec![org_b.clone()], vec![org_a.clone(), org_b]] {
        let refused = opened
            .check_declared_organisations(&pollers)
            .expect_err("a poller organisation the queue cannot serve");
        assert_eq!(refused.code, grdr_ports::CODE_TENANT_SCOPE_MISMATCH);
    }
    opened
        .check_declared_organisations(&[org_a])
        .expect("the destinations' organisation");
    drop(opened);
    std::fs::remove_dir_all(dir).expect("remove");
}

#[test]
fn opening_an_embedded_outbox_does_not_backfill_local_organisation_before_bind() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-outbox-readonly-open-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("state");
    let db_path = dir.join(grdr_server_config::state_layout::OUTBOX_JOBS_FILE);
    let org_a = OrgId::new("org_alpha").expect("org a");
    let org_b = OrgId::new("org_beta").expect("org b");

    let (journal, store) = open_journal_and_store(&state.backend).expect("seed");
    let ctx = SingleCtx::new(org_a.clone());
    journal
        .enqueue(
            &ctx,
            &grdr_ports::JobEnqueueRequest {
                kind: format!("{}.siem", super::OUTBOX_JOB_KIND),
                idempotency_key: "seed-1".to_owned(),
                payload_json: "{}".to_owned(),
                not_before_ms: 0,
            },
        )
        .expect("enqueue");
    drop(store);
    drop(journal);

    let bound_count = || -> i64 {
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM outbox_local_organisation",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(bound_count(), 0);

    let opened = super::bootstrap::OutboxInputs::read(&state, Default::default())
        .unwrap()
        .open(&state)
        .unwrap();
    assert_eq!(bound_count(), 0);
    assert_eq!(
        opened
            .check_declared_organisations(&[org_b])
            .unwrap_err()
            .code,
        grdr_ports::CODE_TENANT_SCOPE_MISMATCH
    );
    assert_eq!(bound_count(), 0);
    opened.check_declared_organisations(&[org_a]).unwrap();
    assert_eq!(bound_count(), 0);

    let _worker = OutboxWorker::with_opened(&state, || Ok(opened)).unwrap();
    assert_eq!(bound_count(), 1);
    drop(state);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn opening_the_outbox_loads_its_queue_read_only_before_bind_and_prunes_after_bind() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-outbox-preload-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("state");
    let db_path = dir.join(grdr_server_config::state_layout::OUTBOX_JOBS_FILE);
    let org = OrgId::new("org_alpha").expect("org");

    let (_, store) = open_journal_and_store(&state.backend).expect("seed");
    drop(store);
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO outbox_dlq (organisation_id, item_id, entry_json, dead_lettered_at_secs)
             VALUES (?1, 'expired-1', '{}', 0)",
            [org.as_str()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO outbox_delivery_stats (organisation_id, destination_id, delivered_count)
             VALUES (?1, 'siem', 'not-an-integer')",
            [org.as_str()],
        )
        .unwrap();
    }

    let err = super::bootstrap::OutboxInputs::read(&state, Default::default())
        .unwrap()
        .open(&state)
        .err()
        .expect("corrupt stats row must fail before bind");
    assert_eq!(err.code, grdr_model::error::CODE_STORE_IO);

    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute("DELETE FROM outbox_delivery_stats", [])
            .unwrap();
    }

    let dlq_count = || -> i64 {
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM outbox_dlq", [], |row| row.get(0))
            .unwrap()
    };

    let opened = super::bootstrap::OutboxInputs::read(&state, Default::default())
        .unwrap()
        .open(&state)
        .unwrap();
    assert_eq!(dlq_count(), 1);

    let _worker = OutboxWorker::with_opened(&state, || Ok(opened)).unwrap();
    assert_eq!(dlq_count(), 0);
    drop(state);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_failed_worker_build_after_bind_existing_organisation_keeps_the_binding() {
    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-outbox-bind-cleanup-fail-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("state");
    let db_path = dir.join(grdr_server_config::state_layout::OUTBOX_JOBS_FILE);
    let org_a = OrgId::new("org_alpha").expect("org a");

    let (journal, store) = open_journal_and_store(&state.backend).expect("seed");
    let ctx = SingleCtx::new(org_a.clone());
    journal
        .enqueue(
            &ctx,
            &grdr_ports::JobEnqueueRequest {
                kind: format!("{}.siem", super::OUTBOX_JOB_KIND),
                idempotency_key: "seed-1".to_owned(),
                payload_json: "{}".to_owned(),
                not_before_ms: 0,
            },
        )
        .expect("enqueue");
    drop(store);
    drop(journal);

    let opened = super::bootstrap::OutboxInputs::read(&state, Default::default())
        .unwrap()
        .open(&state)
        .unwrap();
    {
        let conn = opened.store.lock().unwrap();
        conn.execute(
            "INSERT INTO outbox_dlq (organisation_id, item_id, entry_json, dead_lettered_at_secs)
             VALUES (?1, 'expired-1', '{}', 0)",
            [org_a.as_str()],
        )
        .unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_dlq_prune BEFORE DELETE ON outbox_dlq
             BEGIN
                 SELECT RAISE(ABORT, 'injected dlq prune failure');
             END;",
        )
        .unwrap();
    }

    assert_eq!(
        OutboxWorker::with_opened(&state, || Ok(opened))
            .err()
            .unwrap()
            .code,
        grdr_model::error::CODE_STORE_IO
    );
    drop(state);

    let bound_org: String =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .query_row(
                "SELECT organisation_id FROM outbox_local_organisation WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
    assert_eq!(bound_org, org_a.as_str());
    let _ = std::fs::remove_dir_all(dir);
}
