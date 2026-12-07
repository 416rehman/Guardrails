// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::post;
use grdr_egress::OrgEgressSettings;
use grdr_integrations::notifications::{
    ChatButtonPolicy, NotificationAlert, NotificationChannelKind, QuietHoursPolicy,
};
use grdr_integrations::outbox::ExportStream;
use grdr_model::{ApprovalGrade, FindingClass};
use grdr_ports::OrgId;
use jiff::Timestamp;
use tokio::net::TcpListener;

use super::OutboxWorker;
use super::bootstrap::{DeclaredOutbox, OutboxInputs, parse_declared_outbox};
use super::dispatch::{OutboxDestinationSpec, OutboxDispatchPayload, OutboxSinkKind};
use super::egress::DESTINATIONS_FILE_ACTOR;
use crate::auth::DEFAULT_TENANT;
use crate::feed::FeedSubscription;
use crate::store::{AppState, StorageBackend};

async fn ok_server() -> std::net::SocketAddr {
    let app = Router::new()
        .route("/siem", post(|| async { StatusCode::OK }))
        .route("/chat", post(|| async { StatusCode::OK }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

fn destination(id: &str, url: String, sink_kind: OutboxSinkKind) -> OutboxDestinationSpec {
    OutboxDestinationSpec {
        destination_id: id.to_owned(),
        endpoint_url: url,
        host_constraints: Vec::new(),
        sink_kind,
        paused: false,
        feed: Default::default(),
    }
}

fn chat_alert() -> OutboxDispatchPayload {
    OutboxDispatchPayload::Notification {
        alert: NotificationAlert {
            alert_id: "al-onsite".to_owned(),
            finding_class: FindingClass::Threat,
            severity_label: "high".to_owned(),
            title: "On-site".to_owned(),
            untrusted_summary: "detail".to_owned(),
            console_url: String::new(),
            rule_id: "rule-1".to_owned(),
            rule_min_grade: ApprovalGrade::G0,
            author_principal_id: "author".to_owned(),
            created_at: Timestamp::UNIX_EPOCH,
        },
        buttons: ChatButtonPolicy {
            buttons_enabled: false,
        },
        quiet: QuietHoursPolicy {
            enabled: false,
            start_hour_utc: 0,
            end_hour_utc: 0,
            bypass_for_tamper: false,
        },
        brand_name: "Brand".to_owned(),
    }
}

fn siem_batch() -> OutboxDispatchPayload {
    OutboxDispatchPayload::ExportEnvelopes {
        envelopes: Vec::new(),
    }
}

#[tokio::test]
async fn internal_destinations_need_an_allowed_range_for_siem_and_chat_alike() {
    let addr = ok_server().await;
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = OrgId::new("org_onsite").expect("org");
    worker
        .register_destination(
            &org,
            destination(
                "siem",
                format!("http://{addr}/siem"),
                OutboxSinkKind::WebhookEd25519,
            ),
        )
        .expect("siem");
    worker
        .register_destination(
            &org,
            destination(
                "chat",
                format!("http://{addr}/chat"),
                OutboxSinkKind::Notification {
                    channel: NotificationChannelKind::Slack,
                    routing_key_secret: None,
                    signing: None,
                },
            ),
        )
        .expect("chat");

    for (dest, key, payload) in [
        ("siem", "siem-1", siem_batch()),
        ("chat", "chat-1", chat_alert()),
    ] {
        worker
            .enqueue_dispatch(dest, key, org.as_str(), payload)
            .expect("enqueue");
    }
    let refused = worker.drain_once().await.expect("drain");
    assert_eq!(refused.dead_lettered, 2, "{refused:?}");
    assert_eq!(refused.delivered, 0);

    let allowed = OrgEgressSettings {
        allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
        ..OrgEgressSettings::default()
    };
    let declare = || vec![(org.as_str(), allowed.clone())];
    assert_eq!(
        state
            .apply_egress_declaration(declare(), "admin@example.test")
            .await
            .expect("settings"),
        1
    );
    assert_eq!(
        state
            .apply_egress_declaration(declare(), "admin@example.test")
            .await
            .expect("unchanged"),
        0
    );
    for (dest, key, payload) in [
        ("siem", "siem-2", siem_batch()),
        ("chat", "chat-2", chat_alert()),
    ] {
        worker
            .enqueue_dispatch(dest, key, org.as_str(), payload)
            .expect("enqueue");
    }
    let delivered = worker.drain_once().await.expect("drain");
    assert_eq!(delivered.delivered, 2, "{delivered:?}");

    let audit = state.inner.read().await.audit.clone();
    let changes: Vec<_> = audit
        .iter()
        .filter(|e| e.kind == "egress.settings.changed" && e.target == org.as_str())
        .collect();
    assert_eq!(changes.len(), 1, "one audit entry per actual change");
    assert_eq!(changes[0].actor, "admin@example.test");
    assert!(changes[0].summary.contains("127.0.0.0/8"));
}

#[tokio::test]
async fn invalid_settings_are_refused_and_leave_no_audit_entry() {
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let err = state
        .apply_egress_declaration(
            vec![(
                "org_bad_egress",
                OrgEgressSettings {
                    allowed_internal_ranges: vec!["8.8.8.0/24".to_owned()],
                    ..OrgEgressSettings::default()
                },
            )],
            "admin@example.test",
        )
        .await
        .expect_err("public range refused");
    assert!(err.message.contains("public"), "{}", err.message);
    assert!(
        !state
            .inner
            .read()
            .await
            .audit
            .iter()
            .any(|e| e.kind == "egress.settings.changed" && e.target == "org_bad_egress")
    );
    assert!(
        parse_declared_outbox(
            r#"{"organisations": [{"organisation_id": "org_a", "egress": {"request_timeout_ms": 999999999}}]}"#
        )
        .is_err()
    );
}

#[tokio::test]
async fn an_organisation_left_out_of_the_file_loses_its_allowed_ranges() {
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = OrgId::new("org_revoked").expect("org");
    let onsite = OrgEgressSettings {
        allowed_internal_ranges: vec!["10.20.0.0/16".to_owned()],
        ..OrgEgressSettings::default()
    };
    state
        .apply_egress_declaration(vec![(org.as_str(), onsite)], "destinations-file")
        .await
        .expect("allow");
    let dest = destination(
        "siem",
        "https://10.20.1.5/ingest".to_owned(),
        OutboxSinkKind::WebhookEd25519,
    );
    let allowed = worker
        .lock_engine()
        .expect("engine")
        .egress_policy(&org, &dest)
        .expect("policy");
    assert!(allowed.permits_ip("10.20.1.5".parse().expect("ip")));

    assert_eq!(
        state
            .apply_egress_declaration(Vec::new(), "destinations-file")
            .await
            .expect("revoke"),
        1
    );
    let revoked = worker
        .lock_engine()
        .expect("engine")
        .egress_policy(&org, &dest)
        .expect("policy");
    assert!(!revoked.permits_ip("10.20.1.5".parse().expect("ip")));
    let audit = state.inner.read().await.audit.clone();
    let latest = audit
        .iter()
        .find(|e| e.kind == "egress.settings.changed" && e.target == org.as_str())
        .expect("revocation audited");
    assert!(
        latest
            .summary
            .contains("allowed internal ranges none (was 10.20.0.0/16)")
    );
}

#[tokio::test]
async fn building_the_worker_saves_no_settings_until_they_are_audited() {
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let org = OrgId::new("org_provision").expect("org");
    let onsite = OrgEgressSettings {
        allowed_internal_ranges: vec!["10.0.0.0/8".to_owned()],
        ..OrgEgressSettings::default()
    };
    let declared = DeclaredOutbox {
        organisations: vec![(org.clone(), onsite)],
        destinations: Vec::new(),
    };
    // What `--provision-outbox-secret` does before it exits: build the worker, nothing more.
    let worker = OutboxWorker::with_declaration(&state, || Ok(declared)).expect("worker");
    assert!(worker.store.load_org_egress().expect("stored").is_empty());
    let dest = destination(
        "siem",
        "https://10.1.2.3/ingest".to_owned(),
        OutboxSinkKind::WebhookEd25519,
    );
    let policy = worker
        .lock_engine()
        .expect("engine")
        .egress_policy(&org, &dest)
        .expect("policy");
    assert!(!policy.permits_ip("10.1.2.3".parse().expect("ip")));

    let applied = state
        .apply_egress_settings(&worker, worker.declared_egress(), DESTINATIONS_FILE_ACTOR)
        .await
        .expect("apply");
    assert_eq!(applied, 1);
    assert_eq!(worker.store.load_org_egress().expect("stored").len(), 1);
    let audit = state.inner.read().await.audit.clone();
    assert!(audit.iter().any(|e| e.kind == "egress.settings.changed"
        && e.target == org.as_str()
        && e.actor == DESTINATIONS_FILE_ACTOR
        && e.summary.contains("10.0.0.0/8")));
}

#[tokio::test]
async fn a_failed_egress_save_persists_its_audit_entry_without_saving_the_setting() {
    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-outbox-egress-fail-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("state");
    let org = OrgId::new("org_egress_fail").expect("org");
    let onsite = OrgEgressSettings {
        allowed_internal_ranges: vec!["10.0.0.0/8".to_owned()],
        ..OrgEgressSettings::default()
    };
    let open_worker = |app: &AppState, name: &str| {
        let (journal, store) =
            super::bootstrap::open_journal_and_store(&app.backend).expect("open");
        OutboxWorker::new(
            name.to_owned(),
            journal,
            std::sync::Arc::new(store),
            app.signing_key.clone(),
        )
        .expect("worker")
    };
    let worker = open_worker(&state, "egress-fail");
    {
        let conn = worker.store.lock().expect("sqlite");
        conn.execute_batch(
            "CREATE TRIGGER fail_org_egress BEFORE INSERT ON outbox_org_egress
             BEGIN
                 SELECT RAISE(ABORT, 'injected egress save failure');
             END;",
        )
        .expect("trigger");
    }

    let err = state
        .apply_egress_settings(
            &worker,
            &[(org.clone(), onsite.clone())],
            DESTINATIONS_FILE_ACTOR,
        )
        .await
        .expect_err("commit_org_egress failure must fail apply_egress_settings");
    assert_eq!(err.code, grdr_model::error::CODE_STORE_IO);
    assert!(worker.store.load_org_egress().expect("stored").is_empty());

    {
        let conn = worker.store.lock().expect("sqlite");
        conn.execute_batch("DROP TRIGGER fail_org_egress;")
            .expect("drop trigger");
    }
    drop(worker);
    drop(state);

    let reopened = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("reopened");
    let persisted_audit = {
        let data = reopened.inner.read().await;
        reopened.audit_snapshot(&data).expect("persisted audit")
    };
    assert!(persisted_audit.iter().any(|entry| {
        entry.kind == "egress.settings.changed"
            && entry.target == org.as_str()
            && entry.actor == DESTINATIONS_FILE_ACTOR
            && entry.summary.contains("10.0.0.0/8")
    }));

    let worker2 = open_worker(&reopened, "egress-retry");
    assert_eq!(
        reopened
            .apply_egress_settings(
                &worker2,
                &[(org.clone(), onsite.clone())],
                DESTINATIONS_FILE_ACTOR,
            )
            .await
            .expect("retry succeeds"),
        1
    );
    assert_eq!(
        worker2.store.load_org_egress().expect("stored"),
        vec![(org, onsite)]
    );
    drop(worker2);
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_failed_egress_save_with_subscribed_audit_destination_queues_no_feed_or_job() {
    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-outbox-egress-feed-fail-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("state");
    state.start_event_feed().await.expect("feed");
    let org = OrgId::new(DEFAULT_TENANT).expect("org");
    let onsite = OrgEgressSettings {
        allowed_internal_ranges: vec!["10.0.0.0/8".to_owned()],
        ..OrgEgressSettings::default()
    };
    let declared = DeclaredOutbox {
        organisations: vec![(org.clone(), onsite.clone())],
        destinations: vec![(
            org.clone(),
            OutboxDestinationSpec {
                destination_id: "siem".to_owned(),
                endpoint_url: "https://siem.example.invalid/hook".to_owned(),
                host_constraints: Vec::new(),
                sink_kind: OutboxSinkKind::WebhookEd25519,
                paused: false,
                feed: FeedSubscription {
                    streams: BTreeSet::from([ExportStream::Audit]),
                    min_severity: None,
                    notify: None,
                    email: None,
                },
            },
        )],
    };
    let opened = OutboxInputs::read(&state, declared)
        .expect("inputs")
        .open(&state)
        .expect("open");
    let worker = OutboxWorker::with_opened(&state, || Ok(opened)).expect("worker");
    {
        let conn = worker.store.lock().expect("sqlite");
        conn.execute_batch(
            "CREATE TRIGGER fail_org_egress BEFORE INSERT ON outbox_org_egress
             BEGIN
                 SELECT RAISE(ABORT, 'injected egress save failure');
             END;",
        )
        .expect("trigger");
    }

    let err = state
        .apply_egress_settings(&worker, worker.declared_egress(), DESTINATIONS_FILE_ACTOR)
        .await
        .expect_err("commit_org_egress failure must fail apply_egress_settings");
    assert_eq!(err.code, grdr_model::error::CODE_STORE_IO);
    let db_path = dir.join(grdr_server_config::state_layout::OUTBOX_JOBS_FILE);
    let counts = |path: &std::path::Path| -> (i64, i64, i64, i64) {
        let conn =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .expect("read outbox db");
        let count = |table: &str| -> i64 {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .expect("count")
        };
        (
            count("outbox_org_egress"),
            count("feed_cursor"),
            count("feed_log"),
            count("job"),
        )
    };
    assert_eq!(counts(&db_path), (0, 0, 0, 0));

    {
        let conn = worker.store.lock().expect("sqlite");
        conn.execute_batch("DROP TRIGGER fail_org_egress;")
            .expect("drop trigger");
    }
    assert_eq!(
        state
            .apply_egress_settings(&worker, worker.declared_egress(), DESTINATIONS_FILE_ACTOR)
            .await
            .expect("retry succeeds"),
        1
    );
    assert_eq!(counts(&db_path), (1, 1, 0, 1));
    drop(worker);
    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}
