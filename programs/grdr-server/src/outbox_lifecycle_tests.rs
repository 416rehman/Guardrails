// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::Path;
use axum::routing::{delete, get};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use grdr_crypto::{AeadKey, SigningKeypair};
use grdr_identity::openbao_store::OpenBaoSecretStore;
use grdr_integrations::manifest::SecretRef;
use grdr_ports::{JobPort, OrgId};
use jiff::{SignedDuration, Timestamp};

use super::dispatch::OutboxDestinationSpec;
use super::sink_spec::SinkSpec;
use super::store::OutboxStore;
use super::{OutboxWorker, bootstrap, secrets};
use crate::store::organisation::{DeletionQuorum, LifecycleChange};
use crate::store::{AppState, StorageBackend};

/// An organisation of its own: shredding evicts it from every worker in the process, so it must
/// not be the fixture organisation other tests run under.
fn ephemeral_state() -> AppState {
    let mut state = crate::store::organisation_tests::tenant("Outbox Co", "acc_outbox");
    state.ephemeral_outbox = true;
    state
}

async fn loop_running_after_a_wake(worker: &Arc<OutboxWorker>) -> bool {
    for _ in 0..50 {
        worker.wake_notify.notify_one();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    worker.loop_started.load(Ordering::SeqCst)
}

#[tokio::test]
async fn delivery_started_while_suspended_runs_again_after_resume_and_a_cancelled_deletion() {
    let state = ephemeral_state();
    let org = state.org_id().clone();
    let directory = &state.organisation_directory;
    directory
        .change(&org, LifecycleChange::Suspend, "opr")
        .expect("suspend");
    state
        .start_organisation_outbox_delivery()
        .await
        .expect("start");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    assert!(
        worker.loop_started.load(Ordering::SeqCst),
        "a server booted while suspended starts its delivery loop"
    );
    directory
        .change(&org, LifecycleChange::Resume, "opr")
        .expect("resume");
    assert!(loop_running_after_a_wake(&worker).await);

    let shred_after = Timestamp::now()
        .checked_add(SignedDuration::from_secs(3_600))
        .expect("time");
    directory
        .change(
            &org,
            LifecycleChange::RequestDeletion {
                shred_after,
                quorum: DeletionQuorum::One,
            },
            "opr",
        )
        .expect("delete");
    assert!(
        loop_running_after_a_wake(&worker).await,
        "deleting pauses delivery without stopping it"
    );
    directory
        .change(
            &org,
            LifecycleChange::CancelDeletion {
                now: Timestamp::now(),
            },
            "opr",
        )
        .expect("cancel");
    assert!(loop_running_after_a_wake(&worker).await);
}

#[tokio::test]
async fn shredding_the_organisation_that_built_a_worker_stops_its_loop() {
    let state = ephemeral_state();
    let org = state.org_id().clone();
    state
        .start_organisation_outbox_delivery()
        .await
        .expect("start");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    assert!(worker.loop_started.load(Ordering::SeqCst));
    OutboxWorker::shred_organisation_workers(&state.organisation_directory, &org)
        .await
        .expect("shred");
    assert!(worker.retired.load(Ordering::SeqCst));
    assert!(
        !loop_running_after_a_wake(&worker).await,
        "a retired worker's loop must stop"
    );
    let rebuilt = OutboxWorker::for_app_state(&state).expect("worker");
    assert!(
        !Arc::ptr_eq(&rebuilt, &worker),
        "the retired worker left the registry"
    );
}

/// An OpenBao double that records the secret paths deleted from it.
async fn recording_openbao() -> (OpenBaoSecretStore, Arc<Mutex<Vec<String>>>) {
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&deleted);
    let app = Router::new().route(
        "/v1/secret/metadata/{key}",
        axum::routing::delete(move |Path(key): Path<String>| {
            let log = Arc::clone(&log);
            async move {
                log.lock().unwrap().push(key);
                axum::http::StatusCode::NO_CONTENT
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let store = OpenBaoSecretStore::new(
        &format!("http://{addr}"),
        "secret",
        None,
        None,
        "token",
        true,
    )
    .unwrap();
    (store, deleted)
}

fn openbao_destination() -> OutboxDestinationSpec {
    OutboxDestinationSpec {
        destination_id: "hec".into(),
        endpoint_url: "https://siem.example.test/services/collector/event".into(),
        host_constraints: Vec::new(),
        sink_kind: SinkSpec::splunk_hec(
            SecretRef {
                store: secrets::OPENBAO_REF_STORE.into(),
                key: "hec".into(),
            },
            "main",
            false,
        ),
        paused: false,
        feed: Default::default(),
    }
}

/// A fenced organisation has already left the worker's engine, so only its stored destinations
/// still name its credentials; the shred must delete them from the store's copy.
async fn shredding_deletes_credentials_the_engine_no_longer_holds(
    journal: Arc<dyn JobPort + Send + Sync>,
    store: OutboxStore,
    org: &OrgId,
) {
    store.save_destination(org, &openbao_destination()).unwrap();
    let (bao, deleted) = recording_openbao().await;
    let mut worker = OutboxWorker::new(
        "shred-test".into(),
        journal,
        Arc::new(store),
        SigningKeypair::generate().unwrap(),
    )
    .unwrap();
    worker.openbao = Some(Arc::new(bao));
    worker.evict_organisation(org).unwrap();
    worker.forget_organisation(org).await.unwrap();
    assert_eq!(
        deleted.lock().unwrap().clone(),
        vec![secrets::keystore_key(org, "hec")]
    );
}

#[tokio::test]
async fn shredding_a_fenced_organisation_deletes_its_stored_credentials() {
    let (journal, store) = bootstrap::open_journal_and_store(&StorageBackend::Memory).unwrap();
    let org = OrgId::new("org_fenced_local").unwrap();
    shredding_deletes_credentials_the_engine_no_longer_holds(journal, store, &org).await;
}

#[tokio::test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN pointing to a disposable PostgreSQL database"]
async fn shredding_a_fenced_organisation_deletes_its_shared_credentials() {
    let dsn = std::env::var("GRDR_TEST_POSTGRES_DSN").unwrap();
    let pg = Arc::new(
        grdr_rel_postgres::PostgresRelationalStore::connect(
            grdr_rel_postgres::PostgresConfig::parse_dsn(&dsn).unwrap(),
        )
        .unwrap(),
    );
    pg.check_runtime_schema().unwrap();
    let org = OrgId::new(format!("org_fenced_{}", uuid::Uuid::now_v7().simple())).unwrap();
    // The directory no longer lists a fenced organisation as served.
    let store = OutboxStore::shared(
        pg.clone(),
        Arc::new(|| Ok(Vec::new())),
        AeadKey::from_bytes([7; 32]),
    )
    .unwrap();
    shredding_deletes_credentials_the_engine_no_longer_holds(pg, store, &org).await;
}

#[tokio::test]
async fn evicting_shared_worker_forgets_cached_secrets_without_deleting_store_keys() {
    let reads = Arc::new(AtomicUsize::new(0));
    let deletes = Arc::new(AtomicUsize::new(0));
    let reads_ref = Arc::clone(&reads);
    let deletes_ref = Arc::clone(&deletes);
    let app = Router::new()
        .route(
            "/v1/secret/data/{key}",
            get(move || {
                let reads_ref = Arc::clone(&reads_ref);
                async move {
                    reads_ref.fetch_add(1, Ordering::SeqCst);
                    format!(
                        r#"{{"data":{{"data":{{"value_b64":"{}"}}}}}}"#,
                        B64.encode(b"shared-secret")
                    )
                }
            }),
        )
        .route(
            "/v1/secret/metadata/{key}",
            delete(move || {
                let deletes_ref = Arc::clone(&deletes_ref);
                async move {
                    deletes_ref.fetch_add(1, Ordering::SeqCst);
                    axum::http::StatusCode::NO_CONTENT
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let openbao = OpenBaoSecretStore::new(
        &format!("http://{addr}"),
        "secret",
        None,
        None,
        "bao-token",
        true,
    )
    .unwrap();
    let (journal, store) = bootstrap::open_journal_and_store(&StorageBackend::Memory).unwrap();
    let mut worker = OutboxWorker::new(
        "shared-evict-test".into(),
        journal,
        Arc::new(store),
        SigningKeypair::generate().unwrap(),
    )
    .unwrap();
    let directory =
        Arc::new(crate::store::organisation::OrganisationDirectory::open_embedded(None).unwrap());
    worker.directory = Some(Arc::clone(&directory));
    worker.openbao = Some(Arc::new(openbao));
    let worker = Arc::new(worker);
    let org = OrgId::new("org_shared_cache_evict").unwrap();
    let other_org = OrgId::new("org_shared_cache_keep").unwrap();
    let secret_ref = SecretRef {
        store: secrets::OPENBAO_REF_STORE.into(),
        key: "hec".into(),
    };

    assert_eq!(
        worker
            .resolve_secret_refs_cached(&org, &[&secret_ref])
            .await
            .unwrap()
            .get("hec")
            .map(String::as_str),
        Some("shared-secret")
    );
    assert_eq!(
        worker
            .resolve_secret_refs_cached(&other_org, &[&secret_ref])
            .await
            .unwrap()
            .get("hec")
            .map(String::as_str),
        Some("shared-secret")
    );
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    // Warm reads hit the in-memory secret cache.
    worker
        .resolve_secret_refs_cached(&org, &[&secret_ref])
        .await
        .unwrap();
    assert_eq!(reads.load(Ordering::SeqCst), 2);

    // Register the shared worker without an owning org and run process-wide eviction.
    super::OUTBOX_WORKERS
        .get_or_init(|| Mutex::new(Default::default()))
        .lock()
        .unwrap()
        .insert("shared-evict-test".into(), Arc::clone(&worker));
    OutboxWorker::evict_organisation_from_workers(&directory, &org)
        .await
        .unwrap();
    if let Some(reg) = super::OUTBOX_WORKERS.get()
        && let Ok(mut guard) = reg.lock()
    {
        guard.remove("shared-evict-test");
    }

    assert_eq!(
        deletes.load(Ordering::SeqCst),
        0,
        "replica eviction must not delete shared OpenBao secrets owned by the shredder"
    );
    // Evicted org must miss the secret cache; unrelated org stays cached.
    worker
        .resolve_secret_refs_cached(&other_org, &[&secret_ref])
        .await
        .unwrap();
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    worker
        .resolve_secret_refs_cached(&org, &[&secret_ref])
        .await
        .unwrap();
    assert_eq!(reads.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn shared_outbox_worker_survives_initial_org_shred_and_secondary_org_lru_eviction() {
    let dir = std::env::temp_dir().join(format!("grdr-outbox-shared-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let dsn = "postgres://grdr_outbox:secret_pw@127.0.0.1:5432/guardrails?sslmode=disable";

    let mut primary = crate::store::organisation_tests::tenant("Primary Co", "acc_primary");
    primary.backend = StorageBackend::Ha {
        postgres_dsn: dsn.to_owned().into(),
        operator_postgres_dsn:
            "postgres://grdr_operator:secret_pw@127.0.0.1:5432/guardrails?sslmode=disable"
                .to_owned()
                .into(),
        lake: grdr_server_config::ClusterLake::Dir(dir.join("objects")),
        state_dir: dir.join("state"),
    };
    let initial_org = primary.org_id().clone();
    let secondary_org = OrgId::new("org_shared_secondary").unwrap();
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let mut secondary = crate::store::organisation_tests::tenant("Secondary Co", "acc_secondary");
    secondary.backend = primary.backend.for_organisation(&secondary_org).unwrap();
    let mut distributed = crate::store::organisation_tests::tenant("Dist Co", "acc_dist");
    distributed.backend = StorageBackend::Distributed {
        postgres_dsn: dsn.to_owned().into(),
        operator_postgres_dsn:
            "postgres://grdr_operator:secret_pw@127.0.0.1:5432/guardrails?sslmode=disable"
                .to_owned()
                .into(),
        nats_url: "nats://127.0.0.1:4222".into(),
        lake: grdr_server_config::ClusterLake::Dir(dir.join("objects")),
        state_dir: dir.join("state"),
    };

    let primary_key = bootstrap::storage_key_for_state(&primary);
    let secondary_key = bootstrap::storage_key_for_state(&secondary);
    let distributed_key = bootstrap::storage_key_for_state(&distributed);
    assert_eq!(primary_key, secondary_key);
    assert!(!primary_key.contains("organisations"));
    assert!(!primary_key.contains("secret_pw"));
    assert_ne!(primary_key, distributed_key);

    // Shred the initial org before starting delivery so !has_tenant_data() holds.
    let future = Timestamp::now()
        .checked_add(SignedDuration::from_secs(
            (i64::from(primary.limits.server.tenancy.deletion_cancel_window_days) + 1) * 86_400,
        ))
        .unwrap();
    primary
        .organisation_directory
        .change(
            &initial_org,
            LifecycleChange::RequestDeletion {
                shred_after: future,
                quorum: DeletionQuorum::One,
            },
            "opr_shred",
        )
        .unwrap();
    primary
        .organisation_directory
        .change(
            &initial_org,
            LifecycleChange::Shred { now: future },
            "opr_shred",
        )
        .unwrap();
    assert!(
        !primary
            .organisation_directory
            .current(&initial_org)
            .unwrap()
            .unwrap()
            .has_tenant_data()
    );

    let opened_for = |key_state: &AppState| {
        let (journal, store) = bootstrap::open_journal_and_store(&StorageBackend::Memory).unwrap();
        let engine =
            super::engine::OutboxEngineState::load_from_store(&store, 0, Timestamp::now()).unwrap();
        let _ = key_state;
        Ok(bootstrap::OpenedOutbox {
            journal,
            store,
            engine,
            openbao: None,
            env_grants: super::env_grants::EnvSecretGrants::default(),
            declared: bootstrap::DeclaredOutbox::default(),
        })
    };
    let worker = OutboxWorker::with_opened(&primary, || opened_for(&primary)).unwrap();
    assert!(
        worker.owner_org.is_none(),
        "shared workers must not bind lifetime to the startup organisation"
    );

    primary.start_outbox_delivery(Some(&worker));
    assert!(
        loop_running_after_a_wake(&worker).await,
        "shared outbox delivery must start even when the initial organisation has no tenant data"
    );

    let reused = OutboxWorker::with_opened(&secondary, || opened_for(&secondary)).unwrap();
    assert!(Arc::ptr_eq(&worker, &reused));

    // Initial-org shred and secondary-org LRU eviction must leave the shared worker active.
    OutboxWorker::shred_organisation_workers(&primary.organisation_directory, &initial_org)
        .await
        .unwrap();
    OutboxWorker::evict_organisation_from_workers(&primary.organisation_directory, &secondary_org)
        .await
        .unwrap();
    assert!(!worker.retired.load(Ordering::SeqCst));
    assert!(loop_running_after_a_wake(&worker).await);
    assert!(
        super::OUTBOX_WORKERS
            .get()
            .and_then(|reg| reg.lock().ok())
            .is_some_and(|guard| guard.contains_key(&primary_key))
    );

    // Clean up test registration.
    worker.retired.store(true, Ordering::SeqCst);
    worker.wake_notify.notify_one();
    if let Some(reg) = super::OUTBOX_WORKERS.get()
        && let Ok(mut guard) = reg.lock()
    {
        guard.remove(&primary_key);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
