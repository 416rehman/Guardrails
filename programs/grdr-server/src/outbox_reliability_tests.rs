// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::{Json, Router, http::HeaderMap, routing::post};
use grdr_export::codecs::StreamExportEnvelope;
use grdr_export::mapping::MappingSchemaRef;
use grdr_integrations::manifest::SecretRef;
use grdr_ports::{JobEnqueueOutcome, JobEnqueueRequest, JobState, OrgId, SingleCtx, TenantCtx};
use jiff::Timestamp;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tracing::instrument::WithSubscriber as _;

use super::deliver::PendingAck;
use super::dispatch::{
    OutboxDestinationSpec, OutboxDispatchPayload, OutboxDrainSummary, OutboxSinkKind,
    StoredJobEnvelope,
};
use super::{OUTBOX_JOB_KIND, OutboxWorker};
use crate::store::{AppState, StorageBackend};

pub(super) fn envelope(org: &OrgId, id: &str, revision: u64) -> StreamExportEnvelope {
    StreamExportEnvelope {
        grdr_export: "1".into(),
        stream: "finding".into(),
        record_id: id.into(),
        revision,
        dedup_key: format!("finding:{id}:{revision}"),
        emitted_at: Timestamp::now().to_string(),
        organisation: org.as_str().into(),
        replay: false,
        schema: MappingSchemaRef {
            dialect: "ocsf".into(),
            version: "1.9".into(),
            mapping_rev: "1".into(),
        },
        record: json!({"severity":"high"}),
    }
}

#[derive(Clone, Default)]
struct CapturedLog(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn enqueue_denies_an_export_from_another_organisation() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let worker = OutboxWorker::with_declaration(&state, || Ok(Default::default())).unwrap();
    let sender = OrgId::new("org-sender").unwrap();
    let foreign = OrgId::new("org-foreign").unwrap();
    let err = worker
        .enqueue_dispatch(
            "siem",
            "batch",
            sender.as_str(),
            OutboxDispatchPayload::ExportEnvelopes {
                envelopes: vec![
                    envelope(&sender, "allowed", 1),
                    envelope(&foreign, "foreign", 1),
                ],
            },
        )
        .unwrap_err();
    assert_eq!(err.code, grdr_model::error::CODE_POLICY_DENIED);
    let response = crate::connect_error::encode_connect_error(
        crate::connect_error::WireEncoding::Json,
        "outbox-test",
        &crate::connect_error::ApiError::from_coded(err),
    );
    assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    assert_eq!(worker.snapshot_destination(&sender, "siem").queued_count, 0);
    assert_eq!(
        worker.snapshot_destination(&foreign, "siem").queued_count,
        0
    );
}

#[test]
fn delivery_keys_distinguish_organisations_and_destinations() {
    use super::enqueue::delivery_key;

    let local = OrgId::new("org-local").unwrap();
    let other = OrgId::new("org-other").unwrap();
    let key = delivery_key(&local, "siem", "revision", None);
    assert_ne!(key, delivery_key(&other, "siem", "revision", None));
    assert_ne!(key, delivery_key(&local, "backup", "revision", None));
}

#[test]
fn exhausted_claim_does_not_archive_another_organisations_records() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let worker = OutboxWorker::with_declaration(&state, || Ok(Default::default())).unwrap();
    let org = OrgId::new("org-archive-owner").unwrap();
    let foreign = OrgId::new("org-archive-foreign").unwrap();
    let ctx = SingleCtx::new(org.clone());
    let env = StoredJobEnvelope {
        destination_id: "siem".into(),
        dedup_key: "wrong-organisation".into(),
        route_fingerprint: String::new(),
        settled_claims: 0,
        attempt_count: 0,
        ack: None,
        dispatch: OutboxDispatchPayload::ExportEnvelopes {
            envelopes: vec![envelope(&foreign, "record", 1)],
        },
    };
    let kind = format!("{OUTBOX_JOB_KIND}.siem");
    let now = Timestamp::now();
    let req = JobEnqueueRequest {
        kind: kind.clone(),
        idempotency_key: env.dedup_key.clone(),
        payload_json: serde_json::to_string(&env).unwrap(),
        not_before_ms: now.as_millisecond(),
    };
    let JobEnqueueOutcome::Enqueued(job) = worker.journal.enqueue(&ctx, &req).unwrap() else {
        panic!("expected a new delivery");
    };
    let mut claimed = worker
        .journal
        .claim(&ctx, &[&kind], "test-worker", now.as_millisecond(), 30_000)
        .unwrap()
        .unwrap();
    claimed.attempts = super::tuning::tuning().unwrap().retry.max_attempts;
    let mut summary = OutboxDrainSummary::default();
    worker.handle_local_failure(
        &ctx,
        &org,
        "siem",
        &claimed,
        grdr_model::error::CODE_POLICY_DENIED,
        now,
        &mut summary,
    );
    let failed = worker
        .journal
        .get_job(&TenantCtx::Single(ctx), &job.id)
        .unwrap()
        .unwrap();
    assert!(matches!(failed.state, JobState::Failed { .. }));
    assert_eq!(summary.dead_lettered, 0);
    assert!(worker.list_dead_letters(&org).is_empty());
}

#[test]
fn ephemeral_outbox_accepts_implicit_memory_storage() {
    use clap::Parser as _;

    let args = crate::Args::try_parse_from([
        "grdr-server",
        "--bind",
        "127.0.0.1:9443",
        "--operator-bind",
        "127.0.0.1:9444",
        "--ephemeral-outbox",
    ])
    .unwrap();
    assert!(args.ephemeral_outbox);
}

#[tokio::test]
async fn memory_outbox_requires_acknowledgement_to_start() {
    let mut state = AppState::init(StorageBackend::Memory, false).unwrap();
    let worker = OutboxWorker::with_declaration(&state, || Ok(Default::default())).unwrap();
    assert_eq!(state.outbox_mode().status(), "disabled");
    let messages = CapturedLog::default();
    let capture = messages.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || capture.clone())
        .finish();
    state
        .start_outbox_delivery(state.outbox_inputs(false).unwrap())
        .with_subscriber(subscriber)
        .await
        .unwrap();
    assert!(!worker.loop_started.load(Ordering::SeqCst));
    let log = String::from_utf8_lossy(&messages.0.lock().unwrap()).into_owned();
    assert!(log.contains("memory storage"));
    assert!(log.contains("--ephemeral-outbox"));
    state.ephemeral_outbox = true;
    state
        .start_outbox_delivery(state.outbox_inputs(false).unwrap())
        .await
        .unwrap();
    assert!(worker.loop_started.load(Ordering::SeqCst));
    assert_eq!(state.outbox_mode().status(), "ephemeral");
}

#[derive(Default)]
struct HecMock {
    sends: AtomicUsize,
    polls: AtomicUsize,
    channel: Mutex<String>,
}

#[tokio::test]
async fn splunk_indexer_ack_is_persisted_polled_and_retried_on_expiry() {
    let mock = Arc::new(HecMock::default());
    let internal = Router::new()
        .route(
            "/services/collector/event",
            post({
                let mock = mock.clone();
                move |headers: HeaderMap| async move {
                    let channel = headers
                        .get("x-splunk-request-channel")
                        .unwrap()
                        .to_str()
                        .unwrap();
                    uuid::Uuid::parse_str(channel).unwrap();
                    *mock.channel.lock().await = channel.to_owned();
                    assert_eq!(headers.get("authorization").unwrap(), "Splunk test-token");
                    let ack = mock.sends.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"code": 0, "ackId": ack.to_string()}))
                }
            }),
        )
        .route(
            "/services/collector/ack",
            post({
                let mock = mock.clone();
                move |headers: HeaderMap, Json(body): Json<Value>| async move {
                    assert_eq!(
                        headers
                            .get("x-splunk-request-channel")
                            .unwrap()
                            .to_str()
                            .unwrap(),
                        mock.channel.lock().await.as_str()
                    );
                    let ack = body["acks"][0].as_u64().unwrap();
                    let poll = mock.polls.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"acks": {(ack.to_string()): poll > 0}}))
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let listener_task = tokio::spawn(async move { axum::serve(listener, internal).await.unwrap() });
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let worker = OutboxWorker::with_declaration(&state, || Ok(Default::default())).unwrap();
    let org = OrgId::new("org-hec-ack").unwrap();
    let ctx = SingleCtx::new(org.clone());
    let dest = OutboxDestinationSpec {
        destination_id: "hec".into(),
        endpoint_url: format!("http://{address}/services/collector/event"),
        host_constraints: Vec::new(),
        sink_kind: OutboxSinkKind::SplunkHec {
            secret_ref: SecretRef {
                store: "env".into(),
                key: "HEC_TEST_TOKEN".into(),
            },
            index: "main".into(),
            use_ack: true,
        },
        paused: false,
        feed: Default::default(),
    };
    worker
        .register_local_destination(&org, dest.clone())
        .unwrap();
    worker
        .set_org_secret(&org, "HEC_TEST_TOKEN", "test-token".into())
        .unwrap();
    let job_id = worker
        .enqueue_dispatch(
            "hec",
            "dedup",
            org.as_str(),
            OutboxDispatchPayload::ExportEnvelopes {
                envelopes: vec![envelope(&org, "record", 1)],
            },
        )
        .unwrap();
    assert_eq!(worker.drain_once().await.unwrap().delivered, 0);
    let read_ctx = TenantCtx::Single(ctx.clone());
    let read_job = || worker.journal.get_job(&read_ctx, &job_id).unwrap().unwrap();
    let parse = |json: &str| serde_json::from_str::<StoredJobEnvelope>(json).unwrap();
    let job = read_job();
    assert!(matches!(
        parse(&job.payload_json).ack,
        Some(PendingAck::AwaitingAck { ack_id: 0, .. })
    ));

    let kind = format!("{OUTBOX_JOB_KIND}.hec");
    let secrets = BTreeMap::from([("HEC_TEST_TOKEN".into(), "test-token".into())]);
    let mut summary = OutboxDrainSummary::default();
    let mut process_at = job.not_before_ms;
    for stage in ["pending", "expired", "resend", "confirmed"] {
        let now = Timestamp::from_millisecond(process_at).unwrap();
        let mut claimed = worker
            .journal
            .claim(&ctx, &[&kind], "hec-test", process_at, 30_000)
            .unwrap()
            .unwrap();
        if stage == "expired" {
            let mut env = parse(&claimed.payload_json);
            let Some(PendingAck::AwaitingAck { expires_at, .. }) = &mut env.ack else {
                panic!("missing acknowledgement");
            };
            *expires_at = now;
            claimed.payload_json = serde_json::to_string(&env).unwrap();
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        worker
            .process_claimed(
                &ctx,
                &org,
                &dest,
                &secrets,
                &claimed,
                now,
                deadline,
                &mut summary,
            )
            .await
            .unwrap();
        let job = read_job();
        let env = parse(&job.payload_json);
        match stage {
            "pending" => assert!(matches!(
                env.ack,
                Some(PendingAck::AwaitingAck { ack_id: 0, .. })
            )),
            "expired" => assert!(env.ack.is_none()),
            "resend" => assert!(matches!(
                env.ack,
                Some(PendingAck::AwaitingAck { ack_id: 1, .. })
            )),
            _ => assert!(matches!(job.state, JobState::Completed { .. })),
        }
        process_at = job.not_before_ms;
    }
    assert_eq!(mock.sends.load(Ordering::SeqCst), 2);
    assert_eq!(mock.polls.load(Ordering::SeqCst), 2);
    assert_eq!(summary.delivered, 1);
    assert_eq!(summary.retried, 1);
    listener_task.abort();
}

#[test]
fn migrate_postgres_parses_without_bind_or_dsn_flags_and_reads_boot_file() {
    use clap::Parser as _;
    use grdr_rel_postgres::{CODE_PG_CONFIG, PostgresSslMode};

    let dir = crate::boot_config::private_test_base_dir()
        .join(format!("grdr-migrate-boot-test-{}", std::process::id()));
    crate::boot_config::create_private_scratch_dir(&dir);
    let dsn_file = dir.join("postgres.dsn");
    let ca_file = dir.join("ca.pem");
    let cfg_file = dir.join("server.toml");
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
        &dsn_file,
        b"postgres://migrator:secret@db.example.invalid:5432/grdr?sslmode=verify-full\n",
    )
    .unwrap();
    std::fs::write(
        &ca_file,
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dsn_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&ca_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    std::fs::write(
        &cfg_file,
        format!(
            "[server]\nprofile = \"ha\"\npublic_url = \"https://grdr.example.invalid\"\n\n[storage.database]\ndsn_file = {:?}\n\n[tls]\nca_file = {:?}\n",
            dsn_file.to_str().unwrap(),
            ca_file.to_str().unwrap()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o640)).unwrap();
    }

    let args = crate::Args::try_parse_from([
        "grdr-server",
        "--config",
        cfg_file.to_str().unwrap(),
        "--postgres-migration-dsn-stdin",
    ])
    .unwrap();
    assert!(args.postgres_migration_dsn_stdin);
    let boot = args.boot.resolve(&|_| None).unwrap();
    let config = crate::startup::prepare_postgres_migration_config(
        &boot,
        args.postgres_dsn
            .map(crate::auth::SecretToken::expose_for_boot),
    )
    .unwrap();
    assert_eq!(config.ssl_mode, PostgresSslMode::VerifyFull);
    assert!(config.ca_cert_pem.is_some());

    let err = crate::startup::prepare_postgres_migration_config(
        &boot,
        Some(
            "postgres://migrator:secret@db.example.invalid:5432/grdr?sslmode=require"
                .to_owned()
                .into(),
        ),
    )
    .unwrap_err();
    assert_eq!(err.code, CODE_PG_CONFIG);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn outbox_shared_key_reads_configured_boot_path() {
    let dir = crate::boot_config::private_test_base_dir()
        .join(format!("grdr-outbox-key-boot-test-{}", std::process::id()));
    crate::boot_config::create_private_scratch_dir(&dir);
    let key_file = dir.join("outbox.key");
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(&key_file, &[9_u8; 32]).unwrap();
    super::bootstrap::read_shared_key(Some(&key_file)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_shared_outbox_needs_both_postgres_and_its_key() {
    use super::bootstrap::shared_parts;
    assert_eq!(shared_parts(Some(1), Some(2)).unwrap(), Some((1, 2)));
    assert_eq!(shared_parts::<u8, u8>(None, None).unwrap(), None);
    let no_key = shared_parts(Some(1), None::<u8>).unwrap_err();
    assert!(no_key.message.contains("outbox key"), "{}", no_key.message);
    let no_postgres = shared_parts(None::<u8>, Some(2)).unwrap_err();
    assert!(
        no_postgres.message.contains("PostgreSQL"),
        "{}",
        no_postgres.message
    );
}

#[test]
fn public_url_https_supplies_feed_console_base_url() {
    let mut settings = grdr_server_config::BootSettings::load(
        None,
        &|_| None,
        &crate::boot_config::verify_boot_file_trust,
    )
    .unwrap();
    settings.set("server.profile", "ha").unwrap();
    settings
        .set("server.public_url", "https://console.example.test")
        .unwrap();
    let boot = settings.resolve().unwrap();
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    state
        .feed
        .set_console_base_url(boot.public_url_https().unwrap())
        .unwrap();
    let err = state
        .feed
        .set_console_base_url(boot.public_url_https().unwrap())
        .unwrap_err();
    assert_eq!(err.code, grdr_model::error::CODE_INVALID_INPUT);
}
