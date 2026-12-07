// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::{
    Router,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use grdr_crypto::{AeadKey, SigningKeypair};
use grdr_export::codecs::StreamExportEnvelope;
use grdr_ports::{JobPort, JobState, OrgId, SingleCtx};
use grdr_rel_postgres::{PostgresConfig, PostgresRelationalStore};
use jiff::Timestamp;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};

use super::circuit::{CircuitOutcome, SharedAdmission};
use super::dispatch::{
    OutboxDestinationSpec, OutboxDispatchPayload, OutboxDrainSummary, OutboxSinkKind,
};
use super::reliability_tests::envelope;
use super::store::OutboxStore;
use super::{OUTBOX_JOB_KIND, OutboxWorker};

const DESTINATION: &str = "failover";
const CHILD_ORGANISATION: &str = "GRDR_TEST_OUTBOX_CHILD_ORG";
const CHILD_LEASE_MS: i64 = 5_000;
const TEST_OUTBOX_KEY: [u8; 32] = [71; 32];

struct ReplicaChild(std::process::Child);

impl Drop for ReplicaChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[derive(Default)]
struct MockSink {
    seen: Mutex<BTreeSet<String>>,
    accepted: Mutex<Vec<(String, u64)>>,
    retried: AtomicBool,
    accepted_before_ack: Notify,
}

fn replica(holder: &str, orgs: &[&OrgId]) -> (Arc<PostgresRelationalStore>, OutboxWorker) {
    let orgs: Vec<OrgId> = orgs.iter().map(|org| (*org).clone()).collect();
    let dsn = std::env::var("GRDR_TEST_POSTGRES_DSN").expect("disposable PostgreSQL DSN");
    let pg = Arc::new(
        PostgresRelationalStore::connect(
            PostgresConfig::parse_dsn(&dsn)
                .unwrap()
                .with_transport_policy(
                    grdr_ports::transport::BackendTransportPolicy::AdapterDefault,
                ),
        )
        .unwrap(),
    );
    pg.check_runtime_schema().unwrap();
    let journal: Arc<dyn JobPort + Send + Sync> = pg.clone();
    let worker = OutboxWorker::new(
        holder.into(),
        journal,
        Arc::new(
            OutboxStore::shared(
                pg.clone(),
                Arc::new(move || Ok(orgs.clone())),
                AeadKey::from_bytes(TEST_OUTBOX_KEY),
            )
            .unwrap(),
        ),
        SigningKeypair::generate().unwrap(),
    )
    .unwrap();
    (pg, worker)
}

#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN pointing to a disposable PostgreSQL database"]
fn replicas_share_cooldown_and_admit_one_probe() {
    let org = OrgId::new(format!("org-circuit-{}", uuid::Uuid::now_v7().simple())).unwrap();
    let (pg, first) = replica("first", &[&org]);
    let (other, second) = replica("second", &[&org]);
    let ctx = SingleCtx::new(org.clone());
    assert!(
        OutboxStore::shared(
            pg.clone(),
            Arc::new(|| Ok(Vec::new())),
            AeadKey::generate().unwrap()
        )
        .is_err()
    );
    let kind = format!("{OUTBOX_JOB_KIND}.{DESTINATION}");
    for n in 0..3 {
        let event = envelope(&org, &format!("item-{n}"), 1);
        first
            .enqueue_dispatch(
                DESTINATION,
                &event.dedup_key,
                org.as_str(),
                OutboxDispatchPayload::ExportEnvelopes {
                    envelopes: vec![event.clone()],
                },
            )
            .unwrap();
    }
    let a = pg
        .claim_outbox(&ctx, DESTINATION, &kind, "first", 10_000)
        .unwrap()
        .unwrap();
    let b = other
        .claim_outbox(&ctx, DESTINATION, &kind, "second", 10_000)
        .unwrap()
        .unwrap();
    assert!(!a.payload_json.contains("item-0"));
    assert!(first.store.decode_job(&ctx, &a).is_ok());
    let foreign = SingleCtx::new(OrgId::new(format!("{org}-other")).unwrap());
    assert!(first.store.decode_job(&foreign, &a).is_err());
    let SharedAdmission::Dispatch {
        generation: epoch, ..
    } = first.admit_shared_delivery(&ctx, DESTINATION, &a).unwrap()
    else {
        panic!("closed circuit must admit a delivery");
    };
    for _ in 0..super::tuning::tuning().unwrap().breaker().failure_threshold {
        first
            .record_shared_circuit(&ctx, DESTINATION, &a, epoch, CircuitOutcome::Retry)
            .unwrap();
    }
    assert!(matches!(
        second.admit_shared_delivery(&ctx, DESTINATION, &b).unwrap(),
        SharedAdmission::DeferForMs(_)
    ));

    let row = pg.outbox_circuit(&ctx, DESTINATION).unwrap();
    let mut circuit = row.circuit.unwrap();
    circuit["state"]["retry_after_at"] = serde_json::json!(Timestamp::UNIX_EPOCH);
    let JobState::Running { fence, .. } = a.state else {
        panic!("expected an active claim");
    };
    assert!(
        pg.update_outbox_circuit(
            &ctx,
            DESTINATION,
            &a.id,
            fence,
            row.version,
            &circuit.to_string()
        )
        .unwrap()
    );
    let SharedAdmission::Dispatch {
        generation: probe, ..
    } = first.admit_shared_delivery(&ctx, DESTINATION, &a).unwrap()
    else {
        panic!("elapsed cooldown must admit one probe");
    };
    assert!(matches!(
        second.admit_shared_delivery(&ctx, DESTINATION, &b).unwrap(),
        SharedAdmission::DeferForMs(_)
    ));
    first
        .record_shared_circuit(&ctx, DESTINATION, &a, probe, CircuitOutcome::Release)
        .unwrap();
    assert!(matches!(
        second.admit_shared_delivery(&ctx, DESTINATION, &b).unwrap(),
        SharedAdmission::Dispatch { .. }
    ));
}

#[tokio::test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN pointing to a disposable PostgreSQL database"]
async fn postgres_replica_failover_retries_with_the_same_dedup_key() {
    let org = OrgId::new(format!("org-ha-{}", uuid::Uuid::now_v7().simple())).unwrap();
    let foreign = OrgId::new(format!("{org}-other")).unwrap();
    let (pg, survivor) = replica("survivor", &[&org, &foreign]);
    let ctx = SingleCtx::new(org.clone());
    let mock = Arc::new(MockSink::default());
    let receiver_key = survivor.signing_key.public_key_bytes();
    let sink = Router::new().route(
        "/webhook",
        post({
            let mock = mock.clone();
            move |headers: HeaderMap, body: String| async move {
                let key = headers["webhook-id"].to_str().unwrap().to_owned();
                let timestamp = headers["webhook-timestamp"]
                    .to_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                grdr_export::signatures::verify_standard_webhook_ed25519(
                    &key,
                    timestamp,
                    headers["webhook-signature"].to_str().unwrap(),
                    &body,
                    &receiver_key,
                    Timestamp::now().as_second(),
                    300,
                )
                .unwrap();
                let envelopes: Vec<StreamExportEnvelope> = serde_json::from_str(&body).unwrap();
                if !mock.seen.lock().await.insert(key) {
                    mock.retried.store(true, Ordering::SeqCst);
                    return StatusCode::OK;
                }
                for env in envelopes {
                    let delay_ack = env.record_id == "A" && env.revision == 2;
                    mock.accepted
                        .lock()
                        .await
                        .push((env.record_id, env.revision));
                    if delay_ack {
                        mock.accepted_before_ack.notify_one();
                        std::future::pending::<()>().await;
                    }
                }
                StatusCode::OK
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/webhook", listener.local_addr().unwrap());
    let sink_task = tokio::spawn(async move { axum::serve(listener, sink).await.unwrap() });
    survivor
        .register_local_destination(
            &org,
            OutboxDestinationSpec {
                destination_id: DESTINATION.into(),
                endpoint_url: endpoint.clone(),
                host_constraints: Vec::new(),
                sink_kind: OutboxSinkKind::WebhookEd25519,
                paused: false,
                feed: Default::default(),
            },
        )
        .unwrap();
    let persisted = pg.outbox_destination(&ctx, DESTINATION).unwrap().unwrap();
    assert!(!persisted.contains(&endpoint));
    let other = SingleCtx::new(OrgId::new(format!("{org}-other")).unwrap());
    pg.save_outbox_metadata(
        &other,
        grdr_rel_postgres::OutboxMetadata::Destination {
            id: DESTINATION,
            json: &persisted,
        },
    )
    .unwrap();
    assert!(
        survivor
            .store
            .shared_destination(&other, DESTINATION)
            .is_err()
    );

    let mut job_ids = Vec::new();
    for (id, revision) in [("A", 1), ("A", 2), ("B", 5)] {
        let envelope = envelope(&org, id, revision);
        job_ids.push(
            survivor
                .enqueue_dispatch(
                    DESTINATION,
                    &envelope.dedup_key,
                    org.as_str(),
                    OutboxDispatchPayload::ExportEnvelopes {
                        envelopes: vec![envelope.clone()],
                    },
                )
                .unwrap(),
        );
    }
    let kind = format!("{OUTBOX_JOB_KIND}.{DESTINATION}");
    let (_, module) = module_path!().split_once("::").unwrap();
    let mut child = ReplicaChild(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                &format!("{module}::postgres_delivery_child"),
            ])
            .env(CHILD_ORGANISATION, org.as_str())
            .spawn()
            .unwrap(),
    );
    tokio::time::timeout(Duration::from_secs(20), mock.accepted_before_ack.notified())
        .await
        .unwrap();
    assert_eq!(
        mock.accepted.lock().await.as_slice(),
        &[("A".into(), 1), ("A".into(), 2)]
    );

    let baseline = pg
        .outbox_stream_cursor(&ctx, DESTINATION, "finding")
        .unwrap()
        .unwrap();
    let pass = survivor.drain_once_for_org(Some(&org)).await.unwrap();
    assert_eq!(pass.delivered, 1);
    assert_eq!(
        mock.accepted.lock().await.as_slice(),
        &[("A".into(), 1), ("A".into(), 2), ("B".into(), 5)]
    );
    assert!(
        pg.claim_outbox(&ctx, DESTINATION, &kind, "other", CHILD_LEASE_MS)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        pg.outbox_stream_cursor(&ctx, DESTINATION, "finding")
            .unwrap(),
        Some(baseline)
    );

    let blocked = pg
        .get_job(&grdr_ports::TenantCtx::Single(ctx.clone()), &job_ids[1])
        .unwrap()
        .unwrap();
    let JobState::Running {
        lease_expires_at_ms,
        ..
    } = blocked.state
    else {
        panic!("expected child lease");
    };
    child.0.kill().unwrap();
    assert!(!child.0.wait().unwrap().success());
    let wait = lease_expires_at_ms
        .saturating_sub(Timestamp::now().as_millisecond())
        .max(0);
    tokio::time::sleep(Duration::from_millis(
        wait.unsigned_abs().saturating_add(50),
    ))
    .await;
    assert_eq!(
        survivor
            .drain_once_for_org(Some(&org))
            .await
            .unwrap()
            .delivered,
        1
    );
    assert_eq!(
        mock.accepted.lock().await.as_slice(),
        &[("A".into(), 1), ("A".into(), 2), ("B".into(), 5)]
    );
    assert!(mock.retried.load(Ordering::SeqCst));
    assert!(
        pg.outbox_stream_cursor(&ctx, DESTINATION, "finding")
            .unwrap()
            .unwrap()
            > baseline
    );
    let older = envelope(&org, "A", 1);
    survivor
        .enqueue_dispatch(
            DESTINATION,
            "late-original-revision",
            org.as_str(),
            OutboxDispatchPayload::ExportEnvelopes {
                envelopes: vec![older],
            },
        )
        .unwrap();
    let pass = survivor.drain_once_for_org(Some(&org)).await.unwrap();
    assert_eq!(pass.processed, 1);
    assert_eq!(pass.delivered, 0);
    let status = survivor.snapshot_destination(&org, DESTINATION);
    assert_eq!(status.queued_count, 0);
    assert_eq!(status.delivered_count, 3);
    sink_task.abort();
}

#[tokio::test]
#[ignore = "child process of the PostgreSQL replica failover test"]
async fn postgres_delivery_child() {
    let Ok(org) = std::env::var(CHILD_ORGANISATION) else {
        return;
    };
    let org = OrgId::new(org).unwrap();
    let ctx = SingleCtx::new(org.clone());
    let foreign = OrgId::new(format!("{org}-other")).unwrap();
    let (pg, worker) = replica("child", &[&org, &foreign]);
    let kind = format!("{OUTBOX_JOB_KIND}.{DESTINATION}");
    let (dest, _) = worker
        .store
        .load_destinations()
        .unwrap()
        .into_iter()
        .find_map(|(id, dest)| {
            (id == org && dest.destination_id == DESTINATION).then_some((dest, id))
        })
        .unwrap();
    let mut summary = OutboxDrainSummary::default();
    for _ in 0..2 {
        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(CHILD_LEASE_MS.unsigned_abs());
        let job = pg
            .claim_outbox(&ctx, DESTINATION, &kind, "child", CHILD_LEASE_MS)
            .unwrap()
            .unwrap();
        worker
            .process_claimed(
                &ctx,
                &org,
                &dest,
                &BTreeMap::new(),
                &job,
                Timestamp::now(),
                deadline,
                &mut summary,
            )
            .await
            .unwrap();
    }
}
