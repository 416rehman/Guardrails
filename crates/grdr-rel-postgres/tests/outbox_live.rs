// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_ports::{
    CODE_JOBS_STALE_FENCE, JobEnqueueRequest, JobPort, JobState, OrgId, SingleCtx, TenantCtx,
};
use grdr_rel_postgres::{
    OutboxEnqueue, OutboxFinalState, OutboxMetadata, OutboxMetadataKind, OutboxRecordRevision,
    OutboxSettlement, PostgresConfig, PostgresRelationalStore,
};

const KIND: &str = "outbox.deliver.capacity";
const DEST: &str = "capacity";

fn runtime_store() -> Result<PostgresRelationalStore, Box<dyn std::error::Error>> {
    let dsn = std::env::var("GRDR_TEST_POSTGRES_DSN")?;
    let db = PostgresRelationalStore::connect(PostgresConfig::parse_dsn(&dsn)?)?;
    db.check_runtime_role()?;
    Ok(db)
}

#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN pointing to a disposable PostgreSQL database"]
fn outbox_compacts_receipts_and_fences_rescheduling() {
    let db = runtime_store().unwrap();
    let ticks = jiff::Timestamp::now().as_nanosecond();
    let ctx = SingleCtx::new(OrgId::new(format!("org-pg-capacity-{ticks}")).unwrap());
    for n in 0..5 {
        let req = JobEnqueueRequest {
            kind: KIND.into(),
            idempotency_key: format!("key-{n}"),
            payload_json: "{}".into(),
            not_before_ms: 0,
        };
        let revision = OutboxRecordRevision {
            stream: "finding".into(),
            record_id: format!("record-{n}"),
            revision: 1,
        };
        let revs = [revision];
        let OutboxEnqueue::Enqueued(id) = db.enqueue_outbox(&ctx, &req, DEST, 1, &revs).unwrap()
        else {
            panic!("a previous delivery consumed active capacity");
        };
        let job = db
            .claim_outbox(&ctx, DEST, KIND, "replica-a", 10_000)
            .unwrap()
            .unwrap();
        let JobState::Running { fence, .. } = job.state else {
            panic!("not claimed");
        };
        let now = jiff::Timestamp::now().as_millisecond();
        let settlement = |fence| OutboxSettlement {
            destination: DEST,
            route_fingerprint: "route-a",
            job_id: &id,
            fence,
            now_ms: now,
            expires_at_ms: now + 60_000,
            outcome: OutboxFinalState::Delivered(&revs),
        };
        let fence = if n == 0 {
            let resume_at = now + 250;
            db.reschedule_outbox(&ctx, &id, fence, "{}", resume_at)
                .unwrap();
            let deferred = db
                .get_job(&TenantCtx::Single(ctx.clone()), &id)
                .unwrap()
                .unwrap();
            assert_eq!(deferred.attempts, job.attempts);
            assert_eq!(deferred.state, JobState::Queued);
            assert_eq!(deferred.not_before_ms, resume_at);
            assert_eq!(
                db.reschedule_outbox(&ctx, &id, fence, "{}", now)
                    .unwrap_err()
                    .code,
                CODE_JOBS_STALE_FENCE
            );
            assert!(
                db.claim(&ctx, &[], "generic-worker", now + 1_000, 10_000)
                    .unwrap()
                    .is_none()
            );
            assert!(
                db.claim_outbox(&ctx, DEST, KIND, "replica-b", 10_000)
                    .unwrap()
                    .is_none()
            );
            std::thread::sleep(std::time::Duration::from_millis(250));
            let reclaimed = db
                .claim_outbox(&ctx, DEST, KIND, "replica-b", 10_000)
                .unwrap()
                .unwrap();
            let JobState::Running {
                fence: new_fence, ..
            } = reclaimed.state
            else {
                panic!("not reclaimed");
            };
            assert!(new_fence > fence);
            assert_eq!(
                db.settle_outbox(&ctx, settlement(fence)).unwrap_err().code,
                CODE_JOBS_STALE_FENCE
            );
            new_fence
        } else {
            fence
        };
        db.settle_outbox(&ctx, settlement(fence)).unwrap();
        assert_eq!(
            db.enqueue_outbox(&ctx, &req, DEST, 1, &revs).unwrap(),
            OutboxEnqueue::AlreadyExists(id)
        );
        assert!(
            db.claim_outbox(&ctx, DEST, KIND, "replica-b", 10_000)
                .unwrap()
                .is_none()
        );
    }
    let revision = OutboxRecordRevision {
        stream: "finding".into(),
        record_id: "record-0".into(),
        revision: 2,
    };
    let req = JobEnqueueRequest {
        kind: KIND.into(),
        idempotency_key: "next-route".into(),
        payload_json: "{}".into(),
        not_before_ms: 0,
    };
    let OutboxEnqueue::Enqueued(id) = db.enqueue_outbox(&ctx, &req, DEST, 1, &[revision]).unwrap()
    else {
        panic!("expected a new delivery");
    };
    assert_eq!(
        db.outbox_acknowledged_revisions(&ctx, DEST, "route-a", &id)
            .unwrap()
            .first()
            .map(|r| r.revision),
        Some(1)
    );
    assert!(
        db.outbox_acknowledged_revisions(&ctx, DEST, "route-b", &id)
            .unwrap()
            .is_empty()
    );
}

#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN pointing to a disposable PostgreSQL database"]
fn outbox_isolates_metadata_jobs_and_fences_by_organisation() {
    let db = runtime_store().unwrap();
    let tick = jiff::Timestamp::now().as_nanosecond();
    let org_a = OrgId::new(format!("org-{tick}-a")).unwrap();
    let org_b = OrgId::new(format!("org-{tick}-b")).unwrap();
    let a = SingleCtx::new(org_a.clone());
    let b = SingleCtx::new(org_b.clone());
    let req = JobEnqueueRequest {
        kind: KIND.into(),
        idempotency_key: "same-key".into(),
        payload_json: "{}".into(),
        not_before_ms: 0,
    };
    db.save_outbox_metadata(
        &a,
        OutboxMetadata::Destination {
            id: DEST,
            json: "{}",
        },
    )
    .unwrap();
    assert_eq!(
        db.outbox_metadata(&a, OutboxMetadataKind::Destination)
            .unwrap(),
        vec!["{}"]
    );
    assert!(
        db.outbox_metadata(&b, OutboxMetadataKind::Destination)
            .unwrap()
            .is_empty()
    );
    let OutboxEnqueue::Enqueued(id) = db.enqueue_outbox(&a, &req, DEST, 1, &[]).unwrap() else {
        panic!("first organisation should enqueue");
    };
    assert!(
        db.claim_outbox(&b, DEST, KIND, "worker", 10_000)
            .unwrap()
            .is_none()
    );
    let OutboxEnqueue::Enqueued(other) = db.enqueue_outbox(&b, &req, DEST, 1, &[]).unwrap() else {
        panic!("second organisation should enqueue independently");
    };
    assert_ne!(id, other);
    assert!(
        db.get_job(&TenantCtx::Single(b.clone()), &id)
            .unwrap()
            .is_none()
    );
    let delegated = SingleCtx::with_delegation(org_a.clone(), "test-delegation", 1).unwrap();
    assert!(db.enqueue_outbox(&delegated, &req, DEST, 1, &[]).is_err());
    let workbench = TenantCtx::set("workbench", vec![org_a]).unwrap();
    assert!(db.get_job(&workbench, &id).is_err());
    let job = db
        .claim_outbox(&a, DEST, KIND, "worker", 10_000)
        .unwrap()
        .unwrap();
    let JobState::Running { fence, .. } = job.state else {
        panic!("expected an active claim");
    };
    let now = jiff::Timestamp::now().as_millisecond();
    assert_eq!(
        db.settle_outbox(
            &a,
            OutboxSettlement {
                destination: "other-destination",
                route_fingerprint: "route-a",
                job_id: &id,
                fence,
                now_ms: now,
                expires_at_ms: now + 60_000,
                outcome: OutboxFinalState::Delivered(&[]),
            }
        )
        .unwrap_err()
        .code,
        CODE_JOBS_STALE_FENCE
    );
    assert_eq!(
        db.reschedule_outbox(&b, &id, fence, "{}", now)
            .unwrap_err()
            .code,
        CODE_JOBS_STALE_FENCE
    );
    assert_eq!(
        db.settle_outbox(
            &b,
            OutboxSettlement {
                destination: DEST,
                route_fingerprint: "route-a",
                job_id: &id,
                fence,
                now_ms: now,
                expires_at_ms: now + 60_000,
                outcome: OutboxFinalState::Delivered(&[]),
            }
        )
        .unwrap_err()
        .code,
        CODE_JOBS_STALE_FENCE
    );
    assert!(
        db.claim_outbox(&a, DEST, KIND, "other", 10_000)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        db.complete(&a, &id, fence, now).unwrap_err().code,
        CODE_JOBS_STALE_FENCE
    );
    db.settle_outbox(
        &a,
        OutboxSettlement {
            destination: DEST,
            route_fingerprint: "route-a",
            job_id: &id,
            fence,
            now_ms: now,
            expires_at_ms: now + 60_000,
            outcome: OutboxFinalState::Rejected {
                reason: "invalid delivery",
            },
        },
    )
    .unwrap();
    let status = db
        .outbox_destination_status(&a, DEST, KIND)
        .unwrap()
        .unwrap();
    assert_eq!(status.queued, 0);
    assert_eq!(status.delivered, 0);
    assert_eq!(status.dead_lettered, 0);
    assert_eq!(status.last_error.as_deref(), Some("invalid delivery"));
}

#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN pointing to a disposable PostgreSQL database"]
fn outbox_pruning_advances_acknowledged_cursors_past_an_expired_gap() {
    let db = runtime_store().unwrap();
    let tick = jiff::Timestamp::now().as_nanosecond();
    let ctx = SingleCtx::new(OrgId::new(format!("org-pg-retention-{tick}")).unwrap());
    let now = jiff::Timestamp::now().as_millisecond();
    for n in 0..3 {
        let req = JobEnqueueRequest {
            kind: KIND.into(),
            idempotency_key: format!("key-{n}"),
            payload_json: "{}".into(),
            not_before_ms: 0,
        };
        let revisions = [OutboxRecordRevision {
            stream: "finding".into(),
            record_id: format!("record-{n}"),
            revision: 1,
        }];
        let OutboxEnqueue::Enqueued(id) =
            db.enqueue_outbox(&ctx, &req, DEST, 3, &revisions).unwrap()
        else {
            panic!("each delivery must have its own job");
        };
        let job = db
            .claim_outbox(&ctx, DEST, KIND, "worker", 10_000)
            .unwrap()
            .unwrap();
        let JobState::Running { fence, .. } = job.state else {
            panic!("expected an active claim");
        };
        db.settle_outbox(
            &ctx,
            OutboxSettlement {
                destination: DEST,
                route_fingerprint: "route-a",
                job_id: &id,
                fence,
                now_ms: now + n * 1_000,
                expires_at_ms: now + 60_000,
                outcome: if n < 2 {
                    OutboxFinalState::DeadLetter {
                        json: "{}",
                        reason: "delivery rejected",
                    }
                } else {
                    OutboxFinalState::Delivered(&revisions)
                },
            },
        )
        .unwrap();
    }

    assert_eq!(
        db.outbox_stream_cursor(&ctx, DEST, "finding").unwrap(),
        None
    );
    db.prune_outbox(&ctx, now / 1_000 + 1).unwrap();
    assert_eq!(db.outbox_dead_letters(&ctx).unwrap().len(), 1);
    assert_eq!(
        db.outbox_stream_cursor(&ctx, DEST, "finding").unwrap(),
        None
    );
    db.prune_outbox(&ctx, now / 1_000 + 2).unwrap();
    assert!(db.outbox_dead_letters(&ctx).unwrap().is_empty());
    let cursor = db.outbox_stream_cursor(&ctx, DEST, "finding").unwrap();
    assert!(cursor.is_some());
    db.prune_outbox(&ctx, now / 1_000 + 2).unwrap();
    assert_eq!(
        db.outbox_stream_cursor(&ctx, DEST, "finding").unwrap(),
        cursor
    );
}
