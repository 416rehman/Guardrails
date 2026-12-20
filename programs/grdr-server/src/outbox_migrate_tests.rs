// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr server migrate` reads embedded outbox rows without this server's types. These
//! tests hold its fixture, its signed-webhook lookup and its feed subscription lookup to
//! them.

use grdr_egress::OrgEgressSettings;
use grdr_server_config::outbox_sink::{
    FEED_STREAMS_POINTER, SIGNED_WEBHOOK_SINK_KIND, SINK_KIND_POINTER,
};
use serde_json::Value;

use super::dispatch::{DeadLetterEntry, OutboxDestinationSpec};
use super::sink_spec::SinkSpec;
use crate::feed::FeedSubscription;

const MIGRATE_FIXTURE: &str =
    include_str!("../../grdr/tests/fixtures/migrate/embedded-outbox.json");

fn fixture(pointer: &str) -> Value {
    let all: Value = serde_json::from_str(MIGRATE_FIXTURE).unwrap();
    all.pointer(pointer).unwrap().clone()
}

#[test]
fn the_migration_fixture_holds_rows_this_server_decodes() {
    let Value::Object(destinations) = fixture("/destinations") else {
        panic!("the fixture has no destinations");
    };
    for (id, spec) in destinations {
        let decoded: OutboxDestinationSpec = serde_json::from_value(spec).unwrap();
        assert_eq!(decoded.destination_id, id);
    }
    serde_json::from_value::<DeadLetterEntry>(fixture("/dead_letter")).unwrap();
    serde_json::from_value::<OrgEgressSettings>(fixture("/egress")).unwrap();
    let feed: FeedSubscription = serde_json::from_value(fixture("/feed")).unwrap();
    assert!(!feed.streams.is_empty());
}

#[test]
fn a_signed_webhook_serialises_where_the_migration_looks_for_it() {
    let spec = OutboxDestinationSpec {
        destination_id: "hook".into(),
        endpoint_url: "https://hook.example/in".into(),
        host_constraints: Vec::new(),
        sink_kind: SinkSpec::webhook_ed25519(),
        paused: false,
        feed: Default::default(),
    };
    let json = serde_json::to_value(spec).unwrap();
    assert_eq!(
        json.pointer(SINK_KIND_POINTER).and_then(Value::as_str),
        Some(SIGNED_WEBHOOK_SINK_KIND)
    );
}

#[test]
fn feed_streams_serialise_where_the_migration_looks_for_them() {
    let spec = OutboxDestinationSpec {
        destination_id: "splunk".into(),
        endpoint_url: "https://hec.example/services".into(),
        host_constraints: Vec::new(),
        sink_kind: SinkSpec::webhook_ed25519(),
        paused: true,
        feed: serde_json::from_value(fixture("/feed")).unwrap(),
    };
    let json = serde_json::to_value(spec).unwrap();
    assert_eq!(
        json.pointer(FEED_STREAMS_POINTER).and_then(Value::as_array),
        Some(&vec![Value::from("finding")])
    );
}

#[test]
fn pending_jobs_and_kind_prefix_match_the_shared_declaration() {
    use grdr_ports::{FencingToken, JobEnqueueRequest, JobState, OrgId, SingleCtx};
    use grdr_server_config::outbox_queries::{
        OUTBOX_JOB_KIND, OUTBOX_JOB_KIND_LIKE, OUTBOX_JOB_KIND_PREFIX, PENDING_JOB_STATUS_TAGS,
        PENDING_OUTBOX_JOBS_WHERE_SQL,
    };

    use super::bootstrap::open_journal_and_store;
    use super::dispatch::{OutboxDispatchPayload, StoredJobEnvelope};
    use crate::store::StorageBackend;

    assert_eq!(OUTBOX_JOB_KIND, grdr_rel_postgres::OUTBOX_JOB_KIND);
    assert_eq!(OUTBOX_JOB_KIND_PREFIX, grdr_ports::DELIVERY_JOB_KIND_PREFIX);
    assert_eq!(
        OUTBOX_JOB_KIND_PREFIX,
        format!("{}.", grdr_rel_postgres::OUTBOX_JOB_KIND)
    );
    assert_eq!(
        OUTBOX_JOB_KIND_LIKE,
        format!("{}.%", grdr_rel_postgres::OUTBOX_JOB_KIND)
    );
    assert!(PENDING_OUTBOX_JOBS_WHERE_SQL.contains(OUTBOX_JOB_KIND_LIKE));

    fn is_pending_state(state: &JobState) -> bool {
        match state {
            JobState::Queued | JobState::Running { .. } => true,
            JobState::Completed { .. } | JobState::Failed { .. } | JobState::Cancelled { .. } => {
                false
            }
        }
    }

    let all_states = [
        JobState::Queued,
        JobState::Running {
            holder: "worker".into(),
            fence: FencingToken::new(1),
            lease_expires_at_ms: i64::MAX,
        },
        JobState::Completed { finished_at_ms: 1 },
        JobState::Failed {
            error_code: "GRDR-ERR".into(),
            message: "err".into(),
            finished_at_ms: 1,
        },
        JobState::Cancelled { finished_at_ms: 1 },
    ];
    let mut expected_pending = Vec::new();
    for state in &all_states {
        let pending = is_pending_state(state);
        let tag = serde_json::to_value(state).unwrap()["state"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            PENDING_JOB_STATUS_TAGS.contains(&tag.as_str()),
            pending,
            "state tag `{tag}` must match PENDING_JOB_STATUS_TAGS"
        );
        if pending {
            expected_pending.push(tag);
        }
    }
    assert_eq!(expected_pending.len(), PENDING_JOB_STATUS_TAGS.len());

    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-migrate-pending-contract-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let (journal, store) = open_journal_and_store(&StorageBackend::Disk(dir.clone())).unwrap();
    let org = OrgId::new("org-contract").unwrap();
    let ctx = SingleCtx::new(org.clone());
    let payload_for = |id: &str| {
        serde_json::to_string(&StoredJobEnvelope {
            destination_id: "siem".into(),
            dedup_key: id.into(),
            settled_claims: 0,
            route_fingerprint: "route-a".into(),
            dispatch: OutboxDispatchPayload::ElasticBulk {
                ndjson_body: "{}".into(),
            },
            attempt_count: 0,
            ack: None,
        })
        .unwrap()
    };
    let enqueue_outbox = |key: &str| {
        let grdr_ports::JobEnqueueOutcome::Enqueued(job) = journal
            .enqueue(
                &ctx,
                &JobEnqueueRequest {
                    kind: format!("{OUTBOX_JOB_KIND_PREFIX}siem"),
                    idempotency_key: key.into(),
                    payload_json: payload_for(key),
                    not_before_ms: 0,
                },
            )
            .unwrap()
        else {
            panic!("expected fresh job");
        };
        job
    };
    // Claim in FIFO order so each row lands in its target state without touching internal SQL.
    let running_job = enqueue_outbox("running-item");
    let completed_job = enqueue_outbox("completed-item");
    let failed_job = enqueue_outbox("failed-item");
    let _queued_job = enqueue_outbox("queued-item");
    let claim_next = || {
        journal
            .claim(
                &ctx,
                &[&format!("{OUTBOX_JOB_KIND_PREFIX}siem")],
                "worker",
                10,
                60_000,
            )
            .unwrap()
            .unwrap()
    };
    let claimed_running = claim_next();
    let claimed_completed = claim_next();
    let JobState::Running { fence, .. } = claimed_completed.state else {
        panic!("expected running");
    };
    journal
        .complete(&ctx, &claimed_completed.id, fence, 20)
        .unwrap();
    let claimed_failed = claim_next();
    let JobState::Running { fence, .. } = claimed_failed.state else {
        panic!("expected running");
    };
    journal
        .fail(&ctx, &claimed_failed.id, fence, "GRDR-ERR", "fail", 20)
        .unwrap();
    journal
        .enqueue(
            &ctx,
            &JobEnqueueRequest {
                kind: "other.job".into(),
                idempotency_key: "other-item".into(),
                payload_json: "{}".into(),
                not_before_ms: 0,
            },
        )
        .unwrap();
    assert_eq!(running_job.id, claimed_running.id);
    assert_eq!(completed_job.id, claimed_completed.id);
    assert_eq!(failed_job.id, claimed_failed.id);

    let mut pending_keys: Vec<String> = store
        .load_pending_jobs()
        .unwrap()
        .into_iter()
        .map(|(_, job)| job.dedup_key)
        .collect();
    pending_keys.sort();
    assert_eq!(pending_keys, vec!["queued-item", "running-item"]);

    drop(store);
    drop(journal);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn feed_backlog_query_matches_the_servers_cursor_and_backlog_rules() {
    use grdr_ports::OrgId;
    use grdr_server_config::outbox_queries::FEED_DESTINATION_BACKLOG_SQL;

    use super::bootstrap::open_journal_and_store;
    use super::feed_log::NewFeedRow;
    use crate::store::StorageBackend;

    let (_, store) = open_journal_and_store(&StorageBackend::Memory).unwrap();
    let org = OrgId::new("org-feed-contract").unwrap();
    let row = |id: &str| NewFeedRow {
        stream: "finding".into(),
        record_id: id.into(),
        revision: 1,
        occurred_at_ms: 1_000,
        record_json: "{}".into(),
    };
    store
        .append_feed_rows(&org, &[row("a"), row("b"), row("c")])
        .unwrap();

    let query_waiting = |dest: &str| -> usize {
        let conn = store.lock().unwrap();
        let count: i64 = conn
            .query_row(
                FEED_DESTINATION_BACKLOG_SQL,
                rusqlite::params![org.as_str(), dest],
                |r| r.get(0),
            )
            .unwrap();
        usize::try_from(count).unwrap()
    };

    assert_eq!(query_waiting("fresh"), 0);
    let fresh_cursor = store.feed_cursor(&org, "fresh").unwrap();
    assert_eq!(
        store.feed_backlog(&org, fresh_cursor, 0).unwrap().0,
        query_waiting("fresh")
    );

    store.append_feed_rows(&org, &[row("d"), row("e")]).unwrap();
    assert_eq!(query_waiting("fresh"), 2);
    assert_eq!(
        store.feed_backlog(&org, fresh_cursor, 0).unwrap().0,
        query_waiting("fresh")
    );

    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO feed_cursor (organisation_id, destination_id, high_water_seq)
             VALUES (?1, 'lagging', 1)",
            rusqlite::params![org.as_str()],
        )
        .unwrap();
    }
    let lagging_cursor = store.feed_cursor(&org, "lagging").unwrap();
    assert_eq!(query_waiting("lagging"), 4);
    assert_eq!(
        store.feed_backlog(&org, lagging_cursor, 0).unwrap().0,
        query_waiting("lagging")
    );
}
