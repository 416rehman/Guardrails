// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

mod journal;
mod leases;
mod receipts;
mod row_codec;
mod schema;
mod transfer;

pub use journal::SqliteJobJournal;

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_ports::{
        JobEnqueueOutcome, JobEnqueueRequest, JobPort, JobState, OrgId, SingleCtx, TenantCtx,
    };

    #[test]
    fn sqlite_jobs_passes_port_contract() {
        let jobs = SqliteJobJournal::open_in_memory().unwrap();
        grdr_ports_testkit::assert_job_port_contract(&jobs).unwrap();
    }

    #[test]
    fn completed_outbox_jobs_leave_expiring_key_receipts() {
        let journal = SqliteJobJournal::open_in_memory().unwrap();
        let ctx = SingleCtx::new(OrgId::new("org-receipts").unwrap());
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        let req = JobEnqueueRequest {
            kind: "outbox.deliver.alarm".into(),
            idempotency_key: "delivery-1".into(),
            payload_json: r#"{"alert":"example"}"#.into(),
            not_before_ms: now,
        };
        let JobEnqueueOutcome::Enqueued(original) = journal.enqueue(&ctx, &req).unwrap() else {
            panic!("fresh job must be queued");
        };
        let job = journal
            .claim(&ctx, &[&req.kind], "worker", now, 1_000)
            .unwrap()
            .unwrap();
        let JobState::Running { fence, .. } = job.state else {
            panic!("job was not claimed");
        };
        journal.complete(&ctx, &job.id, fence, now).unwrap();
        journal
            .compact_finished("outbox.deliver", now, 60_000)
            .unwrap();
        let JobEnqueueOutcome::AlreadyExists(receipt) = journal.enqueue(&ctx, &req).unwrap() else {
            panic!("recent delivery must be deduplicated");
        };
        assert_eq!(receipt.id, original.id);
        assert_eq!(receipt.payload_json, "null");
        assert!(
            journal
                .claim(&ctx, &[&req.kind], "worker", now, 1_000)
                .unwrap()
                .is_none()
        );

        journal
            .compact_finished("outbox.deliver", now.saturating_add(60_000), 60_000)
            .unwrap();
        assert!(matches!(
            journal.enqueue(&ctx, &req).unwrap(),
            JobEnqueueOutcome::Enqueued(_)
        ));
    }

    #[test]
    fn sqlite_jobs_persists_steps_across_reopen() {
        let dir = std::env::temp_dir().join(format!("grdr-jobs-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("jobs.sqlite3");

        let org = OrgId::new("org-job-persist").unwrap();
        let ctx = SingleCtx::new(org);
        let read_ctx = TenantCtx::Single(ctx.clone());

        let job_id = {
            let jobs = SqliteJobJournal::open(&db_path).unwrap();
            let JobEnqueueOutcome::Enqueued(job) = jobs
                .enqueue(
                    &ctx,
                    &JobEnqueueRequest {
                        kind: "backup".into(),
                        idempotency_key: "backup-1".into(),
                        payload_json: "{}".into(),
                        not_before_ms: 100,
                    },
                )
                .unwrap()
            else {
                panic!("expected fresh job");
            };
            let claimed = jobs
                .claim(&ctx, &["backup"], "node-1", 200, 10_000)
                .unwrap()
                .unwrap();
            let fence = match claimed.state {
                JobState::Running { fence, .. } => fence,
                _ => panic!("expected running"),
            };
            jobs.record_step(&ctx, &job.id, 0, "snapshot", fence, "{\"ok\":true}", 250)
                .unwrap();
            jobs.complete(&ctx, &job.id, fence, 300).unwrap();
            job.id
        };

        let reopened = SqliteJobJournal::open(&db_path).unwrap();
        let loaded = reopened.get_job(&read_ctx, &job_id).unwrap().unwrap();
        assert!(matches!(loaded.state, JobState::Completed { .. }));
        assert!(reopened.get_step(&read_ctx, &job_id, 0).unwrap().is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
