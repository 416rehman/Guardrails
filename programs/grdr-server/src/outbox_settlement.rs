// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{JobRecord, JobState, OrgId, SingleCtx};
use grdr_rel_postgres::{OutboxFinalState, OutboxSettlement};
use jiff::Timestamp;

use super::OutboxWorker;
use super::dispatch::{
    DeadLetterEntry, OutboxDrainSummary, StoredJobEnvelope, StoredOutboxJob, journal_fail_delivery,
};
use super::ops::{check_assigned_delivery, stored_job};
use super::tuning::{jitter_unit, tuning};

pub(super) const LOCAL_FAILURE_STATUS: u16 = 500;

impl OutboxWorker {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_local_failure(
        &self,
        ctx: &SingleCtx,
        org_id: &OrgId,
        dest_id: &str,
        claimed: &JobRecord,
        code: &str,
        now: Timestamp,
        summary: &mut OutboxDrainSummary,
    ) {
        tracing::error!(
            code,
            destination = dest_id,
            "outbox destination skipped for this pass"
        );
        let reason = format!("{code}: local outbox processing failed; will retry");
        if let Err(err) = self.store.record_last_error(org_id, dest_id, &reason) {
            tracing::error!(code = %err.code, "could not record the outbox error");
        }
        if let Ok(mut engine) = self.lock_engine() {
            engine.record_last_error(org_id, dest_id, reason);
            engine.release_probe(org_id, dest_id);
        }
        let Ok(policy) = tuning() else {
            return;
        };
        let env = self
            .store
            .decode_job(ctx, claimed)
            .ok()
            .filter(|env| check_assigned_delivery(env, claimed, org_id, dest_id).is_ok());
        let settled = env.as_ref().map_or(0, |e| e.settled_claims);
        if claimed.attempts.saturating_sub(settled) < policy.retry.max_attempts {
            return;
        }
        let dead_lettered = match &env {
            Some(env) => {
                let job = stored_job(env, claimed, org_id, claimed.attempts);
                self.fail_to_dlq(
                    ctx,
                    org_id,
                    claimed,
                    &job,
                    dest_id,
                    LOCAL_FAILURE_STATUS,
                    code,
                    "repeated local processing failures".to_owned(),
                    now,
                    summary,
                )
            }
            None if self.store.postgres().is_some() => self.settle_shared(
                ctx,
                claimed,
                dest_id,
                "",
                now,
                OutboxFinalState::Rejected {
                    reason: "Invalid queued delivery assignment.",
                },
            ),
            None => journal_fail_delivery(
                self.journal.as_ref(),
                ctx,
                Some(claimed),
                code,
                "repeated local processing failures",
                now,
            ),
        };
        if let Err(err) = dead_lettered {
            tracing::error!(code = %err.code, "could not dead-letter a repeatedly failing outbox item");
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn retry_or_dlq(
        &self,
        ctx: &SingleCtx,
        org_id: &OrgId,
        claimed: &JobRecord,
        env: &StoredJobEnvelope,
        job: &StoredOutboxJob,
        dest_id: &str,
        reason: String,
        retry_after_secs: Option<u64>,
        now: Timestamp,
        summary: &mut OutboxDrainSummary,
    ) -> Result<(), CodedError> {
        if job.attempts >= tuning()?.retry.max_attempts {
            return self.fail_to_dlq(
                ctx,
                org_id,
                claimed,
                job,
                dest_id,
                503,
                CODE_STORE_IO,
                reason,
                now,
                summary,
            );
        }
        let hinted_ms = retry_after_secs.unwrap_or(0).saturating_mul(1_000);
        let policy = tuning()?;
        let delay_ms =
            policy.clamp_delay_ms(hinted_ms.max(policy.backoff_ms(job.attempts, jitter_unit())));
        let next_ms = now.as_millisecond().saturating_add(delay_ms);
        let mut retry = env.clone();
        retry.ack = None;
        self.reschedule_claimed(ctx, claimed, &retry, job.attempts, next_ms, now)?;
        self.store.record_last_error(org_id, dest_id, &reason)?;
        if self.store.postgres().is_some() {
            summary.retried = summary.retried.saturating_add(1);
            return Ok(());
        }
        self.lock_engine()?
            .record_retry(org_id, job, dest_id, reason, now, summary)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn defer_claimed(
        &self,
        ctx: &SingleCtx,
        org_id: &OrgId,
        claimed: &JobRecord,
        env: &StoredJobEnvelope,
        job: &StoredOutboxJob,
        next_ms: i64,
        now: Timestamp,
    ) -> Result<(), CodedError> {
        self.reschedule_claimed(ctx, claimed, env, env.attempt_count, next_ms, now)?;
        if self.store.postgres().is_none() {
            self.lock_engine()?
                .record_deferral(org_id, job, env.attempt_count);
        }
        Ok(())
    }

    fn reschedule_claimed(
        &self,
        ctx: &SingleCtx,
        claimed: &JobRecord,
        env: &StoredJobEnvelope,
        attempts: u32,
        next_not_before_ms: i64,
        now: Timestamp,
    ) -> Result<(), CodedError> {
        let JobState::Running { fence, .. } = claimed.state else {
            return Err(CodedError::new(
                grdr_ports::CODE_JOBS_INVALID_STATE,
                "Job has no active lease.",
                "Reclaim before rescheduling.",
            ));
        };
        let mut updated_env = env.clone();
        updated_env.attempt_count = attempts;
        updated_env.settled_claims = claimed.attempts;
        let payload_json = self
            .store
            .encode_job(ctx, &claimed.idempotency_key, &updated_env)?;
        if let Some(pg) = self.store.postgres() {
            return pg.reschedule_outbox(
                ctx,
                &claimed.id,
                fence,
                &payload_json,
                next_not_before_ms,
            );
        }
        self.journal.reschedule(
            ctx,
            &claimed.id,
            fence,
            &payload_json,
            next_not_before_ms,
            now.as_millisecond(),
        )
    }

    pub(super) fn settle_shared(
        &self,
        ctx: &SingleCtx,
        claimed: &JobRecord,
        destination: &str,
        route_fingerprint: &str,
        now: Timestamp,
        outcome: OutboxFinalState<'_>,
    ) -> Result<(), CodedError> {
        let pg = self
            .store
            .postgres()
            .ok_or_else(super::bootstrap::missing_postgres)?;
        let JobState::Running { fence, .. } = claimed.state else {
            return Err(CodedError::new(
                grdr_ports::CODE_JOBS_INVALID_STATE,
                "Job has no active lease.",
                "Reclaim before settling.",
            ));
        };
        pg.settle_outbox(
            ctx,
            OutboxSettlement {
                destination,
                route_fingerprint,
                job_id: &claimed.id,
                fence,
                now_ms: now.as_millisecond(),
                expires_at_ms: now
                    .as_millisecond()
                    .saturating_add(tuning()?.queue_limits().dedup_ttl_ms),
                outcome,
            },
        )
    }

    pub(super) fn settle_superseded(
        &self,
        ctx: &SingleCtx,
        claimed: &JobRecord,
        job: &StoredOutboxJob,
        now: Timestamp,
    ) -> Result<(), CodedError> {
        if self.store.postgres().is_some() {
            return self.settle_shared(
                ctx,
                claimed,
                &job.destination_id,
                &job.route_fingerprint,
                now,
                OutboxFinalState::Superseded,
            );
        }
        let JobState::Running { fence, .. } = claimed.state else {
            return Err(CodedError::new(
                grdr_ports::CODE_JOBS_INVALID_STATE,
                "Job has no active lease.",
                "Reclaim before settling.",
            ));
        };
        self.journal
            .complete(ctx, &claimed.id, fence, now.as_millisecond())?;
        self.lock_engine()?
            .record_superseded(ctx.organisation_id(), job, now)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn fail_to_dlq(
        &self,
        ctx: &SingleCtx,
        org_id: &OrgId,
        claimed: &JobRecord,
        job: &StoredOutboxJob,
        dest_id: &str,
        status_code: u16,
        err_code: &str,
        reason: String,
        now: Timestamp,
        summary: &mut OutboxDrainSummary,
    ) -> Result<(), CodedError> {
        let entry = DeadLetterEntry {
            item_id: job.item_id.clone(),
            destination_id: dest_id.to_owned(),
            dedup_key: job.dedup_key.clone(),
            reason,
            dead_lettered_at_secs: now.as_second(),
            stored_job: job.clone(),
            route_fingerprint: job.route_fingerprint.clone(),
        };
        if self.store.postgres().is_some() {
            let archive = self.store.encode_shared_dead_letter(org_id, &entry)?;
            self.settle_shared(
                ctx,
                claimed,
                dest_id,
                &job.route_fingerprint,
                now,
                OutboxFinalState::DeadLetter {
                    json: &archive,
                    reason: &entry.reason,
                },
            )?;
            summary.dead_lettered = summary.dead_lettered.saturating_add(1);
            return Ok(());
        } else {
            self.store.save_dead_letter(org_id, &entry)?;
            self.store
                .record_last_error(org_id, dest_id, &entry.reason)?;
            journal_fail_delivery(
                self.journal.as_ref(),
                ctx,
                Some(claimed),
                err_code,
                &entry.reason,
                now,
            )?;
        }
        self.lock_engine()?
            .record_dlq(org_id, job, dest_id, status_code, entry, now, summary)
    }
}
