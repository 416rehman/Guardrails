// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_egress::DeliveryOutcome;
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_ports::{JobEnqueueOutcome, JobEnqueueRequest, JobPort, JobRecord, OrgId, SingleCtx};
use jiff::Timestamp;

use super::OutboxWorker;
use super::deliver::{DispatchError, dispatch_to_destination};
use super::dispatch::{
    DeadLetterEntry, OutboxDestinationSpec, OutboxDrainSummary, StoredJobEnvelope, StoredOutboxJob,
    journal_complete_delivery, journal_fail_delivery,
};
use super::tuning::{jitter_unit, seconds_to_ms, tuning};

const ROUTE_CHANGED_STATUS: u16 = 409;
const LOCAL_FAILURE_STATUS: u16 = 500;

fn stored_job(
    env: &StoredJobEnvelope,
    claimed: &JobRecord,
    org_id: &OrgId,
    attempts: u32,
) -> StoredOutboxJob {
    StoredOutboxJob {
        item_id: claimed.id.clone(),
        destination_id: env.destination_id.clone(),
        dedup_key: env.dedup_key.clone(),
        route_fingerprint: env.route_fingerprint.clone(),
        organisation_id: org_id.as_str().to_owned(),
        dispatch: env.dispatch.clone(),
        attempts,
    }
}

impl OutboxWorker {
    /// A failure inside one destination must not stop deliveries for any other destination or
    /// organisation. The claimed item stays with the journal and is retried when its lease runs
    /// out; each claim that ends this way counts, and the item is dead-lettered after the
    /// retry policy's maximum.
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
        let env = serde_json::from_str::<StoredJobEnvelope>(&claimed.payload_json).ok();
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
            None => journal_fail_delivery(
                &self.journal,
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
    pub(crate) async fn process_claimed(
        &self,
        ctx: &SingleCtx,
        org_id: &OrgId,
        dest: &OutboxDestinationSpec,
        org_secrets: &BTreeMap<String, String>,
        claimed: &JobRecord,
        now: Timestamp,
        summary: &mut OutboxDrainSummary,
    ) -> Result<(), CodedError> {
        let env: StoredJobEnvelope = match serde_json::from_str(&claimed.payload_json) {
            Ok(parsed) => parsed,
            Err(err) => {
                let reason = format!("corrupt outbox payload: {err}");
                journal_fail_delivery(
                    &self.journal,
                    ctx,
                    Some(claimed),
                    CODE_INVALID_INPUT,
                    &reason,
                    now,
                )?;
                self.store
                    .record_last_error(org_id, &dest.destination_id, &reason)?;
                let mut guard = self.lock_engine()?;
                let org_state = guard.orgs.entry(org_id.clone()).or_default();
                org_state.pending_jobs.remove(&claimed.id);
                org_state
                    .last_errors
                    .insert(dest.destination_id.clone(), reason);
                summary.dead_lettered = summary.dead_lettered.saturating_add(1);
                return Ok(());
            }
        };
        let mut env = env;
        if env.route_fingerprint.is_empty() {
            env.route_fingerprint = dest.route_fingerprint();
        }
        let attempts = env.attempt_count.saturating_add(1);
        let job = stored_job(&env, claimed, org_id, attempts);
        if job.route_fingerprint != dest.route_fingerprint() {
            return self.fail_to_dlq(
                ctx,
                org_id,
                claimed,
                &job,
                &dest.destination_id,
                ROUTE_CHANGED_STATUS,
                CODE_INVALID_INPUT,
                "the destination's route changed after this item was queued; held for explicit replay"
                    .to_owned(),
                now,
                summary,
            );
        }
        let deferral =
            self.lock_engine()?
                .poll_or_defer(org_id, &dest.destination_id, &job, now)?;
        if let Some(delay_ms) = deferral {
            self.defer_claimed(ctx, org_id, claimed, &env, &job, delay_ms, now)?;
            summary.deferred = summary.deferred.saturating_add(1);
            return Ok(());
        }
        let egress = self.lock_engine()?.egress_policy(org_id, dest)?;
        let outcome = dispatch_to_destination(
            &self.signing_key,
            &self.mail_ledger,
            org_secrets,
            &job.dedup_key,
            &job.dispatch,
            dest,
            &egress,
            now,
        )
        .await;
        match outcome {
            Ok(DeliveryOutcome::Delivered {
                http_status,
                bytes_sent,
            }) => {
                journal_complete_delivery(
                    &self.journal,
                    ctx,
                    Some(claimed),
                    job.attempts,
                    http_status,
                    bytes_sent,
                    now,
                )?;
                self.lock_engine()?
                    .record_success(org_id, &job, &dest.destination_id, now)?;
                if let Err(err) = self
                    .store
                    .record_delivery_success(org_id, &dest.destination_id)
                {
                    tracing::error!(code = %err.code, "could not persist the delivery counters");
                }
                summary.delivered = summary.delivered.saturating_add(1);
            }
            Ok(DeliveryOutcome::RetryableFailure {
                retry_after_secs,
                reason,
                ..
            }) => {
                self.retry_or_dlq(
                    ctx,
                    org_id,
                    claimed,
                    &env,
                    &job,
                    &dest.destination_id,
                    reason,
                    retry_after_secs,
                    now,
                    summary,
                )?;
            }
            Ok(DeliveryOutcome::Deferred {
                retry_after_secs, ..
            }) => {
                let wait_ms = seconds_to_ms(retry_after_secs);
                let next_ms = now.as_millisecond().saturating_add(wait_ms);
                self.lock_engine()?
                    .release_probe(org_id, &dest.destination_id);
                self.defer_claimed(ctx, org_id, claimed, &env, &job, next_ms, now)?;
                summary.deferred = summary.deferred.saturating_add(1);
            }
            Ok(DeliveryOutcome::DeadLetter {
                http_status,
                reason,
            }) => {
                self.fail_to_dlq(
                    ctx,
                    org_id,
                    claimed,
                    &job,
                    &dest.destination_id,
                    http_status,
                    CODE_INVALID_INPUT,
                    reason,
                    now,
                    summary,
                )?;
            }
            Ok(DeliveryOutcome::PartialSuccessRejected { reason, .. }) => {
                self.fail_to_dlq(
                    ctx,
                    org_id,
                    claimed,
                    &job,
                    &dest.destination_id,
                    422,
                    CODE_INVALID_INPUT,
                    reason,
                    now,
                    summary,
                )?;
            }
            Err(DispatchError::Transient(reason)) => {
                self.retry_or_dlq(
                    ctx,
                    org_id,
                    claimed,
                    &env,
                    &job,
                    &dest.destination_id,
                    reason,
                    None,
                    now,
                    summary,
                )?;
            }
            Err(DispatchError::SecretUnresolved(reason)) => {
                self.store
                    .record_last_error(org_id, &dest.destination_id, &reason)?;
                let next_ms = now
                    .as_millisecond()
                    .saturating_add(seconds_to_ms(tuning()?.outbox.secret_recheck_secs));
                let mut engine = self.lock_engine()?;
                engine.record_last_error(org_id, &dest.destination_id, reason);
                engine.release_probe(org_id, &dest.destination_id);
                drop(engine);
                self.defer_claimed(ctx, org_id, claimed, &env, &job, next_ms, now)?;
                summary.deferred = summary.deferred.saturating_add(1);
            }
            Err(DispatchError::Permanent(reason)) => {
                self.fail_to_dlq(
                    ctx,
                    org_id,
                    claimed,
                    &job,
                    &dest.destination_id,
                    502,
                    CODE_INVALID_INPUT,
                    reason,
                    now,
                    summary,
                )?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn retry_or_dlq(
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
        let next_job_id =
            self.reschedule_claimed(ctx, org_id, claimed, env, job.attempts, next_ms, now)?;
        self.store.record_last_error(org_id, dest_id, &reason)?;
        self.lock_engine()?
            .record_retry(org_id, job, dest_id, next_job_id, reason, now, summary)
    }

    #[allow(clippy::too_many_arguments)]
    fn defer_claimed(
        &self,
        ctx: &SingleCtx,
        org_id: &OrgId,
        claimed: &JobRecord,
        env: &StoredJobEnvelope,
        job: &StoredOutboxJob,
        next_ms: i64,
        now: Timestamp,
    ) -> Result<(), CodedError> {
        let next_job_id =
            self.reschedule_claimed(ctx, org_id, claimed, env, env.attempt_count, next_ms, now)?;
        self.lock_engine()?
            .record_deferral(org_id, job, next_job_id, env.attempt_count);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn reschedule_claimed(
        &self,
        ctx: &SingleCtx,
        org_id: &OrgId,
        claimed: &JobRecord,
        env: &StoredJobEnvelope,
        attempts: u32,
        next_not_before_ms: i64,
        now: Timestamp,
    ) -> Result<String, CodedError> {
        let mut updated_env = env.clone();
        updated_env.attempt_count = attempts;
        updated_env.settled_claims = if self.store.is_persistent() {
            claimed.attempts
        } else {
            0
        };
        let payload_json = serde_json::to_string(&updated_env)
            .map_err(|e| CodedError::new(CODE_STORE_IO, e.to_string(), "Encode retry payload."))?;
        if self.store.is_persistent() {
            self.store
                .reschedule_job(org_id, &claimed.id, next_not_before_ms, &payload_json)?;
            return Ok(claimed.id.clone());
        }
        let retry_req = JobEnqueueRequest {
            kind: claimed.kind.clone(),
            idempotency_key: format!(
                "{}:{}:{}:retry:{attempts}",
                env.destination_id, env.dedup_key, claimed.id
            ),
            payload_json,
            not_before_ms: next_not_before_ms,
        };
        let retry_id = match self.journal.enqueue(ctx, &retry_req)? {
            JobEnqueueOutcome::Enqueued(r) | JobEnqueueOutcome::AlreadyExists(r) => r.id,
        };
        journal_complete_delivery(&self.journal, ctx, Some(claimed), attempts, 429, 0, now)?;
        Ok(retry_id)
    }

    #[allow(clippy::too_many_arguments)]
    fn fail_to_dlq(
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
        self.store.save_dead_letter(org_id, &entry)?;
        self.store
            .record_last_error(org_id, dest_id, &entry.reason)?;
        journal_fail_delivery(
            &self.journal,
            ctx,
            Some(claimed),
            err_code,
            &entry.reason,
            now,
        )?;
        self.lock_engine()?
            .record_dlq(org_id, job, dest_id, status_code, entry, now, summary)
    }
}
