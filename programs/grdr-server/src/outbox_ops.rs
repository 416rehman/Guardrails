// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_export::sinks::DeliveryOutcome as ExportDeliveryOutcome;
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_ports::{JobEnqueueOutcome, JobEnqueueRequest, JobPort, JobRecord, OrgId, SingleCtx};
use jiff::Timestamp;

use super::OutboxWorker;
use super::dispatch::{
    DeadLetterEntry, OutboxDestinationSpec, OutboxDrainSummary, StoredJobEnvelope, StoredOutboxJob,
    dispatch_to_destination, journal_complete_delivery, journal_fail_delivery,
};

const MAX_OUTBOX_ATTEMPTS: u32 = 8;

impl OutboxWorker {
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
        let attempts = if self.store.is_persistent() {
            claimed.attempts.max(env.attempt_count)
        } else {
            env.attempt_count.saturating_add(claimed.attempts)
        };
        let job = StoredOutboxJob {
            item_id: claimed.id.clone(),
            destination_id: env.destination_id.clone(),
            dedup_key: env.dedup_key.clone(),
            organisation_id: org_id.as_str().to_owned(),
            dispatch: env.dispatch.clone(),
            attempts,
            next_attempt_at_secs: now.as_second(),
        };
        if let Some(delay_ms) =
            self.lock_engine()?
                .poll_or_defer(org_id, &dest.destination_id, &job, now)?
        {
            self.reschedule_claimed(ctx, org_id, claimed, &env, attempts, delay_ms, now)?;
            summary.retried = summary.retried.saturating_add(1);
            return Ok(());
        }
        let outcome = dispatch_to_destination(
            &self.signing_key,
            &self.mail_ledger,
            org_secrets,
            &job.dedup_key,
            &job.dispatch,
            dest,
            now,
        )
        .await;
        match outcome {
            Ok(ExportDeliveryOutcome::Delivered {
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
                self.store
                    .record_delivery_success(org_id, &dest.destination_id)?;
                self.lock_engine()?
                    .record_success(org_id, &job, &dest.destination_id, now)?;
                summary.delivered = summary.delivered.saturating_add(1);
            }
            Ok(ExportDeliveryOutcome::RetryableFailure {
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
            Ok(ExportDeliveryOutcome::DeadLetter {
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
            Ok(ExportDeliveryOutcome::PartialSuccessRejected { reason, .. }) => {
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
            Err(reason) if reason.contains("connect") || reason.contains("timeout") => {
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
            Err(reason) => {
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
        if job.attempts >= MAX_OUTBOX_ATTEMPTS {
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
        let delay_ms = i64::try_from(retry_after_secs.unwrap_or(5).max(1).saturating_mul(1_000))
            .unwrap_or(5_000);
        let next_ms = now.as_millisecond().saturating_add(delay_ms);
        let next_job_id =
            self.reschedule_claimed(ctx, org_id, claimed, env, job.attempts, next_ms, now)?;
        self.store.record_last_error(org_id, dest_id, &reason)?;
        self.lock_engine()?.record_retry(
            org_id,
            job,
            dest_id,
            next_job_id,
            next_ms,
            retry_after_secs,
            reason,
            now,
            summary,
        )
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
        let payload_json = serde_json::to_string(&updated_env)
            .map_err(|e| CodedError::new(CODE_STORE_IO, e.to_string(), "Encode retry payload."))?;
        if self.store.is_persistent() {
            self.store
                .reschedule_job(org_id, &claimed.id, next_not_before_ms, &payload_json)?;
            return Ok(claimed.id.clone());
        }
        journal_complete_delivery(&self.journal, ctx, Some(claimed), attempts, 429, 0, now)?;
        let retry_req = JobEnqueueRequest {
            kind: claimed.kind.clone(),
            idempotency_key: format!(
                "{}:{}:{}:retry:{attempts}",
                env.destination_id, env.dedup_key, claimed.id
            ),
            payload_json,
            not_before_ms: next_not_before_ms,
        };
        match self.journal.enqueue(ctx, &retry_req)? {
            JobEnqueueOutcome::Enqueued(r) | JobEnqueueOutcome::AlreadyExists(r) => Ok(r.id),
        }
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
        journal_fail_delivery(&self.journal, ctx, Some(claimed), err_code, &reason, now)?;
        let entry = DeadLetterEntry {
            item_id: job.item_id.clone(),
            destination_id: dest_id.to_owned(),
            dedup_key: job.dedup_key.clone(),
            reason,
            dead_lettered_at_secs: now.as_second(),
            stored_job: job.clone(),
        };
        self.store.save_dead_letter(org_id, &entry)?;
        self.store
            .record_last_error(org_id, dest_id, &entry.reason)?;
        self.lock_engine()?
            .record_dlq(org_id, job, dest_id, status_code, entry, now, summary)
    }
}
