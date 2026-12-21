// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_egress::DeliveryOutcome;
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_POLICY_DENIED, CODE_STORE_IO};
use grdr_ports::{JobRecord, JobState, OrgId, SingleCtx};
use grdr_rel_postgres::OutboxFinalState;
use jiff::Timestamp;
use tokio::time::Instant;

use super::OutboxWorker;
use super::circuit::{CircuitOutcome, SharedAdmission};
use super::deliver::{
    DispatchError, OutboxSend, PendingAck, dispatch_to_destination, elapsed_ms, splunk_indexer_ack,
};
use super::dispatch::{
    OutboxDestinationSpec, OutboxDrainSummary, StoredJobEnvelope, StoredOutboxJob,
    journal_complete_delivery, journal_fail_delivery,
};
use super::engine::egress_policy_for_hosts;
use super::enqueue::delivery_key;
use super::settlement::LOCAL_FAILURE_STATUS;
use super::tuning::{seconds_to_ms, tuning};

const ROUTE_CHANGED_STATUS: u16 = 409;

pub(super) fn stored_job(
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

pub(super) fn check_assigned_delivery(
    env: &StoredJobEnvelope,
    claimed: &JobRecord,
    org: &OrgId,
    destination: &str,
) -> Result<(), CodedError> {
    env.dispatch.check_organisation(org)?;
    if claimed.organisation_id != *org || env.destination_id != destination {
        return Err(CodedError::new(
            CODE_POLICY_DENIED,
            "The queued delivery does not match its assigned destination.",
            "Inspect the outbox journal.",
        ));
    }
    Ok(())
}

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
        deadline: Instant,
        summary: &mut OutboxDrainSummary,
    ) -> Result<(), CodedError> {
        let mut env = match self.store.decode_job(ctx, claimed) {
            Ok(parsed) => parsed,
            Err(_) => {
                let reason = "The queued delivery payload could not be decoded.".to_owned();
                if self.store.postgres().is_some() {
                    return self.settle_shared(
                        ctx,
                        claimed,
                        &dest.destination_id,
                        "",
                        OutboxFinalState::Rejected { reason: &reason },
                    );
                }
                journal_fail_delivery(
                    self.journal.as_ref(),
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
        check_assigned_delivery(&env, claimed, org_id, &dest.destination_id)?;
        let attempts = env.attempt_count.saturating_add(1);
        let mut job = stored_job(&env, claimed, org_id, attempts);
        let egress = if let Some(pg) = self.store.postgres() {
            let active = self.store.shared_destination(ctx, &dest.destination_id)?;
            if dest.paused || active.as_ref() != Some(dest) {
                let next_ms = now
                    .as_millisecond()
                    .saturating_add(tuning()?.worker_interval_ms_i64());
                self.defer_claimed(ctx, org_id, claimed, &env, &job, next_ms, now)?;
                summary.deferred = summary.deferred.saturating_add(1);
                return Ok(());
            }
            let settings = pg
                .outbox_metadata(
                    ctx,
                    grdr_rel_postgres::OutboxMetadataKind::OrganisationEgress,
                )?
                .into_iter()
                .next()
                .map(|json| serde_json::from_str(&json))
                .transpose()
                .map_err(|_| invalid_delivery_settings())?
                .unwrap_or_default();
            egress_policy_for_hosts(&settings, &dest.host_constraints)?
        } else {
            self.lock_engine()?.egress_policy(org_id, dest)?
        };
        if env.route_fingerprint.is_empty() {
            env.route_fingerprint = dest.route_fingerprint();
            self.defer_claimed(ctx, org_id, claimed, &env, &job, now.as_millisecond(), now)?;
            return Ok(());
        }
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
        if claimed.attempts.saturating_sub(env.settled_claims) > tuning()?.retry.max_attempts {
            return self.fail_to_dlq(
                ctx,
                org_id,
                claimed,
                &job,
                &dest.destination_id,
                LOCAL_FAILURE_STATUS,
                CODE_STORE_IO,
                "repeated local processing failures".into(),
                now,
                summary,
            );
        }
        if self.waits_for_earlier_revision(org_id, &job)? {
            let next_ms = now
                .as_millisecond()
                .saturating_add(tuning()?.worker_interval_ms_i64());
            self.defer_claimed(ctx, org_id, claimed, &env, &job, next_ms, now)?;
            summary.deferred = summary.deferred.saturating_add(1);
            return Ok(());
        }
        if self.store.discard_acknowledged(org_id, &mut job)? {
            return self.settle_superseded(ctx, claimed, &job, now);
        }
        let (shared_admission, deferral) = if self.store.postgres().is_some() {
            match self.admit_shared_delivery(ctx, &dest.destination_id, claimed)? {
                SharedAdmission::Dispatch { generation, now } => (Some((generation, now)), None),
                SharedAdmission::DeferForMs(delay) => {
                    (None, Some(now.as_millisecond().saturating_add(delay)))
                }
            }
        } else {
            (
                None,
                self.lock_engine()?
                    .poll_or_defer(org_id, &dest.destination_id, &job, now)?,
            )
        };
        if let Some(delay_ms) = deferral {
            self.defer_claimed(ctx, org_id, claimed, &env, &job, delay_ms, now)?;
            summary.deferred = summary.deferred.saturating_add(1);
            return Ok(());
        }
        if !matches!(claimed.state, JobState::Running { .. }) {
            return Err(grdr_model::CodedError::new(
                grdr_ports::CODE_JOBS_INVALID_STATE,
                "Outbox job has no delivery lease.",
                "Reclaim the job before delivering it.",
            ));
        }
        let expired = || {
            CodedError::new(
                grdr_ports::CODE_JOBS_STALE_FENCE,
                "The outbox delivery lease expired.",
                "Wait for the next claim.",
            )
        };
        if Instant::now() >= deadline {
            return Err(expired());
        }
        let started = Instant::now();
        let ack_clock = shared_admission.map_or(now, |(_, db_time)| db_time);
        let outcome = tokio::time::timeout_at(deadline, async {
            if let Some(outcome) = splunk_indexer_ack(
                &job.dispatch,
                dest,
                org_secrets,
                &egress,
                env.ack.as_ref(),
                ack_clock,
            )
            .await
            {
                return outcome;
            }
            if dest
                .sink_kind
                .manifest()
                .is_ok_and(|m| m.transport == super::sink_manifest::Transport::GrpcPlugin)
            {
                return super::plugin::dispatch_grpc_plugin(
                    &self.plugin_hosts,
                    org_id,
                    dest,
                    org_secrets,
                    &egress,
                    &job.dispatch,
                    now,
                )
                .await
                .map(OutboxSend::Outcome);
            }
            dispatch_to_destination(
                &self.signing_key,
                &self.suppression_list(org_id),
                org_secrets,
                &delivery_key(org_id, &job.destination_id, &job.dedup_key, None),
                &job.dispatch,
                dest,
                &egress,
                now,
            )
            .await
            .map(OutboxSend::Outcome)
        })
        .await
        .map_err(|_| expired())?;
        if let Some((generation, _)) = shared_admission {
            let circuit_outcome = match &outcome {
                Ok(OutboxSend::Outcome(DeliveryOutcome::Delivered { .. })) => {
                    CircuitOutcome::Delivered
                }
                Ok(OutboxSend::Outcome(DeliveryOutcome::RetryableFailure { .. }))
                | Err(DispatchError::Transient(_)) => CircuitOutcome::Retry,
                _ => CircuitOutcome::Release,
            };
            self.record_shared_circuit(
                ctx,
                &dest.destination_id,
                claimed,
                generation,
                circuit_outcome,
            )?;
        }
        let now = Timestamp::now();
        let outcome = match outcome {
            Ok(OutboxSend::AwaitingAck(ack)) => {
                let PendingAck::AwaitingAck { expires_at, .. } = &ack;
                let remaining = expires_at.as_millisecond().saturating_sub(
                    ack_clock
                        .as_millisecond()
                        .saturating_add(elapsed_ms(started)),
                );
                let poll_interval =
                    i64::try_from(tuning()?.outbox.splunk_ack_poll_interval_ms).unwrap_or(i64::MAX);
                let next = now
                    .as_millisecond()
                    .saturating_add(remaining.clamp(0, poll_interval));
                env.ack = Some(ack);
                self.lock_engine()?
                    .release_probe(org_id, &dest.destination_id);
                self.defer_claimed(ctx, org_id, claimed, &env, &job, next, now)?;
                summary.deferred = summary.deferred.saturating_add(1);
                return Ok(());
            }
            Ok(OutboxSend::Outcome(outcome)) => Ok(outcome),
            Err(err) => Err(err),
        };
        match outcome {
            Ok(DeliveryOutcome::Delivered {
                http_status,
                bytes_sent,
            }) => {
                if self.store.postgres().is_some() {
                    self.settle_shared(
                        ctx,
                        claimed,
                        &job.destination_id,
                        &job.route_fingerprint,
                        OutboxFinalState::Delivered(&job.dispatch.revisions()),
                    )?;
                } else {
                    self.store.record_local_revisions(org_id, &job)?;
                    journal_complete_delivery(
                        self.journal.as_ref(),
                        ctx,
                        Some(claimed),
                        job.attempts,
                        http_status,
                        bytes_sent,
                        now,
                    )?;
                    if let Err(err) =
                        self.store
                            .record_delivery_success(org_id, &dest.destination_id, now)
                    {
                        tracing::error!(code = %err.code, "could not persist the delivery counters");
                    }
                }
                if self.store.postgres().is_none() {
                    self.lock_engine()?
                        .record_success(org_id, &job, &dest.destination_id, now)?;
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
}

fn invalid_delivery_settings() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "The stored delivery settings are invalid.",
        "Inspect the settings for this organisation.",
    )
}
