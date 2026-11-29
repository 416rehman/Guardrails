// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_ports::{JobEnqueueOutcome, JobEnqueueRequest, JobPort, OrgId, SingleCtx};
use jiff::Timestamp;

use super::dispatch::{DeadLetterEntry, StoredJobEnvelope, StoredOutboxJob, ensure_dest_queue};
use super::engine::{ensure_queue_item, queue_key_for};
use super::{OUTBOX_JOB_KIND, OutboxWorker};

impl OutboxWorker {
    pub(super) fn requeue_dead_letters(
        &self,
        org_id: &OrgId,
        destination_id: &str,
        route_fingerprint: &str,
    ) -> Result<(), CodedError> {
        for entry in self.list_dead_letters(org_id) {
            if entry.destination_id == destination_id
                && entry.route_fingerprint == route_fingerprint
            {
                self.retry_dead_letter(org_id, &entry.item_id)?;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    #[must_use]
    pub fn pending_attempt_counts(&self, org_id: &OrgId) -> Vec<u32> {
        self.engine
            .lock()
            .ok()
            .and_then(|g| {
                g.orgs
                    .get(org_id)
                    .map(|o| o.pending_jobs.values().map(|j| j.attempts).collect())
            })
            .unwrap_or_default()
    }

    #[must_use]
    pub fn list_dead_letters(&self, org_id: &OrgId) -> Vec<DeadLetterEntry> {
        self.engine
            .lock()
            .ok()
            .and_then(|g| {
                g.orgs
                    .get(org_id)
                    .map(|o| o.dead_letters.values().cloned().collect())
            })
            .unwrap_or_default()
    }

    pub(super) fn retry_dead_letter(
        &self,
        org_id: &OrgId,
        item_id: &str,
    ) -> Result<(), CodedError> {
        let now = Timestamp::now();
        let Some(dl) = self.store.remove_dead_letter(org_id, item_id)? else {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!("Dead-letter item `{item_id}` not found."),
                "List DLQ first.",
            ));
        };
        let next_epoch = {
            let mut guard = self.lock_engine()?;
            let org_state = guard.orgs.entry(org_id.clone()).or_default();
            org_state.dead_letters.remove(item_id);
            let e = org_state
                .queue_epochs
                .get(&dl.dedup_key)
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            org_state.queue_epochs.insert(dl.dedup_key.clone(), e);
            e
        };
        let ctx = SingleCtx::new(org_id.clone());
        let replay_route = self
            .lock_engine()?
            .route_fingerprint(org_id, &dl.destination_id);
        let env_payload = StoredJobEnvelope {
            destination_id: dl.destination_id.clone(),
            dedup_key: dl.dedup_key.clone(),
            settled_claims: 0,
            route_fingerprint: replay_route.clone(),
            dispatch: dl.stored_job.dispatch,
            attempt_count: 0,
        };
        let payload_json = serde_json::to_string(&env_payload).map_err(|e| {
            CodedError::new(CODE_INVALID_INPUT, e.to_string(), "Verify DLQ payload.")
        })?;
        let job_req = JobEnqueueRequest {
            kind: format!("{OUTBOX_JOB_KIND}.{}", dl.destination_id),
            idempotency_key: format!(
                "{}:{}:dlq:{next_epoch}:{}",
                dl.destination_id,
                dl.dedup_key,
                now.as_nanosecond()
            ),
            payload_json,
            not_before_ms: now.as_millisecond(),
        };
        let new_job_id = match self.journal.enqueue(&ctx, &job_req)? {
            JobEnqueueOutcome::Enqueued(r) | JobEnqueueOutcome::AlreadyExists(r) => r.id,
        };
        let mut guard = self.lock_engine()?;
        let org_state = guard.orgs.entry(org_id.clone()).or_default();
        org_state.pending_jobs.insert(
            new_job_id.clone(),
            StoredOutboxJob {
                item_id: new_job_id.clone(),
                destination_id: dl.destination_id.clone(),
                dedup_key: dl.dedup_key.clone(),
                route_fingerprint: replay_route,
                organisation_id: org_id.as_str().to_owned(),
                dispatch: env_payload.dispatch,
                attempts: 0,
            },
        );
        let qkey = queue_key_for(&dl.destination_id, &dl.dedup_key, next_epoch);
        let queue = ensure_dest_queue(&mut org_state.queues, &dl.destination_id)?;
        ensure_queue_item(
            queue,
            &qkey,
            &dl.dedup_key,
            org_id.as_str(),
            &new_job_id,
            now,
        )?;
        drop(guard);
        self.wake_notify.notify_one();
        Ok(())
    }
}
