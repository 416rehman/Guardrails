// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{JobEnqueueOutcome, JobEnqueueRequest, OrgId, SingleCtx};
use jiff::Timestamp;

use super::bootstrap::resolve_org_id;
use super::dispatch::{
    OutboxDispatchPayload, StoredJobEnvelope, StoredOutboxJob, ensure_dest_queue,
};
use super::engine::{ensure_queue_item, queue_key_for};
use super::tuning::tuning;
use super::{OUTBOX_JOB_KIND, OutboxWorker};

impl OutboxWorker {
    pub fn enqueue_dispatch(
        &self,
        destination_id: &str,
        dedup_key: &str,
        organisation_id: &str,
        dispatch: OutboxDispatchPayload,
    ) -> Result<String, CodedError> {
        let now = Timestamp::now();
        let org = resolve_org_id(organisation_id)?;
        dispatch.check_organisation(&org)?;
        self.store.bind_organisation(&org)?;
        let ctx = SingleCtx::new(org.clone());
        let pinned_route = if self.store.postgres().is_some() {
            self.store
                .shared_destination(&ctx, destination_id)?
                .map(|spec| spec.route_fingerprint())
                .unwrap_or_default()
        } else {
            let mut guard = self.lock_engine()?;
            let route = guard.route_fingerprint(&org, destination_id);
            let org_state = guard.orgs.entry(org.clone()).or_default();
            let epoch = org_state.queue_epochs.get(dedup_key).copied().unwrap_or(0);
            let qkey = queue_key_for(destination_id, dedup_key, epoch);
            if !ensure_dest_queue(&mut org_state.queues, destination_id)?.can_accept(&qkey, now) {
                return Err(CodedError::new(
                    CODE_STORE_IO,
                    "The destination's outbox queue is full.",
                    "Wait for queued deliveries to drain or fix the destination.",
                ));
            }
            route
        };
        let env_payload = StoredJobEnvelope {
            destination_id: destination_id.to_owned(),
            dedup_key: dedup_key.to_owned(),
            settled_claims: 0,
            route_fingerprint: pinned_route.clone(),
            dispatch: dispatch.clone(),
            attempt_count: 0,
            ack: None,
        };
        let idempotency_key = delivery_key(&org, destination_id, dedup_key, None);
        let payload_json = self
            .store
            .encode_job(&ctx, &idempotency_key, &env_payload)?;
        let job_req = JobEnqueueRequest {
            kind: format!("{OUTBOX_JOB_KIND}.{destination_id}"),
            idempotency_key,
            payload_json,
            not_before_ms: self.store.postgres().map_or(now.as_millisecond(), |_| 0),
        };
        if let Some(pg) = self.store.postgres() {
            let result = pg.enqueue_outbox(
                &ctx,
                &job_req,
                destination_id,
                tuning()?.queue_limits().max_items,
                &dispatch.revisions(),
            )?;
            self.wake_notify.notify_one();
            return Ok(match result {
                grdr_rel_postgres::OutboxEnqueue::Enqueued(id)
                | grdr_rel_postgres::OutboxEnqueue::AlreadyExists(id) => id,
            });
        }
        let job_id = {
            match self.journal.enqueue(&ctx, &job_req)? {
                JobEnqueueOutcome::Enqueued(rec) => rec.id,
                JobEnqueueOutcome::AlreadyExists(rec) => return Ok(rec.id),
            }
        };

        let mut guard = self.lock_engine()?;
        let org_state = guard.orgs.entry(org).or_default();
        if !org_state.pending_jobs.contains_key(&job_id) {
            org_state.pending_jobs.insert(
                job_id.clone(),
                StoredOutboxJob {
                    item_id: job_id.clone(),
                    destination_id: destination_id.to_owned(),
                    dedup_key: dedup_key.to_owned(),
                    route_fingerprint: pinned_route,
                    organisation_id: organisation_id.to_owned(),
                    dispatch,
                    attempts: 0,
                },
            );
            let epoch = org_state.queue_epochs.get(dedup_key).copied().unwrap_or(0);
            let qkey = queue_key_for(destination_id, dedup_key, epoch);
            let queued =
                ensure_dest_queue(&mut org_state.queues, destination_id).and_then(|queue| {
                    ensure_queue_item(queue, &qkey, dedup_key, organisation_id, &job_id, now)
                });
            if let Err(err) = queued {
                tracing::error!(
                    code = %err.code,
                    destination = destination_id,
                    "outbox queue could not take a committed job; the journal keeps it"
                );
            }
        }
        drop(guard);
        self.wake_notify.notify_one();
        Ok(job_id)
    }
}

pub(super) fn delivery_key(
    org: &OrgId,
    destination: &str,
    dedup: &str,
    replay_of: Option<&str>,
) -> String {
    let fields = serde_json::json!([OUTBOX_JOB_KIND, org.as_str(), destination, dedup, replay_of]);
    grdr_crypto::sha256_hex(fields.to_string().as_bytes())
}
