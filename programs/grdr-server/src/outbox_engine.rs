// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_egress::{EgressPolicy, OrgEgressSettings};
use grdr_integrations::IntegrationError;
use grdr_integrations::outbox::{
    Admission, CircuitState, ExportEnvelope, ExportStream, OutboxLimits, OutboxQueue,
};
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_ports::OrgId;
use jiff::Timestamp;
use serde_json::json;
use zeroize::Zeroize;

use super::dispatch::{
    DeadLetterEntry, DestinationRuntimeSnapshot, OutboxDestinationSpec, OutboxDrainSummary,
    StoredOutboxJob, empty_snapshot, ensure_dest_queue, ensure_dest_queue_with_limits,
};
use super::store::OutboxStore;
use super::tuning::tuning;

pub(crate) type ActiveTarget = (
    OrgId,
    String,
    OutboxDestinationSpec,
    BTreeMap<String, String>,
);

#[derive(Default)]
pub(crate) struct OrgOutboxState {
    pub(crate) destinations: BTreeMap<String, OutboxDestinationSpec>,
    pub(crate) secrets: BTreeMap<String, String>,
    pub(crate) pending_jobs: BTreeMap<String, StoredOutboxJob>,
    pub(crate) dead_letters: BTreeMap<String, DeadLetterEntry>,
    pub(crate) delivered_counts: BTreeMap<String, u64>,
    pub(crate) last_errors: BTreeMap<String, String>,
    pub(crate) queues: BTreeMap<String, OutboxQueue>,
    pub(crate) queue_epochs: BTreeMap<String, u32>,
    /// What the organisation's administrator set for its outgoing deliveries.
    pub(crate) egress: OrgEgressSettings,
}

#[derive(Default)]
pub(crate) struct OutboxEngineState {
    pub(crate) orgs: BTreeMap<OrgId, OrgOutboxState>,
}

impl Drop for OrgOutboxState {
    fn drop(&mut self) {
        for secret in self.secrets.values_mut() {
            secret.zeroize();
        }
    }
}

pub(crate) fn map_int_err(err: IntegrationError) -> CodedError {
    CodedError::new(CODE_STORE_IO, err.to_string(), "Inspect outbox state.")
}

pub(crate) fn egress_policy_for(settings: &OrgEgressSettings) -> Result<EgressPolicy, CodedError> {
    EgressPolicy::for_org(settings).map_err(|err| {
        CodedError::new(
            CODE_INVALID_INPUT,
            err.to_string(),
            "Fix the organisation's egress settings in the destinations file.",
        )
    })
}

pub(crate) fn egress_policy_for_hosts(
    settings: &OrgEgressSettings,
    host_constraints: &[String],
) -> Result<EgressPolicy, CodedError> {
    egress_policy_for(settings)?
        .try_narrow_host_constraints(host_constraints)
        .map_err(|err| {
            CodedError::new(
                CODE_INVALID_INPUT,
                err.to_string(),
                "Fix conflicting organisation and destination host_constraints.",
            )
        })
}

pub(crate) fn queue_key_for(dest_id: &str, dedup_key: &str, epoch: u32) -> String {
    format!("{dest_id}:{dedup_key}:e{epoch}")
}

pub(crate) fn ensure_queue_item(
    queue: &mut OutboxQueue,
    queue_item_id: &str,
    _dedup_key: &str,
    org_str: &str,
    job_id: &str,
    now: Timestamp,
) -> Result<(), CodedError> {
    if queue.item(queue_item_id).is_some() {
        return Ok(());
    }
    let env = ExportEnvelope {
        grdr_export: "1".to_owned(),
        stream: ExportStream::Health,
        record_id: job_id.to_owned(),
        revision: 1,
        dedup_key: queue_item_id.to_owned(),
        emitted_at: now,
        organisation: org_str.to_owned(),
        replay: false,
        record: json!({ "job_id": job_id }),
    };
    queue.enqueue(env).map_err(map_int_err)?;
    Ok(())
}

impl OutboxEngineState {
    pub(crate) fn all_destinations(&self) -> Vec<(OrgId, OutboxDestinationSpec)> {
        let mut out = Vec::new();
        for (org_id, state) in &self.orgs {
            for spec in state.destinations.values() {
                out.push((org_id.clone(), spec.clone()));
            }
        }
        out
    }

    pub(crate) fn refresh_destinations(
        &mut self,
        destinations: Vec<(OrgId, OutboxDestinationSpec)>,
    ) {
        for org in self.orgs.values_mut() {
            org.destinations.clear();
        }
        for (org, spec) in destinations {
            self.orgs
                .entry(org)
                .or_default()
                .destinations
                .insert(spec.destination_id.clone(), spec);
        }
    }

    pub(crate) fn load_from_store(
        store: &OutboxStore,
        cutoff_secs: i64,
        now: Timestamp,
    ) -> Result<Self, CodedError> {
        Self::load_with_limits(store, cutoff_secs, now, tuning()?.queue_limits())
    }

    /// Rebuilds the in-memory view from the store. A destination whose backlog is larger than
    /// its queue is not a reason to stop the server: the surplus jobs stay in the journal and
    /// are admitted when room frees up.
    pub(crate) fn load_with_limits(
        store: &OutboxStore,
        cutoff_secs: i64,
        now: Timestamp,
        limits: OutboxLimits,
    ) -> Result<Self, CodedError> {
        let mut orgs: BTreeMap<OrgId, OrgOutboxState> = BTreeMap::new();
        for (org_id, spec) in store.load_destinations()? {
            orgs.entry(org_id)
                .or_default()
                .destinations
                .insert(spec.destination_id.clone(), spec);
        }
        for (org_id, settings) in store.load_org_egress()? {
            orgs.entry(org_id).or_default().egress = settings;
        }
        if store.postgres().is_some() {
            return Ok(Self { orgs });
        }
        for (org_id, dest_id, delivered_count, last_error) in store.load_delivery_stats()? {
            let org_state = orgs.entry(org_id).or_default();
            org_state
                .delivered_counts
                .insert(dest_id.clone(), delivered_count);
            if let Some(err) = last_error {
                org_state.last_errors.insert(dest_id, err);
            }
        }
        for (org_id, dl) in store.load_dead_letters(cutoff_secs)? {
            orgs.entry(org_id)
                .or_default()
                .dead_letters
                .insert(dl.item_id.clone(), dl);
        }
        for (org_id, job) in store.load_pending_jobs()? {
            let org_state = orgs.entry(org_id.clone()).or_default();
            let epoch = org_state
                .queue_epochs
                .get(&job.dedup_key)
                .copied()
                .unwrap_or(0);
            let qkey = queue_key_for(&job.destination_id, &job.dedup_key, epoch);
            let queue =
                ensure_dest_queue_with_limits(&mut org_state.queues, &job.destination_id, limits)?;
            if let Err(err) = ensure_queue_item(
                queue,
                &qkey,
                &job.dedup_key,
                org_id.as_str(),
                &job.item_id,
                now,
            ) {
                tracing::error!(
                    code = %err.code,
                    destination = %job.destination_id,
                    "outbox backlog exceeds the destination queue; surplus job stays in the journal"
                );
                continue;
            }
            org_state.pending_jobs.insert(job.item_id.clone(), job);
        }
        Ok(Self { orgs })
    }

    pub(crate) fn collect_active_targets(
        &mut self,
        cutoff_secs: i64,
    ) -> (Vec<ActiveTarget>, usize) {
        let mut targets = Vec::new();
        let mut waiting = 0_usize;
        for (org_id, org_state) in &mut self.orgs {
            org_state
                .dead_letters
                .retain(|_, dl| dl.dead_lettered_at_secs >= cutoff_secs);
            let secrets = org_state.secrets.clone();
            for (dest_id, dest) in &org_state.destinations {
                if !dest.paused {
                    targets.push((
                        org_id.clone(),
                        dest_id.clone(),
                        dest.clone(),
                        secrets.clone(),
                    ));
                }
            }
            for job in org_state.pending_jobs.values() {
                let ready = org_state
                    .destinations
                    .get(&job.destination_id)
                    .is_some_and(|d| !d.paused);
                if !ready {
                    waiting = waiting.saturating_add(1);
                }
            }
        }
        (targets, waiting)
    }

    pub(crate) fn poll_or_defer(
        &mut self,
        org_id: &OrgId,
        dest_id: &str,
        job: &StoredOutboxJob,
        now: Timestamp,
    ) -> Result<Option<i64>, CodedError> {
        let org_state = self.orgs.entry(org_id.clone()).or_default();
        let epoch = org_state
            .queue_epochs
            .get(&job.dedup_key)
            .copied()
            .unwrap_or(0);
        let qkey = queue_key_for(dest_id, &job.dedup_key, epoch);
        let queue = ensure_dest_queue(&mut org_state.queues, dest_id)?;
        if let Err(err) = ensure_queue_item(
            queue,
            &qkey,
            &job.dedup_key,
            org_id.as_str(),
            &job.item_id,
            now,
        ) {
            tracing::error!(code = %err.code, destination = dest_id, "destination queue is full; job waits");
            org_state.last_errors.insert(
                dest_id.to_owned(),
                "destination queue is full; waiting for room".to_owned(),
            );
            return Ok(Some(
                now.as_millisecond()
                    .saturating_add(tuning()?.worker_interval_ms_i64()),
            ));
        }
        let queue = ensure_dest_queue(&mut org_state.queues, dest_id)?;
        match queue.admit(&qkey, now) {
            Ok(Admission::Dispatch) => Ok(None),
            Ok(Admission::Defer) => Ok(Some(
                now.as_millisecond()
                    .saturating_add(tuning()?.worker_interval_ms_i64()),
            )),
            Err(IntegrationError::CircuitOpen { .. }) => match queue.circuit_state() {
                CircuitState::Open { retry_after_at, .. } => {
                    Ok(Some(retry_after_at.as_millisecond()))
                }
                _ => Ok(Some(
                    now.as_millisecond()
                        .saturating_add(tuning()?.open_cooldown_ms()),
                )),
            },
            Err(err) => Err(map_int_err(err)),
        }
    }

    pub(crate) fn record_success(
        &mut self,
        org_id: &OrgId,
        job: &StoredOutboxJob,
        dest_id: &str,
        now: Timestamp,
    ) -> Result<(), CodedError> {
        let org_state = self.orgs.entry(org_id.clone()).or_default();
        org_state.pending_jobs.remove(&job.item_id);
        let cnt = org_state
            .delivered_counts
            .entry(dest_id.to_owned())
            .or_insert(0);
        *cnt = cnt.saturating_add(1);
        org_state.last_errors.remove(dest_id);
        let epoch = org_state
            .queue_epochs
            .get(&job.dedup_key)
            .copied()
            .unwrap_or(0);
        let qkey = queue_key_for(dest_id, &job.dedup_key, epoch);
        let queue = ensure_dest_queue(&mut org_state.queues, dest_id)?;
        queue.record_delivered(&qkey, now).map_err(map_int_err)?;
        Ok(())
    }

    pub(crate) fn record_superseded(
        &mut self,
        org_id: &OrgId,
        job: &StoredOutboxJob,
        now: Timestamp,
    ) -> Result<(), CodedError> {
        let org_state = self.orgs.entry(org_id.clone()).or_default();
        let epoch = org_state
            .queue_epochs
            .get(&job.dedup_key)
            .copied()
            .unwrap_or(0);
        let key = queue_key_for(&job.destination_id, &job.dedup_key, epoch);
        if let Some(queue) = org_state.queues.get_mut(&job.destination_id)
            && queue.item(&key).is_some()
        {
            queue.record_superseded(&key, now).map_err(map_int_err)?;
        }
        org_state.pending_jobs.remove(&job.item_id);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_retry(
        &mut self,
        org_id: &OrgId,
        job: &StoredOutboxJob,
        dest_id: &str,
        reason: String,
        now: Timestamp,
        summary: &mut OutboxDrainSummary,
    ) -> Result<(), CodedError> {
        let org_state = self.orgs.entry(org_id.clone()).or_default();
        let epoch = org_state
            .queue_epochs
            .get(&job.dedup_key)
            .copied()
            .unwrap_or(0);
        let qkey = queue_key_for(dest_id, &job.dedup_key, epoch);
        ensure_dest_queue(&mut org_state.queues, dest_id)?
            .record_retryable_failure(&qkey, now)
            .map_err(map_int_err)?;
        org_state.last_errors.insert(dest_id.to_owned(), reason);
        org_state
            .pending_jobs
            .insert(job.item_id.clone(), job.clone());
        summary.retried = summary.retried.saturating_add(1);
        Ok(())
    }

    /// The rules a delivery to `dest` follows: the organisation's settings within the limits,
    /// narrowed to the destination's host constraints.
    pub(crate) fn egress_policy(
        &self,
        org_id: &OrgId,
        dest: &OutboxDestinationSpec,
    ) -> Result<EgressPolicy, CodedError> {
        let settings = self
            .orgs
            .get(org_id)
            .map(|org| org.egress.clone())
            .unwrap_or_default();
        egress_policy_for_hosts(&settings, &dest.host_constraints)
    }

    pub(crate) fn route_fingerprint(&self, org_id: &OrgId, dest_id: &str) -> String {
        self.orgs
            .get(org_id)
            .and_then(|org| org.destinations.get(dest_id))
            .map(OutboxDestinationSpec::route_fingerprint)
            .unwrap_or_default()
    }

    pub(crate) fn record_last_error(&mut self, org_id: &OrgId, dest_id: &str, reason: String) {
        self.orgs
            .entry(org_id.clone())
            .or_default()
            .last_errors
            .insert(dest_id.to_owned(), reason);
    }

    /// Gives back a half-open probe that was admitted but not sent.
    pub(crate) fn release_probe(&mut self, org_id: &OrgId, dest_id: &str) {
        if let Some(queue) = self
            .orgs
            .get_mut(org_id)
            .and_then(|org| org.queues.get_mut(dest_id))
        {
            queue.release_probe();
        }
    }

    pub(crate) fn record_deferral(&mut self, org_id: &OrgId, job: &StoredOutboxJob, attempts: u32) {
        let org_state = self.orgs.entry(org_id.clone()).or_default();
        let mut next_stored = job.clone();
        next_stored.attempts = attempts;
        org_state
            .pending_jobs
            .insert(job.item_id.clone(), next_stored);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_dlq(
        &mut self,
        org_id: &OrgId,
        job: &StoredOutboxJob,
        dest_id: &str,
        status_code: u16,
        entry: DeadLetterEntry,
        now: Timestamp,
        summary: &mut OutboxDrainSummary,
    ) -> Result<(), CodedError> {
        let org_state = self.orgs.entry(org_id.clone()).or_default();
        org_state.pending_jobs.remove(&job.item_id);
        let epoch = org_state
            .queue_epochs
            .get(&job.dedup_key)
            .copied()
            .unwrap_or(0);
        let qkey = queue_key_for(dest_id, &job.dedup_key, epoch);
        let queue = ensure_dest_queue(&mut org_state.queues, dest_id)?;
        if queue.item(&qkey).is_some() {
            queue
                .record_dead_letter(&qkey, format!("HTTP {status_code}: {}", entry.reason), now)
                .map_err(map_int_err)?;
        }
        org_state
            .last_errors
            .insert(dest_id.to_owned(), entry.reason.clone());
        org_state.dead_letters.insert(job.item_id.clone(), entry);
        summary.dead_lettered = summary.dead_lettered.saturating_add(1);
        Ok(())
    }

    #[must_use]
    pub(crate) fn snapshot_for(&self, org_id: &OrgId, dest_id: &str) -> DestinationRuntimeSnapshot {
        let Some(org_state) = self.orgs.get(org_id) else {
            return empty_snapshot(dest_id);
        };
        let dest = org_state.destinations.get(dest_id);
        let queued_count = org_state
            .pending_jobs
            .values()
            .filter(|j| j.destination_id == dest_id)
            .count();
        let dead_letter_count = org_state
            .dead_letters
            .values()
            .filter(|d| d.destination_id == dest_id)
            .count();
        let circuit_state = org_state
            .queues
            .get(dest_id)
            .map(|q| q.circuit_state().clone())
            .unwrap_or(CircuitState::Closed {
                consecutive_failures: 0,
            });
        DestinationRuntimeSnapshot {
            destination_id: dest_id.to_owned(),
            configured: dest.is_some(),
            paused: dest.is_some_and(|d| d.paused),
            circuit_state,
            queued_count,
            delivered_count: org_state
                .delivered_counts
                .get(dest_id)
                .copied()
                .unwrap_or(0),
            last_delivery_at: None,
            dead_letter_count,
            last_error: org_state.last_errors.get(dest_id).cloned(),
            plugin_health: None,
        }
    }
}
