// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Destination runtime snapshots and shared-destination sync for the outbox worker.

use std::sync::Arc;

use grdr_model::CodedError;
use grdr_ports::{OrgId, SingleCtx};
use grdr_rel_postgres::OUTBOX_JOB_KIND;
use jiff::Timestamp;

use super::bootstrap::storage_key_for_state;
use super::dispatch::{DestinationRuntimeSnapshot, empty_snapshot};
use super::{OUTBOX_WORKERS, OutboxWorker};
use crate::store::AppState;

impl OutboxWorker {
    #[must_use]
    pub fn snapshot_destination(
        &self,
        org_id: &OrgId,
        dest_id: &str,
    ) -> DestinationRuntimeSnapshot {
        let mut snapshot = self
            .engine
            .lock()
            .map(|g| g.snapshot_for(org_id, dest_id))
            .unwrap_or_else(|_| empty_snapshot(dest_id));
        if let Some(pg) = self.store.postgres() {
            let ctx = SingleCtx::new(org_id.clone());
            match self.shared_circuit_state(&ctx, dest_id) {
                Ok(state) => snapshot.circuit_state = state,
                Err(err) => {
                    tracing::error!(code = %err.code, "Could not read shared delivery circuit")
                }
            }
            match pg.outbox_destination_status(
                &ctx,
                dest_id,
                &format!("{OUTBOX_JOB_KIND}.{dest_id}"),
            ) {
                Ok(Some(status)) => {
                    snapshot.configured = status.configured;
                    snapshot.paused = status.paused;
                    snapshot.queued_count = status.queued;
                    snapshot.delivered_count = status.delivered;
                    snapshot.last_delivery_at = status
                        .last_delivery_at_ms
                        .and_then(|ms| Timestamp::from_millisecond(ms).ok());
                    snapshot.dead_letter_count = status.dead_lettered;
                    snapshot.last_error = status.last_error;
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::error!(code = %err.code, "Could not read shared delivery status")
                }
            }
        } else if let Ok(last_delivery) = self.store.local_last_delivery_at(org_id, dest_id) {
            snapshot.last_delivery_at = last_delivery;
        }
        self.plugin_hosts
            .apply_snapshot_health(org_id, dest_id, &mut snapshot);
        snapshot
    }

    pub(crate) fn sync_shared_destinations(&self) -> Result<(), CodedError> {
        if self.store.postgres().is_none() {
            return Ok(());
        }
        let destinations = self.store.load_destinations()?;
        self.plugin_hosts.sync_all_destinations(&destinations);
        self.lock_engine()?.refresh_destinations(destinations);
        Ok(())
    }

    pub(crate) fn existing_for_state(state: &AppState) -> Option<Arc<Self>> {
        let key = storage_key_for_state(state);
        OUTBOX_WORKERS
            .get()
            .and_then(|reg| reg.lock().ok())
            .and_then(|g| g.get(&key).cloned())
    }
}
