// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use grdr_model::error::CODE_STORE_IO;
use grdr_model::{BatchEventsInput, CodedError};
use grdr_ports::BusAppendMessage;

use super::{EVENTS_STREAM, EmbeddedStorage, STORE_PARTITION};
use crate::store::CODE_INGEST_BACKPRESSURE;

impl EmbeddedStorage {
    /// Refuses new ingest while the store is further behind the bus than the limit allows,
    /// so a stalled lake pushes back on senders instead of growing the backlog without bound.
    pub(crate) fn check_ingest_capacity(&self) -> Result<(), CodedError> {
        let pending = self.pending_messages.load(Ordering::Acquire);
        if pending > self.schedule.ingest_max_store_lag_messages {
            return Err(CodedError::new(
                CODE_INGEST_BACKPRESSURE,
                format!("The trace store is {pending} messages behind ingest."),
                "Retry the batch later; the server accepts it once the store catches up.",
            ));
        }
        Ok(())
    }

    pub(crate) fn append_batch(
        &self,
        batch: &BatchEventsInput,
        now_ms: i64,
    ) -> Result<(), CodedError> {
        let payload = serde_json::to_vec(batch).map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "Could not encode endpoint telemetry.",
                "Retry sending the telemetry batch.",
            )
        })?;
        self.append_event(&batch.device_id, &payload, now_ms)
    }

    /// Makes one ingest payload durable on the bus. The store task moves it into the lake and
    /// commits the bus offset only once the lake holds it, so a crash replays the payload.
    pub(crate) fn append_event(
        &self,
        device_id: &str,
        payload: &[u8],
        now_ms: i64,
    ) -> Result<(), CodedError> {
        self.check_ingest_capacity()?;
        let headers = BTreeMap::from([("device_id".to_string(), device_id.to_string())]);
        let message = BusAppendMessage {
            key: device_id.into(),
            headers,
            payload: payload.to_vec(),
        };
        let writer = self.lease.lock()?;
        super::WriterLease::fence(&writer)?;
        #[cfg(test)]
        if self.bus_appends_fail.load(Ordering::SeqCst) {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "The event bus refused the append.",
                "Retry the request.",
            ));
        }
        self.bus.append(
            &self.org_ctx,
            EVENTS_STREAM,
            STORE_PARTITION,
            &[message],
            now_ms,
        )?;
        self.pending_messages.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}
