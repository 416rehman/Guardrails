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

#[cfg(test)]
mod tests {
    use super::super::lake_records::lake_batch_from_payload;
    use crate::store::lake_blobs::LakeBlobs;
    use grdr_blob::{S3BlobConfig, S3BlobStore, S3Credentials};
    use grdr_crypto::AeadKey;
    use grdr_lake::LakeStore;
    use grdr_ports::{EventsPort, FencingToken, OrgId, SingleCtx, TenantCtx};
    use jiff::Timestamp;

    /// Needs a disposable versioned bucket such as SeaweedFS, set through `GRDR_TEST_S3_ENDPOINT`,
    /// `GRDR_TEST_S3_BUCKET`, `GRDR_TEST_S3_REGION`, `GRDR_TEST_S3_ACCESS_KEY` and
    /// `GRDR_TEST_S3_SECRET_KEY`.
    #[test]
    #[ignore = "requires GRDR_TEST_S3_* pointing to a disposable versioned bucket"]
    fn a_lake_on_a_live_bucket_appends_flushes_and_records_its_segments() {
        let var = |name: &str| std::env::var(name).unwrap();
        let config = S3BlobConfig::new(
            var("GRDR_TEST_S3_ENDPOINT"),
            var("GRDR_TEST_S3_BUCKET"),
            var("GRDR_TEST_S3_REGION"),
            S3Credentials::new(
                var("GRDR_TEST_S3_ACCESS_KEY"),
                var("GRDR_TEST_S3_SECRET_KEY"),
            ),
        )
        .with_allow_insecure_loopback_http()
        .with_key_prefix(format!("grdr-live-{}", uuid::Uuid::now_v7().simple()));
        let dir =
            std::env::temp_dir().join(format!("grdr-live-lake-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let lake = LakeStore::open(
            &dir.join("catalogue.sqlite3"),
            LakeBlobs::S3(Box::new(S3BlobStore::connect(config).unwrap())),
            AeadKey::generate().unwrap(),
        )
        .unwrap();
        let org = SingleCtx::new(OrgId::new("org-embedded").unwrap());
        let fence = FencingToken::new(1);
        let now_ms = Timestamp::now().as_millisecond();
        let batch = lake_batch_from_payload(
            0,
            "dev-1",
            br#"{"receipt_id":"r1","session_id":"s1","verdict":"allow"}"#,
            now_ms,
        );

        lake.append(&org, fence, &batch).unwrap();
        let flushed = lake.flush(&org, fence, now_ms, now_ms).unwrap();

        assert!(
            flushed.segments_written > 0 && flushed.rows_flushed == 1,
            "{flushed:?}"
        );
        let manifest = lake.manifest(&TenantCtx::Single(org)).unwrap().unwrap();
        assert!(!manifest.entries.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
