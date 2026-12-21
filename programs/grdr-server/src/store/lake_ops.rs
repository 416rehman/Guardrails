// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::Value;

use grdr_lake::LakeStore;
use grdr_model::error::CODE_STORE_IO;
use grdr_model::{ActionAttempt, BatchEventsInput, CodedError, ProvenanceSource, TelemetryLane};
use grdr_ports::{
    BusAppendMessage, BusOffsetRange, EventsPort, FencingToken, LakeBatch, LakeObservable,
    LakeRecord, RetentionClass, SingleCtx,
};

use super::{EVENTS_STREAM, EmbeddedStorage, LakeBlobs, STORE_CONSUMER_GROUP};
use crate::store::lane_stream::ExplicitGap;

impl EmbeddedStorage {
    pub(crate) fn append_and_commit_event(
        &self,
        device_id: &str,
        payload_bytes: &[u8],
    ) -> Result<(), CodedError> {
        self.append_events(device_id, Vec::new(), payload_bytes)
    }

    pub(crate) fn append_and_commit_gap_records(
        &self,
        device_id: &str,
        org_id: &str,
        epoch: u64,
        lane: TelemetryLane,
        gaps: &[ExplicitGap],
    ) -> Result<(), CodedError> {
        let archive = encode_gap_archive(device_id, org_id, epoch, lane, gaps)?;
        self.append_events(device_id, Vec::new(), &archive)
    }

    #[cfg(test)]
    pub(crate) fn archived_gap_records(&self) -> Vec<Value> {
        use grdr_ports::TenantCtx;

        let ctx = TenantCtx::Single(self.org_ctx.clone());
        let messages = self
            .bus
            .fetch(&ctx, EVENTS_STREAM, 0, None, 1000)
            .unwrap_or_default();
        let mut out = Vec::new();
        for msg in messages {
            let Ok(rows) = serde_json::from_slice::<Vec<Value>>(&msg.payload) else {
                continue;
            };
            for row in rows {
                if row.get("kind").and_then(Value::as_str) == Some("gap_record") {
                    out.push(row);
                }
            }
        }
        out
    }

    pub(crate) fn append_and_commit_batch(
        &self,
        batch: &BatchEventsInput,
    ) -> Result<(), CodedError> {
        let encode_error = |_| {
            CodedError::new(
                CODE_STORE_IO,
                "Could not encode endpoint telemetry.",
                "Retry sending the telemetry batch.",
            )
        };
        let archive = serde_json::to_vec(batch).map_err(encode_error)?;
        let attempts = batch
            .attempts
            .iter()
            .map(|attempt| serde_json::to_vec(attempt).map_err(encode_error))
            .collect::<Result<Vec<_>, _>>()?;
        self.append_events(&batch.device_id, attempts, &archive)
    }

    fn append_events(
        &self,
        device_id: &str,
        attempts: Vec<Vec<u8>>,
        archive: &[u8],
    ) -> Result<(), CodedError> {
        let now_ms = Timestamp::now().as_millisecond();
        let mut headers = BTreeMap::new();
        headers.insert("device_id".into(), device_id.into());
        let messages: Vec<_> = attempts
            .into_iter()
            .chain(std::iter::once(archive.to_vec()))
            .map(|payload| BusAppendMessage {
                key: device_id.into(),
                headers: headers.clone(),
                payload,
            })
            .collect();
        let writer = self.lease.lock()?;
        let fence = super::WriterLease::fence(&writer)?;
        let range = self
            .bus
            .append(&self.org_ctx, EVENTS_STREAM, 0, &messages, now_ms)?;
        append_events_to_lake(
            &self.lake,
            &self.org_ctx,
            fence,
            range,
            &messages,
            archive,
            now_ms,
        )?;
        self.bus.commit(
            STORE_CONSUMER_GROUP,
            EVENTS_STREAM,
            0,
            range.last_offset,
            None,
            fence,
        )?;
        Ok(())
    }
}

fn append_events_to_lake(
    lake: &LakeStore<LakeBlobs>,
    org_ctx: &SingleCtx,
    fence: FencingToken,
    offsets: BusOffsetRange,
    messages: &[BusAppendMessage],
    archive: &[u8],
    now_ms: i64,
) -> Result<u64, CodedError> {
    let batch = LakeBatch {
        partition: 0,
        bus_offset: offsets.last_offset,
        lane: "decision".into(),
        records: (offsets.first_offset..=offsets.last_offset)
            .zip(messages)
            .map(|(offset, message)| {
                build_record_from_payload(offset, &message.key, &message.payload, now_ms)
            })
            .collect(),
        archive_bytes: archive.to_vec(),
    };
    lake.append(org_ctx, fence, &batch)
}

fn build_record_from_payload(
    bus_offset: u64,
    device_id: &str,
    payload_bytes: &[u8],
    now_ms: i64,
) -> LakeRecord {
    if let Ok(attempt) = serde_json::from_slice::<ActionAttempt>(payload_bytes) {
        return LakeRecord {
            event_id: attempt.id,
            device_id: device_id.into(),
            epoch: 1,
            lane: "decision".into(),
            seq: bus_offset.saturating_add(1),
            retention_class: RetentionClass::Decision,
            category: "trace".into(),
            root_session_id: attempt.session_id.clone(),
            session_id: attempt.session_id,
            tool_call_id: attempt.span_id,
            observed_time_ms: attempt.timestamp.as_millisecond(),
            monotonic_ns: bus_offset.saturating_mul(1_000),
            received_at_ms: now_ms,
            schema_rev: 1,
            fields: BTreeMap::from([("provenance".into(), attempt.provenance.as_str().into())]),
            content_fields: BTreeMap::new(),
            observables: Vec::new(),
        };
    }
    let parsed: Option<Value> = serde_json::from_slice(payload_bytes).ok();
    let event_id = parsed
        .as_ref()
        .and_then(|v| v.get("receipt_id").and_then(Value::as_str))
        .map(str::to_string)
        .unwrap_or_else(|| format!("evt-bus-{bus_offset}"));
    let session_id = parsed
        .as_ref()
        .and_then(|v| v.get("session_id").and_then(Value::as_str))
        .map(str::to_string)
        .unwrap_or_else(|| format!("sess-{device_id}"));
    let target = parsed
        .as_ref()
        .and_then(|v| v.get("target").and_then(Value::as_str))
        .map(str::to_string);

    let mut fields = BTreeMap::new();
    fields.insert("device_id".into(), device_id.to_string());
    fields.insert(
        "provenance".into(),
        ProvenanceSource::default().as_str().into(),
    );
    if let Some(ref tgt) = target {
        fields.insert("target".into(), tgt.clone());
    }
    if let Some(verdict) = parsed
        .as_ref()
        .and_then(|v| v.get("verdict").and_then(Value::as_str))
    {
        fields.insert("verdict".into(), verdict.to_string());
    }

    let mut observables = Vec::new();
    if let Some(tgt) = target {
        observables.push(LakeObservable {
            observable_type: "target".into(),
            value: tgt,
        });
    }

    LakeRecord {
        event_id,
        device_id: device_id.to_string(),
        epoch: 1,
        lane: "decision".into(),
        seq: bus_offset.saturating_add(1),
        retention_class: RetentionClass::Decision,
        category: "decision".into(),
        root_session_id: session_id.clone(),
        session_id,
        tool_call_id: None,
        observed_time_ms: now_ms,
        monotonic_ns: bus_offset.saturating_mul(1_000),
        received_at_ms: now_ms,
        schema_rev: 1,
        fields,
        content_fields: BTreeMap::new(),
        observables,
    }
}

fn encode_gap_archive(
    device_id: &str,
    org_id: &str,
    epoch: u64,
    lane: TelemetryLane,
    gaps: &[ExplicitGap],
) -> Result<Vec<u8>, CodedError> {
    let records: Vec<Value> = gaps
        .iter()
        .map(|gap| {
            serde_json::json!({
                "kind": "gap_record",
                "device_id": device_id,
                "org_id": org_id,
                "epoch": epoch,
                "lane": lane.as_str(),
                "start_seq": gap.range.start,
                "end_seq": gap.range.end,
                "reason": gap.reason,
                "detected_at": gap.detected_at.to_string(),
            })
        })
        .collect();
    serde_json::to_vec(&records).map_err(|_| {
        CodedError::new(
            CODE_STORE_IO,
            "Could not encode gap records.",
            "Retry sending the telemetry batch.",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_blob::{S3BlobConfig, S3BlobStore, S3Credentials};
    use grdr_crypto::AeadKey;
    use grdr_ports::{OrgId, TenantCtx};

    #[test]
    fn gap_archive_uses_resolved_org_id_when_gap_omits_it() {
        let gap = ExplicitGap {
            org_id: String::new(),
            range: crate::store::lane_stream::SeqRange::new(1, 2).unwrap(),
            reason: grdr_model::GapReason::SpoolFull,
            detected_at: Timestamp::UNIX_EPOCH,
        };
        let bytes =
            encode_gap_archive("dev-1", "org-resolved", 1, TelemetryLane::Spine, &[gap]).unwrap();
        let rows: Vec<Value> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["org_id"], "org-resolved");
    }

    #[test]
    fn trace_record_uses_unverified_when_origin_is_missing() {
        let mut body = serde_json::to_value(ActionAttempt {
            id: "step-1".into(),
            session_id: "session-1".into(),
            ..Default::default()
        })
        .unwrap();
        body.as_object_mut().unwrap().remove("provenance");
        let record =
            build_record_from_payload(1, "device-1", &serde_json::to_vec(&body).unwrap(), 0);
        assert_eq!(record.event_id, "step-1");
        assert_eq!(
            record.fields.get("provenance").map(String::as_str),
            Some("unverified")
        );
    }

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
        let message = BusAppendMessage {
            key: "dev-1".into(),
            headers: BTreeMap::new(),
            payload: br#"{"receipt_id":"r1","session_id":"s1","verdict":"allow"}"#.to_vec(),
        };
        let offsets = BusOffsetRange {
            first_offset: 0,
            last_offset: 0,
        };

        append_events_to_lake(&lake, &org, fence, offsets, &[message], b"{}", now_ms).unwrap();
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
