// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde_json::Value;

use grdr_lake::LakeStore;
use grdr_model::error::{CODE_STORE_CORRUPT, CODE_STORE_IO};
use grdr_model::{ActionAttempt, BatchEventsInput, CodedError, ProvenanceSource};
use grdr_ports::{
    BusAppendMessage, BusOffsetRange, EventsPort, FencingToken, JobPort, KvSnapshotRepo, LakeBatch,
    LakeObservable, LakeRecord, LeaseState, OrgId, RetentionClass, SingleCtx, TenantCtx,
};
#[cfg(test)]
use grdr_ports::{LegalHold, LegalHoldRequest};

use super::{EmbeddedStorage, LakeBlobs, STORE_CONSUMER_GROUP};
use crate::store::adapters::ServerRelational;
use crate::store::organisation::{CODE_ORGANISATION_HELD, OrganisationDirectory};

pub(crate) const LAKE_HOLDS_MIRROR_NS: &str = "lake_holds_mirror";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub(crate) struct LakeHoldMirrorReport {
    pub(crate) holder: String,
    pub(crate) fence: u64,
    pub(crate) hold_ids: Vec<String>,
}

/// Merges mirrored lake hold IDs from every replica and refuses to shred if an expired lease
/// holder never reported holds for its latest fencing token.
pub(crate) fn collect_ha_lake_holds_from_ports(
    kv: &dyn KvSnapshotRepo,
    jobs: &dyn JobPort,
    lease_name: &str,
    org: &OrgId,
    active_holder: Option<&str>,
    now_ms: i64,
    lake_ids: &mut BTreeSet<String>,
) -> Result<(), CodedError> {
    let rows = kv.list_kv(
        &TenantCtx::Single(SingleCtx::new(org.clone())),
        LAKE_HOLDS_MIRROR_NS,
    )?;
    let mut reports = BTreeMap::new();
    for (holder, raw) in rows {
        let report: LakeHoldMirrorReport = serde_json::from_str(&raw).map_err(|err| {
            CodedError::new(
                CODE_STORE_CORRUPT,
                format!("Mirrored lake hold report for {holder} cannot be parsed: {err}"),
                "Inspect tenant KV lake hold reports before deleting the organisation.",
            )
        })?;
        if active_holder != Some(holder.as_str()) {
            lake_ids.extend(report.hold_ids.iter().cloned());
        }
        reports.insert(holder, report);
    }
    if active_holder.is_none() {
        let lease = jobs.inspect_lease(lease_name, now_ms)?;
        if let LeaseState::Expired {
            last_holder,
            last_fence,
            ..
        } = lease.state
            && !reports
                .get(&last_holder)
                .is_some_and(|r| r.fence >= last_fence.value())
        {
            return Err(CodedError::new(
                CODE_ORGANISATION_HELD,
                format!(
                    "Store lease holder {last_holder} (fence {}) expired before reporting its lake hold count.",
                    last_fence.value()
                ),
                "Bring that replica back to report or release holds before shredding.",
            ));
        }
    }
    Ok(())
}

/// Checks whether another replica still holds `lease_name` according to `directory.now()` (the
/// calibrated database clock rather than unsynchronized replica wall time).
pub(crate) fn served_elsewhere_via(
    directory: &OrganisationDirectory,
    jobs: &dyn JobPort,
    lease_name: &str,
    local_writer_active: bool,
) -> Result<bool, CodedError> {
    if local_writer_active {
        return Ok(false);
    }
    let lease = jobs.inspect_lease(lease_name, directory.now().as_millisecond())?;
    Ok(matches!(lease.state, LeaseState::Held { .. }))
}

pub(super) fn mirror_lake_holds_snapshot(
    relational: &ServerRelational,
    lake: &LakeStore<LakeBlobs>,
    org_ctx: &SingleCtx,
    holder: &str,
    fence: FencingToken,
    now_ms: i64,
) -> Result<(), CodedError> {
    let hold_ids = lake.active_hold_ids(org_ctx.organisation_id(), now_ms)?;
    let report = LakeHoldMirrorReport {
        holder: holder.to_owned(),
        fence: fence.value(),
        hold_ids,
    };
    let json = serde_json::to_string(&report).map_err(|err| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Failed encoding mirrored lake hold report: {err}"),
            "Check lake hold identifiers and retry.",
        )
    })?;
    relational.put_kv(org_ctx, LAKE_HOLDS_MIRROR_NS, holder, &json)
}

impl EmbeddedStorage {
    pub(crate) fn writer_holder(&self) -> &str {
        self.lease.holder()
    }

    pub(crate) fn active_lake_hold_ids(&self, now_ms: i64) -> Result<Vec<String>, CodedError> {
        self.lake
            .active_hold_ids(self.org_ctx.organisation_id(), now_ms)
    }

    pub(crate) fn report_lake_holds(&self, now_ms: i64) -> Result<(), CodedError> {
        let fence = self.claim_store_writer()?;
        mirror_lake_holds_snapshot(
            &self.relational,
            &self.lake,
            &self.org_ctx,
            self.lease.holder(),
            fence,
            now_ms,
        )
    }

    #[cfg(test)]
    pub(crate) fn place_lake_hold(&self, hold: &LegalHoldRequest) -> Result<LegalHold, CodedError> {
        let fence = self.claim_store_writer()?;
        let placed = self.lake.place_hold(&self.org_ctx, hold)?;
        mirror_lake_holds_snapshot(
            &self.relational,
            &self.lake,
            &self.org_ctx,
            self.lease.holder(),
            fence,
            Timestamp::now().as_millisecond(),
        )?;
        Ok(placed)
    }

    #[cfg(test)]
    pub(crate) fn release_lake_hold(
        &self,
        hold_id: &str,
        now_ms: i64,
    ) -> Result<LegalHold, CodedError> {
        let fence = self.claim_store_writer()?;
        let released = self.lake.release_hold(&self.org_ctx, hold_id, now_ms)?;
        mirror_lake_holds_snapshot(
            &self.relational,
            &self.lake,
            &self.org_ctx,
            self.lease.holder(),
            fence,
            now_ms,
        )?;
        Ok(released)
    }

    pub(crate) fn append_and_commit_event(
        &self,
        device_id: &str,
        payload_bytes: &[u8],
    ) -> Result<(), CodedError> {
        self.append_events(device_id, Vec::new(), payload_bytes)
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
            .append(&self.org_ctx, &self.events_stream, 0, &messages, now_ms)?;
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
            &self.events_stream,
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

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_blob::{S3BlobConfig, S3BlobStore, S3Credentials};
    use grdr_crypto::AeadKey;
    use grdr_ports::{OrgId, TenantCtx};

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
