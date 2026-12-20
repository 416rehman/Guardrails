// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::Value;

use grdr_model::ProvenanceSource;
use grdr_ports::{LakeBatch, LakeObservable, LakeRecord, RetentionClass};

/// Content field holding the full JSON of the receipt a row was built from.
pub(crate) const RECEIPT_CONTENT_FIELD: &str = "receipt";
/// Content field holding the full JSON of the attempt a row was built from.
pub(crate) const ATTEMPT_CONTENT_FIELD: &str = "attempt";

const DECISION_LANE: &str = "decision";
const STORE_PARTITION: u32 = 0;
/// Rows per bus message that keep a unique sequence; an ingest body holds far fewer.
const SEQ_PER_MESSAGE: u64 = 1 << 20;

/// What one bus payload holds: an ingest batch of receipts and attempts, or one receipt.
enum PayloadItem<'a> {
    Receipt(&'a Value),
    Attempt(&'a Value),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RecordKind {
    Receipt,
    Attempt,
}

/// Where a record sits inside its bus message.
struct RecordSlot<'a> {
    bus_offset: u64,
    index: u64,
    device_id: &'a str,
    received_at_ms: i64,
}

/// The lake batch for one bus message: a row per receipt and attempt, each under its own
/// session so erasing one session finds every batch that carries it, and the payload itself
/// as the batch's archive.
pub(crate) fn lake_batch_from_payload(
    bus_offset: u64,
    device_id: &str,
    payload: &[u8],
    received_at_ms: i64,
) -> LakeBatch {
    let parsed: Value = serde_json::from_slice(payload).unwrap_or(Value::Null);
    let records = payload_items(&parsed)
        .iter()
        .zip(0u64..)
        .map(|(item, index)| {
            build_record(
                item,
                &RecordSlot {
                    bus_offset,
                    index,
                    device_id,
                    received_at_ms,
                },
            )
        })
        .collect();
    LakeBatch {
        partition: STORE_PARTITION,
        bus_offset,
        lane: DECISION_LANE.into(),
        records,
        archive_bytes: payload.to_vec(),
    }
}

fn payload_items(parsed: &Value) -> Vec<PayloadItem<'_>> {
    let is_batch = parsed.get("receipts").is_some() || parsed.get("attempts").is_some();
    if !is_batch {
        return vec![PayloadItem::Receipt(parsed)];
    }
    array(parsed, "receipts")
        .iter()
        .map(PayloadItem::Receipt)
        .chain(array(parsed, "attempts").iter().map(PayloadItem::Attempt))
        .collect()
}

fn array<'a>(parsed: &'a Value, key: &str) -> &'a [Value] {
    parsed
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
}

fn build_record(item: &PayloadItem<'_>, slot: &RecordSlot<'_>) -> LakeRecord {
    let (value, kind) = match item {
        PayloadItem::Receipt(v) => (*v, RecordKind::Receipt),
        PayloadItem::Attempt(v) => (*v, RecordKind::Attempt),
    };
    let text = |key: &str| value.get(key).and_then(Value::as_str).map(str::to_string);
    let event_id = text(kind.id_key())
        .unwrap_or_else(|| format!("evt-bus-{}-{}", slot.bus_offset, slot.index));
    let session_id = text("session_id").unwrap_or_else(|| format!("sess-{}", slot.device_id));
    let root_session_id = text("root_session_id")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| session_id.clone());
    let target = text("target");

    let mut fields = BTreeMap::new();
    fields.insert("device_id".into(), slot.device_id.to_string());
    if let Some(tgt) = &target {
        fields.insert("target".into(), tgt.clone());
    }
    if let Some(verdict) = text("verdict") {
        fields.insert("verdict".into(), verdict);
    }
    if kind == RecordKind::Attempt {
        let provenance =
            text("provenance").unwrap_or_else(|| ProvenanceSource::default().as_str().to_string());
        fields.insert("provenance".into(), provenance);
    }
    let mut content_fields = BTreeMap::new();
    if value.is_object() {
        content_fields.insert(kind.content_field().to_string(), value.to_string());
    }
    let observed_time_ms = text("timestamp")
        .or_else(|| text("decided_at"))
        .and_then(|raw| raw.parse::<Timestamp>().ok())
        .map_or(slot.received_at_ms, |at| at.as_millisecond());

    LakeRecord {
        event_id,
        device_id: slot.device_id.to_string(),
        epoch: 1,
        lane: DECISION_LANE.into(),
        seq: slot
            .bus_offset
            .saturating_mul(SEQ_PER_MESSAGE)
            .saturating_add(slot.index)
            .saturating_add(1),
        retention_class: RetentionClass::Decision,
        category: kind.category().into(),
        root_session_id,
        session_id,
        tool_call_id: (kind == RecordKind::Attempt)
            .then(|| text("span_id"))
            .flatten(),
        observed_time_ms,
        monotonic_ns: slot
            .bus_offset
            .saturating_mul(1_000)
            .saturating_add(slot.index),
        received_at_ms: slot.received_at_ms,
        schema_rev: 1,
        fields,
        content_fields,
        observables: target
            .map(|tgt| LakeObservable {
                observable_type: "target".into(),
                value: tgt,
            })
            .into_iter()
            .collect(),
    }
}

impl RecordKind {
    fn category(self) -> &'static str {
        match self {
            Self::Receipt => "decision",
            Self::Attempt => "trace",
        }
    }

    fn id_key(self) -> &'static str {
        match self {
            Self::Receipt => "receipt_id",
            Self::Attempt => "id",
        }
    }

    fn content_field(self) -> &'static str {
        match self {
            Self::Receipt => RECEIPT_CONTENT_FIELD,
            Self::Attempt => ATTEMPT_CONTENT_FIELD,
        }
    }
}

#[cfg(test)]
mod tests {
    use grdr_model::{ActionAttempt, BatchEventsInput};

    use super::*;

    #[test]
    fn attempt_without_origin_is_unverified() {
        let mut body = serde_json::to_value(ActionAttempt {
            id: "step-1".into(),
            session_id: "session-1".into(),
            ..Default::default()
        })
        .unwrap();
        body.as_object_mut().unwrap().remove("provenance");
        let batch = BatchEventsInput {
            device_id: "device-1".into(),
            attempts: Vec::new(),
            receipts: Vec::new(),
        };
        let mut payload = serde_json::to_value(batch).unwrap();
        payload["attempts"] = Value::Array(vec![body]);
        let lake = lake_batch_from_payload(1, "device-1", payload.to_string().as_bytes(), 0);
        let record = lake.records.first().unwrap();
        assert_eq!(record.event_id, "step-1");
        assert_eq!(record.category, "trace");
        assert_eq!(
            record.fields.get("provenance").map(String::as_str),
            Some("unverified")
        );
    }

    #[test]
    fn a_batch_yields_one_row_per_receipt_and_attempt_with_unique_sequences() {
        let payload = serde_json::json!({
            "device_id": "device-1",
            "receipts": [
                {"receipt_id": "r1", "session_id": "s1", "verdict": "allow"},
                {"receipt_id": "r2", "session_id": "s2", "verdict": "deny"}
            ],
            "attempts": [{"id": "a1", "session_id": "s1", "span_id": "span-1"}]
        });
        let lake = lake_batch_from_payload(7, "device-1", payload.to_string().as_bytes(), 5);
        let ids: Vec<_> = lake.records.iter().map(|r| r.event_id.as_str()).collect();
        assert_eq!(ids, ["r1", "r2", "a1"]);
        let sessions: Vec<_> = lake.records.iter().map(|r| r.session_id.as_str()).collect();
        assert_eq!(sessions, ["s1", "s2", "s1"]);
        let seqs: std::collections::BTreeSet<_> = lake.records.iter().map(|r| r.seq).collect();
        assert_eq!(seqs.len(), 3);
        assert_eq!(lake.records[2].tool_call_id.as_deref(), Some("span-1"));
        assert!(lake.records[0].content_fields.contains_key("receipt"));
        assert!(lake.records[2].content_fields.contains_key("attempt"));
        assert_eq!(lake.archive_bytes, payload.to_string().as_bytes());
    }

    #[test]
    fn an_opaque_payload_still_yields_one_row() {
        let lake = lake_batch_from_payload(3, "device-9", b"not json", 11);
        assert_eq!(lake.records.len(), 1);
        assert_eq!(lake.records[0].event_id, "evt-bus-3-0");
        assert_eq!(lake.records[0].session_id, "sess-device-9");
        assert_eq!(lake.records[0].root_session_id, "sess-device-9");
        assert!(lake.records[0].content_fields.is_empty());
    }

    #[test]
    fn delegated_child_keeps_its_root_session_id() {
        let payload = serde_json::json!({
            "device_id": "device-1",
            "receipts": [
                {"receipt_id": "r-child", "session_id": "child-1", "root_session_id": "root-1", "verdict": "allow"},
                {"receipt_id": "r-blank", "session_id": "child-2", "root_session_id": "", "verdict": "allow"}
            ],
            "attempts": [{"id": "a-child", "session_id": "child-1", "root_session_id": "root-1"}]
        });
        let lake = lake_batch_from_payload(9, "device-1", payload.to_string().as_bytes(), 12);
        assert_eq!(lake.records[0].session_id, "child-1");
        assert_eq!(lake.records[0].root_session_id, "root-1");
        assert_eq!(lake.records[1].session_id, "child-2");
        assert_eq!(lake.records[1].root_session_id, "child-2");
        assert_eq!(lake.records[2].session_id, "child-1");
        assert_eq!(lake.records[2].root_session_id, "root-1");
    }
}
