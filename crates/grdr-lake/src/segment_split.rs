// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::AeadKey;
use grdr_model::CodedError;
use grdr_ports::{CODE_LAKE_IO, LakeRecord, OrgId, RetentionClass};
use uuid::Uuid;

use crate::crypto::{derive_segment_dek, sha256_hex};
use crate::segment_bounds::SegmentBounds;
use crate::segment_crypto::ObjectKeys;
use crate::segment_file::encode_segment;
use crate::segment_filter::ColumnFilter;

#[derive(Debug, Clone, Copy)]
pub(crate) enum SegmentOrigin {
    Flush,
    Compaction,
    Rebuild,
}

pub(crate) struct SegmentSealer<'a> {
    pub(crate) org_id: &'a OrgId,
    pub(crate) org_kek: &'a AeadKey,
    pub(crate) class: RetentionClass,
    pub(crate) day: &'a str,
    pub(crate) origin: SegmentOrigin,
}

pub(crate) struct SealedSegment {
    pub(crate) segment_id: String,
    pub(crate) object_key: String,
    pub(crate) class: RetentionClass,
    pub(crate) day: String,
    pub(crate) data_key_id: String,
    pub(crate) digest: String,
    pub(crate) size_bytes: u64,
    pub(crate) footer_len: u64,
    pub(crate) filters: Vec<ColumnFilter>,
    pub(crate) bytes: Vec<u8>,
    pub(crate) records: Vec<LakeRecord>,
}

/// Records not yet sealed, stored in reverse so the next record pops from the end.
struct PendingRecords(Vec<LakeRecord>);

impl SegmentOrigin {
    fn id_infix(self) -> &'static str {
        match self {
            Self::Flush => "",
            Self::Compaction => "compact-",
            Self::Rebuild => "rebuild-",
        }
    }
}

impl SealedSegment {
    pub(crate) fn row_count(&self) -> u64 {
        u64::try_from(self.records.len()).unwrap_or(u64::MAX)
    }
}

impl PendingRecords {
    fn new(mut records: Vec<LakeRecord>) -> Self {
        records.reverse();
        Self(records)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn take(&mut self, count: usize) -> Vec<LakeRecord> {
        let at = self.0.len().saturating_sub(count);
        let mut taken = self.0.split_off(at);
        taken.reverse();
        taken
    }

    fn put_back(&mut self, taken: Vec<LakeRecord>) {
        self.0.extend(taken.into_iter().rev());
    }
}

/// Sorts records into segment order and drops a record redelivered with identical order key.
pub(crate) fn order_segment_records(records: &mut Vec<LakeRecord>) {
    records.sort_by(|a, b| segment_order(a).cmp(&segment_order(b)));
    records.dedup_by(|a, b| segment_order(a) == segment_order(b));
}

fn segment_order(rec: &LakeRecord) -> (&str, &str, u64, u64, &str, u64) {
    (
        rec.device_id.as_str(),
        rec.root_session_id.as_str(),
        rec.epoch,
        rec.monotonic_ns,
        rec.lane.as_str(),
        rec.seq,
    )
}

/// Seals `records` into as many segments as the bounds need.
///
/// Fails before returning anything when one record alone seals above the byte
/// bound, so no caller can commit a segment the reader would reject.
pub(crate) fn seal_bounded_segments(
    sealer: &SegmentSealer<'_>,
    bounds: &SegmentBounds,
    records: Vec<LakeRecord>,
) -> Result<Vec<SealedSegment>, CodedError> {
    let class = sealer.class;
    let (data_key_id, day_dek) =
        derive_segment_dek(sealer.org_kek, sealer.org_id, class.as_str(), sealer.day);
    let mut pending = PendingRecords::new(records);
    let mut rows_cap = bounds.row_group_max_rows().max(1);
    let mut sealed = Vec::new();
    while !pending.is_empty() {
        let slice = pending.take(rows_cap);
        let segment_id = format!(
            "seg-{}-{}{}",
            class.as_str(),
            sealer.origin.id_infix(),
            Uuid::now_v7().simple()
        );
        let object_key = format!(
            "class={}/day={}/{segment_id}.parquet",
            class.as_str(),
            sealer.day
        );
        let keys = ObjectKeys {
            org_id: sealer.org_id,
            class_label: class.as_str(),
            day: sealer.day,
            data_key_id: &data_key_id,
            rel_key: &object_key,
            day_dek: &day_dek,
        };
        let encoded = encode_segment(&keys, bounds, &slice)?;
        let bytes = encoded.bytes;
        if bounds.segment_fits(bytes.len()) {
            sealed.push(SealedSegment {
                segment_id,
                object_key,
                class,
                day: sealer.day.to_string(),
                data_key_id: data_key_id.clone(),
                digest: sha256_hex(&bytes),
                size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                footer_len: encoded.footer_len,
                filters: encoded.filters,
                bytes,
                records: slice,
            });
            continue;
        }
        if slice.len() < 2 {
            return Err(CodedError::new(
                CODE_LAKE_IO,
                format!(
                    "Lake record seals to {} bytes, above the {} byte segment bound.",
                    bytes.len(),
                    bounds.segment_max_bytes()
                ),
                "Reject or shrink the oversized record payload before it reaches the lake.",
            ));
        }
        rows_cap = (slice.len() / 2).max(1);
        pending.put_back(slice);
    }
    Ok(sealed)
}
