// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashSet;
use std::sync::Arc;

use arrow::array::{
    Array, ArrayRef, BooleanArray, BooleanBuilder, ListArray, MapArray, StringArray, StringBuilder,
    StructArray, UInt64Array,
};
use arrow::compute::filter_record_batch;
use arrow::datatypes::{DataType, SchemaRef};
use arrow::record_batch::RecordBatch;
use datafusion::error::DataFusionError;
use tokio::sync::mpsc::Sender;

use grdr_crypto::AeadKey;
use grdr_model::CodedError;
use grdr_ports::{BlobPort, LakeBatch, LakeRecord, OrgId, SingleCtx, TenantCtx, TenantPath};

use crate::crypto::derive_segment_dek;
use crate::errors::{arrow_err, segment_err};
use crate::lake_columns::{
    COL_CONTENT_FIELDS, COL_DEVICE_ID, COL_EPOCH, COL_FIELDS, COL_LANE, COL_SEQ, LakeColumns,
};
use crate::query_content::ContentOpener;
use crate::query_segments::SegmentCandidate;
use crate::query_shape::{ContentMode, NeededColumn, ObservableMatch, QueryShape};
use crate::record_batch::{batch_to_records, records_to_batch};
use crate::segment_bounds::SegmentBounds;
use crate::segment_crypto::ObjectKeys;
use crate::segment_read::{OpenedSegment, SegmentSource};

pub(crate) type BatchSender = Sender<Result<RecordBatch, DataFusionError>>;

type RecordKey = (String, u64, String, u64);

/// What one query read: the figures the result reports.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ScanCounters {
    pub(crate) segments: usize,
    pub(crate) row_groups: usize,
    pub(crate) tail_rows: usize,
}

/// One organisation's share of a query: its unflushed tail and the segments it must read.
pub(crate) struct OrgScan {
    pub(crate) org_id: OrgId,
    pub(crate) tail: Vec<Arc<LakeBatch>>,
    pub(crate) segments: Vec<SegmentCandidate>,
}

enum Flow {
    Continue,
    Stop,
}

/// Reads the tail and the pruned segments of a query and feeds the engine, batch by batch.
///
/// Everything here is blocking object-store and decode work, so it runs on its own thread; the
/// bounded channel gives the engine back-pressure and lets a satisfied limit stop the reading.
pub(crate) struct Scan<'a, B> {
    pub(crate) blobs: &'a B,
    pub(crate) ctx: &'a TenantCtx,
    pub(crate) org_kek: &'a AeadKey,
    pub(crate) bounds: &'a SegmentBounds,
    pub(crate) shape: &'a QueryShape,
    pub(crate) schema: SchemaRef,
    pub(crate) opener: Option<&'a ContentOpener<'a>>,
}

impl<B: BlobPort + Sync> Scan<'_, B> {
    pub(crate) fn run(
        &self,
        orgs: Vec<OrgScan>,
        tx: &BatchSender,
    ) -> Result<ScanCounters, CodedError> {
        let mut counters = ScanCounters::default();
        for org in orgs {
            let tail_keys = tail_keys(&org.tail);
            if matches!(self.send_tail(&org, &mut counters, tx)?, Flow::Stop) {
                break;
            }
            for segment in &org.segments {
                if matches!(
                    self.scan_segment(segment, &tail_keys, &mut counters, tx)?,
                    Flow::Stop
                ) {
                    return Ok(counters);
                }
            }
        }
        Ok(counters)
    }

    fn send_tail(
        &self,
        org: &OrgScan,
        counters: &mut ScanCounters,
        tx: &BatchSender,
    ) -> Result<Flow, CodedError> {
        let columns = LakeColumns::get()?;
        let empty = HashSet::new();
        for batch in &org.tail {
            counters.tail_rows = counters.tail_rows.saturating_add(batch.records.len());
            let source = records_to_batch(columns, &batch.records)?;
            let source = self.prune_rows(source, &empty)?;
            if source.num_rows() == 0 {
                continue;
            }
            let (source, shredded) = self.reopen_for_content(&org.org_id, source)?;
            if matches!(
                self.send(&source, &org.org_id, shredded.as_deref(), tx)?,
                Flow::Stop
            ) {
                return Ok(Flow::Stop);
            }
        }
        Ok(Flow::Continue)
    }

    fn scan_segment(
        &self,
        seg: &SegmentCandidate,
        tail_keys: &HashSet<RecordKey>,
        counters: &mut ScanCounters,
        tx: &BatchSender,
    ) -> Result<Flow, CodedError> {
        if self.bounds.exceeds(seg.row_count, seg.size_bytes) {
            return Err(segment_err(format!(
                "`{}` is above the segment bounds",
                seg.object_key
            )));
        }
        let path = TenantPath::parse(&SingleCtx::new(seg.org_id.clone()), &seg.object_key)?;
        let (key_id, dek) =
            derive_segment_dek(self.org_kek, &seg.org_id, seg.class.as_str(), &seg.day);
        let keys = ObjectKeys {
            org_id: &seg.org_id,
            class_label: seg.class.as_str(),
            day: &seg.day,
            data_key_id: &key_id,
            rel_key: &seg.object_key,
            day_dek: &dek,
        };
        let source = SegmentSource {
            blobs: self.blobs,
            ctx: self.ctx,
            path: &path,
            size: seg.size_bytes,
        };
        let opened = OpenedSegment::open(
            &source,
            &keys,
            seg.footer_len,
            seg.row_count,
            self.bounds.segment_max_bytes(),
        )?;
        counters.segments = counters.segments.saturating_add(1);
        let mut stored = self.shape.needs.stored_columns();
        if !tail_keys.is_empty() {
            stored.extend([COL_DEVICE_ID, COL_EPOCH, COL_LANE, COL_SEQ]);
        }
        for group in 0..opened.row_group_count() {
            if !opened.row_group_may_match(group, &self.shape.conditions) {
                continue;
            }
            counters.row_groups = counters.row_groups.saturating_add(1);
            let reader = opened.read_row_group(
                &source,
                group,
                &stored,
                self.bounds.read_tuning(),
                self.bounds.segment_max_bytes(),
            )?;
            for batch in reader {
                let batch = batch.map_err(|e| segment_err(format!("column decode failed: {e}")))?;
                let batch = self.prune_rows(batch, tail_keys)?;
                if batch.num_rows() == 0 {
                    continue;
                }
                let batch = self.reopen_for_content(&seg.org_id, batch)?;
                let (batch, shredded) = batch;
                if matches!(
                    self.send(&batch, &seg.org_id, shredded.as_deref(), tx)?,
                    Flow::Stop
                ) {
                    return Ok(Flow::Stop);
                }
            }
        }
        Ok(Flow::Continue)
    }

    /// Drops rows the unflushed tail already carries and rows without the wanted observable.
    fn prune_rows(
        &self,
        batch: RecordBatch,
        tail_keys: &HashSet<RecordKey>,
    ) -> Result<RecordBatch, CodedError> {
        let mut batch = batch;
        if !tail_keys.is_empty() {
            let keep = not_in_tail(&batch, tail_keys)?;
            batch = filter_record_batch(&batch, &keep).map_err(arrow_err)?;
        }
        if let Some(wanted) = &self.shape.observable {
            let keep = carries_observable(&batch, wanted)?;
            batch = filter_record_batch(&batch, &keep).map_err(arrow_err)?;
        }
        Ok(batch)
    }

    fn reopen_for_content(
        &self,
        org: &OrgId,
        batch: RecordBatch,
    ) -> Result<(RecordBatch, Option<Vec<bool>>), CodedError> {
        if self.shape.content != ContentMode::Eager {
            return Ok((batch, None));
        }
        let columns = LakeColumns::get()?;
        let mut records = batch_to_records(columns, &batch)?;
        let shredded = self.open_content(org, &mut records)?;
        Ok((records_to_batch(columns, &records)?, shredded))
    }

    fn open_content(
        &self,
        org: &OrgId,
        records: &mut [LakeRecord],
    ) -> Result<Option<Vec<bool>>, CodedError> {
        if self.shape.content != ContentMode::Eager {
            return Ok(None);
        }
        let opener = self
            .opener
            .ok_or_else(|| segment_err("content predicate without a session key source"))?;
        opener.open(org, records).map(Some)
    }

    fn send(
        &self,
        source: &RecordBatch,
        org: &OrgId,
        shredded: Option<&[bool]>,
        tx: &BatchSender,
    ) -> Result<Flow, CodedError> {
        let out = self.shape_batch(source, org, shredded)?;
        Ok(match tx.blocking_send(Ok(out)) {
            Ok(()) => Flow::Continue,
            Err(_) => Flow::Stop,
        })
    }

    fn shape_batch(
        &self,
        source: &RecordBatch,
        org: &OrgId,
        shredded: Option<&[bool]>,
    ) -> Result<RecordBatch, CodedError> {
        let rows = source.num_rows();
        let mut arrays: Vec<ArrayRef> = Vec::with_capacity(self.schema.fields().len());
        for needed in self.shape.needs.iter() {
            arrays.push(match needed {
                NeededColumn::Organisation => Arc::new(StringArray::from_iter_values(
                    std::iter::repeat_n(org.as_str(), rows),
                )),
                NeededColumn::Residual(key) => map_values(source, COL_FIELDS, key)?,
                NeededColumn::Content(key) => map_values(source, COL_CONTENT_FIELDS, key)?,
                NeededColumn::ContentShredded => Arc::new(BooleanArray::from(
                    shredded.map_or_else(|| vec![false; rows], <[bool]>::to_vec),
                )),
                other => source
                    .column_by_name(&other.name())
                    .cloned()
                    .ok_or_else(|| {
                        segment_err(format!("column `{}` was not read", other.name()))
                    })?,
            });
        }
        RecordBatch::try_new(Arc::clone(&self.schema), arrays).map_err(arrow_err)
    }
}

fn tail_keys(tail: &[Arc<LakeBatch>]) -> HashSet<RecordKey> {
    tail.iter()
        .flat_map(|batch| batch.records.iter())
        .map(|rec| (rec.device_id.clone(), rec.epoch, rec.lane.clone(), rec.seq))
        .collect()
}

fn not_in_tail(
    batch: &RecordBatch,
    tail_keys: &HashSet<RecordKey>,
) -> Result<BooleanArray, CodedError> {
    let text = |name: &str| -> Result<&StringArray, CodedError> {
        batch
            .column_by_name(name)
            .and_then(|a| a.as_any().downcast_ref::<StringArray>())
            .ok_or_else(|| segment_err(format!("column `{name}` was not read")))
    };
    let unsigned = |name: &str| -> Result<&UInt64Array, CodedError> {
        batch
            .column_by_name(name)
            .and_then(|a| a.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| segment_err(format!("column `{name}` was not read")))
    };
    let (device, epoch, lane, seq) = (
        text(COL_DEVICE_ID)?,
        unsigned(COL_EPOCH)?,
        text(COL_LANE)?,
        unsigned(COL_SEQ)?,
    );
    Ok((0..batch.num_rows())
        .map(|row| {
            let key = (
                device.value(row).to_string(),
                epoch.value(row),
                lane.value(row).to_string(),
                seq.value(row),
            );
            !tail_keys.contains(&key)
        })
        .collect())
}

fn carries_observable(
    batch: &RecordBatch,
    wanted: &ObservableMatch,
) -> Result<BooleanArray, CodedError> {
    let list = batch
        .column_by_name(&NeededColumn::Observables.name())
        .and_then(|a| a.as_any().downcast_ref::<ListArray>())
        .ok_or_else(|| segment_err("observables were not read"))?;
    let mut keep = BooleanBuilder::with_capacity(batch.num_rows());
    for row in 0..batch.num_rows() {
        let entries = list.value(row);
        let entries = entries
            .as_any()
            .downcast_ref::<StructArray>()
            .ok_or_else(|| segment_err("observables entries are not a struct"))?;
        let types = utf8(entries.column(0))?;
        let values = utf8(entries.column(1))?;
        keep.append_value((0..entries.len()).any(|i| {
            values.value(i) == wanted.value
                && wanted
                    .observable_type
                    .as_deref()
                    .is_none_or(|t| types.value(i) == t)
        }));
    }
    Ok(keep.finish())
}

fn utf8(array: &ArrayRef) -> Result<StringArray, CodedError> {
    arrow::compute::cast(array, &DataType::Utf8)
        .map_err(arrow_err)?
        .as_any()
        .downcast_ref::<StringArray>()
        .cloned()
        .ok_or_else(|| segment_err("nested column is not text"))
}

/// The value of `key` in each row's map, or null where the row has no such key.
pub(crate) fn map_values(
    source: &RecordBatch,
    column: &str,
    key: &str,
) -> Result<ArrayRef, CodedError> {
    let mut out = StringBuilder::with_capacity(source.num_rows(), 0);
    let Some(map) = source
        .column_by_name(column)
        .and_then(|a| a.as_any().downcast_ref::<MapArray>())
    else {
        for _ in 0..source.num_rows() {
            out.append_null();
        }
        return Ok(Arc::new(out.finish()));
    };
    let keys = utf8(map.keys())?;
    let values = utf8(map.values())?;
    for bounds in map
        .value_offsets()
        .windows(2)
        .skip(map.offset())
        .take(source.num_rows())
    {
        let [start, end] = bounds else {
            continue;
        };
        let start = usize::try_from(*start).unwrap_or(0);
        let end = usize::try_from(*end).unwrap_or(0);
        match (start..end).find(|i| keys.value(*i) == key && values.is_valid(*i)) {
            Some(i) => out.append_value(values.value(i)),
            None => out.append_null(),
        }
    }
    Ok(Arc::new(out.finish()))
}
