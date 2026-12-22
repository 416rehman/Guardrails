// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use parquet::bloom_filter::Sbbf;

use grdr_model::CodedError;
use grdr_ports::LakeRecord;

use crate::errors::{parquet_err, segment_err};
use crate::lake_columns::{
    COL_CATEGORY, COL_DEVICE_ID, COL_EVENT_ID, COL_LANE, COL_RETENTION_CLASS, COL_ROOT_SESSION_ID,
    COL_SESSION_ID, COL_TOOL_CALL_ID, LakeColumns,
};
use crate::segment_bounds::SegmentBounds;

/// A row-group bloom filter for one column, kept in the catalogue beside the segment statistics.
///
/// Parquet cannot write bloom filters on encrypted columns, and every lake column is encrypted,
/// so the filters of the one row group of a segment are stored as catalogue rows built with
/// Parquet's own split-block filter.
#[derive(Debug, Clone)]
pub(crate) struct ColumnFilter {
    pub(crate) column: String,
    pub(crate) bitset: Vec<u8>,
}

/// Text value of `column` in `record`: an envelope column or a promoted field.
pub(crate) fn record_text<'a>(record: &'a LakeRecord, column: &str) -> Option<&'a str> {
    match column {
        COL_EVENT_ID => Some(record.event_id.as_str()),
        COL_DEVICE_ID => Some(record.device_id.as_str()),
        COL_LANE => Some(record.lane.as_str()),
        COL_RETENTION_CLASS => Some(record.retention_class.as_str()),
        COL_CATEGORY => Some(record.category.as_str()),
        COL_ROOT_SESSION_ID => Some(record.root_session_id.as_str()),
        COL_SESSION_ID => Some(record.session_id.as_str()),
        COL_TOOL_CALL_ID => record.tool_call_id.as_deref(),
        other => record.fields.get(other).map(String::as_str),
    }
}

/// Builds the filters of every declared bloom column. Segments below the configured row count
/// carry none: their statistics and a full read already cost less than a filter lookup.
pub(crate) fn build_filters(
    columns: &LakeColumns,
    bounds: &SegmentBounds,
    records: &[LakeRecord],
) -> Result<Vec<ColumnFilter>, CodedError> {
    if records.len() < bounds.bloom_filter_min_rows() {
        return Ok(Vec::new());
    }
    let mut filters = Vec::new();
    for column in columns.bloom_columns() {
        let values: BTreeSet<&str> = records
            .iter()
            .filter_map(|record| record_text(record, column))
            .collect();
        if values.is_empty() {
            continue;
        }
        let ndv = u64::try_from(values.len()).map_err(|_| segment_err("distinct count"))?;
        let mut filter =
            Sbbf::new_with_ndv_fpp(ndv, bounds.bloom_filter_fpp()).map_err(parquet_err)?;
        for value in values {
            filter.insert(value.as_bytes());
        }
        let mut bitset = Vec::new();
        filter.write_bitset(&mut bitset).map_err(parquet_err)?;
        filters.push(ColumnFilter {
            column: column.clone(),
            bitset,
        });
    }
    Ok(filters)
}
