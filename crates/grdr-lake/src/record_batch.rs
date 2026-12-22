// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;

use arrow::array::{
    Array, ArrayRef, Int64Array, ListArray, MapArray, StringArray, StructArray, UInt32Array,
    UInt64Array,
};
use arrow::buffer::OffsetBuffer;
use arrow::compute::cast;
use arrow::datatypes::{DataType, Field};
use arrow::record_batch::RecordBatch;

use grdr_model::CodedError;
use grdr_ports::{LakeObservable, LakeRecord, RetentionClass};

use crate::errors::{arrow_err, segment_err};
use crate::lake_columns::{
    COL_CATEGORY, COL_CONTENT_FIELDS, COL_DEVICE_ID, COL_EPOCH, COL_EVENT_ID, COL_FIELDS, COL_LANE,
    COL_MONOTONIC_NS, COL_OBSERVABLES, COL_OBSERVED_TIME_MS, COL_RECEIVED_AT_MS,
    COL_RETENTION_CLASS, COL_ROOT_SESSION_ID, COL_SCHEMA_REV, COL_SEQ, COL_SESSION_ID,
    COL_TOOL_CALL_ID, LakeColumns, PromotedColumn, PromotedType,
};

type TextPairs<'a> = Vec<(&'a str, &'a str)>;

/// Typed access to the columns of a batch; a column the batch does not carry reads as its default.
struct BatchColumns<'a> {
    batch: &'a RecordBatch,
}

pub(crate) fn records_to_batch(
    columns: &LakeColumns,
    records: &[LakeRecord],
) -> Result<RecordBatch, CodedError> {
    let schema = columns.schema();
    let mut arrays: Vec<ArrayRef> = vec![
        text(records, |r| r.event_id.as_str()),
        text(records, |r| r.device_id.as_str()),
        Arc::new(UInt64Array::from_iter_values(
            records.iter().map(|r| r.epoch),
        )),
        text(records, |r| r.lane.as_str()),
        Arc::new(UInt64Array::from_iter_values(records.iter().map(|r| r.seq))),
        text(records, |r| r.retention_class.as_str()),
        text(records, |r| r.category.as_str()),
        text(records, |r| r.root_session_id.as_str()),
        text(records, |r| r.session_id.as_str()),
        Arc::new(
            records
                .iter()
                .map(|r| r.tool_call_id.as_deref())
                .collect::<StringArray>(),
        ),
        Arc::new(Int64Array::from_iter_values(
            records.iter().map(|r| r.observed_time_ms),
        )),
        Arc::new(UInt64Array::from_iter_values(
            records.iter().map(|r| r.monotonic_ns),
        )),
        Arc::new(Int64Array::from_iter_values(
            records.iter().map(|r| r.received_at_ms),
        )),
        Arc::new(UInt32Array::from_iter_values(
            records.iter().map(|r| r.schema_rev),
        )),
    ];
    for column in columns.promoted() {
        arrays.push(promoted_array(column, records));
    }
    let residual: Vec<TextPairs<'_>> = records
        .iter()
        .map(|r| {
            r.fields
                .iter()
                .filter(|(name, value)| !is_promoted(columns, name, value))
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect()
        })
        .collect();
    let content: Vec<TextPairs<'_>> = records
        .iter()
        .map(|r| {
            r.content_fields
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect()
        })
        .collect();
    arrays.push(string_map(&schema_field(columns, COL_FIELDS)?, &residual)?);
    arrays.push(string_map(
        &schema_field(columns, COL_CONTENT_FIELDS)?,
        &content,
    )?);
    arrays.push(observables(
        &schema_field(columns, COL_OBSERVABLES)?,
        records,
    )?);
    RecordBatch::try_new(schema, arrays).map_err(arrow_err)
}

pub(crate) fn batch_to_records(
    columns: &LakeColumns,
    batch: &RecordBatch,
) -> Result<Vec<LakeRecord>, CodedError> {
    let source = BatchColumns { batch };
    let event_id = source.text(COL_EVENT_ID)?;
    let device_id = source.text(COL_DEVICE_ID)?;
    let epoch = source.unsigned(COL_EPOCH)?;
    let lane = source.text(COL_LANE)?;
    let seq = source.unsigned(COL_SEQ)?;
    let retention = source.text(COL_RETENTION_CLASS)?;
    let category = source.text(COL_CATEGORY)?;
    let root_session = source.text(COL_ROOT_SESSION_ID)?;
    let session = source.text(COL_SESSION_ID)?;
    let tool_call = source.text(COL_TOOL_CALL_ID)?;
    let observed = source.signed(COL_OBSERVED_TIME_MS)?;
    let monotonic = source.unsigned(COL_MONOTONIC_NS)?;
    let received = source.signed(COL_RECEIVED_AT_MS)?;
    let schema_rev = source.unsigned(COL_SCHEMA_REV)?;
    let residual = source.map(COL_FIELDS)?;
    let content = source.map(COL_CONTENT_FIELDS)?;
    let observable_lists = source.list(COL_OBSERVABLES)?;
    let promoted: Vec<(&PromotedColumn, Option<ArrayRef>)> = columns
        .promoted()
        .iter()
        .map(|column| (column, source.raw(&column.name)))
        .collect();

    let mut records = Vec::with_capacity(batch.num_rows());
    for row in 0..batch.num_rows() {
        let mut fields = map_entries(residual.as_ref(), row)?;
        for (column, array) in &promoted {
            if let Some(value) = array.as_ref().and_then(|a| promoted_text(column, a, row)) {
                fields.insert(column.name.clone(), value);
            }
        }
        let retention_class = match text_at(retention.as_ref(), row) {
            Some(raw) => RetentionClass::parse(raw)
                .ok_or_else(|| segment_err(format!("unknown retention class `{raw}`")))?,
            None => RetentionClass::Activity,
        };
        records.push(LakeRecord {
            event_id: text_or_empty(event_id.as_ref(), row),
            device_id: text_or_empty(device_id.as_ref(), row),
            epoch: unsigned_at(epoch.as_ref(), row),
            lane: text_or_empty(lane.as_ref(), row),
            seq: unsigned_at(seq.as_ref(), row),
            retention_class,
            category: text_or_empty(category.as_ref(), row),
            root_session_id: text_or_empty(root_session.as_ref(), row),
            session_id: text_or_empty(session.as_ref(), row),
            tool_call_id: text_at(tool_call.as_ref(), row).map(str::to_string),
            observed_time_ms: signed_at(observed.as_ref(), row),
            monotonic_ns: unsigned_at(monotonic.as_ref(), row),
            received_at_ms: signed_at(received.as_ref(), row),
            schema_rev: u32::try_from(unsigned_at(schema_rev.as_ref(), row))
                .map_err(|_| segment_err("schema_rev exceeds u32"))?,
            fields,
            content_fields: map_entries(content.as_ref(), row)?,
            observables: observable_entries(observable_lists.as_ref(), row)?,
        });
    }
    Ok(records)
}

/// Whether `name = value` is stored in its promoted column. An integer that would not read back
/// identically (`007`) stays in the residual map.
fn is_promoted(columns: &LakeColumns, name: &str, value: &str) -> bool {
    columns
        .promoted_column(name)
        .is_some_and(|column| match column.kind {
            PromotedType::Text => true,
            PromotedType::Unsigned => canonical_unsigned(value).is_some(),
        })
}

fn canonical_unsigned(value: &str) -> Option<u64> {
    value.parse::<u64>().ok().filter(|n| n.to_string() == value)
}

fn promoted_array(column: &PromotedColumn, records: &[LakeRecord]) -> ArrayRef {
    let raw = records.iter().map(|r| r.fields.get(&column.name));
    match column.kind {
        PromotedType::Text => Arc::new(raw.map(|v| v.map(String::as_str)).collect::<StringArray>()),
        PromotedType::Unsigned => Arc::new(
            raw.map(|v| v.and_then(|s| canonical_unsigned(s)))
                .collect::<UInt64Array>(),
        ),
    }
}

fn promoted_text(column: &PromotedColumn, array: &ArrayRef, row: usize) -> Option<String> {
    if array.is_null(row) {
        return None;
    }
    match column.kind {
        PromotedType::Text => cast(array, &DataType::Utf8).ok().and_then(|a| {
            a.as_any()
                .downcast_ref::<StringArray>()
                .map(|s| s.value(row).to_string())
        }),
        PromotedType::Unsigned => array
            .as_any()
            .downcast_ref::<UInt64Array>()
            .map(|a| a.value(row).to_string()),
    }
}

fn text<'a>(records: &'a [LakeRecord], get: impl Fn(&'a LakeRecord) -> &'a str) -> ArrayRef {
    Arc::new(StringArray::from_iter_values(records.iter().map(get)))
}

fn schema_field(columns: &LakeColumns, name: &str) -> Result<Field, CodedError> {
    columns
        .schema()
        .field_with_name(name)
        .cloned()
        .map_err(arrow_err)
}

fn entry_fields(field: &Field) -> Result<(Arc<Field>, arrow::datatypes::Fields), CodedError> {
    let entries = match field.data_type() {
        DataType::Map(entries, _) => entries,
        DataType::List(entries) => entries,
        other => {
            return Err(segment_err(format!(
                "column `{}` is not nested: {other}",
                field.name()
            )));
        }
    };
    match entries.data_type() {
        DataType::Struct(fields) => Ok((Arc::clone(entries), fields.clone())),
        other => Err(segment_err(format!(
            "column `{}` entries are {other}",
            field.name()
        ))),
    }
}

fn string_map(field: &Field, rows: &[TextPairs<'_>]) -> Result<ArrayRef, CodedError> {
    let (entries, fields) = entry_fields(field)?;
    let mut keys = Vec::new();
    let mut values = Vec::new();
    for row in rows {
        for (key, value) in row {
            keys.push(*key);
            values.push(*value);
        }
    }
    let offsets = OffsetBuffer::<i32>::from_lengths(rows.iter().map(Vec::len));
    let struct_array = StructArray::try_new(
        fields,
        vec![
            Arc::new(StringArray::from(keys)) as ArrayRef,
            Arc::new(StringArray::from(values)) as ArrayRef,
        ],
        None,
    )
    .map_err(arrow_err)?;
    let map = MapArray::try_new(entries, offsets, struct_array, None, false).map_err(arrow_err)?;
    Ok(Arc::new(map))
}

fn observables(field: &Field, records: &[LakeRecord]) -> Result<ArrayRef, CodedError> {
    let (item, fields) = entry_fields(field)?;
    let types: Vec<&str> = records
        .iter()
        .flat_map(|r| r.observables.iter().map(|o| o.observable_type.as_str()))
        .collect();
    let values: Vec<&str> = records
        .iter()
        .flat_map(|r| r.observables.iter().map(|o| o.value.as_str()))
        .collect();
    let offsets = OffsetBuffer::<i32>::from_lengths(records.iter().map(|r| r.observables.len()));
    let struct_array = StructArray::try_new(
        fields,
        vec![
            Arc::new(StringArray::from(types)) as ArrayRef,
            Arc::new(StringArray::from(values)) as ArrayRef,
        ],
        None,
    )
    .map_err(arrow_err)?;
    let list =
        ListArray::try_new(item, offsets, Arc::new(struct_array), None).map_err(arrow_err)?;
    Ok(Arc::new(list))
}

impl BatchColumns<'_> {
    fn raw(&self, name: &str) -> Option<ArrayRef> {
        self.batch.column_by_name(name).cloned()
    }

    fn converted(&self, name: &str, target: &DataType) -> Result<Option<ArrayRef>, CodedError> {
        match self.raw(name) {
            Some(array) if array.data_type() == target => Ok(Some(array)),
            Some(array) => cast(&array, target).map(Some).map_err(arrow_err),
            None => Ok(None),
        }
    }

    fn text(&self, name: &str) -> Result<Option<StringArray>, CodedError> {
        Ok(self
            .converted(name, &DataType::Utf8)?
            .and_then(|a| a.as_any().downcast_ref::<StringArray>().cloned()))
    }

    fn unsigned(&self, name: &str) -> Result<Option<UInt64Array>, CodedError> {
        Ok(self
            .converted(name, &DataType::UInt64)?
            .and_then(|a| a.as_any().downcast_ref::<UInt64Array>().cloned()))
    }

    fn signed(&self, name: &str) -> Result<Option<Int64Array>, CodedError> {
        Ok(self
            .converted(name, &DataType::Int64)?
            .and_then(|a| a.as_any().downcast_ref::<Int64Array>().cloned()))
    }

    fn map(&self, name: &str) -> Result<Option<MapArray>, CodedError> {
        Ok(self
            .raw(name)
            .and_then(|a| a.as_any().downcast_ref::<MapArray>().cloned()))
    }

    fn list(&self, name: &str) -> Result<Option<ListArray>, CodedError> {
        Ok(self
            .raw(name)
            .and_then(|a| a.as_any().downcast_ref::<ListArray>().cloned()))
    }
}

fn text_at(array: Option<&StringArray>, row: usize) -> Option<&str> {
    array.filter(|a| a.is_valid(row)).map(|a| a.value(row))
}

fn text_or_empty(array: Option<&StringArray>, row: usize) -> String {
    text_at(array, row).unwrap_or_default().to_string()
}

fn unsigned_at(array: Option<&UInt64Array>, row: usize) -> u64 {
    array
        .filter(|a| a.is_valid(row))
        .map_or(0, |a| a.value(row))
}

fn signed_at(array: Option<&Int64Array>, row: usize) -> i64 {
    array
        .filter(|a| a.is_valid(row))
        .map_or(0, |a| a.value(row))
}

fn text_column_of(array: &ArrayRef) -> Result<StringArray, CodedError> {
    cast(array, &DataType::Utf8)
        .map_err(arrow_err)?
        .as_any()
        .downcast_ref::<StringArray>()
        .cloned()
        .ok_or_else(|| segment_err("nested column is not text"))
}

fn map_entries(
    array: Option<&MapArray>,
    row: usize,
) -> Result<BTreeMap<String, String>, CodedError> {
    let mut out = BTreeMap::new();
    let Some(array) = array.filter(|a| a.is_valid(row)) else {
        return Ok(out);
    };
    let entries = array.value(row);
    let keys = text_column_of(entries.column(0))?;
    let values = text_column_of(entries.column(1))?;
    for index in 0..entries.len() {
        out.insert(
            keys.value(index).to_string(),
            values.value(index).to_string(),
        );
    }
    Ok(out)
}

fn observable_entries(
    array: Option<&ListArray>,
    row: usize,
) -> Result<Vec<LakeObservable>, CodedError> {
    let Some(array) = array.filter(|a| a.is_valid(row)) else {
        return Ok(Vec::new());
    };
    let entries = array.value(row);
    let Some(entries) = entries.as_any().downcast_ref::<StructArray>() else {
        return Err(segment_err("observables entries are not a struct"));
    };
    let types = text_column_of(entries.column(0))?;
    let values = text_column_of(entries.column(1))?;
    Ok((0..entries.len())
        .map(|index| LakeObservable {
            observable_type: types.value(index).to_string(),
            value: values.value(index).to_string(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn record(seq: u64, fields: &[(&str, &str)]) -> LakeRecord {
        LakeRecord {
            event_id: format!("evt-{seq}"),
            device_id: "dev-1".into(),
            epoch: 3,
            lane: "evidence".into(),
            seq,
            retention_class: RetentionClass::Content,
            category: "tool".into(),
            root_session_id: "sess-1".into(),
            session_id: "sess-1".into(),
            tool_call_id: seq.is_multiple_of(2).then(|| format!("tc-{seq}")),
            observed_time_ms: 1_700_000_000_000,
            monotonic_ns: seq.saturating_mul(10),
            received_at_ms: 1_700_000_000_500,
            schema_rev: 1,
            fields: fields
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            content_fields: BTreeMap::from([("prompt_body".to_string(), "sealed".to_string())]),
            observables: vec![LakeObservable {
                observable_type: "host".into(),
                value: "a.example.test".into(),
            }],
        }
    }

    #[test]
    fn records_round_trip_through_a_batch_with_promoted_and_residual_fields() {
        let columns = LakeColumns::get().unwrap();
        let records = vec![
            record(
                1,
                &[("verdict", "block"), ("duration_ms", "42"), ("custom", "x")],
            ),
            record(2, &[("duration_ms", "007"), ("other", "y")]),
        ];
        let batch = records_to_batch(columns, &records).unwrap();
        let verdicts = batch.column_by_name("verdict").unwrap();
        assert_eq!(verdicts.null_count(), 1);
        let durations = batch
            .column_by_name("duration_ms")
            .unwrap()
            .as_any()
            .downcast_ref::<UInt64Array>()
            .unwrap();
        assert_eq!(durations.value(0), 42);
        assert!(
            durations.is_null(1),
            "a non-canonical integer stays in the residual map"
        );
        assert_eq!(batch_to_records(columns, &batch).unwrap(), records);
    }
}
