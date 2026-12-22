// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use arrow::datatypes::SchemaRef;
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, Encoding, ZstdLevel};
use parquet::file::metadata::KeyValue;
use parquet::file::properties::{EnabledStatistics, WriterProperties};
use parquet::schema::types::ColumnPath;

use grdr_model::CodedError;
use grdr_ports::LakeRecord;

use crate::errors::{parquet_err, segment_err};
use crate::lake_columns::{
    COL_EPOCH, COL_MONOTONIC_NS, COL_OBSERVED_TIME_MS, COL_RECEIVED_AT_MS, COL_SEQ, LakeColumns,
};
use crate::record_batch::records_to_batch;
use crate::segment_bounds::SegmentBounds;
use crate::segment_crypto::ObjectKeys;
use crate::segment_filter::{ColumnFilter, build_filters};

pub(crate) const LAKE_FORMAT_VERSION: &str = "1";
const FORMAT_KEY: &str = "grdr.lake.format";
const ORG_KEY: &str = "grdr.org_id";
const CLASS_KEY: &str = "grdr.retention_class";
const DAY_KEY: &str = "grdr.day";
const DATA_KEY_ID_KEY: &str = "grdr.data_key_id";
const DELTA_COLUMNS: &[&str] = &[
    COL_EPOCH,
    COL_SEQ,
    COL_MONOTONIC_NS,
    COL_OBSERVED_TIME_MS,
    COL_RECEIVED_AT_MS,
];
const FOOTER_TRAILER_BYTES: usize = 8;
const PARE_MAGIC: &[u8; 4] = b"PARE";

pub(crate) struct EncodedSegment {
    pub(crate) bytes: Vec<u8>,
    pub(crate) footer_len: u64,
    pub(crate) filters: Vec<ColumnFilter>,
}

/// Writes `records` as one encrypted Parquet file with a single row group.
pub(crate) fn encode_segment(
    keys: &ObjectKeys<'_>,
    bounds: &SegmentBounds,
    records: &[LakeRecord],
) -> Result<EncodedSegment, CodedError> {
    let columns = LakeColumns::get()?;
    let batch = records_to_batch(columns, records)?;
    let props = writer_properties(keys, bounds)?;
    let mut bytes = Vec::new();
    write_batches(&mut bytes, columns.schema(), props, &batch)?;
    let footer_len = footer_length(&bytes)?;
    Ok(EncodedSegment {
        bytes,
        footer_len,
        filters: build_filters(columns, bounds, records)?,
    })
}

/// Writes one row group of plain, unencrypted Parquet for hand-over to outside tools.
pub(crate) fn encode_plain_export(
    bounds: &SegmentBounds,
    key_values: Vec<KeyValue>,
    records: &[LakeRecord],
) -> Result<Vec<u8>, CodedError> {
    let columns = LakeColumns::get()?;
    let batch = records_to_batch(columns, records)?;
    let props = base_properties(bounds)?.set_key_value_metadata(Some(key_values));
    let mut bytes = Vec::new();
    write_batches(&mut bytes, columns.schema(), props.build(), &batch)?;
    Ok(bytes)
}

fn writer_properties(
    keys: &ObjectKeys<'_>,
    bounds: &SegmentBounds,
) -> Result<parquet::file::properties::WriterProperties, CodedError> {
    let metadata = vec![
        key_value(FORMAT_KEY, LAKE_FORMAT_VERSION),
        key_value(ORG_KEY, keys.org_id.as_str()),
        key_value(CLASS_KEY, keys.class_label),
        key_value(DAY_KEY, keys.day),
        key_value(DATA_KEY_ID_KEY, keys.data_key_id),
    ];
    Ok(base_properties(bounds)?
        .set_key_value_metadata(Some(metadata))
        .with_file_encryption_properties(keys.encryption()?)
        .build())
}

fn base_properties(
    bounds: &SegmentBounds,
) -> Result<parquet::file::properties::WriterPropertiesBuilder, CodedError> {
    let level = ZstdLevel::try_new(bounds.zstd_level()).map_err(parquet_err)?;
    let mut builder = WriterProperties::builder()
        .set_compression(Compression::ZSTD(level))
        .set_max_row_group_row_count(Some(bounds.row_group_max_rows()))
        .set_statistics_enabled(EnabledStatistics::Page)
        .set_created_by(format!("grdr-lake {}", env!("CARGO_PKG_VERSION")));
    for name in DELTA_COLUMNS {
        let path = ColumnPath::from(*name);
        builder = builder
            .set_column_dictionary_enabled(path.clone(), false)
            .set_column_encoding(path, Encoding::DELTA_BINARY_PACKED);
    }
    Ok(builder)
}

fn write_batches(
    out: &mut Vec<u8>,
    schema: SchemaRef,
    props: WriterProperties,
    batch: &arrow::record_batch::RecordBatch,
) -> Result<(), CodedError> {
    let mut writer = ArrowWriter::try_new(out, schema, Some(props)).map_err(parquet_err)?;
    writer.write(batch).map_err(parquet_err)?;
    writer.close().map_err(parquet_err)?;
    Ok(())
}

fn key_value(key: &str, value: &str) -> KeyValue {
    KeyValue::new(key.to_string(), value.to_string())
}

/// Length of the footer block (crypto metadata and encrypted footer), read from the file trailer.
pub(crate) fn footer_length(bytes: &[u8]) -> Result<u64, CodedError> {
    let trailer = bytes
        .len()
        .checked_sub(FOOTER_TRAILER_BYTES)
        .and_then(|start| bytes.get(start..))
        .ok_or_else(|| segment_err("file is shorter than the Parquet trailer"))?;
    let (len, magic) = trailer.split_at(4);
    if magic != PARE_MAGIC {
        return Err(segment_err("file trailer magic is not PARE"));
    }
    let len: [u8; 4] = len
        .try_into()
        .map_err(|_| segment_err("unreadable footer length"))?;
    Ok(u64::from(u32::from_le_bytes(len)))
}
