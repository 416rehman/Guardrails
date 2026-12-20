// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use arrow::array::{
    Array, ArrayRef, BinaryArray, ListArray, ListBuilder, StringArray, StringBuilder, UInt64Array,
};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use bytes::Bytes;
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::{ArrowReaderOptions, ParquetRecordBatchReaderBuilder};
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use parquet::schema::types::ColumnPath;

use grdr_crypto::sha256_digest;
use grdr_model::CodedError;
use grdr_ports::LakeRecord;

use crate::errors::{arrow_err, parquet_err, segment_err};
use crate::flush::json_io_err;
use crate::segment_bounds::SegmentBounds;
use crate::segment_crypto::ObjectKeys;

const COL_BUS_OFFSET: &str = "bus_offset";
const COL_SESSIONS: &str = "root_session_ids";
const COL_DIGEST: &str = "payload_sha256";
const COL_PAYLOAD: &str = "payload";
const COL_RECORDS: &str = "records";
const DIGEST_BYTES: usize = 32;

/// One received batch exactly as the bus delivered it. `payload` is `None` once reduction has
/// stripped the bytes; the digest stays so the reduced batch still verifies. `records_json` holds
/// the clamped records so a missing or damaged segment blob can be rebuilt from the archive;
/// reduction removes every record belonging to the erased session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArchiveEntry {
    pub(crate) bus_offset: u64,
    pub(crate) root_session_ids: Vec<String>,
    pub(crate) payload_sha256: [u8; DIGEST_BYTES],
    pub(crate) payload: Option<Vec<u8>>,
    pub(crate) records_json: Option<Vec<u8>>,
}

impl ArchiveEntry {
    pub(crate) fn received(
        bus_offset: u64,
        root_session_ids: Vec<String>,
        payload: Vec<u8>,
        records_json: Vec<u8>,
    ) -> Self {
        Self {
            bus_offset,
            root_session_ids,
            payload_sha256: sha256_digest(&payload),
            payload: Some(payload),
            records_json: Some(records_json),
        }
    }

    pub(crate) fn reduced_received(
        bus_offset: u64,
        root_session_ids: Vec<String>,
        payload_sha256: [u8; DIGEST_BYTES],
        records_json: Vec<u8>,
    ) -> Self {
        Self {
            bus_offset,
            root_session_ids,
            payload_sha256,
            payload: None,
            records_json: Some(records_json),
        }
    }

    pub(crate) fn covers_session(&self, root_session_id: &str) -> bool {
        self.root_session_ids.iter().any(|id| id == root_session_id)
    }

    /// Strips the raw batch bytes and removes all records belonging to `root_session_id`
    /// (including their fields, content fields, observables, and IDs) while keeping the digest
    /// and any other sessions' records. Returns whether anything was removed.
    pub(crate) fn reduced_for_session(
        mut self,
        root_session_id: &str,
    ) -> Result<(Self, bool), CodedError> {
        let mut changed = self.payload.take().is_some();
        if let Some(raw) = self.records_json.take() {
            let mut records: Vec<LakeRecord> = serde_json::from_slice(&raw).map_err(json_io_err)?;
            let before = records.len();
            records.retain(|rec| rec.root_session_id != root_session_id);
            if records.len() != before {
                changed = true;
            }
            if !records.is_empty() {
                self.records_json = Some(serde_json::to_vec(&records).map_err(json_io_err)?);
            }
        }
        Ok((self, changed))
    }
}

pub(crate) fn encode_archive(
    keys: &ObjectKeys<'_>,
    bounds: &SegmentBounds,
    entries: &[ArchiveEntry],
) -> Result<Vec<u8>, CodedError> {
    let mut sessions = ListBuilder::new(StringBuilder::new());
    for entry in entries {
        for id in &entry.root_session_ids {
            sessions.values().append_value(id);
        }
        sessions.append(true);
    }
    let digests = entries.iter().map(|e| e.payload_sha256.as_slice());
    let payloads = entries.iter().map(|e| e.payload.as_deref());
    let records = entries.iter().map(|e| e.records_json.as_deref());
    let arrays: Vec<ArrayRef> = vec![
        Arc::new(UInt64Array::from_iter_values(
            entries.iter().map(|e| e.bus_offset),
        )),
        Arc::new(sessions.finish()),
        Arc::new(BinaryArray::from_iter_values(digests)),
        Arc::new(payloads.collect::<BinaryArray>()),
        Arc::new(records.collect::<BinaryArray>()),
    ];
    let batch = RecordBatch::try_new(archive_schema(), arrays).map_err(arrow_err)?;
    let level = ZstdLevel::try_new(bounds.zstd_level()).map_err(parquet_err)?;
    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(level))
        .set_column_dictionary_enabled(ColumnPath::from(COL_PAYLOAD), false)
        .set_column_dictionary_enabled(ColumnPath::from(COL_RECORDS), false)
        .with_file_encryption_properties(keys.encryption()?)
        .build();
    let mut out = Vec::new();
    let mut writer =
        ArrowWriter::try_new(&mut out, archive_schema(), Some(props)).map_err(parquet_err)?;
    writer.write(&batch).map_err(parquet_err)?;
    writer.close().map_err(parquet_err)?;
    Ok(out)
}

pub(crate) fn decode_archive(
    keys: &ObjectKeys<'_>,
    bytes: Vec<u8>,
) -> Result<Vec<ArchiveEntry>, CodedError> {
    let options = ArrowReaderOptions::new().with_file_decryption_properties(keys.decryption()?);
    let reader = ParquetRecordBatchReaderBuilder::try_new_with_options(Bytes::from(bytes), options)
        .map_err(parquet_err)?
        .build()
        .map_err(parquet_err)?;
    let mut entries = Vec::new();
    for batch in reader {
        let batch = batch.map_err(arrow_err)?;
        entries.extend(entries_of(&batch)?);
    }
    Ok(entries)
}

fn entries_of(batch: &RecordBatch) -> Result<Vec<ArchiveEntry>, CodedError> {
    let offsets = column::<UInt64Array>(batch, COL_BUS_OFFSET)?;
    let sessions = column::<ListArray>(batch, COL_SESSIONS)?;
    let digests = column::<BinaryArray>(batch, COL_DIGEST)?;
    let payloads = column::<BinaryArray>(batch, COL_PAYLOAD)?;
    let records = column::<BinaryArray>(batch, COL_RECORDS)?;
    let mut out = Vec::with_capacity(batch.num_rows());
    for row in 0..batch.num_rows() {
        let ids = sessions.value(row);
        let ids = ids
            .as_any()
            .downcast_ref::<StringArray>()
            .ok_or_else(|| segment_err("archive session list is not text"))?;
        out.push(ArchiveEntry {
            bus_offset: offsets.value(row),
            root_session_ids: (0..ids.len()).map(|i| ids.value(i).to_string()).collect(),
            payload_sha256: digests
                .value(row)
                .try_into()
                .map_err(|_| segment_err("archive digest has the wrong length"))?,
            payload: payloads.is_valid(row).then(|| payloads.value(row).to_vec()),
            records_json: records.is_valid(row).then(|| records.value(row).to_vec()),
        });
    }
    Ok(out)
}

fn column<'a, T: 'static>(batch: &'a RecordBatch, name: &str) -> Result<&'a T, CodedError> {
    batch
        .column_by_name(name)
        .and_then(|array| array.as_any().downcast_ref::<T>())
        .ok_or_else(|| segment_err(format!("archive column `{name}` is missing or mistyped")))
}

fn archive_schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        Field::new(COL_BUS_OFFSET, DataType::UInt64, false),
        Field::new(
            COL_SESSIONS,
            DataType::List(Arc::new(Field::new("item", DataType::Utf8, true))),
            false,
        ),
        Field::new(COL_DIGEST, DataType::Binary, false),
        Field::new(COL_PAYLOAD, DataType::Binary, true),
        Field::new(COL_RECORDS, DataType::Binary, true),
    ]))
}
