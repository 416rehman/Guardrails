// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::Cursor;
use std::sync::Arc;

use bytes::Bytes;
use parquet::arrow::ProjectionMask;
use parquet::arrow::arrow_reader::{
    ArrowReaderMetadata, ArrowReaderOptions, ParquetRecordBatchReader,
    ParquetRecordBatchReaderBuilder,
};
use parquet::encryption::decrypt::FileDecryptionProperties;
use parquet::errors::{ParquetError, Result as ParquetResult};
use parquet::file::metadata::RowGroupMetaData;
use parquet::file::reader::{ChunkReader, Length};
use parquet::file::statistics::Statistics;

use grdr_model::CodedError;
use grdr_ports::{BlobPort, ByteRange, CODE_LAKE_IO, LakeRecord, TenantCtx, TenantPath};

use crate::errors::{parquet_err, segment_err};
use crate::lake_columns::{COL_OBSERVED_TIME_MS, LakeColumns};
use crate::record_batch::batch_to_records;
use crate::segment_bounds::ReadTuning;
use crate::segment_check::validate_page_ciphertext_headers;
use crate::segment_crypto::ObjectKeys;

const FOOTER_TRAILER_BYTES: u64 = 8;
const PARE_MAGIC: &[u8; 4] = b"PARE";

/// One stored segment: where its bytes are and how large they are.
pub(crate) struct SegmentSource<'a, B: BlobPort + Sync> {
    pub(crate) blobs: &'a B,
    pub(crate) ctx: &'a TenantCtx,
    pub(crate) path: &'a TenantPath,
    pub(crate) size: u64,
}

/// A condition a row group must be able to satisfy to be worth reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RowGroupCondition {
    TextEquals {
        column: String,
        value: String,
    },
    UnsignedEquals {
        column: String,
        value: u64,
    },
    ObservedWithin {
        start_ms: Option<i64>,
        end_ms: Option<i64>,
    },
}

/// A segment whose encrypted footer has been read and authenticated.
pub(crate) struct OpenedSegment {
    metadata: ArrowReaderMetadata,
    decryption: Arc<FileDecryptionProperties>,
}

/// Footer reads: serves the cached footer block and falls back to range reads.
struct FooterReader<'a, B: BlobPort + Sync> {
    source: &'a SegmentSource<'a, B>,
    footer_start: u64,
    footer: Bytes,
}

/// The byte ranges of one row group fetched ahead of decoding, so the decoder owns its input.
pub(crate) struct FetchedRanges {
    file_len: u64,
    parts: Vec<(u64, Bytes)>,
}

impl<B: BlobPort + Sync> SegmentSource<'_, B> {
    /// Reads exactly `length` bytes at `start`; a shorter answer means a truncated object.
    pub(crate) fn fetch(&self, start: u64, length: u64) -> Result<Vec<u8>, CodedError> {
        let range = ByteRange {
            offset: start,
            length,
        };
        let bytes = self
            .blobs
            .get_range(self.ctx, self.path, range)?
            .ok_or_else(|| {
                CodedError::new(
                    CODE_LAKE_IO,
                    format!(
                        "Lake segment `{}` is missing from the object store.",
                        self.path.relative().as_str()
                    ),
                    "Restore the missing segment object from backup.",
                )
            })?;
        if u64::try_from(bytes.len()) != Ok(length) {
            return Err(segment_err(format!(
                "`{}` returned {} bytes for a {length} byte range",
                self.path.relative().as_str(),
                bytes.len()
            )));
        }
        Ok(bytes)
    }
}

impl OpenedSegment {
    /// Reads and authenticates the footer. `footer_len` comes from the catalogue, so the footer is
    /// one range read; `expected_rows` is the row count the catalogue recorded for the segment.
    pub(crate) fn open<B: BlobPort + Sync>(
        source: &SegmentSource<'_, B>,
        keys: &ObjectKeys<'_>,
        footer_len: u64,
        expected_rows: u64,
        max_segment_bytes: u64,
    ) -> Result<Self, CodedError> {
        if source.size > max_segment_bytes {
            return Err(segment_err("segment size exceeds the configured bound"));
        }
        let block_len = footer_len
            .checked_add(FOOTER_TRAILER_BYTES)
            .filter(|len| *len <= source.size)
            .ok_or_else(|| segment_err("footer length exceeds the segment size"))?;
        let footer_start = source.size.saturating_sub(block_len);
        let footer = Bytes::from(source.fetch(footer_start, block_len)?);
        if !footer.ends_with(PARE_MAGIC) {
            return Err(segment_err("segment trailer magic is not PARE"));
        }
        let reader = FooterReader {
            source,
            footer_start,
            footer,
        };
        let decryption = keys.decryption()?;
        let options =
            ArrowReaderOptions::new().with_file_decryption_properties(Arc::clone(&decryption));
        let metadata = ArrowReaderMetadata::load(&reader, options).map_err(parquet_err)?;
        let opened = Self {
            metadata,
            decryption,
        };
        if opened.rows() != expected_rows {
            return Err(segment_err("row count differs from its catalogue row"));
        }
        Ok(opened)
    }

    pub(crate) fn rows(&self) -> u64 {
        u64::try_from(self.metadata.metadata().file_metadata().num_rows()).unwrap_or(0)
    }

    pub(crate) fn row_group_count(&self) -> usize {
        self.metadata.metadata().num_row_groups()
    }

    /// Whether the row group's statistics leave room for every condition.
    pub(crate) fn row_group_may_match(
        &self,
        index: usize,
        conditions: &[RowGroupCondition],
    ) -> bool {
        let Some(group) = self.metadata.metadata().row_groups().get(index) else {
            return false;
        };
        conditions
            .iter()
            .all(|condition| condition_may_match(group, condition))
    }

    /// Fetches the named root columns of one row group and returns a reader that decodes them in
    /// batches of `tuning.batch_rows`.
    pub(crate) fn read_row_group<B: BlobPort + Sync>(
        &self,
        source: &SegmentSource<'_, B>,
        index: usize,
        columns: &[&str],
        tuning: ReadTuning,
        max_segment_bytes: u64,
    ) -> Result<ParquetRecordBatchReader, CodedError> {
        let metadata = self.metadata.metadata();
        let group = metadata
            .row_groups()
            .get(index)
            .ok_or_else(|| segment_err("row group index out of range"))?;
        let schema = metadata.file_metadata().schema_descr();
        let roots: Vec<usize> = schema
            .root_schema()
            .get_fields()
            .iter()
            .enumerate()
            .filter(|(_, field)| columns.contains(&field.name()))
            .map(|(root, _)| root)
            .collect();
        let leaves: Vec<usize> = (0..schema.num_columns())
            .filter(|leaf| roots.contains(&schema.get_column_root_idx(*leaf)))
            .collect();
        let fetched = FetchedRanges::fetch(
            source,
            group,
            &leaves,
            tuning.merge_gap_bytes,
            max_segment_bytes,
        )?;
        validate_page_ciphertext_headers(
            source,
            &fetched,
            metadata,
            &self.decryption,
            index,
            &leaves,
            max_segment_bytes,
        )?;
        ParquetRecordBatchReaderBuilder::new_with_metadata(fetched, self.metadata.clone())
            .with_row_groups(vec![index])
            .with_projection(ProjectionMask::roots(schema, roots))
            .with_batch_size(tuning.batch_rows.max(1))
            .build()
            .map_err(parquet_err)
    }
}

impl FetchedRanges {
    fn fetch<B: BlobPort + Sync>(
        source: &SegmentSource<'_, B>,
        group: &RowGroupMetaData,
        leaves: &[usize],
        merge_gap_bytes: u64,
        max_segment_bytes: u64,
    ) -> Result<Self, CodedError> {
        let mut wanted = Vec::with_capacity(leaves.len());
        for leaf in leaves {
            let column = group
                .columns()
                .get(*leaf)
                .ok_or_else(|| segment_err("column index out of range"))?;
            let start = column
                .dictionary_page_offset()
                .unwrap_or_else(|| column.data_page_offset());
            let start = u64::try_from(start).map_err(|_| segment_err("negative column offset"))?;
            let length = u64::try_from(column.compressed_size())
                .map_err(|_| segment_err("negative column size"))?;
            if length > max_segment_bytes
                || start
                    .checked_add(length)
                    .is_none_or(|end| end > source.size)
            {
                return Err(segment_err("column range exceeds segment bounds"));
            }
            wanted.push((start, length));
        }
        wanted.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, length) in wanted {
            let end = start.saturating_add(length);
            match merged.last_mut() {
                Some((last_start, last_len))
                    if start
                        <= last_start
                            .saturating_add(*last_len)
                            .saturating_add(merge_gap_bytes) =>
                {
                    let merged_end = last_start.saturating_add(*last_len).max(end);
                    *last_len = merged_end.saturating_sub(*last_start);
                }
                _ => merged.push((start, length)),
            }
        }
        let mut parts = Vec::with_capacity(merged.len());
        for (start, length) in merged {
            parts.push((start, Bytes::from(source.fetch(start, length)?)));
        }
        Ok(Self {
            file_len: source.size,
            parts,
        })
    }

    pub(crate) fn slice_from(&self, start: u64) -> ParquetResult<Bytes> {
        self.slice(start, None)
    }

    fn slice(&self, start: u64, length: Option<usize>) -> ParquetResult<Bytes> {
        for (part_start, bytes) in &self.parts {
            let part_len = u64::try_from(bytes.len()).unwrap_or(0);
            let Some(offset) = start.checked_sub(*part_start).filter(|o| *o <= part_len) else {
                continue;
            };
            let offset = usize::try_from(offset).unwrap_or(usize::MAX);
            let end = match length {
                Some(length) => offset
                    .checked_add(length)
                    .ok_or_else(|| ParquetError::General("fetched range offset overflow".into()))?,
                None => bytes.len(),
            };
            if end <= bytes.len() {
                return Ok(bytes.slice(offset..end));
            }
        }
        Err(ParquetError::General(
            "read outside the fetched column ranges".into(),
        ))
    }
}

impl<B: BlobPort + Sync> Length for FooterReader<'_, B> {
    fn len(&self) -> u64 {
        self.source.size
    }
}

impl<B: BlobPort + Sync> ChunkReader for FooterReader<'_, B> {
    type T = Cursor<Bytes>;

    fn get_read(&self, start: u64) -> ParquetResult<Self::T> {
        let length = self.source.size.saturating_sub(start);
        let bytes = self.get_bytes(start, usize::try_from(length).unwrap_or(usize::MAX))?;
        Ok(Cursor::new(bytes))
    }

    fn get_bytes(&self, start: u64, length: usize) -> ParquetResult<Bytes> {
        let wanted = u64::try_from(length).unwrap_or(u64::MAX);
        let end = start
            .checked_add(wanted)
            .ok_or_else(|| ParquetError::General("footer range overflow".into()))?;
        if start >= self.footer_start && end <= self.source.size {
            let offset = usize::try_from(start.saturating_sub(self.footer_start))
                .map_err(|_| ParquetError::General("footer offset overflow".into()))?;
            let slice_end = offset
                .checked_add(length)
                .filter(|s_end| *s_end <= self.footer.len())
                .ok_or_else(|| ParquetError::General("footer slice out of bounds".into()))?;
            return Ok(self.footer.slice(offset..slice_end));
        }
        Err(ParquetError::General(
            "footer read outside the cached footer block".into(),
        ))
    }
}

impl Length for FetchedRanges {
    fn len(&self) -> u64 {
        self.file_len
    }
}

impl ChunkReader for FetchedRanges {
    type T = Cursor<Bytes>;

    fn get_read(&self, start: u64) -> ParquetResult<Self::T> {
        Ok(Cursor::new(self.slice(start, None)?))
    }

    fn get_bytes(&self, start: u64, length: usize) -> ParquetResult<Bytes> {
        self.slice(start, Some(length))
    }
}

fn condition_may_match(group: &RowGroupMetaData, condition: &RowGroupCondition) -> bool {
    let column_stats = |name: &str| {
        group
            .columns()
            .iter()
            .find(|column| column.column_path().string() == name)
            .and_then(|column| column.statistics())
    };
    match condition {
        RowGroupCondition::TextEquals { column, value } => match column_stats(column) {
            Some(Statistics::ByteArray(stats)) => {
                let (Some(min), Some(max)) = (stats.min_opt(), stats.max_opt()) else {
                    return true;
                };
                value.as_bytes() >= min.data() && value.as_bytes() <= max.data()
            }
            _ => true,
        },
        RowGroupCondition::UnsignedEquals { column, value } => match column_stats(column) {
            Some(Statistics::Int64(stats)) => {
                let (Some(min), Some(max)) = (stats.min_opt(), stats.max_opt()) else {
                    return true;
                };
                let as_unsigned = |n: &i64| u64::from_ne_bytes(n.to_ne_bytes());
                *value >= as_unsigned(min) && *value <= as_unsigned(max)
            }
            _ => true,
        },
        RowGroupCondition::ObservedWithin { start_ms, end_ms } => {
            match column_stats(COL_OBSERVED_TIME_MS) {
                Some(Statistics::Int64(stats)) => {
                    let (Some(min), Some(max)) = (stats.min_opt(), stats.max_opt()) else {
                        return true;
                    };
                    start_ms.is_none_or(|start| *max >= start)
                        && end_ms.is_none_or(|end| *min <= end)
                }
                _ => true,
            }
        }
    }
}

/// Decodes a whole segment held in memory and checks it against the catalogue row count.
pub(crate) fn decode_segment(
    keys: &ObjectKeys<'_>,
    bytes: Vec<u8>,
    expected_rows: u64,
) -> Result<Vec<LakeRecord>, CodedError> {
    decode_projected_segment(keys, bytes, expected_rows, None)
}

/// Decodes selected root columns (or all columns when `columns` is `None`) of a segment held in
/// memory and checks it against the catalogue row count.
pub(crate) fn decode_projected_segment(
    keys: &ObjectKeys<'_>,
    bytes: Vec<u8>,
    expected_rows: u64,
    columns: Option<&[&str]>,
) -> Result<Vec<LakeRecord>, CodedError> {
    let lake_columns = LakeColumns::get()?;
    let options = ArrowReaderOptions::new().with_file_decryption_properties(keys.decryption()?);
    let builder =
        ParquetRecordBatchReaderBuilder::try_new_with_options(Bytes::from(bytes), options)
            .map_err(parquet_err)?;
    let rows = u64::try_from(builder.metadata().file_metadata().num_rows()).unwrap_or(0);
    if rows != expected_rows {
        return Err(segment_err("row count differs from its catalogue row"));
    }
    let builder = match columns {
        Some(names) => {
            let schema = builder.metadata().file_metadata().schema_descr_ptr();
            let roots: Vec<usize> = schema
                .root_schema()
                .get_fields()
                .iter()
                .enumerate()
                .filter(|(_, field)| names.contains(&field.name()))
                .map(|(root, _)| root)
                .collect();
            let mask = ProjectionMask::roots(&schema, roots);
            builder.with_projection(mask)
        }
        None => builder,
    };
    let reader = builder
        .with_batch_size(usize::try_from(rows).unwrap_or(usize::MAX).max(1))
        .build()
        .map_err(parquet_err)?;
    let mut records = Vec::new();
    for batch in reader {
        let batch = batch.map_err(|e| segment_err(format!("column decode failed: {e}")))?;
        records.extend(batch_to_records(lake_columns, &batch)?);
    }
    Ok(records)
}
