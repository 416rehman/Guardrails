// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::CODE_LAKE_IO;
use grdr_schema::limits::{ServerLakeLimits, load_embedded_limits};

/// Size bounds and codec parameters every writer and reader of the lake takes from
/// `contracts/limits.toml`.
///
/// A segment holds one row group, so `row_group_max_rows` bounds its rows and
/// `segment_max_bytes` bounds its sealed bytes, and with them any column chunk.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct SegmentBounds {
    row_group_max_rows: usize,
    segment_max_bytes: u64,
    zstd_level: i32,
    bloom_filter_fpp: f64,
    bloom_filter_min_rows: usize,
    query_memory_bytes: usize,
    query_prefetch_batches: usize,
    query_batch_rows: usize,
    read_merge_gap_bytes: u64,
    query_default_rows: usize,
    query_max_rows: usize,
    query_max_group_by_keys: usize,
    compaction_merge_buffer_rows: usize,
}

/// How a segment read is shaped: rows decoded per batch and how close two byte ranges must be to
/// share one object-store request.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReadTuning {
    pub(crate) batch_rows: usize,
    pub(crate) merge_gap_bytes: u64,
}

impl SegmentBounds {
    pub(crate) fn from_embedded_limits() -> Result<Self, CodedError> {
        let cfg = load_embedded_limits().map_err(|e| {
            CodedError::new(
                CODE_LAKE_IO,
                format!("Failed loading embedded limits config: {e}"),
                "Verify embedded contracts/limits.toml configuration.",
            )
        })?;
        Self::from_limits(&cfg.server.lake)
    }

    pub(crate) fn from_limits(lake: &ServerLakeLimits) -> Result<Self, CodedError> {
        let size = |value: u64, key: &str| {
            usize::try_from(value).map_err(|_| {
                CodedError::new(
                    CODE_LAKE_IO,
                    format!("Embedded {key} exceeds usize."),
                    "Verify embedded contracts/limits.toml configuration.",
                )
            })
        };
        Ok(Self {
            row_group_max_rows: size(u64::from(lake.row_group_max_rows), "row_group_max_rows")?,
            segment_max_bytes: lake.segment_max_bytes,
            zstd_level: i32::try_from(lake.zstd_level).map_err(|_| {
                CodedError::new(
                    CODE_LAKE_IO,
                    "Embedded zstd_level exceeds i32.",
                    "Verify embedded contracts/limits.toml configuration.",
                )
            })?,
            bloom_filter_fpp: lake.bloom_filter_fpp,
            bloom_filter_min_rows: size(
                u64::from(lake.bloom_filter_min_rows),
                "bloom_filter_min_rows",
            )?,
            query_memory_bytes: size(lake.query_memory_bytes, "query_memory_bytes")?,
            query_prefetch_batches: size(
                u64::from(lake.query_prefetch_batches),
                "query_prefetch_batches",
            )?,
            query_batch_rows: size(u64::from(lake.query_batch_rows), "query_batch_rows")?,
            read_merge_gap_bytes: u64::from(lake.read_merge_gap_bytes),
            query_default_rows: size(u64::from(lake.query_default_rows), "query_default_rows")?,
            query_max_rows: size(u64::from(lake.query_max_rows), "query_max_rows")?,
            query_max_group_by_keys: size(
                u64::from(lake.query_max_group_by_keys),
                "query_max_group_by_keys",
            )?,
            compaction_merge_buffer_rows: size(
                u64::from(lake.compaction_merge_buffer_rows),
                "compaction_merge_buffer_rows",
            )?,
        })
    }

    #[cfg(test)]
    pub(crate) fn new(row_group_max_rows: usize, segment_max_bytes: u64) -> Self {
        let defaults = Self::from_embedded_limits().unwrap_or(Self {
            row_group_max_rows,
            segment_max_bytes,
            zstd_level: 3,
            bloom_filter_fpp: 0.01,
            bloom_filter_min_rows: 10_000,
            query_memory_bytes: 268_435_456,
            query_prefetch_batches: 2,
            query_batch_rows: 8_192,
            read_merge_gap_bytes: 65_536,
            query_default_rows: 1_000,
            query_max_rows: 100_000,
            query_max_group_by_keys: 8,
            compaction_merge_buffer_rows: 262_144,
        });
        Self {
            row_group_max_rows,
            segment_max_bytes,
            ..defaults
        }
    }

    #[cfg(test)]
    pub(crate) fn with_bloom_filter_min_rows(mut self, rows: usize) -> Self {
        self.bloom_filter_min_rows = rows;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_query_memory_bytes(mut self, bytes: usize) -> Self {
        self.query_memory_bytes = bytes;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_compaction_merge_buffer_rows(mut self, rows: usize) -> Self {
        self.compaction_merge_buffer_rows = rows;
        self
    }

    pub(crate) fn row_group_max_rows(&self) -> usize {
        self.row_group_max_rows
    }

    pub(crate) fn segment_max_bytes(&self) -> u64 {
        self.segment_max_bytes
    }

    pub(crate) fn zstd_level(&self) -> i32 {
        self.zstd_level
    }

    pub(crate) fn bloom_filter_fpp(&self) -> f64 {
        self.bloom_filter_fpp
    }

    pub(crate) fn bloom_filter_min_rows(&self) -> usize {
        self.bloom_filter_min_rows
    }

    pub(crate) fn query_memory_bytes(&self) -> usize {
        self.query_memory_bytes
    }

    pub(crate) fn query_prefetch_batches(&self) -> usize {
        self.query_prefetch_batches
    }

    pub(crate) fn query_batch_rows(&self) -> usize {
        self.query_batch_rows
    }

    pub(crate) fn read_tuning(&self) -> ReadTuning {
        ReadTuning {
            batch_rows: self.query_batch_rows,
            merge_gap_bytes: self.read_merge_gap_bytes,
        }
    }

    pub(crate) fn query_default_rows(&self) -> usize {
        self.query_default_rows
    }

    pub(crate) fn query_max_rows(&self) -> usize {
        self.query_max_rows
    }

    pub(crate) fn query_max_group_by_keys(&self) -> usize {
        self.query_max_group_by_keys
    }

    pub(crate) fn compaction_merge_buffer_rows(&self) -> usize {
        self.compaction_merge_buffer_rows
    }

    pub(crate) fn segment_fits(&self, sealed_len: usize) -> bool {
        u64::try_from(sealed_len).is_ok_and(|len| len <= self.segment_max_bytes)
    }

    pub(crate) fn exceeds(&self, rows: u64, sealed_bytes: u64) -> bool {
        !usize::try_from(rows).is_ok_and(|r| r <= self.row_group_max_rows)
            || sealed_bytes > self.segment_max_bytes
    }

    /// Two segments below half of both bounds always merge into one that still
    /// fits, so a compaction pass never splits its output back into small pieces.
    pub(crate) fn is_small(&self, rows: u64, sealed_bytes: u64) -> bool {
        usize::try_from(rows).is_ok_and(|r| r < self.row_group_max_rows / 2)
            && sealed_bytes < self.segment_max_bytes / 2
    }
}
