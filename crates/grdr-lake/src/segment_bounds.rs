// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::CODE_LAKE_IO;
use grdr_schema::limits::{ServerLakeLimits, load_embedded_limits};

/// Size bounds every writer and reader of a lake segment takes from `contracts/limits.toml`.
///
/// A segment holds one row group, so `row_group_max_rows` bounds its rows and
/// `segment_max_bytes` bounds its sealed bytes, and with them any column chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SegmentBounds {
    row_group_max_rows: usize,
    segment_max_bytes: u64,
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
        let row_group_max_rows = usize::try_from(lake.row_group_max_rows).map_err(|_| {
            CodedError::new(
                CODE_LAKE_IO,
                "Embedded row_group_max_rows exceeds usize.",
                "Verify embedded contracts/limits.toml configuration.",
            )
        })?;
        Ok(Self {
            row_group_max_rows,
            segment_max_bytes: lake.segment_max_bytes,
        })
    }

    #[cfg(test)]
    pub(crate) fn new(row_group_max_rows: usize, segment_max_bytes: u64) -> Self {
        Self {
            row_group_max_rows,
            segment_max_bytes,
        }
    }

    /// Bounds for decoding one stored segment: the rows and bytes its catalogue row records,
    /// so a footer that claims more than the catalogue is rejected before any allocation.
    pub(crate) fn for_segment(rows: u64, sealed_bytes: u64) -> Result<Self, CodedError> {
        let row_group_max_rows = usize::try_from(rows).map_err(|_| {
            CodedError::new(
                CODE_LAKE_IO,
                "Catalogue row count exceeds usize.",
                "Inspect lake_segments catalogue integrity.",
            )
        })?;
        Ok(Self {
            row_group_max_rows,
            segment_max_bytes: sealed_bytes,
        })
    }

    pub(crate) fn row_group_max_rows(&self) -> usize {
        self.row_group_max_rows
    }

    pub(crate) fn segment_max_bytes(&self) -> u64 {
        self.segment_max_bytes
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
