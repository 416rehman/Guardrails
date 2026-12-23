// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::CODE_LAKE_IO;

pub(crate) fn segment_err(detail: impl std::fmt::Display) -> CodedError {
    CodedError::new(
        CODE_LAKE_IO,
        format!("Lake segment is invalid: {detail}"),
        "Verify the segment object against its catalogue row or restore it from backup.",
    )
}

pub(crate) fn arrow_err(err: arrow::error::ArrowError) -> CodedError {
    segment_err(format!("columnar encoding failed: {err}"))
}

pub(crate) fn parquet_err(err: parquet::errors::ParquetError) -> CodedError {
    segment_err(format!("Parquet processing failed: {err}"))
}

pub(crate) fn engine_err(err: datafusion::error::DataFusionError) -> CodedError {
    CodedError::new(
        CODE_LAKE_IO,
        format!("Lake query engine failed: {err}"),
        "Retry the query; if it persists, inspect the lake segments it reads.",
    )
}
