// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::{Arc, Mutex};

use arrow::datatypes::{DataType, SchemaRef};
use arrow::record_batch::RecordBatch;
use datafusion::catalog::streaming::StreamingTable;
use datafusion::error::DataFusionError;
use datafusion::execution::disk_manager::{DiskManagerBuilder, DiskManagerMode};
use datafusion::execution::memory_pool::FairSpillPool;
use datafusion::execution::runtime_env::RuntimeEnvBuilder;
use datafusion::execution::{SendableRecordBatchStream, TaskContext};
use datafusion::functions_aggregate::expr_fn::{approx_distinct, count, max, min, sum};
use datafusion::logical_expr::{Expr, Like, cast, lit, try_cast, when};
use datafusion::physical_plan::stream::RecordBatchStreamAdapter;
use datafusion::physical_plan::streaming::PartitionStream;
use datafusion::prelude::{DataFrame, SessionConfig, SessionContext, ident};
use tokio::sync::mpsc::Receiver;

use grdr_model::CodedError;
use grdr_ports::{CODE_LAKE_IO, LakeAggOp};

use crate::errors::engine_err;
use crate::lake_columns::{
    COL_CATEGORY, COL_DEVICE_ID, COL_EPOCH, COL_LANE, COL_MONOTONIC_NS, COL_OBSERVED_TIME_MS,
    COL_RETENTION_CLASS, COL_SEQ,
};
use crate::query_shape::{
    AggregateItem, COL_ORGANISATION, FilterTerm, NeededColumn, PlanSpec, QueryShape, RowOrder,
};
use crate::segment_bounds::SegmentBounds;

const LIKE_ESCAPE: char = '\\';

type BatchReceiver = Receiver<Result<RecordBatch, DataFusionError>>;

/// The single partition of a query: the batches the scan thread sends, in arrival order.
struct ChannelPartition {
    schema: SchemaRef,
    receiver: Mutex<Option<BatchReceiver>>,
}

impl std::fmt::Debug for ChannelPartition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelPartition").finish_non_exhaustive()
    }
}

impl PartitionStream for ChannelPartition {
    fn schema(&self) -> &SchemaRef {
        &self.schema
    }

    fn execute(&self, _ctx: Arc<TaskContext>) -> SendableRecordBatchStream {
        let receiver = self.receiver.lock().ok().and_then(|mut slot| slot.take());
        let batches = futures_util::stream::unfold(receiver, |receiver| async move {
            let mut receiver = receiver?;
            let batch = receiver.recv().await?;
            Some((batch, Some(receiver)))
        });
        Box::pin(RecordBatchStreamAdapter::new(
            Arc::clone(&self.schema),
            batches,
        ))
    }
}

/// Runs the query plan over the batches arriving on `receiver` and returns its answer.
///
/// Operators share a bounded memory pool and never spill: a spill file would put decrypted rows
/// on local disk, so a query that outgrows the pool fails with an error instead.
pub(crate) fn run_plan(
    receiver: BatchReceiver,
    shape: &QueryShape,
    schema: SchemaRef,
    bounds: &SegmentBounds,
) -> Result<Vec<RecordBatch>, CodedError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| {
            CodedError::new(
                CODE_LAKE_IO,
                format!("Failed starting the lake query runtime: {e}"),
                "Check the process thread and file descriptor limits.",
            )
        })?;
    runtime
        .block_on(async {
            let pool = Arc::new(FairSpillPool::new(bounds.query_memory_bytes()));
            let env = RuntimeEnvBuilder::new()
                .with_memory_pool(pool)
                .with_disk_manager_builder(
                    DiskManagerBuilder::default().with_mode(DiskManagerMode::Disabled),
                )
                .build_arc()?;
            let config = SessionConfig::new()
                .with_target_partitions(1)
                .with_batch_size(bounds.query_batch_rows());
            let session = SessionContext::new_with_config_rt(config, env);
            let partition = ChannelPartition {
                schema: Arc::clone(&schema),
                receiver: Mutex::new(Some(receiver)),
            };
            let table = StreamingTable::try_new(schema, vec![Arc::new(partition)])?;
            let frame = session.read_table(Arc::new(table))?;
            plan_frame(frame, shape, bounds.query_max_rows())?
                .collect()
                .await
        })
        .map_err(|error| match error {
            DataFusionError::External(inner) => match inner.downcast::<CodedError>() {
                Ok(coded) => *coded,
                Err(other) => engine_err(DataFusionError::External(other)),
            },
            other => engine_err(other),
        })
}

fn plan_frame(
    frame: DataFrame,
    shape: &QueryShape,
    max_rows: usize,
) -> Result<DataFrame, DataFusionError> {
    let frame = match filter_expression(&shape.filters) {
        Some(predicate) => frame.filter(predicate)?,
        None => frame,
    };
    match &shape.plan {
        PlanSpec::Rows {
            order, skip, fetch, ..
        } => {
            let frame = match order_columns(*order) {
                [] => frame,
                columns => frame.sort(
                    columns
                        .iter()
                        .map(|name| ident(*name).sort(true, true))
                        .collect(),
                )?,
            };
            frame.limit(*skip, Some(*fetch))
        }
        PlanSpec::Aggregate { group_by, items } => {
            aggregate_frame(frame, group_by, items, max_rows)
        }
    }
}

fn order_columns(order: RowOrder) -> &'static [&'static str] {
    match order {
        RowOrder::Arrival => &[],
        RowOrder::Timeline => &[
            COL_DEVICE_ID,
            COL_EPOCH,
            COL_MONOTONIC_NS,
            COL_LANE,
            COL_SEQ,
        ],
        RowOrder::Export => &[
            COL_ORGANISATION,
            COL_OBSERVED_TIME_MS,
            COL_DEVICE_ID,
            COL_EPOCH,
            COL_LANE,
            COL_SEQ,
        ],
    }
}

fn filter_expression(terms: &[FilterTerm]) -> Option<Expr> {
    terms
        .iter()
        .map(term_expression)
        .reduce(|all, term| all.and(term))
}

fn term_expression(term: &FilterTerm) -> Expr {
    match term {
        FilterTerm::Class(class) => ident(COL_RETENTION_CLASS).eq(lit(class.as_str())),
        FilterTerm::CategoryIgnoreCase(value) => {
            like(ident(COL_CATEGORY), escape_like(value), true)
        }
        FilterTerm::TextEquals { column, value } => text(column).eq(lit(value.as_str())),
        FilterTerm::TextContains { column, needle } => {
            like(text(column), format!("%{}%", escape_like(needle)), false)
        }
        FilterTerm::Present { column } => ident(column.as_str()).is_not_null(),
        FilterTerm::Window(window) => {
            let observed = ident(COL_OBSERVED_TIME_MS);
            let after = window
                .start_ms
                .map(|start| observed.clone().gt_eq(lit(start)));
            let before = window.end_ms.map(|end| observed.lt_eq(lit(end)));
            match (after, before) {
                (Some(after), Some(before)) => after.and(before),
                (Some(only), None) | (None, Some(only)) => only,
                (None, None) => lit(true),
            }
        }
    }
}

fn aggregate_frame(
    frame: DataFrame,
    group_by: &[(String, NeededColumn)],
    items: &[AggregateItem],
    max_rows: usize,
) -> Result<DataFrame, DataFusionError> {
    let mut keys = vec![ident(COL_ORGANISATION)];
    let mut key_names = vec![COL_ORGANISATION.to_string()];
    for (alias, column) in group_by {
        let name = column.name();
        keys.push(
            when(ident(&name).is_null(), lit(""))
                .otherwise(text(&name))?
                .alias(alias),
        );
        key_names.push(alias.clone());
    }
    let aggregates = items
        .iter()
        .map(aggregate_expression)
        .collect::<Result<Vec<_>, _>>()?;
    let mut shown: Vec<Expr> = key_names.iter().map(ident).collect();
    for item in items {
        shown.push(shown_aggregate(item)?);
    }
    let order = key_names.iter().map(|name| ident(name).sort(true, true));
    frame
        .aggregate(keys, aggregates)?
        .sort(order.collect())?
        .select(shown)?
        .limit(0, Some(max_rows))
}

fn aggregate_expression(item: &AggregateItem) -> Result<Expr, DataFusionError> {
    let column = || {
        item.column
            .as_ref()
            .map(|c| ident(c.name()))
            .ok_or_else(|| DataFusionError::Plan("aggregation without a field".into()))
    };
    let expr = match item.op {
        LakeAggOp::Count => count(lit(1)),
        LakeAggOp::Sum => sum(try_cast(column()?, DataType::Int64)),
        LakeAggOp::Min => min(ordered(item, column()?)?),
        LakeAggOp::Max => max(ordered(item, column()?)?),
        LakeAggOp::ApproxDistinct => approx_distinct(cast(column()?, DataType::Utf8)),
    };
    Ok(expr.alias(&item.alias))
}

/// Numbers compare as numbers, text as text.
fn ordered(item: &AggregateItem, column: Expr) -> Result<Expr, DataFusionError> {
    let numeric = item
        .column
        .as_ref()
        .map(NeededColumn::is_numeric)
        .transpose()
        .map_err(|e| DataFusionError::Plan(e.to_string()))?
        .unwrap_or(false);
    Ok(if numeric {
        column
    } else {
        cast(column, DataType::Utf8)
    })
}

fn shown_aggregate(item: &AggregateItem) -> Result<Expr, DataFusionError> {
    let value = ident(&item.alias);
    let rendered = cast(value.clone(), DataType::Utf8);
    let empty = match item.op {
        LakeAggOp::Sum => "0",
        _ => "",
    };
    let shown = match item.op {
        LakeAggOp::Count | LakeAggOp::ApproxDistinct => rendered,
        LakeAggOp::Sum | LakeAggOp::Min | LakeAggOp::Max => {
            when(value.is_null(), lit(empty)).otherwise(rendered)?
        }
    };
    Ok(shown.alias(&item.alias))
}

fn text(column: &str) -> Expr {
    cast(ident(column), DataType::Utf8)
}

fn like(expr: Expr, pattern: String, case_insensitive: bool) -> Expr {
    Expr::Like(Like::new(
        false,
        Box::new(expr),
        Box::new(lit(pattern)),
        Some(LIKE_ESCAPE),
        case_insensitive,
    ))
}

fn escape_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '%' | '_' | LIKE_ESCAPE) {
            out.push(LIKE_ESCAPE);
        }
        out.push(ch);
    }
    out
}
