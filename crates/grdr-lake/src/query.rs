// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::thread::ScopedJoinHandle;

use arrow::record_batch::RecordBatch;

use grdr_model::CodedError;
use grdr_ports::{BlobPort, CODE_LAKE_IO, LakeCoverage, LakeQueryIr, LakeQueryResult, TenantCtx};

use crate::key_slot::live_kek;
use crate::query_content::ContentOpener;
use crate::query_engine::run_plan;
use crate::query_policy::validate_query_content_policy;
use crate::query_rows::answer_rows;
use crate::query_scan::{OrgScan, Scan, ScanCounters};
use crate::query_segments::plan_segments;
use crate::query_shape::QueryShape;
use crate::store::LakeStore;

struct Outcome {
    batches: Vec<RecordBatch>,
    counters: ScanCounters,
}

/// Answers a query without holding a store lock while objects are read.
///
/// The tail and the catalogue are snapshotted under brief locks, tail first: a flush that commits
/// in between shows its rows in both, and the scan drops the copies the segment would repeat,
/// where the opposite order could lose them.
pub(crate) fn run_lake_query<B: BlobPort + Sync>(
    store: &LakeStore<B>,
    ctx: &TenantCtx,
    query: &LakeQueryIr,
) -> Result<LakeQueryResult, CodedError> {
    validate_query_content_policy(query)?;
    let shape = QueryShape::for_query(query, store.bounds())?;
    let scans = snapshot(store, ctx, &shape)?;
    let kek_slot = store.kek_slot()?;
    let org_kek = live_kek(&kek_slot)?;
    let opener = shape
        .wants_content()
        .then(|| ContentOpener::new(store.catalogue(), org_kek));
    let outcome = execute(store, ctx, org_kek, &shape, scans, opener.as_ref())?;
    let answer = answer_rows(&outcome.batches, &shape, ctx, opener.as_ref())?;
    Ok(LakeQueryResult {
        rows: answer.rows,
        coverage: LakeCoverage::Complete,
        next_cursor: answer.next_cursor,
        scanned_segments: outcome.counters.segments,
        scanned_row_groups: outcome.counters.row_groups,
        tail_rows_merged: outcome.counters.tail_rows,
    })
}

fn snapshot<B: BlobPort + Sync>(
    store: &LakeStore<B>,
    ctx: &TenantCtx,
    shape: &QueryShape,
) -> Result<Vec<OrgScan>, CodedError> {
    let tails: Vec<_> = {
        let tail = store.lock_mem()?;
        ctx.organisation_ids()
            .into_iter()
            .map(|org| {
                tail.get(org.as_str())
                    .map(|entries| {
                        entries
                            .iter()
                            .map(|p| std::sync::Arc::clone(&p.batch))
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .collect()
    };
    let conn = store.lock_cat()?;
    ctx.organisation_ids()
        .into_iter()
        .zip(tails)
        .map(|(org, tail)| {
            Ok(OrgScan {
                org_id: org.clone(),
                tail,
                segments: plan_segments(&conn, org, shape)?,
            })
        })
        .collect()
}

fn execute<B: BlobPort + Sync>(
    store: &LakeStore<B>,
    ctx: &TenantCtx,
    org_kek: &grdr_crypto::AeadKey,
    shape: &QueryShape,
    scans: Vec<OrgScan>,
    opener: Option<&ContentOpener<'_>>,
) -> Result<Outcome, CodedError> {
    let schema = shape.needs.schema()?;
    let bounds = store.bounds();
    let (sender, receiver) = tokio::sync::mpsc::channel(bounds.query_prefetch_batches().max(1));
    let scan = Scan {
        blobs: store.blobs(),
        ctx,
        org_kek,
        bounds,
        shape,
        schema: schema.clone(),
        opener,
    };
    std::thread::scope(|scope| {
        let producer = spawn(scope, "grdr-lake-scan", move || scan.run(scans, &sender))?;
        let engine = spawn(scope, "grdr-lake-engine", || {
            run_plan(receiver, shape, schema, bounds)
        })?;
        let batches = joined(engine);
        let counters = joined(producer);
        Ok(Outcome {
            counters: counters?,
            batches: batches?,
        })
    })
}

fn spawn<'scope, 'env, T: Send + 'scope>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    name: &str,
    work: impl FnOnce() -> Result<T, CodedError> + Send + 'scope,
) -> Result<ScopedJoinHandle<'scope, Result<T, CodedError>>, CodedError> {
    std::thread::Builder::new()
        .name(name.to_string())
        .spawn_scoped(scope, work)
        .map_err(|e| {
            CodedError::new(
                CODE_LAKE_IO,
                format!("Failed starting a lake query worker: {e}"),
                "Check the process thread limits.",
            )
        })
}

fn joined<T>(handle: ScopedJoinHandle<'_, Result<T, CodedError>>) -> Result<T, CodedError> {
    handle.join().unwrap_or_else(|_| {
        Err(CodedError::new(
            CODE_LAKE_IO,
            "A lake query worker stopped unexpectedly.",
            "Retry the query; report it if it persists.",
        ))
    })
}
