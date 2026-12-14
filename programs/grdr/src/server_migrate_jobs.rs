// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Jobs move into the cluster database through the job port, and the cluster's fence
//! sequence continues past every fence the embedded install issued: the bus consumer and
//! lake catalogue the migration copies keep those fences and refuse any lower one.

use std::path::Path;

use grdr_crypto::{Sha256Hasher, sha256_hex};
use grdr_jobs::SqliteJobJournal;
use grdr_model::CodedError;
use grdr_ports::{FencingToken, JobExport, JobPort, SingleCtx, TenantCtx};
use grdr_server_config::state_layout::{BUS_FILE, JOBS_FILE, LAKE_CATALOGUE_FILE};

use crate::server_migrate::source::{
    SourceInventory, migrate_sql_err, open_sqlite_readonly, table_exists,
};
use crate::server_migrate::state::{DigestAlgorithm, ParityRecord, planned};

/// Where each copied file keeps the highest fence it has accepted.
const FENCE_COLUMNS: &[(&str, &str, &str)] = &[
    (BUS_FILE, "bus_consumer", "fence"),
    (LAKE_CATALOGUE_FILE, "lake_fencing", "current_fence"),
];

/// Copies every job of the embedded journal into `dst`, or only counts and digests them.
pub(super) fn copy_jobs(src: &Path, dst: Option<&dyn JobPort>) -> Result<ParityRecord, CodedError> {
    let exports = SqliteJobJournal::open_read_only(src)?.export_jobs()?;
    let count = u64::try_from(exports.len()).unwrap_or(u64::MAX);
    let source_digest = digest(&exports)?;
    let Some(dst) = dst else {
        return Ok(planned(JOBS_FILE, count, source_digest));
    };
    let mut copied = Vec::with_capacity(exports.len());
    for export in &exports {
        let ctx = SingleCtx::new(export.job.organisation_id.clone());
        dst.import_job(&ctx, export)?;
        copied.push(read_back(dst, &ctx, export)?);
    }
    let copied: Vec<JobExport> = copied.into_iter().flatten().collect();
    Ok(ParityRecord {
        item: JOBS_FILE.to_string(),
        digest_algorithm: DigestAlgorithm::Sha256,
        source_count: count,
        target_count: u64::try_from(copied.len()).unwrap_or(u64::MAX),
        source_digest,
        target_digest: digest(&copied)?,
    })
}

/// The highest fence anything in the source issued or accepted.
pub(super) fn fence_floor(inventory: &SourceInventory) -> Result<FencingToken, CodedError> {
    let mut floor = match inventory.path_of(JOBS_FILE) {
        Some(jobs) => SqliteJobJournal::open_read_only(jobs)?.fence_high_water()?,
        None => FencingToken::new(0),
    };
    for (file, table, column) in FENCE_COLUMNS {
        let Some(path) = inventory.path_of(file) else {
            continue;
        };
        let conn = open_sqlite_readonly(path)?;
        if !table_exists(&conn, table)? {
            continue;
        }
        let high: i64 = conn
            .query_row(
                &format!("SELECT COALESCE(MAX(\"{column}\"), 0) FROM \"{table}\""),
                [],
                |r| r.get(0),
            )
            .map_err(migrate_sql_err)?;
        floor = floor.max(FencingToken::new(u64::try_from(high).unwrap_or(0)));
    }
    Ok(floor)
}

fn read_back(
    dst: &dyn JobPort,
    ctx: &SingleCtx,
    export: &JobExport,
) -> Result<Option<JobExport>, CodedError> {
    let read = TenantCtx::Single(ctx.clone());
    let Some(job) = dst.get_job(&read, &export.job.id)? else {
        return Ok(None);
    };
    let mut steps = Vec::with_capacity(export.steps.len());
    for step in &export.steps {
        if let Some(copied) = dst.get_step(&read, &job.id, step.step_index)? {
            steps.push(copied);
        }
    }
    Ok(Some(JobExport { job, steps }))
}

/// A digest over every job and its steps that ignores the order they were listed in.
fn digest(exports: &[JobExport]) -> Result<String, CodedError> {
    let mut rows = Vec::with_capacity(exports.len());
    for export in exports {
        let encoded = serde_json::to_vec(export).map_err(|e| {
            crate::server_migrate::state::io_err(format!("Failed encoding a job: {e}"))
        })?;
        rows.push(sha256_hex(&encoded));
    }
    rows.sort();
    let mut hasher = Sha256Hasher::new();
    for row in &rows {
        hasher.update(row.as_bytes());
    }
    Ok(hasher.finalize_hex())
}
