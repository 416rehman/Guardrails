// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;

use grdr_crypto::AeadKey;
use grdr_model::CodedError;
use grdr_ports::{BlobPort, LakeRecord, RetentionClass, SingleCtx, TenantCtx, TenantPath};

use crate::crypto::{
    ArchivePayload, archive_seal_domain, day_from_ms, derive_segment_dek, open_envelope, sha256_hex,
};
use crate::schema::lake_sql_err;

pub(super) type PartitionKey = (RetentionClass, String);

/// Archived records of the requested `(class, day)` partitions, with the count of
/// archive segments that could not be read.
#[derive(Default)]
pub(super) struct ArchiveRecords {
    by_partition: BTreeMap<PartitionKey, Vec<LakeRecord>>,
    pub(super) unreadable: usize,
}

struct ArchiveRow {
    object_key: String,
    day: String,
    digest_sha256: String,
}

impl ArchiveRecords {
    pub(super) fn take(&mut self, key: &PartitionKey) -> Vec<LakeRecord> {
        self.by_partition.remove(key).unwrap_or_default()
    }
}

/// Reads every live archive segment of the organisation once and keeps the records
/// that fall in `targets`. A batch can span several days and classes, so the archive
/// segment's own day does not say which partitions it feeds.
pub(super) fn read_archive_records<B: BlobPort>(
    conn: &Connection,
    blobs: &B,
    ctx: &SingleCtx,
    org_kek: &AeadKey,
    targets: &BTreeSet<PartitionKey>,
) -> Result<ArchiveRecords, CodedError> {
    let mut found = ArchiveRecords::default();
    if targets.is_empty() {
        return Ok(found);
    }
    for row in load_archive_rows(conn, ctx.organisation_id().as_str())? {
        let Some(payload) = read_payload(blobs, ctx, org_kek, &row)? else {
            found.unreadable = found.unreadable.saturating_add(1);
            continue;
        };
        for rec in payload.records {
            let key = (rec.retention_class, day_from_ms(rec.observed_time_ms)?);
            if targets.contains(&key) {
                found.by_partition.entry(key).or_default().push(rec);
            }
        }
    }
    Ok(found)
}

fn load_archive_rows(conn: &Connection, org_id: &str) -> Result<Vec<ArchiveRow>, CodedError> {
    let mut stmt = conn
        .prepare(
            "SELECT object_key, day, digest_sha256 FROM lake_archive_segments
             WHERE organisation_id = ?1 AND logical_deleted_at_ms IS NULL
             ORDER BY object_key",
        )
        .map_err(lake_sql_err)?;
    stmt.query_map(rusqlite::params![org_id], |r| {
        Ok(ArchiveRow {
            object_key: r.get(0)?,
            day: r.get(1)?,
            digest_sha256: r.get(2)?,
        })
    })
    .map_err(lake_sql_err)?
    .collect::<Result<_, _>>()
    .map_err(lake_sql_err)
}

/// `None` when the archive segment is missing or fails its digest, seal or format check;
/// the caller counts it. Object-store failures still return an error.
fn read_payload<B: BlobPort>(
    blobs: &B,
    ctx: &SingleCtx,
    org_kek: &AeadKey,
    row: &ArchiveRow,
) -> Result<Option<ArchivePayload>, CodedError> {
    let path = TenantPath::parse(ctx, &row.object_key)?;
    let Some(blob) = blobs.get(&TenantCtx::Single(ctx.clone()), &path)? else {
        return Ok(None);
    };
    if sha256_hex(&blob.bytes) != row.digest_sha256 {
        return Ok(None);
    }
    let org_id = ctx.organisation_id();
    let (_, dek) = derive_segment_dek(org_kek, org_id, "archive", &row.day);
    let Ok(plain) = open_envelope(
        &dek,
        archive_seal_domain(),
        &[org_id.as_str(), "archive", &row.day, &row.object_key],
        &blob.bytes,
    ) else {
        return Ok(None);
    };
    Ok(serde_json::from_slice(&plain).ok())
}
