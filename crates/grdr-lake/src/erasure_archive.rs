// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use rusqlite::Connection;

use grdr_crypto::AeadKey;
use grdr_model::CodedError;
use grdr_ports::{BlobPort, CODE_LAKE_IO, SingleCtx, TenantCtx, TenantPath};

use crate::archive::{ArchiveEntry, decode_archive, encode_archive};
use crate::crypto::{derive_segment_dek, sha256_hex};
use crate::schema::lake_sql_err;
use crate::segment_bounds::SegmentBounds;
use crate::segment_check::verify_blob_digest;
use crate::segment_crypto::ObjectKeys;

pub(crate) struct ArchiveSegmentRow {
    pub(crate) object_key: String,
    pub(crate) day: String,
    pub(crate) sessions_json: String,
    pub(crate) digest_sha256: String,
}

pub(crate) struct PreparedArchive {
    pub(crate) object_key: String,
    pub(crate) day: String,
    pub(crate) entries: Vec<ArchiveEntry>,
}

pub(crate) struct ArchiveReducer<'a, B> {
    pub(crate) blobs: &'a B,
    pub(crate) org_kek: &'a AeadKey,
    pub(crate) bounds: &'a SegmentBounds,
    pub(crate) ctx: &'a SingleCtx,
}

pub(crate) fn load_archive_rows(
    conn: &Connection,
    org_id: &str,
) -> Result<Vec<ArchiveSegmentRow>, CodedError> {
    let mut stmt = conn
        .prepare(
            "SELECT object_key, day, root_session_ids_json, digest_sha256
             FROM lake_archive_segments WHERE organisation_id = ?1",
        )
        .map_err(lake_sql_err)?;
    let rows = stmt
        .query_map(rusqlite::params![org_id], |row| {
            Ok(ArchiveSegmentRow {
                object_key: row.get(0)?,
                day: row.get(1)?,
                sessions_json: row.get(2)?,
                digest_sha256: row.get(3)?,
            })
        })
        .map_err(lake_sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(lake_sql_err)?;
    Ok(rows)
}

pub(crate) fn load_verified_archive_entries<B: BlobPort>(
    blobs: &B,
    org_kek: &AeadKey,
    ctx: &SingleCtx,
    read_ctx: &TenantCtx,
    object_key: &str,
    day: &str,
    expected_digest: &str,
) -> Result<Vec<ArchiveEntry>, CodedError> {
    let path = TenantPath::parse(ctx, object_key)?;
    let Some(obj) = blobs.get(read_ctx, &path)? else {
        return Err(CodedError::new(
            CODE_LAKE_IO,
            format!("Archive segment `{object_key}` missing during erasure reduction."),
            "Verify object store integrity.",
        ));
    };
    verify_blob_digest(&obj.bytes, expected_digest, object_key)?;
    let org_id = ctx.organisation_id();
    let (key_id, arch_dek) = derive_segment_dek(org_kek, org_id, "archive", day);
    let keys = ObjectKeys {
        org_id,
        class_label: "archive",
        day,
        data_key_id: &key_id,
        rel_key: object_key,
        day_dek: &arch_dek,
    };
    decode_archive(&keys, obj.bytes)
}

pub(crate) fn reduce_archive_entries<B: BlobPort>(
    reducer: ArchiveReducer<'_, B>,
    prepared: PreparedArchive,
    root_session_id: &str,
) -> Result<Option<(String, String)>, CodedError> {
    let ArchiveReducer {
        blobs,
        org_kek,
        bounds,
        ctx,
    } = reducer;
    let mut changed = false;
    let mut reduced = Vec::with_capacity(prepared.entries.len());
    for entry in prepared.entries {
        if entry.covers_session(root_session_id) {
            let (entry, entry_changed) = entry.reduced_for_session(root_session_id)?;
            changed |= entry_changed;
            reduced.push(entry);
        } else {
            reduced.push(entry);
        }
    }
    if !changed {
        return Ok(None);
    }
    let path = TenantPath::parse(ctx, &prepared.object_key)?;
    let org_id = ctx.organisation_id();
    let (key_id, arch_dek) = derive_segment_dek(org_kek, org_id, "archive", &prepared.day);
    let keys = ObjectKeys {
        org_id,
        class_label: "archive",
        day: &prepared.day,
        data_key_id: &key_id,
        rel_key: &prepared.object_key,
        day_dek: &arch_dek,
    };
    let sealed = encode_archive(&keys, bounds, &reduced)?;
    blobs.put(ctx, &path, &sealed)?;
    Ok(Some((prepared.object_key, sha256_hex(&sealed))))
}
