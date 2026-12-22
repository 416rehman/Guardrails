// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rusqlite::{Connection, OptionalExtension};
use uuid::Uuid;

use grdr_crypto::{AeadKey, SigningKeypair};
use grdr_model::CodedError;
use grdr_ports::{
    BlobPort, CODE_LAKE_IO, FencingToken, LakeFlushResult, LakeManifest, LakeManifestEntry,
    LakeRecord, OrgId, RetentionClass, SingleCtx, TenantPath,
};

use crate::archive::{ArchiveEntry, encode_archive};
use crate::compaction::{record_daily_data_objects, reserve_daily_puts};
use crate::crypto::{day_from_ms, derive_segment_dek, sha256_hex};
use crate::manifest_verify::manifest_sig_message;
use crate::memtable::{ArchiveState, PendingTailBatch};
use crate::schema::lake_sql_err;
use crate::segment_bounds::SegmentBounds;
use crate::segment_catalogue::insert_segment_rows;
use crate::segment_crypto::ObjectKeys;
use crate::segment_split::{
    SealedSegment, SegmentOrigin, SegmentSealer, order_segment_records, seal_bounded_segments,
};

const MS_PER_DAY: i64 = 86_400_000;
const MAX_BACKDATE_MS: i64 = 30 * MS_PER_DAY;

pub(crate) struct FlushContext<'a> {
    pub(crate) fence: FencingToken,
    pub(crate) snapshot_seq: u64,
    pub(crate) manifest_seq: u64,
    pub(crate) now_ms: i64,
    pub(crate) signing_key: Option<&'a SigningKeypair>,
    pub(crate) bounds: &'a SegmentBounds,
    pub(crate) checkpoints: &'a BTreeMap<u32, u64>,
}

struct ManifestMeta<'a> {
    prev_digest: Option<&'a str>,
    manifest_digest: &'a str,
    manifest_key: &'a str,
    entries_json: &'a str,
    signature_b64: Option<&'a str>,
    signer_pubkey_b64: Option<&'a str>,
}

/// The batches of one lane and day that share an archive object.
#[derive(Default)]
struct ArchiveGroup {
    sessions: BTreeSet<String>,
    entries: Vec<ArchiveEntry>,
}

struct ArchiveInsert {
    arch_key: String,
    lane: String,
    day: String,
    sessions: Vec<String>,
    digest: String,
}

pub(crate) fn clamp_observed_ms(observed_ms: i64, received_at_ms: i64) -> i64 {
    let min_ms = received_at_ms.saturating_sub(MAX_BACKDATE_MS).max(0);
    let max_ms = received_at_ms.saturating_add(MS_PER_DAY);
    observed_ms.clamp(min_ms, max_ms)
}

pub(crate) fn flush_org_batches<B: BlobPort>(
    conn: &mut Connection,
    blobs: &B,
    org_kek: &AeadKey,
    ctx: &SingleCtx,
    mut flush_ctx: FlushContext<'_>,
    due_batches: &[PendingTailBatch],
) -> Result<LakeFlushResult, CodedError> {
    let org_id = ctx.organisation_id();
    let validated_checkpoints = validate_checkpoints(flush_ctx.checkpoints)?;
    let committed_through = flush_ctx.checkpoints.values().copied().max();
    let mut grouped: BTreeMap<(RetentionClass, String), Vec<LakeRecord>> = BTreeMap::new();
    let mut archive_groups: BTreeMap<(String, String), ArchiveGroup> = BTreeMap::new();
    let mut planned_puts: BTreeMap<String, u64> = BTreeMap::new();
    let mut rows_flushed = 0usize;

    for pending in due_batches {
        let batch = &pending.batch;
        let mut archive_sessions = BTreeSet::new();
        let mut archive_day: Option<String> = None;
        let is_reduced = matches!(pending.archive, ArchiveState::Reduced { .. });
        let keep_archive = !batch.archive_bytes.is_empty() || is_reduced;
        let mut batch_records = if keep_archive {
            Vec::with_capacity(batch.records.len())
        } else {
            Vec::new()
        };
        for source in &batch.records {
            let mut rec = source.clone();
            rec.observed_time_ms = clamp_observed_ms(rec.observed_time_ms, rec.received_at_ms);
            let day = day_from_ms(rec.observed_time_ms)?;
            let keep_record =
                keep_archive && !pending.erased_sessions.contains(&rec.root_session_id);
            if keep_record {
                archive_day = Some(match archive_day {
                    Some(cur) if cur >= day => cur,
                    _ => day.clone(),
                });
                archive_sessions.insert(rec.root_session_id.clone());
                batch_records.push(rec.clone());
            }
            rows_flushed = rows_flushed.saturating_add(1);
            grouped
                .entry((rec.retention_class, day))
                .or_default()
                .push(rec);
        }
        if keep_archive && (!is_reduced || !batch_records.is_empty()) {
            let archive_day = match archive_day {
                Some(day) => day,
                None => day_from_ms(flush_ctx.now_ms)?,
            };
            // Store both raw batch bytes (unless reduced pre-flush) and clamped records so lost
            // segments can be rebuilt without resurrecting erased sessions.
            let records_json = serde_json::to_vec(&batch_records).map_err(json_io_err)?;
            let entry = match pending.archive {
                ArchiveState::Reduced { digest } => ArchiveEntry::reduced_received(
                    batch.bus_offset,
                    archive_sessions.iter().cloned().collect(),
                    digest,
                    records_json,
                ),
                ArchiveState::Raw => ArchiveEntry::received(
                    batch.bus_offset,
                    archive_sessions.iter().cloned().collect(),
                    batch.archive_bytes.clone(),
                    records_json,
                ),
            };
            let group = archive_groups
                .entry((batch.lane.clone(), archive_day))
                .or_default();
            group.sessions.extend(archive_sessions);
            group.entries.push(entry);
        }
    }

    let mut archive_uploads = Vec::with_capacity(archive_groups.len());
    for ((lane, archive_day), group) in archive_groups {
        let arch_key = format!(
            "class=archive/lane={lane}/day={archive_day}/{}.seg",
            Uuid::now_v7().simple()
        );
        let (key_id, arch_dek) = derive_segment_dek(org_kek, org_id, "archive", &archive_day);
        let keys = ObjectKeys {
            org_id,
            class_label: "archive",
            day: &archive_day,
            data_key_id: &key_id,
            rel_key: &arch_key,
            day_dek: &arch_dek,
        };
        let sealed_bytes = encode_archive(&keys, flush_ctx.bounds, &group.entries)?;
        let count = planned_puts.entry(archive_day.clone()).or_insert(0);
        *count = count.saturating_add(1);
        let row = ArchiveInsert {
            arch_key,
            lane,
            day: archive_day,
            sessions: group.sessions.into_iter().collect(),
            digest: sha256_hex(&sealed_bytes),
        };
        archive_uploads.push((row, sealed_bytes));
    }

    let mut manifest_entries = Vec::new();
    let mut segment_uploads: Vec<SealedSegment> = Vec::new();
    for ((class, day), mut records) in grouped {
        order_segment_records(&mut records);
        let sealer = SegmentSealer {
            org_id,
            org_kek,
            class,
            day: &day,
            origin: SegmentOrigin::Flush,
        };
        for seg in seal_bounded_segments(&sealer, flush_ctx.bounds, records)? {
            flush_ctx.snapshot_seq = flush_ctx.snapshot_seq.saturating_add(1);
            let count = planned_puts.entry(day.clone()).or_insert(0);
            *count = count.saturating_add(1);
            manifest_entries.push(LakeManifestEntry {
                object_key: seg.object_key.clone(),
                retention_class: class,
                day: day.clone(),
                row_count: seg.row_count(),
                size_bytes: seg.size_bytes,
                digest_sha256: seg.digest.clone(),
                schema_rev: 1,
                data_key_id: seg.data_key_id.clone(),
            });
            segment_uploads.push(seg);
        }
    }

    flush_ctx.manifest_seq = flush_ctx.manifest_seq.saturating_add(1);
    let prev_digest: Option<String> = conn
        .query_row(
            "SELECT manifest_digest FROM lake_manifests
             WHERE organisation_id = ?1 ORDER BY manifest_seq DESC LIMIT 1",
            rusqlite::params![org_id.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(lake_sql_err)?;
    let entries_json = serde_json::to_string(&manifest_entries).map_err(json_io_err)?;
    let manifest_chain_material = format!(
        "{}:{}:{}:{}:{}",
        org_id.as_str(),
        flush_ctx.manifest_seq,
        prev_digest.as_deref().unwrap_or("genesis"),
        flush_ctx.now_ms,
        entries_json
    );
    let manifest_digest = sha256_hex(manifest_chain_material.as_bytes());
    let manifest_key = format!("class=manifest/seq-{}.json", flush_ctx.manifest_seq);
    let manifest_obj = LakeManifest {
        organisation_id: org_id.clone(),
        manifest_seq: flush_ctx.manifest_seq,
        prev_manifest_digest: prev_digest.clone(),
        manifest_digest: manifest_digest.clone(),
        object_key: manifest_key.clone(),
        created_at_ms: flush_ctx.now_ms,
        entries: manifest_entries,
    };
    let manifest_bytes = serde_json::to_vec(&manifest_obj).map_err(json_io_err)?;
    let manifest_day = day_from_ms(flush_ctx.now_ms)?;
    let manifest_puts = planned_puts.entry(manifest_day).or_insert(0);
    *manifest_puts = manifest_puts.saturating_add(1);

    reserve_daily_puts(conn, org_id, &planned_puts)?;

    let mut archive_rows = Vec::with_capacity(archive_uploads.len());
    for (row, sealed_bytes) in archive_uploads {
        let tenant_path = TenantPath::parse(ctx, &row.arch_key)?;
        blobs.put(ctx, &tenant_path, &sealed_bytes)?;
        archive_rows.push(row);
    }

    for seg in &segment_uploads {
        let tenant_path = TenantPath::parse(ctx, &seg.object_key)?;
        blobs.put(ctx, &tenant_path, &seg.bytes)?;
    }

    // Manifest JSON holds metadata only (keys, counts, digests, timestamps) and stays
    // plaintext for external audit and hash-chain verification; segments and archives are
    // sealed with the lake KEK.
    blobs.put(
        ctx,
        &TenantPath::parse(ctx, &manifest_key)?,
        &manifest_bytes,
    )?;

    let (signature_b64, signer_pubkey_b64) = match flush_ctx.signing_key {
        Some(kp) => {
            let sig_msg = manifest_sig_message(&manifest_digest);
            let sig = kp.sign_ed25519_raw(&sig_msg);
            (
                Some(B64.encode(sig)),
                Some(B64.encode(kp.public_key_bytes())),
            )
        }
        None => (None, None),
    };

    let segments_written = segment_uploads.len();
    let archive_segments_written = archive_rows.len();
    let meta = ManifestMeta {
        prev_digest: prev_digest.as_deref(),
        manifest_digest: &manifest_digest,
        manifest_key: &manifest_key,
        entries_json: &entries_json,
        signature_b64: signature_b64.as_deref(),
        signer_pubkey_b64: signer_pubkey_b64.as_deref(),
    };
    commit_flush_tx(
        conn,
        org_id,
        &flush_ctx,
        &meta,
        &validated_checkpoints,
        archive_rows,
        segment_uploads,
    )?;

    Ok(LakeFlushResult {
        organisation_id: org_id.clone(),
        snapshot_id: flush_ctx.snapshot_seq,
        committed_through,
        segments_written,
        archive_segments_written,
        rows_flushed,
        manifest_seq: Some(flush_ctx.manifest_seq),
    })
}

fn validate_checkpoints(
    checkpoints: &BTreeMap<u32, u64>,
) -> Result<BTreeMap<u32, i64>, CodedError> {
    let mut validated = BTreeMap::new();
    for (&partition, &offset) in checkpoints {
        let offset_i64 = i64::try_from(offset).map_err(|_| {
            CodedError::new(
                CODE_LAKE_IO,
                format!("Lake bus checkpoint offset {offset} exceeds i64::MAX."),
                "Keep bus offsets within signed 64-bit bounds.",
            )
        })?;
        validated.insert(partition, offset_i64);
    }
    Ok(validated)
}

fn commit_flush_tx(
    conn: &mut Connection,
    org_id: &OrgId,
    flush_ctx: &FlushContext<'_>,
    meta: &ManifestMeta<'_>,
    checkpoints: &BTreeMap<u32, i64>,
    archive_rows: Vec<ArchiveInsert>,
    segment_uploads: Vec<SealedSegment>,
) -> Result<(), CodedError> {
    let tx = conn.transaction().map_err(lake_sql_err)?;
    for arch in archive_rows {
        let sess_json = serde_json::to_string(&arch.sessions).map_err(json_io_err)?;
        tx.execute(
            "INSERT INTO lake_archive_segments (
                organisation_id, object_key, lane, day, root_session_ids_json, digest_sha256,
                reduced_at_ms, logical_deleted_at_ms, physical_deleted_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, NULL)",
            rusqlite::params![
                org_id.as_str(),
                arch.arch_key,
                arch.lane,
                arch.day,
                sess_json,
                arch.digest
            ],
        )
        .map_err(lake_sql_err)?;
    }

    for seg in segment_uploads {
        record_daily_data_objects(&tx, org_id, &seg.day, 1)?;
        insert_segment_rows(
            &tx,
            org_id,
            &seg,
            i64::try_from(flush_ctx.fence.value()).unwrap_or(i64::MAX),
        )?;
        let mut events_per_category: BTreeMap<&str, u64> = BTreeMap::new();
        for rec in &seg.records {
            let events = events_per_category
                .entry(rec.category.as_str())
                .or_insert(0);
            *events = events.saturating_add(1);
        }
        for (category, events) in events_per_category {
            tx.execute(
                "INSERT INTO lake_agg_daily (organisation_id, day, retention_class, category, event_count)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(organisation_id, day, retention_class, category)
                 DO UPDATE SET event_count = lake_agg_daily.event_count + excluded.event_count",
                rusqlite::params![
                    org_id.as_str(),
                    seg.day,
                    seg.class.as_str(),
                    category,
                    i64::try_from(events).unwrap_or(i64::MAX)
                ],
            )
            .map_err(lake_sql_err)?;
        }
    }

    tx.execute(
        "INSERT INTO lake_manifests (
            organisation_id, manifest_seq, prev_manifest_digest, manifest_digest,
            object_key, created_at_ms, entries_json, signature_b64, signer_pubkey_b64
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            org_id.as_str(),
            i64::try_from(flush_ctx.manifest_seq).unwrap_or(i64::MAX),
            meta.prev_digest,
            meta.manifest_digest,
            meta.manifest_key,
            flush_ctx.now_ms,
            meta.entries_json,
            meta.signature_b64,
            meta.signer_pubkey_b64
        ],
    )
    .map_err(lake_sql_err)?;
    tx.execute(
        "UPDATE lake_fencing SET snapshot_seq = ?2, manifest_seq = ?3 WHERE organisation_id = ?1",
        rusqlite::params![
            org_id.as_str(),
            i64::try_from(flush_ctx.snapshot_seq).unwrap_or(i64::MAX),
            i64::try_from(flush_ctx.manifest_seq).unwrap_or(i64::MAX)
        ],
    )
    .map_err(lake_sql_err)?;
    for (partition, offset_i64) in checkpoints {
        tx.execute(
            "INSERT INTO lake_bus_checkpoints (organisation_id, partition, committed_through)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(organisation_id, partition) DO UPDATE SET
               committed_through = MAX(lake_bus_checkpoints.committed_through, excluded.committed_through)",
            rusqlite::params![org_id.as_str(), i64::from(*partition), *offset_i64],
        )
        .map_err(lake_sql_err)?;
    }
    tx.commit().map_err(lake_sql_err)?;
    Ok(())
}

/// The bus offset per partition whose rows the lake has committed for the organisation.
pub(crate) fn read_bus_checkpoint(
    conn: &Connection,
    org_id: &OrgId,
    partition: u32,
) -> Result<Option<u64>, CodedError> {
    let value: Option<i64> = conn
        .query_row(
            "SELECT committed_through FROM lake_bus_checkpoints
             WHERE organisation_id = ?1 AND partition = ?2",
            rusqlite::params![org_id.as_str(), i64::from(partition)],
            |row| row.get(0),
        )
        .optional()
        .map_err(lake_sql_err)?;
    Ok(value.and_then(|v| u64::try_from(v).ok()))
}

pub(crate) fn json_io_err(err: serde_json::Error) -> CodedError {
    CodedError::new(
        CODE_LAKE_IO,
        format!("Lake JSON encoding error: {err}"),
        "Inspect lake batch record payloads.",
    )
}
