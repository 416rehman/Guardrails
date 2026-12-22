// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::sync::Arc;

use rusqlite::OptionalExtension;

use grdr_model::CodedError;
use grdr_ports::{
    BlobPort, ErasureReceipt, EventsPort, FencingToken, LakeBatch, LakeCompactionResult,
    LakeFlushResult, LakeManifest, LakeQueryIr, LakeQueryResult, LegalHold, LegalHoldRequest,
    SingleCtx, TenantCtx,
};

use crate::crypto::{SessionKeyLookup, ensure_session_key, seal_content_fields};
use crate::erasure::{
    ErasureRequest, erase_session_records, place_hold_record, release_hold_record,
};
use crate::fence::check_and_advance_fence;
use crate::flush::{FlushContext, flush_org_batches, json_io_err};
use crate::key_slot::live_kek;
use crate::query::run_lake_query;
use crate::retention::run_retention_and_compaction;
use crate::schema::lake_sql_err;
use crate::store::{LakeStore, PendingTailBatch};

impl<B: BlobPort + Sync> EventsPort for LakeStore<B> {
    fn append(
        &self,
        ctx: &SingleCtx,
        fence: FencingToken,
        batch: &LakeBatch,
    ) -> Result<u64, CodedError> {
        let org_id = ctx.organisation_id();
        let kek_slot = self.kek_slot()?;
        let org_kek = live_kek(&kek_slot)?;
        let conn = self.lock_cat()?;
        check_and_advance_fence(&conn, org_id, fence)?;

        let mut sealed_batch = batch.clone();
        for rec in &mut sealed_batch.records {
            if rec.content_fields.is_empty() {
                continue;
            }
            match ensure_session_key(
                &conn,
                org_kek,
                org_id,
                &rec.root_session_id,
                rec.received_at_ms,
            )? {
                SessionKeyLookup::Active(session_key) => {
                    rec.content_fields = seal_content_fields(
                        &session_key,
                        org_id,
                        &rec.event_id,
                        &rec.content_fields,
                    )?;
                }
                SessionKeyLookup::Destroyed | SessionKeyLookup::Missing => {
                    rec.content_fields.clear();
                }
            }
        }
        drop(conn);

        let count = u64::try_from(sealed_batch.records.len()).unwrap_or(u64::MAX);
        let mut mem = self.lock_mem()?;
        mem.entry(org_id.as_str().to_string())
            .or_default()
            .push(PendingTailBatch {
                batch: Arc::new(sealed_batch),
                archive_reduced: false,
                archive_digest: None,
                erased_sessions: BTreeSet::new(),
            });
        Ok(count)
    }

    fn flush(
        &self,
        ctx: &SingleCtx,
        fence: FencingToken,
        due_before_ms: i64,
        now_ms: i64,
    ) -> Result<LakeFlushResult, CodedError> {
        let org_id = ctx.organisation_id();
        let kek_slot = self.kek_slot()?;
        let org_kek = live_kek(&kek_slot)?;
        let mut conn = self.lock_cat()?;
        let (snapshot_seq, manifest_seq) = check_and_advance_fence(&conn, org_id, fence)?;

        let due_batches = {
            let mem = self.lock_mem()?;
            mem.get(org_id.as_str())
                .map(|batches| {
                    batches
                        .iter()
                        .filter(|p| {
                            p.batch
                                .records
                                .iter()
                                .map(|r| r.received_at_ms)
                                .max()
                                .unwrap_or(now_ms)
                                <= due_before_ms
                        })
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };

        if due_batches.is_empty() {
            return Ok(LakeFlushResult {
                organisation_id: org_id.clone(),
                snapshot_id: snapshot_seq,
                committed_through: None,
                segments_written: 0,
                archive_segments_written: 0,
                rows_flushed: 0,
                manifest_seq: if manifest_seq == 0 {
                    None
                } else {
                    Some(manifest_seq)
                },
            });
        }

        let flushed_keys: BTreeSet<(u32, u64, String)> = due_batches
            .iter()
            .map(|p| (p.batch.partition, p.batch.bus_offset, p.batch.lane.clone()))
            .collect();

        let res = flush_org_batches(
            &mut conn,
            &self.blobs,
            org_kek,
            ctx,
            FlushContext {
                fence,
                snapshot_seq,
                manifest_seq,
                now_ms,
                signing_key: self.signing_key.as_ref(),
                bounds: &self.bounds,
            },
            &due_batches,
        )?;

        let mut mem = self.lock_mem()?;
        if let Some(org_batches) = mem.get_mut(org_id.as_str()) {
            org_batches.retain(|p| {
                !flushed_keys.contains(&(
                    p.batch.partition,
                    p.batch.bus_offset,
                    p.batch.lane.clone(),
                ))
            });
        }
        Ok(res)
    }

    fn execute_query_ir(
        &self,
        ctx: &TenantCtx,
        query: &LakeQueryIr,
    ) -> Result<LakeQueryResult, CodedError> {
        run_lake_query(self, ctx, query)
    }

    fn place_hold(
        &self,
        ctx: &SingleCtx,
        hold: &LegalHoldRequest,
    ) -> Result<LegalHold, CodedError> {
        let conn = self.lock_cat()?;
        place_hold_record(&conn, ctx, hold)
    }

    fn release_hold(
        &self,
        ctx: &SingleCtx,
        hold_id: &str,
        now_ms: i64,
    ) -> Result<LegalHold, CodedError> {
        let conn = self.lock_cat()?;
        release_hold_record(&conn, ctx, hold_id, now_ms)
    }

    fn erase_session(
        &self,
        ctx: &SingleCtx,
        root_session_id: &str,
        reason: &str,
        now_ms: i64,
    ) -> Result<ErasureReceipt, CodedError> {
        let kek_slot = self.kek_slot()?;
        let org_kek = live_kek(&kek_slot)?;
        let mut conn = self.lock_cat()?;
        let mut mem = self.lock_mem()?;
        let org_mem = mem.get_mut(ctx.organisation_id().as_str());
        erase_session_records(
            &mut conn,
            &self.blobs,
            org_kek,
            &self.bounds,
            org_mem,
            ErasureRequest {
                ctx,
                root_session_id,
                reason,
                now_ms,
            },
        )
    }

    fn compact_and_retain(
        &self,
        ctx: &SingleCtx,
        fence: FencingToken,
        now_ms: i64,
    ) -> Result<LakeCompactionResult, CodedError> {
        let kek_slot = self.kek_slot()?;
        let org_kek = live_kek(&kek_slot)?;
        let mut conn = self.lock_cat()?;
        check_and_advance_fence(&conn, ctx.organisation_id(), fence)?;
        run_retention_and_compaction(
            &mut conn,
            &self.blobs,
            org_kek,
            &self.bounds,
            ctx,
            now_ms,
            self.pitr_lag_ms,
        )
    }

    fn manifest(&self, ctx: &TenantCtx) -> Result<Option<LakeManifest>, CodedError> {
        let conn = self.lock_cat()?;
        let mut latest: Option<LakeManifest> = None;
        for org_id in ctx.organisation_ids() {
            let row: Option<(i64, Option<String>, String, String, i64, String)> = conn
                .query_row(
                    "SELECT manifest_seq, prev_manifest_digest, manifest_digest, object_key, created_at_ms, entries_json
                     FROM lake_manifests WHERE organisation_id = ?1
                     ORDER BY manifest_seq DESC LIMIT 1",
                    rusqlite::params![org_id.as_str()],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .optional()
                .map_err(lake_sql_err)?;
            if let Some((seq, prev, digest, obj_key, created_at_ms, entries_json)) = row {
                let manifest = LakeManifest {
                    organisation_id: org_id.clone(),
                    manifest_seq: u64::try_from(seq).unwrap_or(0),
                    prev_manifest_digest: prev,
                    manifest_digest: digest,
                    object_key: obj_key,
                    created_at_ms,
                    entries: serde_json::from_str(&entries_json).map_err(json_io_err)?,
                };
                if latest
                    .as_ref()
                    .is_none_or(|cur| manifest.created_at_ms >= cur.created_at_ms)
                {
                    latest = Some(manifest);
                }
            }
        }
        Ok(latest)
    }
}
