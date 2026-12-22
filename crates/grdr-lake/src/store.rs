// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use rusqlite::Connection;

use grdr_crypto::{AeadKey, SigningKeypair};
use grdr_model::CodedError;
use grdr_ports::{
    BlobPort, CODE_LAKE_IO, ErasureReceipt, EventsPort, FencingToken, LakeBatch,
    LakeCompactionResult, LakeFlushResult, LakeManifest, LakeQueryIr, LakeQueryResult, LegalHold,
    LegalHoldRequest, OrgId, SingleCtx, TenantCtx,
};

use crate::compaction::read_daily_put_stats;
use crate::crypto::{
    SessionKeyLookup, ensure_session_key, seal_content_fields, session_key_destroyed,
};
use crate::erasure::{
    ErasureRequest, erase_session_records, place_hold_record, release_hold_record,
};
use crate::export_scan::{ExportScanPage, ExportScanRange, ExportScanSource};
use crate::fence::check_and_advance_fence;
use crate::flush::{FlushContext, flush_org_batches, read_bus_checkpoint};
use crate::manifest_verify::{
    daily_agg_rows_conn, export_segment_as_par1_conn, latest_manifest_conn,
    verify_manifest_chain_conn,
};
use crate::memtable::{
    AppendDisposition, Memtable, MemtableStats, batch_key, embedded_memtable_budget_bytes,
};
use crate::query::run_lake_query;
use crate::rebuild::{LakeRebuildResult, rebuild_oversized_segments};
use crate::retention::run_retention_and_compaction;
use crate::schema::{configure_and_migrate_catalogue, lake_sql_err};
use crate::segment_bounds::SegmentBounds;

const DEFAULT_PITR_LAG_MS: i64 = 7 * 86_400_000;

/// Unflushed batch plus erasure metadata captured before raw archive bytes are cleared.
#[derive(Debug, Clone)]
pub(crate) struct PendingTailBatch {
    pub(crate) batch: Arc<LakeBatch>,
    pub(crate) archive_reduced: bool,
    pub(crate) archive_digest: Option<[u8; 32]>,
    pub(crate) erased_sessions: BTreeSet<String>,
}

pub struct LakeStore<B: BlobPort> {
    blobs: B,
    catalogue: Mutex<Connection>,
    memtable: Mutex<Memtable>,
    memtable_budget_bytes: u64,
    org_kek: AeadKey,
    bounds: SegmentBounds,
    pitr_lag_ms: i64,
    signing_key: Option<SigningKeypair>,
    trusted_manifest_keys: Vec<[u8; 32]>,
}

impl<B: BlobPort + std::fmt::Debug> std::fmt::Debug for LakeStore<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LakeStore")
            .field("blobs", &self.blobs)
            .field("pitr_lag_ms", &self.pitr_lag_ms)
            .field(
                "signing_key",
                &self.signing_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "trusted_manifest_keys_count",
                &self.trusted_manifest_keys.len(),
            )
            .finish_non_exhaustive()
    }
}

impl<B: BlobPort + Sync> LakeStore<B> {
    /// Pages through committed metadata for a single organisation. A cursor disambiguates
    /// sequences reused by different devices, epochs or lanes.
    pub fn scan_export_range(
        &self,
        ctx: &SingleCtx,
        range: &ExportScanRange,
    ) -> Result<ExportScanPage, CodedError> {
        let conn = self.lock_cat()?;
        ExportScanSource {
            conn: &conn,
            blobs: &self.blobs,
            org_kek: &self.org_kek,
            bounds: &self.bounds,
        }
        .scan(ctx, range)
    }

    pub fn open(catalogue_path: &Path, blobs: B, org_kek: AeadKey) -> Result<Self, CodedError> {
        if let Some(parent) = catalogue_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                CodedError::new(
                    CODE_LAKE_IO,
                    format!(
                        "Failed creating lake catalogue dir {}: {e}",
                        parent.display()
                    ),
                    "Verify write permissions in data directory.",
                )
            })?;
        }
        let mut conn = Connection::open(catalogue_path).map_err(lake_sql_err)?;
        configure_and_migrate_catalogue(&mut conn)?;
        Ok(Self {
            blobs,
            catalogue: Mutex::new(conn),
            memtable: Mutex::new(Memtable::default()),
            memtable_budget_bytes: embedded_memtable_budget_bytes()?,
            org_kek,
            bounds: SegmentBounds::from_embedded_limits()?,
            pitr_lag_ms: DEFAULT_PITR_LAG_MS,
            signing_key: None,
            trusted_manifest_keys: Vec::new(),
        })
    }

    pub fn open_in_memory(blobs: B, org_kek: AeadKey) -> Result<Self, CodedError> {
        let mut conn = Connection::open_in_memory().map_err(lake_sql_err)?;
        configure_and_migrate_catalogue(&mut conn)?;
        Ok(Self {
            blobs,
            catalogue: Mutex::new(conn),
            memtable: Mutex::new(Memtable::default()),
            memtable_budget_bytes: embedded_memtable_budget_bytes()?,
            org_kek,
            bounds: SegmentBounds::from_embedded_limits()?,
            pitr_lag_ms: DEFAULT_PITR_LAG_MS,
            signing_key: None,
            trusted_manifest_keys: Vec::new(),
        })
    }

    pub fn with_pitr_lag_ms(mut self, pitr_lag_ms: i64) -> Self {
        self.pitr_lag_ms = pitr_lag_ms.max(0);
        self
    }

    pub fn with_signing_key(mut self, signing_key: SigningKeypair) -> Self {
        let pk = signing_key.public_key_bytes();
        if !self.trusted_manifest_keys.contains(&pk) {
            self.trusted_manifest_keys.push(pk);
        }
        self.signing_key = Some(signing_key);
        self
    }

    pub fn with_trusted_manifest_keys(mut self, keys: Vec<[u8; 32]>) -> Self {
        for pk in keys {
            if !self.trusted_manifest_keys.contains(&pk) {
                self.trusted_manifest_keys.push(pk);
            }
        }
        self
    }

    pub fn set_memtable_budget_bytes(&mut self, budget_bytes: u64) {
        self.memtable_budget_bytes = budget_bytes;
    }

    pub fn memtable_budget_bytes(&self) -> u64 {
        self.memtable_budget_bytes
    }

    pub fn memtable_total_bytes(&self) -> Result<u64, CodedError> {
        Ok(self.lock_mem()?.total_bytes())
    }

    pub fn memtable_stats(&self, ctx: &SingleCtx) -> Result<MemtableStats, CodedError> {
        Ok(self.lock_mem()?.stats(ctx.organisation_id().as_str()))
    }

    /// The greatest bus offset of `partition` whose rows a committed flush holds.
    pub fn committed_bus_offset(
        &self,
        ctx: &SingleCtx,
        partition: u32,
    ) -> Result<Option<u64>, CodedError> {
        let conn = self.lock_cat()?;
        read_bus_checkpoint(&conn, ctx.organisation_id(), partition)
    }

    #[cfg(test)]
    pub(crate) fn with_segment_bounds(mut self, bounds: SegmentBounds) -> Self {
        self.bounds = bounds;
        self
    }

    pub fn blobs(&self) -> &B {
        &self.blobs
    }

    /// Rewrites every segment above the row or byte bound into bounded segments.
    pub fn rebuild_oversized_segments(
        &self,
        ctx: &SingleCtx,
        fence: FencingToken,
        now_ms: i64,
    ) -> Result<LakeRebuildResult, CodedError> {
        let mut conn = self.lock_cat()?;
        check_and_advance_fence(&conn, ctx.organisation_id(), fence)?;
        rebuild_oversized_segments(
            &mut conn,
            &self.blobs,
            &self.org_kek,
            ctx,
            &self.bounds,
            now_ms,
        )
    }

    pub fn daily_put_stats(&self, ctx: &SingleCtx, day: &str) -> Result<(u64, u64), CodedError> {
        let conn = self.lock_cat()?;
        read_daily_put_stats(&conn, ctx.organisation_id(), day)
    }

    pub fn daily_agg_rows(
        &self,
        ctx: &SingleCtx,
        day: &str,
    ) -> Result<Vec<(String, String, u64)>, CodedError> {
        let conn = self.lock_cat()?;
        daily_agg_rows_conn(&conn, ctx.organisation_id(), day)
    }

    pub fn export_segment_as_par1(
        &self,
        ctx: &TenantCtx,
        org_id: &OrgId,
        object_key: &str,
    ) -> Result<Vec<u8>, CodedError> {
        let conn = self.lock_cat()?;
        export_segment_as_par1_conn(
            &conn,
            &self.blobs,
            &self.org_kek,
            &self.bounds,
            ctx,
            org_id,
            object_key,
        )
    }

    pub fn verify_manifest_chain(&self, ctx: &TenantCtx) -> Result<usize, CodedError> {
        let conn = self.lock_cat()?;
        verify_manifest_chain_conn(&conn, ctx, &self.trusted_manifest_keys)
    }

    pub fn verify_manifest_chain_with_keys(
        &self,
        ctx: &TenantCtx,
        trusted_pubkeys: &[[u8; 32]],
    ) -> Result<usize, CodedError> {
        let conn = self.lock_cat()?;
        verify_manifest_chain_conn(&conn, ctx, trusted_pubkeys)
    }

    pub(crate) fn org_kek(&self) -> &AeadKey {
        &self.org_kek
    }

    pub(crate) fn bounds(&self) -> &SegmentBounds {
        &self.bounds
    }

    pub(crate) fn catalogue(&self) -> &Mutex<Connection> {
        &self.catalogue
    }

    pub(crate) fn lock_cat(&self) -> Result<MutexGuard<'_, Connection>, CodedError> {
        self.catalogue.lock().map_err(|_| {
            CodedError::new(
                CODE_LAKE_IO,
                "Lake catalogue mutex poisoned.",
                "Restart storage subsystem.",
            )
        })
    }

    pub(crate) fn lock_mem(&self) -> Result<MutexGuard<'_, Memtable>, CodedError> {
        self.memtable.lock().map_err(|_| {
            CodedError::new(
                CODE_LAKE_IO,
                "Lake memtable mutex poisoned.",
                "Restart storage subsystem.",
            )
        })
    }
}

impl<B: BlobPort + Sync> EventsPort for LakeStore<B> {
    fn append(
        &self,
        ctx: &SingleCtx,
        fence: FencingToken,
        batch: &LakeBatch,
    ) -> Result<u64, CodedError> {
        let org_id = ctx.organisation_id();
        let conn = self.lock_cat()?;
        check_and_advance_fence(&conn, org_id, fence)?;
        if read_bus_checkpoint(&conn, org_id, batch.partition)?
            .is_some_and(|durable| batch.bus_offset <= durable)
        {
            return Ok(0);
        }

        let mut sealed_batch = batch.clone();
        let mut touches_erased_session = false;
        for rec in &mut sealed_batch.records {
            if rec.content_fields.is_empty() {
                touches_erased_session |=
                    session_key_destroyed(&conn, org_id, &rec.root_session_id)?;
                continue;
            }
            match ensure_session_key(
                &conn,
                &self.org_kek,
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
                SessionKeyLookup::Destroyed => {
                    rec.content_fields.clear();
                    touches_erased_session = true;
                }
                SessionKeyLookup::Missing => rec.content_fields.clear(),
            }
        }
        // A replayed batch of an erased session must not bring its raw bytes back.
        if touches_erased_session {
            sealed_batch.archive_bytes.clear();
        }

        let count = u64::try_from(sealed_batch.records.len()).unwrap_or(u64::MAX);
        // The catalogue stays locked until the batch is buffered, so an erasure cannot land
        // between the key check above and the push and miss this batch.
        let mut mem = self.lock_mem()?;
        let disposition = mem.push(org_id.as_str(), sealed_batch, self.memtable_budget_bytes)?;
        drop(mem);
        drop(conn);
        match disposition {
            AppendDisposition::Buffered => Ok(count),
            AppendDisposition::AlreadyBuffered => Ok(0),
        }
    }

    fn flush(
        &self,
        ctx: &SingleCtx,
        fence: FencingToken,
        due_before_ms: i64,
        now_ms: i64,
    ) -> Result<LakeFlushResult, CodedError> {
        let org_id = ctx.organisation_id();
        let mut conn = self.lock_cat()?;
        let (snapshot_seq, manifest_seq) = check_and_advance_fence(&conn, org_id, fence)?;

        let selection = self
            .lock_mem()?
            .select_due(org_id.as_str(), due_before_ms, now_ms);

        if selection.batches.is_empty() {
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

        let flushed_keys: BTreeSet<_> = selection
            .batches
            .iter()
            .map(|p| batch_key(&p.batch))
            .collect();

        let res = flush_org_batches(
            &mut conn,
            &self.blobs,
            &self.org_kek,
            ctx,
            FlushContext {
                fence,
                snapshot_seq,
                manifest_seq,
                now_ms,
                signing_key: self.signing_key.as_ref(),
                bounds: &self.bounds,
                checkpoints: &selection.checkpoints,
            },
            &selection.batches,
        )?;

        self.lock_mem()?
            .drop_flushed(org_id.as_str(), &flushed_keys);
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
        let mut conn = self.lock_cat()?;
        let mut mem = self.lock_mem()?;
        let org = ctx.organisation_id().as_str();
        let receipt = erase_session_records(
            &mut conn,
            &self.blobs,
            &self.org_kek,
            &self.bounds,
            mem.org_batches_mut(org),
            ErasureRequest {
                ctx,
                root_session_id,
                reason,
                now_ms,
            },
        );
        mem.recount(org);
        receipt
    }

    fn compact_and_retain(
        &self,
        ctx: &SingleCtx,
        fence: FencingToken,
        now_ms: i64,
    ) -> Result<LakeCompactionResult, CodedError> {
        let mut conn = self.lock_cat()?;
        check_and_advance_fence(&conn, ctx.organisation_id(), fence)?;
        run_retention_and_compaction(
            &mut conn,
            &self.blobs,
            &self.org_kek,
            &self.bounds,
            ctx,
            now_ms,
            self.pitr_lag_ms,
        )
    }

    fn manifest(&self, ctx: &TenantCtx) -> Result<Option<LakeManifest>, CodedError> {
        let conn = self.lock_cat()?;
        latest_manifest_conn(&conn, ctx)
    }
}
