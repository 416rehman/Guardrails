// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use rusqlite::Connection;

use grdr_crypto::{AeadKey, SigningKeypair};
use grdr_model::CodedError;
use grdr_ports::{BlobPort, CODE_LAKE_IO, FencingToken, LakeBatch, OrgId, SingleCtx, TenantCtx};

use crate::compaction::read_daily_put_stats;
use crate::export_scan::{ExportScanPage, ExportScanRange, ExportScanSource};
use crate::fence::check_and_advance_fence;
use crate::key_slot::live_kek;
use crate::local_kek::LocalLakeKek;
use crate::manifest_verify::{
    daily_agg_rows_conn, export_segment_as_par1_conn, verify_manifest_chain_conn,
};
use crate::rebuild::{LakeRebuildResult, rebuild_oversized_segments};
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

/// Appended batches not yet flushed, per organisation. Queries share them by reference count.
pub(crate) type TailBatches = BTreeMap<String, Vec<PendingTailBatch>>;

pub struct LakeStore<B: BlobPort> {
    pub(crate) blobs: B,
    catalogue: Mutex<Connection>,
    memtable: Mutex<TailBatches>,
    // Lock order across the crate: org_kek -> catalogue -> memtable.
    pub(crate) org_kek: RwLock<Option<AeadKey>>,
    pub(crate) bounds: SegmentBounds,
    pub(crate) pitr_lag_ms: i64,
    pub(crate) signing_key: Option<SigningKeypair>,
    trusted_manifest_keys: Vec<[u8; 32]>,
    pub(crate) key_lease: Mutex<Option<File>>,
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
        let kek_slot = self.kek_slot()?;
        let org_kek = live_kek(&kek_slot)?;
        let conn = self.lock_cat()?;
        ExportScanSource {
            conn: &conn,
            blobs: &self.blobs,
            org_kek,
            bounds: &self.bounds,
        }
        .scan(ctx, range)
    }
}

impl<B: BlobPort> LakeStore<B> {
    pub fn open_with_local_key(
        catalogue_path: &Path,
        blobs: B,
        key: &LocalLakeKek,
    ) -> Result<Self, CodedError> {
        let (key, lease) = key.load()?;
        let store = Self::open(catalogue_path, blobs, key)?;
        if let Ok(mut guard) = store.key_lease.lock() {
            *guard = Some(lease);
        }
        Ok(store)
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
            memtable: Mutex::new(BTreeMap::new()),
            org_kek: RwLock::new(Some(org_kek)),
            bounds: SegmentBounds::from_embedded_limits()?,
            pitr_lag_ms: DEFAULT_PITR_LAG_MS,
            signing_key: None,
            trusted_manifest_keys: Vec::new(),
            key_lease: Mutex::new(None),
        })
    }

    pub fn open_in_memory(blobs: B, org_kek: AeadKey) -> Result<Self, CodedError> {
        let mut conn = Connection::open_in_memory().map_err(lake_sql_err)?;
        configure_and_migrate_catalogue(&mut conn)?;
        Ok(Self {
            blobs,
            catalogue: Mutex::new(conn),
            memtable: Mutex::new(BTreeMap::new()),
            org_kek: RwLock::new(Some(org_kek)),
            bounds: SegmentBounds::from_embedded_limits()?,
            pitr_lag_ms: DEFAULT_PITR_LAG_MS,
            signing_key: None,
            trusted_manifest_keys: Vec::new(),
            key_lease: Mutex::new(None),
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
        let kek_slot = self.kek_slot()?;
        let org_kek = live_kek(&kek_slot)?;
        let mut conn = self.lock_cat()?;
        check_and_advance_fence(&conn, ctx.organisation_id(), fence)?;
        rebuild_oversized_segments(&mut conn, &self.blobs, org_kek, ctx, &self.bounds, now_ms)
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
        let kek_slot = self.kek_slot()?;
        let org_kek = live_kek(&kek_slot)?;
        let conn = self.lock_cat()?;
        export_segment_as_par1_conn(
            &conn,
            &self.blobs,
            org_kek,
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

    pub(crate) fn lock_mem(&self) -> Result<MutexGuard<'_, TailBatches>, CodedError> {
        self.memtable.lock().map_err(|_| {
            CodedError::new(
                CODE_LAKE_IO,
                "Lake memtable mutex poisoned.",
                "Restart storage subsystem.",
            )
        })
    }
}
