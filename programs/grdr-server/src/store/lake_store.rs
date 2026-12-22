// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::MutexGuard;
use std::sync::atomic::Ordering;

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{
    CODE_LAKE_MEMTABLE_FULL, ErasureReceipt, EventsPort, FencingToken, LakeCompactionResult,
    LakeFlushResult, LakeManifest, LakeQueryIr, LakeQueryResult, LegalHold, LegalHoldRequest,
    OrgId, TenantCtx,
};

use super::lake_records::lake_batch_from_payload;
use super::{
    CODE_STORE_WRITER_STANDBY, EVENTS_STREAM, EmbeddedStorage, STORE_CONSUMER_GROUP,
    STORE_PARTITION, WriterLease,
};
use crate::store::lake_task::{LakeHealthReport, LakeSchedule, StoreActivity, StoreCycleOutcome};

/// The store task's position: the last bus offset it buffered into the memtable.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StoreCursor {
    buffered_through: Option<u64>,
}

impl EmbeddedStorage {
    /// One pass of the store task: buffer the bus tail, flush when due, then compact when due.
    /// A failure is recorded for health and retried on the next pass; the bus keeps the data.
    pub(crate) fn run_store_cycle(&self, now_ms: i64) {
        let outcome = self.store_cycle(now_ms).unwrap_or_else(|err| {
            tracing::error!(code = %err.code, message = %err.message, "lake store cycle failed");
            if let Err(lag_err) = self.refresh_pending() {
                tracing::warn!(code = %lag_err.code, "bus lag refresh failed after cycle error");
            }
            StoreCycleOutcome::Failed {
                at_ms: now_ms,
                code: err.code,
            }
        });
        match self.lock_activity() {
            Ok(mut activity) => activity.last_cycle = outcome,
            Err(err) => tracing::error!(code = %err.code, "lake store activity unavailable"),
        }
    }

    fn store_cycle(&self, now_ms: i64) -> Result<StoreCycleOutcome, CodedError> {
        let mut cursor = self.lock_cursor()?;
        let Some(fence) = self.writer_fence()? else {
            return Ok(StoreCycleOutcome::Standby { at_ms: now_ms });
        };
        self.consume_events(&mut cursor, fence, now_ms, false)?;
        let stats = self.lake.memtable_stats(&self.org_ctx)?;
        if self
            .schedule
            .flush_due(stats.bytes, stats.oldest_received_ms, now_ms)
        {
            self.flush_and_commit(fence, now_ms)?;
        }
        self.refresh_pending()?;
        drop(cursor);
        if self.compaction_due(now_ms)? {
            self.compact_lake(now_ms)?;
        }
        Ok(StoreCycleOutcome::Succeeded { at_ms: now_ms })
    }

    /// Due once per organisation-day after its scheduled start; a failed or contended attempt
    /// waits out the retry backoff instead of repeating on every store pass.
    fn compaction_due(&self, now_ms: i64) -> Result<bool, CodedError> {
        let org = self.org_ctx.organisation_id().as_str();
        let due_at = self.schedule.compaction_due_at(org, now_ms);
        let activity = self.lock_activity()?;
        let done = activity
            .last_compaction_ms
            .get(org)
            .is_some_and(|ran| *ran >= due_at);
        let backing_off = activity
            .compaction_attempt_ms
            .get(org)
            .is_some_and(|tried| {
                now_ms.saturating_sub(*tried) < self.schedule.compaction_retry_backoff_ms
            });
        Ok(now_ms >= due_at && !done && !backing_off)
    }

    /// Buffers bus messages after the furthest durable or buffered offset until the bus is
    /// drained or the memtable reaches the flush trigger. When `drain_all` is true, hitting the
    /// trigger flushes and keeps draining until the bus tail is empty.
    fn consume_events(
        &self,
        cursor: &mut StoreCursor,
        fence: FencingToken,
        now_ms: i64,
        drain_all: bool,
    ) -> Result<(), CodedError> {
        let read_ctx = TenantCtx::Single(self.org_ctx.clone());
        let mut flushed_for_room = false;
        loop {
            let after = [
                cursor.buffered_through,
                self.lake
                    .committed_bus_offset(&self.org_ctx, STORE_PARTITION)?,
            ]
            .into_iter()
            .flatten()
            .max();
            let messages = self.bus.fetch(
                &read_ctx,
                EVENTS_STREAM,
                STORE_PARTITION,
                after,
                self.schedule.fetch_max_messages,
            )?;
            if messages.is_empty() {
                return Ok(());
            }
            let mut memtable_full = false;
            for msg in &messages {
                let device_id = msg.headers.get("device_id").unwrap_or(&msg.key);
                let batch = lake_batch_from_payload(
                    msg.offset,
                    device_id,
                    &msg.payload,
                    msg.appended_at_ms,
                );
                match self.lake.append(&self.org_ctx, fence, &batch) {
                    Ok(_) => {
                        cursor.buffered_through = Some(msg.offset);
                        flushed_for_room = false;
                    }
                    Err(err) if err.code == CODE_LAKE_MEMTABLE_FULL && !flushed_for_room => {
                        memtable_full = true;
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
            if memtable_full {
                self.flush_and_commit(fence, now_ms)?;
                flushed_for_room = true;
                continue;
            }
            let stats = self.lake.memtable_stats(&self.org_ctx)?;
            if stats.bytes >= self.schedule.flush_trigger_bytes {
                if drain_all {
                    self.flush_and_commit(fence, now_ms)?;
                    continue;
                }
                return Ok(());
            }
        }
    }

    /// Flushes every buffered row, then moves the bus offset to what the lake committed.
    fn flush_and_commit(
        &self,
        fence: FencingToken,
        now_ms: i64,
    ) -> Result<LakeFlushResult, CodedError> {
        let result = self.lake.flush(&self.org_ctx, fence, now_ms, now_ms)?;
        self.commit_bus_to_lake()?;
        if result.rows_flushed > 0 {
            self.lock_activity()?.last_flush_ms = Some(now_ms);
            tracing::info!(
                rows = result.rows_flushed,
                segments = result.segments_written,
                archive_segments = result.archive_segments_written,
                committed_through = ?result.committed_through,
                "lake flush committed"
            );
        }
        Ok(result)
    }

    /// The bus offset only ever follows the lake's committed checkpoint (design 20 section 7),
    /// which also repairs a crash between the lake commit and the bus commit. The commit takes
    /// the fence under the writer guard: a lease renewal moves the bus subscription to a new
    /// fence, and only the guard keeps the two in step.
    fn commit_bus_to_lake(&self) -> Result<(), CodedError> {
        let Some(durable) = self
            .lake
            .committed_bus_offset(&self.org_ctx, STORE_PARTITION)?
        else {
            return Ok(());
        };
        if self
            .bus_committed_offset()?
            .is_some_and(|committed| committed >= durable)
        {
            return Ok(());
        }
        let writer = self.lease.lock()?;
        let fence = WriterLease::fence(&writer)?;
        self.bus.commit(
            STORE_CONSUMER_GROUP,
            EVENTS_STREAM,
            STORE_PARTITION,
            durable,
            None,
            fence,
        )
    }

    /// Runs compaction and retention. Only the writer-lease holder runs it, so it is the one
    /// compaction singleton, and the lake rejects a stale fence if the lease changed hands.
    pub(crate) fn compact_lake(
        &self,
        now_ms: i64,
    ) -> Result<Option<LakeCompactionResult>, CodedError> {
        let Some(fence) = self.writer_fence()? else {
            return Ok(None);
        };
        let org = self.org_ctx.organisation_id().as_str().to_string();
        self.lock_activity()?
            .compaction_attempt_ms
            .insert(org.clone(), now_ms);
        let result = self.lake.compact_and_retain(&self.org_ctx, fence, now_ms)?;
        self.lock_activity()?.last_compaction_ms.insert(org, now_ms);
        tracing::info!(
            compacted = result.segments_compacted,
            logically_deleted = result.segments_logically_deleted,
            physically_deleted = result.segments_physically_deleted,
            held = result.segments_held,
            keys_destroyed = result.keys_destroyed,
            "lake compaction and retention ran"
        );
        Ok(Some(result))
    }

    /// Buffers the bus tail and flushes everything buffered, whatever the triggers say.
    pub(crate) fn flush_lake(&self, now_ms: i64) -> Result<LakeFlushResult, CodedError> {
        let mut cursor = self.lock_cursor()?;
        let fence = self.claim_store_writer()?;
        self.consume_events(&mut cursor, fence, now_ms, false)?;
        let flushed = self.flush_and_commit(fence, now_ms)?;
        self.refresh_pending()?;
        Ok(flushed)
    }

    pub(crate) fn query_lake(&self, query: &LakeQueryIr) -> Result<LakeQueryResult, CodedError> {
        let read_ctx = TenantCtx::Single(self.org_ctx.clone());
        self.lake.execute_query_ir(&read_ctx, query)
    }

    pub(crate) fn erase_lake_session(
        &self,
        root_session_id: &str,
        reason: &str,
        now_ms: i64,
    ) -> Result<ErasureReceipt, CodedError> {
        let mut cursor = self.lock_cursor()?;
        let fence = self.claim_store_writer()?;
        // Drain the full bus tail (flushing on trigger) so events past the trigger window
        // cannot land after erasure completes.
        self.consume_events(&mut cursor, fence, now_ms, true)?;
        let receipt = self
            .lake
            .erase_session(&self.org_ctx, root_session_id, reason, now_ms)?;
        self.refresh_pending()?;
        Ok(receipt)
    }

    // Embedded lake writes, compaction, and erasure share self.org_ctx until #260
    // migrates them to per-org TenantCtx; namespace hold_id by org_id so holds
    // protect lake segments without colliding across organisations.
    pub(crate) fn place_lake_hold(
        &self,
        org_id: &OrgId,
        hold: &LegalHoldRequest,
    ) -> Result<LegalHold, CodedError> {
        self.claim_store_writer()?;
        let mut scoped = hold.clone();
        scoped.hold_id = scoped_lake_hold_id(org_id, &hold.hold_id);
        let mut record = self.lake.place_hold(&self.org_ctx, &scoped)?;
        record.organisation_id = org_id.clone();
        record.hold_id = hold.hold_id.clone();
        Ok(record)
    }

    pub(crate) fn release_lake_hold(
        &self,
        org_id: &OrgId,
        hold_id: &str,
        now_ms: i64,
    ) -> Result<LegalHold, CodedError> {
        self.claim_store_writer()?;
        let scoped_id = scoped_lake_hold_id(org_id, hold_id);
        let mut record = self.lake.release_hold(&self.org_ctx, &scoped_id, now_ms)?;
        record.organisation_id = org_id.clone();
        record.hold_id = hold_id.to_owned();
        Ok(record)
    }

    pub(crate) fn lake_manifest(&self) -> Result<Option<LakeManifest>, CodedError> {
        let read_ctx = TenantCtx::Single(self.org_ctx.clone());
        self.lake.manifest(&read_ctx)
    }

    pub(crate) fn lake_health(&self, now_ms: i64) -> Result<LakeHealthReport, CodedError> {
        let stats = self.lake.memtable_stats(&self.org_ctx)?;
        Ok(LakeHealthReport {
            memtable_bytes: self.lake.memtable_total_bytes()?,
            memtable_budget_bytes: self.lake.memtable_budget_bytes(),
            flush_lag_ms: stats
                .oldest_received_ms
                .map_or(0, |oldest| now_ms.saturating_sub(oldest).max(0)),
            bus_pending_messages: self.pending_messages.load(Ordering::Acquire),
            activity: self.lock_activity()?.clone(),
        })
    }

    /// The fence to write the lake with, or `None` while another process holds the lease.
    fn writer_fence(&self) -> Result<Option<FencingToken>, CodedError> {
        match self.claim_store_writer() {
            Ok(fence) => Ok(Some(fence)),
            Err(err) if err.code == CODE_STORE_WRITER_STANDBY => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn bus_committed_offset(&self) -> Result<Option<u64>, CodedError> {
        Ok(self.bus_lag()?.committed_offset)
    }

    /// Re-reads how far the bus is ahead of the lake, so ingest sees the real backlog.
    fn refresh_pending(&self) -> Result<(), CodedError> {
        let pending = self.bus_lag()?.pending_messages;
        self.pending_messages.store(pending, Ordering::Release);
        Ok(())
    }

    fn bus_lag(&self) -> Result<grdr_ports::BusLag, CodedError> {
        let read_ctx = TenantCtx::Single(self.org_ctx.clone());
        self.bus.lag(
            &read_ctx,
            STORE_CONSUMER_GROUP,
            EVENTS_STREAM,
            STORE_PARTITION,
        )
    }

    fn lock_cursor(&self) -> Result<MutexGuard<'_, StoreCursor>, CodedError> {
        self.store_cursor
            .lock()
            .map_err(|_| poisoned("store cursor"))
    }

    fn lock_activity(&self) -> Result<MutexGuard<'_, StoreActivity>, CodedError> {
        self.store_activity
            .lock()
            .map_err(|_| poisoned("store activity"))
    }

    pub(crate) fn schedule(&self) -> &LakeSchedule {
        &self.schedule
    }
}

fn poisoned(what: &str) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("The {what} is unavailable."),
        "Restart the server.",
    )
}

fn scoped_lake_hold_id(org_id: &OrgId, hold_id: &str) -> String {
    format!("{}:{}:{hold_id}", org_id.as_str().len(), org_id.as_str())
}
