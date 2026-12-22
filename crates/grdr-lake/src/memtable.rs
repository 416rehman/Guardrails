// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use grdr_model::CodedError;
use grdr_ports::{CODE_LAKE_IO, CODE_LAKE_MEMTABLE_FULL, LakeBatch};
use grdr_schema::limits::load_embedded_limits;

const RECORD_OVERHEAD_BYTES: u64 = 256;

/// Whether a pending batch still holds raw wire archive bytes or was reduced before flush.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArchiveState {
    Raw,
    Reduced { digest: [u8; 32] },
}

/// Unflushed batch plus erasure metadata captured before raw archive bytes are cleared.
#[derive(Debug, Clone)]
pub(crate) struct PendingTailBatch {
    pub(crate) batch: Arc<LakeBatch>,
    pub(crate) archive: ArchiveState,
    pub(crate) erased_sessions: BTreeSet<String>,
}

/// Rows appended to the lake but not yet flushed. Nothing here is durable: the bus is.
#[derive(Debug, Default)]
pub(crate) struct Memtable {
    batches: BTreeMap<String, Vec<PendingTailBatch>>,
    bytes: BTreeMap<String, u64>,
    appended_heads: BTreeMap<(String, u32, String), u64>,
    total_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemtableStats {
    pub bytes: u64,
    pub batches: usize,
    pub oldest_received_ms: Option<i64>,
}

/// The batches a flush takes and the bus offset per partition they make durable.
pub(crate) struct FlushSelection {
    pub(crate) batches: Vec<PendingTailBatch>,
    pub(crate) checkpoints: BTreeMap<u32, u64>,
}

pub(crate) type BatchKey = (u32, u64, String);

pub(crate) enum AppendDisposition {
    Buffered,
    AlreadyBuffered,
}

impl Memtable {
    pub(crate) fn get(&self, org: &str) -> Option<&[PendingTailBatch]> {
        self.batches.get(org).map(Vec::as_slice)
    }

    pub(crate) fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Buffers a batch unless the same `(partition, lane, offset)` or an earlier one was
    /// already buffered for the organisation; a store replays bus messages in offset order.
    pub(crate) fn push(
        &mut self,
        org: &str,
        pending: PendingTailBatch,
        budget_bytes: u64,
    ) -> Result<AppendDisposition, CodedError> {
        let head_key = (
            org.to_string(),
            pending.batch.partition,
            pending.batch.lane.clone(),
        );
        let position = pending.batch.bus_offset;
        if self
            .appended_heads
            .get(&head_key)
            .is_some_and(|head| position <= *head)
        {
            return Ok(AppendDisposition::AlreadyBuffered);
        }
        let size = pending_bytes(&pending);
        if size > budget_bytes {
            return Err(CodedError::new(
                CODE_LAKE_MEMTABLE_FULL,
                "Single lake batch exceeds memtable budget.",
                "Increase server.lake.memtable_budget_bytes or reduce batch size.",
            ));
        }
        let next_total = self.total_bytes.checked_add(size).ok_or_else(|| {
            CodedError::new(
                CODE_LAKE_MEMTABLE_FULL,
                "Lake memtable is at capacity and cannot accept this batch right now.",
                "Flush the lake before appending more batches.",
            )
        })?;
        if next_total > budget_bytes {
            return Err(CodedError::new(
                CODE_LAKE_MEMTABLE_FULL,
                "Lake memtable is at capacity and cannot accept this batch right now.",
                "Flush the lake before appending more batches.",
            ));
        }
        let org_bytes = self.bytes.entry(org.to_string()).or_insert(0);
        let next_org = org_bytes.checked_add(size).ok_or_else(|| {
            CodedError::new(
                CODE_LAKE_MEMTABLE_FULL,
                "Lake memtable is at capacity and cannot accept this batch right now.",
                "Flush the lake before appending more batches.",
            )
        })?;
        self.total_bytes = next_total;
        *org_bytes = next_org;
        self.appended_heads.insert(head_key, position);
        self.batches
            .entry(org.to_string())
            .or_default()
            .push(pending);
        Ok(AppendDisposition::Buffered)
    }

    pub(crate) fn stats(&self, org: &str) -> MemtableStats {
        let batches = self.batches.get(org).map_or(&[][..], Vec::as_slice);
        MemtableStats {
            bytes: self.bytes.get(org).copied().unwrap_or(0),
            batches: batches.len(),
            oldest_received_ms: batches
                .iter()
                .filter_map(|p| batch_received_ms(&p.batch))
                .min(),
        }
    }

    /// Selects the batches received at or before `due_before_ms`. A partition's checkpoint
    /// is the greatest selected offset below every batch of that partition left behind, so
    /// committing the bus to it never skips a row that is still only in memory.
    pub(crate) fn select_due(&self, org: &str, due_before_ms: i64, now_ms: i64) -> FlushSelection {
        let mut selected = Vec::new();
        let mut first_left: BTreeMap<u32, u64> = BTreeMap::new();
        for pending in self.batches.get(org).map_or(&[][..], Vec::as_slice) {
            if batch_received_ms(&pending.batch).unwrap_or(now_ms) <= due_before_ms {
                selected.push(pending.clone());
            } else {
                let left = first_left
                    .entry(pending.batch.partition)
                    .or_insert(pending.batch.bus_offset);
                *left = (*left).min(pending.batch.bus_offset);
            }
        }
        let mut checkpoints: BTreeMap<u32, u64> = BTreeMap::new();
        for pending in &selected {
            let batch = &pending.batch;
            if first_left
                .get(&batch.partition)
                .is_some_and(|left| batch.bus_offset >= *left)
            {
                continue;
            }
            let cp = checkpoints
                .entry(batch.partition)
                .or_insert(batch.bus_offset);
            *cp = (*cp).max(batch.bus_offset);
        }
        FlushSelection {
            batches: selected,
            checkpoints,
        }
    }

    pub(crate) fn drop_flushed(&mut self, org: &str, flushed: &BTreeSet<BatchKey>) {
        if let Some(batches) = self.batches.get_mut(org) {
            batches.retain(|p| !flushed.contains(&batch_key(&p.batch)));
            if batches.is_empty() {
                self.batches.remove(org);
            }
        }
        self.recount(org);
    }

    pub(crate) fn org_batches_mut(&mut self, org: &str) -> Option<&mut Vec<PendingTailBatch>> {
        self.batches.get_mut(org)
    }

    /// Recomputes an organisation's byte count and total after in-place erasure rewrites.
    pub(crate) fn recount(&mut self, org: &str) {
        match self.batches.get(org) {
            Some(batches) if !batches.is_empty() => {
                let new_bytes = batches
                    .iter()
                    .map(pending_bytes)
                    .fold(0u64, u64::saturating_add);
                self.bytes.insert(org.to_string(), new_bytes);
            }
            _ => {
                self.batches.remove(org);
                self.bytes.remove(org);
            }
        }
        self.total_bytes = self.bytes.values().copied().fold(0u64, u64::saturating_add);
    }
}

pub(crate) fn embedded_memtable_budget_bytes() -> Result<u64, CodedError> {
    load_embedded_limits()
        .map(|cfg| cfg.server.lake.memtable_budget_bytes)
        .map_err(|e| {
            CodedError::new(
                CODE_LAKE_IO,
                format!("Failed loading embedded limits config: {e}"),
                "Verify embedded contracts/limits.toml configuration.",
            )
        })
}

pub(crate) fn batch_key(batch: &LakeBatch) -> BatchKey {
    (batch.partition, batch.bus_offset, batch.lane.clone())
}

fn batch_received_ms(batch: &LakeBatch) -> Option<i64> {
    batch.records.iter().map(|r| r.received_at_ms).max()
}

fn pending_bytes(pending: &PendingTailBatch) -> u64 {
    let erased = pending
        .erased_sessions
        .iter()
        .map(|s| u64::try_from(s.len()).unwrap_or(u64::MAX))
        .fold(0u64, u64::saturating_add);
    batch_bytes(&pending.batch).saturating_add(erased)
}

fn batch_bytes(batch: &LakeBatch) -> u64 {
    let archive = u64::try_from(batch.archive_bytes.len()).unwrap_or(u64::MAX);
    batch
        .records
        .iter()
        .map(|rec| {
            let strings = [
                &rec.event_id,
                &rec.device_id,
                &rec.lane,
                &rec.category,
                &rec.root_session_id,
                &rec.session_id,
            ]
            .iter()
            .map(|s| s.len())
            .chain(rec.tool_call_id.iter().map(String::len))
            .chain(
                rec.fields
                    .iter()
                    .map(|(k, v)| k.len().saturating_add(v.len())),
            )
            .chain(
                rec.content_fields
                    .iter()
                    .map(|(k, v)| k.len().saturating_add(v.len())),
            )
            .chain(
                rec.observables
                    .iter()
                    .map(|o| o.observable_type.len().saturating_add(o.value.len())),
            )
            .fold(0usize, usize::saturating_add);
            u64::try_from(strings)
                .unwrap_or(u64::MAX)
                .saturating_add(RECORD_OVERHEAD_BYTES)
        })
        .fold(archive, u64::saturating_add)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use grdr_ports::{CODE_LAKE_MEMTABLE_FULL, LakeBatch, LakeRecord, RetentionClass};

    use super::{AppendDisposition, ArchiveState, Memtable, PendingTailBatch, batch_key};

    fn wrap(batch: LakeBatch) -> PendingTailBatch {
        PendingTailBatch {
            batch: Arc::new(batch),
            archive: ArchiveState::Raw,
            erased_sessions: BTreeSet::new(),
        }
    }

    fn batch(offset: u64, received_at_ms: i64) -> LakeBatch {
        LakeBatch {
            partition: 0,
            bus_offset: offset,
            lane: "decision".into(),
            records: vec![LakeRecord {
                event_id: format!("evt-{offset}"),
                device_id: "dev-1".into(),
                epoch: 1,
                lane: "decision".into(),
                seq: offset,
                retention_class: RetentionClass::Decision,
                category: "decision".into(),
                root_session_id: "sess-1".into(),
                session_id: "sess-1".into(),
                tool_call_id: None,
                observed_time_ms: received_at_ms,
                monotonic_ns: offset,
                received_at_ms,
                schema_rev: 1,
                fields: BTreeMap::new(),
                content_fields: BTreeMap::new(),
                observables: Vec::new(),
            }],
            archive_bytes: vec![0u8; 64],
        }
    }

    #[test]
    fn replayed_offsets_are_buffered_once() {
        let mut mem = Memtable::default();
        assert!(matches!(
            mem.push("org", wrap(batch(1, 10)), u64::MAX).unwrap(),
            AppendDisposition::Buffered
        ));
        assert!(matches!(
            mem.push("org", wrap(batch(1, 10)), u64::MAX).unwrap(),
            AppendDisposition::AlreadyBuffered
        ));
        assert!(matches!(
            mem.push("org", wrap(batch(0, 10)), u64::MAX).unwrap(),
            AppendDisposition::AlreadyBuffered
        ));
        let mut other_lane = batch(1, 10);
        other_lane.lane = "evidence".into();
        assert!(matches!(
            mem.push("org", wrap(other_lane), u64::MAX).unwrap(),
            AppendDisposition::Buffered
        ));
        assert_eq!(mem.stats("org").batches, 2);
    }

    #[test]
    fn a_full_memtable_refuses_appends_until_flushed() {
        let mut mem = Memtable::default();
        let one = super::batch_bytes(&batch(0, 10));
        mem.push("org", wrap(batch(0, 10)), one).unwrap();
        let Err(err) = mem.push("org", wrap(batch(1, 10)), one) else {
            panic!("append over budget accepted");
        };
        assert_eq!(err.code, CODE_LAKE_MEMTABLE_FULL);
        assert!(!err.message.contains(&one.to_string()));
        let flushed = mem
            .select_due("org", 10, 10)
            .batches
            .iter()
            .map(|p| batch_key(&p.batch))
            .collect();
        mem.drop_flushed("org", &flushed);
        assert_eq!(mem.total_bytes(), 0);
        assert!(mem.batches.is_empty());
        assert!(mem.bytes.is_empty());
        mem.push("org", wrap(batch(1, 10)), one).unwrap();
    }

    #[test]
    fn append_rejects_when_batch_alone_or_sum_exceeds_budget() {
        let mut mem = Memtable::default();
        let first = batch(0, 10);
        let first_bytes = super::batch_bytes(&first);
        let Err(single_err) = mem.push("org", wrap(first.clone()), first_bytes.saturating_sub(1))
        else {
            panic!("single batch over budget accepted");
        };
        assert_eq!(single_err.code, CODE_LAKE_MEMTABLE_FULL);
        assert!(!single_err.message.contains(&first_bytes.to_string()));
        assert_eq!(mem.total_bytes(), 0);

        let tight_budget = first_bytes.saturating_add(10);
        mem.push("org", wrap(first), tight_budget).unwrap();
        let Err(sum_err) = mem.push("org", wrap(batch(1, 10)), tight_budget) else {
            panic!("sum over budget accepted");
        };
        assert_eq!(sum_err.code, CODE_LAKE_MEMTABLE_FULL);
        assert!(!sum_err.message.contains(&first_bytes.to_string()));
        assert_eq!(mem.total_bytes(), first_bytes);
    }

    #[test]
    fn checkpoint_stops_below_the_first_batch_left_in_memory() {
        let mut mem = Memtable::default();
        mem.push("org", wrap(batch(0, 10)), u64::MAX).unwrap();
        mem.push("org", wrap(batch(1, 50)), u64::MAX).unwrap();
        mem.push("org", wrap(batch(2, 20)), u64::MAX).unwrap();
        let selection = mem.select_due("org", 30, 60);
        assert_eq!(selection.batches.len(), 2);
        assert_eq!(selection.checkpoints.get(&0).copied(), Some(0));
        let all = mem.select_due("org", 60, 60);
        assert_eq!(all.checkpoints.get(&0).copied(), Some(2));
        assert_eq!(mem.stats("org").oldest_received_ms, Some(10));
    }
}
