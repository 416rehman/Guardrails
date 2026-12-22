// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use jiff::Timestamp;

use grdr_crypto::sha256_digest;
use grdr_model::error::CODE_STORE_IO;
use grdr_model::{CodedError, LakeHealthStatus, ServerHealth};
use grdr_ports::LakeFlushResult;
use grdr_schema::limits::{ServerLakeLimits, load_embedded_limits};

use super::persistence::EmbeddedStorage;
use super::{AppState, CODE_STORE_WRITER_STANDBY};

pub const CODE_INGEST_BACKPRESSURE: &str = "GRDR-STORE-0010";

const MS_PER_SECOND: i64 = 1_000;
const MS_PER_DAY: i64 = 86_400_000;

/// The design 20 section 5.2 store cadence, read from `[server.lake]` in `contracts/limits.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LakeSchedule {
    pub(crate) flush_trigger_bytes: u64,
    pub(crate) flush_max_age_ms: i64,
    pub(crate) poll_interval_ms: u64,
    pub(crate) fetch_max_messages: usize,
    pub(crate) compaction_day_end_delay_ms: i64,
    pub(crate) compaction_spread_ms: i64,
    pub(crate) compaction_retry_backoff_ms: i64,
    pub(crate) ingest_max_store_lag_messages: u64,
    pub(crate) session_history_max_rows: usize,
    pub(crate) session_history_timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StoreCycleOutcome {
    NotRun,
    Succeeded {
        at_ms: i64,
    },
    /// Another replica holds the writer lease; this one consumes, flushes and compacts nothing.
    Standby {
        at_ms: i64,
    },
    Failed {
        at_ms: i64,
        code: String,
    },
}

/// What the store task did last, kept per process for health reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoreActivity {
    pub(crate) last_cycle: StoreCycleOutcome,
    pub(crate) last_flush_ms: Option<i64>,
    pub(crate) last_compaction_ms: BTreeMap<String, i64>,
    pub(crate) compaction_attempt_ms: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LakeHealthReport {
    pub(crate) memtable_bytes: u64,
    pub(crate) memtable_budget_bytes: u64,
    pub(crate) flush_lag_ms: i64,
    pub(crate) bus_pending_messages: u64,
    pub(crate) activity: StoreActivity,
}

impl LakeSchedule {
    pub(crate) fn from_embedded_limits() -> Result<Self, CodedError> {
        let cfg = load_embedded_limits().map_err(|e| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Failed loading embedded limits config: {e}"),
                "Verify embedded contracts/limits.toml configuration.",
            )
        })?;
        Self::from_limits(&cfg.server.lake)
    }

    pub(crate) fn from_limits(lake: &ServerLakeLimits) -> Result<Self, CodedError> {
        Ok(Self {
            flush_trigger_bytes: lake.flush_trigger_bytes,
            flush_max_age_ms: seconds_to_ms("flush_max_age_s", lake.flush_max_age_s)?,
            poll_interval_ms: lake.store_poll_interval_ms,
            fetch_max_messages: usize::try_from(lake.store_fetch_max_messages)
                .map_err(|_| limit_err("store_fetch_max_messages"))?,
            compaction_day_end_delay_ms: seconds_to_ms(
                "compaction_day_end_delay_s",
                lake.compaction_day_end_delay_s,
            )?,
            compaction_spread_ms: seconds_to_ms("compaction_spread_s", lake.compaction_spread_s)?,
            compaction_retry_backoff_ms: seconds_to_ms(
                "compaction_retry_backoff_s",
                lake.compaction_retry_backoff_s,
            )?,
            ingest_max_store_lag_messages: lake.ingest_max_store_lag_messages,
            session_history_max_rows: usize::try_from(lake.session_history_max_rows)
                .map_err(|_| limit_err("session_history_max_rows"))?,
            session_history_timeout: Duration::from_millis(lake.session_history_timeout_ms),
        })
    }

    /// The flush is due at the size trigger or once the oldest buffered row reaches the age trigger.
    pub(crate) fn flush_due(
        &self,
        bytes: u64,
        oldest_received_ms: Option<i64>,
        now_ms: i64,
    ) -> bool {
        bytes >= self.flush_trigger_bytes
            || oldest_received_ms
                .is_some_and(|oldest| now_ms.saturating_sub(oldest) >= self.flush_max_age_ms)
    }

    /// Compaction for the day that just closed starts at day end plus the delay, at the
    /// organisation's phase within the spread (P15), so organisations do not all run at once.
    pub(crate) fn compaction_due_at(&self, organisation_id: &str, now_ms: i64) -> i64 {
        let day_start = now_ms
            .checked_div(MS_PER_DAY)
            .and_then(|d| d.checked_mul(MS_PER_DAY))
            .unwrap_or(0);
        day_start
            .saturating_add(self.compaction_day_end_delay_ms)
            .saturating_add(phase_ms(
                organisation_id,
                "compaction",
                self.compaction_spread_ms,
            ))
    }
}

impl StoreActivity {
    pub(crate) fn new() -> Self {
        Self {
            last_cycle: StoreCycleOutcome::NotRun,
            last_flush_ms: None,
            last_compaction_ms: BTreeMap::new(),
            compaction_attempt_ms: BTreeMap::new(),
        }
    }
}

impl LakeHealthReport {
    /// Degraded when the last store cycle failed, the memtable reached its budget, or the
    /// oldest buffered row is older than two flush intervals.
    pub(crate) fn server_health(&self, schedule: &LakeSchedule) -> ServerHealth {
        let failed = matches!(self.activity.last_cycle, StoreCycleOutcome::Failed { .. });
        let full = self.memtable_bytes >= self.memtable_budget_bytes;
        let stale = self.flush_lag_ms > schedule.flush_max_age_ms.saturating_mul(2);
        if failed || full || stale {
            ServerHealth::Degraded
        } else {
            ServerHealth::Healthy
        }
    }

    /// The aggregate the public health probe reports; it never names an organisation.
    pub(crate) fn status(&self) -> LakeHealthStatus {
        let compactions = &self.activity.last_compaction_ms;
        LakeHealthStatus {
            memtable_bytes: self.memtable_bytes,
            memtable_budget_bytes: self.memtable_budget_bytes,
            flush_lag_ms: u64::try_from(self.flush_lag_ms).unwrap_or(0),
            store_pending_messages: self.bus_pending_messages,
            last_flush_at: self.activity.last_flush_ms.and_then(timestamp_from_ms),
            oldest_compaction_at: compactions
                .values()
                .min()
                .copied()
                .and_then(timestamp_from_ms),
            organisations_compacted: u32::try_from(compactions.len()).unwrap_or(u32::MAX),
            last_error_code: match &self.activity.last_cycle {
                StoreCycleOutcome::Failed { code, .. } => Some(code.clone()),
                StoreCycleOutcome::NotRun
                | StoreCycleOutcome::Succeeded { .. }
                | StoreCycleOutcome::Standby { .. } => None,
            },
        }
    }
}

impl AppState {
    /// Starts the store task that moves the `events` stream into the lake and runs the
    /// scheduled compaction and retention (design 20 sections 5.2 and 5.7).
    pub(crate) fn start_lake_store(&self) {
        let Some(storage) = self.storage.clone() else {
            return;
        };
        let interval = Duration::from_millis(storage.schedule().poll_interval_ms);
        tokio::spawn(run_store_loop(storage, interval));
    }

    /// Overall health and, with a disk-backed lake, the store progress behind it.
    pub(crate) fn health_snapshot(&self, now_ms: i64) -> (ServerHealth, Option<LakeHealthReport>) {
        let Some(storage) = &self.storage else {
            return (ServerHealth::Healthy, None);
        };
        match storage.lake_health(now_ms) {
            Ok(report) => (report.server_health(storage.schedule()), Some(report)),
            Err(err) => {
                tracing::warn!(code = %err.code, "lake health probe failed");
                (ServerHealth::Degraded, None)
            }
        }
    }

    /// Flushes what this replica buffered, so a clean stop leaves no replay work. A replica
    /// on standby buffered nothing and has nothing to flush.
    pub(crate) fn shutdown_lake(&self, now_ms: i64) -> Result<Option<LakeFlushResult>, CodedError> {
        if self.storage.is_none() {
            return Ok(None);
        }
        match self.flush_lake(now_ms) {
            Ok(flushed) => Ok(Some(flushed)),
            Err(err) if err.code == CODE_STORE_WRITER_STANDBY => Ok(None),
            Err(err) => Err(err),
        }
    }
}

async fn run_store_loop(storage: Arc<EmbeddedStorage>, interval: Duration) {
    loop {
        let cycle_storage = Arc::clone(&storage);
        let joined = tokio::task::spawn_blocking(move || {
            cycle_storage.run_store_cycle(Timestamp::now().as_millisecond());
        })
        .await;
        if joined.is_err() {
            tracing::error!(code = CODE_STORE_IO, "lake store cycle task aborted");
        }
        tokio::time::sleep(interval).await;
    }
}

/// The `Retry-After` seconds ingest backpressure sends, from `[server.lake]`.
pub fn ingest_retry_after_s() -> Option<u64> {
    static RETRY_AFTER_S: OnceLock<Option<u64>> = OnceLock::new();
    *RETRY_AFTER_S.get_or_init(|| {
        load_embedded_limits()
            .ok()
            .map(|cfg| cfg.server.lake.ingest_retry_after_s)
    })
}

fn phase_ms(organisation_id: &str, kind: &str, period_ms: i64) -> i64 {
    if period_ms <= 0 {
        return 0;
    }
    let digest = sha256_digest(format!("{organisation_id}\0{kind}").as_bytes());
    let mut head = [0u8; 8];
    for (dst, src) in head.iter_mut().zip(digest.iter()) {
        *dst = *src;
    }
    let value = i64::try_from(u64::from_be_bytes(head) >> 1).unwrap_or(0);
    value.checked_rem(period_ms).unwrap_or(0)
}

fn timestamp_from_ms(ms: i64) -> Option<Timestamp> {
    Timestamp::from_millisecond(ms).ok()
}

fn seconds_to_ms(key: &str, seconds: u64) -> Result<i64, CodedError> {
    i64::try_from(seconds)
        .ok()
        .and_then(|s| s.checked_mul(MS_PER_SECOND))
        .ok_or_else(|| limit_err(key))
}

fn limit_err(key: &str) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("Embedded limit server.lake.{key} is out of range."),
        "Verify embedded contracts/limits.toml configuration.",
    )
}
