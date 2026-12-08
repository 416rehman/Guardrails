// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(windows)]
use std::time::{Duration, Instant};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::WindowsSensorError;
#[cfg(windows)]
use crate::etw::EtwProviderKind;
use crate::etw::{
    EtwDegradation, EtwLossMetrics, EtwSessionDescriptor, EtwSource, RawEtwRecord,
    default_etw_session_descriptor,
};
use crate::sensor_limits::windows_sensor_limits;
use crate::win_etw_lineage::ProcessLineage;
#[cfg(windows)]
use crate::win_etw_rebuild::SnapshotProcess;
use crate::win_process::WindowsProcessKey;

const UNIX_EPOCH_100NS_OFFSET: i64 = 116_444_736_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EtwSessionState {
    NotStarted,
    Running,
    DegradedUnprivilegedW0,
    Stopped,
    Faulted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveEtwSessionStatus {
    pub session_name: String,
    pub session_state: EtwSessionState,
    pub enabled_providers: usize,
    pub failed_providers: usize,
    pub detail: String,
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct EtwProviderEntry {
    pub(crate) guid: ParsedGuid,
    pub(crate) kind: EtwProviderKind,
    pub(crate) carries_claimed_pid: bool,
}

#[derive(Debug)]
pub(crate) struct EtwSharedQueue {
    pub(crate) queue: Mutex<VecDeque<RawEtwRecord>>,
    #[cfg(any(windows, test))]
    pub(crate) queue_cap: usize,
    #[cfg(windows)]
    pub(crate) providers: Vec<EtwProviderEntry>,
    #[cfg(windows)]
    pub(crate) session_id: String,
    pub(crate) lineage: Arc<ProcessLineage>,
    #[cfg(windows)]
    pub(crate) event_count: AtomicU64,
    pub(crate) queue_evictions: AtomicU64,
    pub(crate) callback_panics: AtomicU64,
}

#[derive(Debug)]
pub struct LiveWindowsEtwSource {
    descriptor: EtwSessionDescriptor,
    session_state: EtwSessionState,
    pub(crate) shared: Arc<EtwSharedQueue>,
    last_rate_per_sec: u64,
    reported: EtwDegradation,
    #[cfg(windows)]
    last_query_at: Option<Instant>,
    #[cfg(windows)]
    last_rebuild_at: Option<Instant>,
    #[cfg(windows)]
    last_event_count: u64,
    #[cfg(windows)]
    platform_handle: Option<crate::win_etw_sys::WinEtwHandle>,
}

impl EtwSharedQueue {
    #[cfg(any(windows, test))]
    pub(crate) fn push_record(&self, record: RawEtwRecord) {
        if let Ok(mut guard) = self.queue.lock() {
            if guard.len() >= self.queue_cap {
                guard.pop_front();
                self.queue_evictions.fetch_add(1, Ordering::Relaxed);
            }
            guard.push_back(record);
        }
    }

    pub(crate) fn degradation_totals(&self) -> EtwDegradation {
        EtwDegradation {
            queue_evictions: self.queue_evictions.load(Ordering::Relaxed),
            callback_panics: self.callback_panics.load(Ordering::Relaxed),
            lineage_saturations: self.lineage.saturation_count(),
        }
    }
}

impl LiveWindowsEtwSource {
    pub fn new(descriptor: EtwSessionDescriptor) -> Result<Self, WindowsSensorError> {
        let lineage = ProcessLineage::from_limits(windows_sensor_limits()?)?;
        Self::with_lineage(descriptor, lineage)
    }

    pub(crate) fn with_lineage(
        descriptor: EtwSessionDescriptor,
        lineage: ProcessLineage,
    ) -> Result<Self, WindowsSensorError> {
        #[cfg(any(windows, test))]
        let limits = windows_sensor_limits()?;
        #[cfg(windows)]
        let mut providers = Vec::with_capacity(descriptor.providers.len());
        #[cfg(windows)]
        for spec in &descriptor.providers {
            if let Ok(parsed) = parse_guid_str(&spec.provider_guid) {
                providers.push(EtwProviderEntry {
                    guid: parsed,
                    kind: spec.kind,
                    carries_claimed_pid: spec.carries_claimed_pid,
                });
            }
        }
        let shared = Arc::new(EtwSharedQueue {
            queue: Mutex::new(VecDeque::new()),
            #[cfg(any(windows, test))]
            queue_cap: limits.etw_channel_cap,
            #[cfg(windows)]
            providers,
            #[cfg(windows)]
            session_id: descriptor.session_name.clone(),
            lineage: Arc::new(lineage),
            #[cfg(windows)]
            event_count: AtomicU64::new(0),
            queue_evictions: AtomicU64::new(0),
            callback_panics: AtomicU64::new(0),
        });
        Ok(Self {
            descriptor,
            session_state: EtwSessionState::NotStarted,
            shared,
            last_rate_per_sec: 0,
            reported: EtwDegradation::default(),
            #[cfg(windows)]
            last_query_at: None,
            #[cfg(windows)]
            last_rebuild_at: None,
            #[cfg(windows)]
            last_event_count: 0,
            #[cfg(windows)]
            platform_handle: None,
        })
    }

    pub fn with_default_descriptor() -> Result<Self, WindowsSensorError> {
        Self::new(default_etw_session_descriptor()?)
    }

    pub fn descriptor(&self) -> &EtwSessionDescriptor {
        &self.descriptor
    }

    pub fn track_agent_key(&self, key: WindowsProcessKey) {
        self.shared.lineage.track_root(key, String::new());
    }

    pub fn untrack_agent_key(&self, key: &WindowsProcessKey) {
        self.shared.lineage.untrack(key);
    }

    pub fn lineage(&self) -> Arc<ProcessLineage> {
        Arc::clone(&self.shared.lineage)
    }

    pub fn tracked_key_count(&self) -> usize {
        self.shared.lineage.len()
    }

    pub fn track_agent_pid(&self, pid: u32) {
        #[cfg(windows)]
        {
            let (creation_time_100ns, image) =
                crate::win_process::query_process_identity_fields(pid);
            if creation_time_100ns != 0 {
                self.shared.lineage.track_root(
                    WindowsProcessKey {
                        pid,
                        creation_time_100ns,
                    },
                    image.unwrap_or_default(),
                );
            }
        }
        #[cfg(not(windows))]
        self.track_agent_key(WindowsProcessKey {
            pid,
            creation_time_100ns: 0,
        });
    }

    pub fn start_session(&mut self) -> Result<LiveEtwSessionStatus, WindowsSensorError> {
        self.stop_session();
        #[cfg(windows)]
        {
            match crate::win_etw_sys::start_win_etw_session(
                &self.descriptor.session_name,
                &self.descriptor.providers,
                Arc::clone(&self.shared),
            ) {
                Ok((maybe_handle, status)) => {
                    self.platform_handle = maybe_handle;
                    self.session_state = status.session_state;
                    self.last_query_at = Some(Instant::now());
                    self.last_event_count = self.shared.event_count.load(Ordering::Relaxed);
                    Ok(status)
                }
                Err(err) => {
                    self.session_state = EtwSessionState::Faulted;
                    Err(err)
                }
            }
        }
        #[cfg(not(windows))]
        {
            self.session_state = EtwSessionState::DegradedUnprivilegedW0;
            Ok(LiveEtwSessionStatus {
                session_name: self.descriptor.session_name.clone(),
                session_state: EtwSessionState::DegradedUnprivilegedW0,
                enabled_providers: 0,
                failed_providers: 0,
                detail: "ETW live session unavailable on non-Windows host; using W0 fallback"
                    .to_string(),
            })
        }
    }

    pub fn query_loss_metrics(&mut self) -> Result<EtwLossMetrics, WindowsSensorError> {
        #[cfg(windows)]
        {
            if let Some(handle) = &self.platform_handle {
                let now = Instant::now();
                let total_events = self.shared.event_count.load(Ordering::Relaxed);
                let delta = total_events.saturating_sub(self.last_event_count);
                let elapsed_secs = self
                    .last_query_at
                    .map(|prev| now.saturating_duration_since(prev).as_secs().max(1))
                    .unwrap_or(1);
                let current_rate = delta.checked_div(elapsed_secs).unwrap_or(0);
                let mut metrics = crate::win_etw_sys::query_win_etw_loss(
                    handle,
                    &self.descriptor.session_name,
                    self.last_rate_per_sec,
                    current_rate,
                )?;
                self.last_rate_per_sec = metrics.current_rate_per_sec;
                self.last_query_at = Some(now);
                self.last_event_count = total_events;
                metrics.degradation = self.shared.degradation_totals();
                return Ok(metrics);
            }
        }
        Ok(EtwLossMetrics {
            prior_rate_per_sec: self.last_rate_per_sec,
            degradation: self.shared.degradation_totals(),
            ..EtwLossMetrics::default()
        })
    }

    /// Leaves the lineage overflow state by rebuilding from an OS process snapshot, at most
    /// once per `etw_flush_timer_secs` so a lineage that still does not fit costs one snapshot
    /// per interval. A failed snapshot leaves every process included.
    #[cfg(windows)]
    fn rebuild_lineage_if_overflowed(&mut self) -> Result<(), WindowsSensorError> {
        if !self.shared.lineage.needs_rebuild() {
            return Ok(());
        }
        let interval =
            Duration::from_secs(u64::from(windows_sensor_limits()?.etw_flush_timer_secs));
        let now = Instant::now();
        if self
            .last_rebuild_at
            .is_some_and(|last| now.saturating_duration_since(last) < interval)
        {
            return Ok(());
        }
        self.last_rebuild_at = Some(now);
        let Ok(snapshot) = crate::win_process::snapshot_native_processes() else {
            return Ok(());
        };
        let processes: Vec<SnapshotProcess> = snapshot
            .into_iter()
            .map(|process| SnapshotProcess {
                key: process.key,
                parent_pid: process.parent_pid,
                image: process.image_path.unwrap_or(process.exe_name),
            })
            .collect();
        self.shared.lineage.rebuild_from_snapshot(&processes);
        Ok(())
    }

    pub fn stop_session(&mut self) {
        #[cfg(windows)]
        if let Some(handle) = self.platform_handle.take() {
            crate::win_etw_sys::stop_win_etw_session(handle, &self.descriptor.session_name);
        }
        if self.session_state == EtwSessionState::Running {
            self.session_state = EtwSessionState::Stopped;
        }
    }
}

impl Drop for LiveWindowsEtwSource {
    fn drop(&mut self) {
        self.stop_session();
    }
}

impl EtwSource for LiveWindowsEtwSource {
    fn session_name(&self) -> &str {
        &self.descriptor.session_name
    }

    fn poll_records(
        &mut self,
        max_records: usize,
    ) -> Result<Vec<RawEtwRecord>, WindowsSensorError> {
        if max_records == 0 {
            return Ok(Vec::new());
        }
        #[cfg(windows)]
        self.rebuild_lineage_if_overflowed()?;
        let mut guard =
            self.shared.queue.lock().map_err(|_| {
                WindowsSensorError::Etw("ETW shared queue lock poisoned".to_string())
            })?;
        let drain_count = max_records.min(guard.len());
        Ok(guard.drain(..drain_count).collect())
    }

    fn take_degradation(&mut self) -> EtwDegradation {
        let totals = self.shared.degradation_totals();
        let delta = totals.since(&self.reported);
        self.reported = totals;
        delta
    }
}

pub fn timestamp_to_filetime(ts: Timestamp) -> u64 {
    let unix_100ns = ts.as_nanosecond().checked_div(100).unwrap_or(0);
    let filetime = unix_100ns.saturating_add(i128::from(UNIX_EPOCH_100NS_OFFSET));
    u64::try_from(filetime).unwrap_or(0)
}

pub fn filetime_to_timestamp(ft_100ns: i64) -> Timestamp {
    let unix_100ns = ft_100ns.saturating_sub(UNIX_EPOCH_100NS_OFFSET);
    let nanos = i128::from(unix_100ns).saturating_mul(100);
    Timestamp::from_nanosecond(nanos).unwrap_or(Timestamp::UNIX_EPOCH)
}

pub fn parse_guid_str(raw: &str) -> Result<ParsedGuid, WindowsSensorError> {
    let trimmed = raw.trim().trim_start_matches('{').trim_end_matches('}');
    let mut parts = trimmed.split('-');
    let p1 = parts
        .next()
        .ok_or_else(|| WindowsSensorError::Etw(format!("invalid GUID `{raw}`")))?;
    let p2 = parts
        .next()
        .ok_or_else(|| WindowsSensorError::Etw(format!("invalid GUID `{raw}`")))?;
    let p3 = parts
        .next()
        .ok_or_else(|| WindowsSensorError::Etw(format!("invalid GUID `{raw}`")))?;
    let p4 = parts
        .next()
        .ok_or_else(|| WindowsSensorError::Etw(format!("invalid GUID `{raw}`")))?;
    let p5 = parts
        .next()
        .ok_or_else(|| WindowsSensorError::Etw(format!("invalid GUID `{raw}`")))?;
    if parts.next().is_some()
        || p1.len() != 8
        || p2.len() != 4
        || p3.len() != 4
        || p4.len() != 4
        || p5.len() != 12
    {
        return Err(WindowsSensorError::Etw(format!("malformed GUID `{raw}`")));
    }
    let data1 = u32::from_str_radix(p1, 16)
        .map_err(|_| WindowsSensorError::Etw(format!("invalid GUID data1 `{p1}`")))?;
    let data2 = u16::from_str_radix(p2, 16)
        .map_err(|_| WindowsSensorError::Etw(format!("invalid GUID data2 `{p2}`")))?;
    let data3 = u16::from_str_radix(p3, 16)
        .map_err(|_| WindowsSensorError::Etw(format!("invalid GUID data3 `{p3}`")))?;
    let mut tail = String::with_capacity(16);
    tail.push_str(p4);
    tail.push_str(p5);
    let mut data4 = [0u8; 8];
    for (idx, byte_slot) in data4.iter_mut().enumerate() {
        let start = idx.saturating_mul(2);
        let pair = tail
            .get(start..start.saturating_add(2))
            .ok_or_else(|| WindowsSensorError::Etw("GUID tail slice out of range".into()))?;
        *byte_slot = u8::from_str_radix(pair, 16)
            .map_err(|_| WindowsSensorError::Etw(format!("invalid GUID hex byte `{pair}`")))?;
    }
    Ok(ParsedGuid {
        data1,
        data2,
        data3,
        data4,
    })
}

#[cfg(test)]
impl LiveWindowsEtwSource {
    /// A source whose lineage trusts event timestamps and holds no process handles, so tests
    /// can track made-up pids.
    pub(crate) fn with_trusted_hints() -> Result<Self, WindowsSensorError> {
        let capacity = windows_sensor_limits()?.etw_agent_keys_max;
        Self::with_lineage(
            default_etw_session_descriptor().expect("ETW manifest"),
            ProcessLineage::new(capacity),
        )
    }

    pub const fn session_state(&self) -> EtwSessionState {
        self.session_state
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_default_etw_provider_guids() {
        let desc = default_etw_session_descriptor().expect("ETW manifest");
        for spec in &desc.providers {
            let parsed = parse_guid_str(&spec.provider_guid).expect("valid provider GUID");
            assert_ne!(parsed.data1, 0);
        }
        assert!(parse_guid_str("not-a-guid").is_err());
        assert!(parse_guid_str("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e71").is_err());
    }

    #[test]
    fn converts_win32_filetime_to_unix_timestamp() {
        let ts = filetime_to_timestamp(UNIX_EPOCH_100NS_OFFSET.saturating_add(10_000_000));
        assert_eq!(ts.as_second(), 1);
    }

    #[test]
    fn live_source_start_handles_privileges_or_fallback_cleanly() {
        let mut src = LiveWindowsEtwSource::with_default_descriptor().expect("limits load");
        let status = src.start_session().expect("start or clean W0 fallback");
        assert!(matches!(
            status.session_state,
            EtwSessionState::Running | EtwSessionState::DegradedUnprivilegedW0
        ));
        src.track_agent_pid(std::process::id());
        let loss = src.query_loss_metrics().expect("loss metrics query");
        assert_eq!(loss.prior_rate_per_sec, 0);
        let polled = src.poll_records(8).expect("non-blocking poll");
        assert!(polled.len() <= 8);
        src.stop_session();
    }

    #[test]
    fn tracked_roots_are_evicted_by_key_and_membership_follows_creation_time() {
        let src = LiveWindowsEtwSource::with_trusted_hints().expect("limits load");
        let key = WindowsProcessKey {
            pid: 4242,
            creation_time_100ns: 1_000_000,
        };
        src.track_agent_key(key);
        assert_eq!(src.tracked_key_count(), 1);
        assert!(src.shared.lineage.is_member(4242, 2_000_000));
        assert!(!src.shared.lineage.is_member(4242, 500_000));
        src.untrack_agent_key(&key);
        assert!(!src.shared.lineage.is_member(4242, 2_000_000));
    }

    #[test]
    fn queue_overflow_counts_evictions_and_reports_degradation_delta() {
        let mut src = LiveWindowsEtwSource::with_trusted_hints().expect("limits load");
        let cap = src.shared.queue_cap;
        for idx in 0..cap.saturating_add(3) {
            src.shared.push_record(RawEtwRecord {
                provider: crate::etw::EtwProviderKind::KernelFile,
                event_id: 1,
                kernel_header_pid: 1,
                claimed_pid: crate::etw::ClaimedPid::NotCarried,
                parent_pid: 0,
                process_image: String::new(),
                lineage: crate::etw::LineageStanding::Member,
                target: format!("f{idx}"),
                session_id: String::new(),
                agent_name: String::new(),
                timestamp: Timestamp::UNIX_EPOCH,
                user_sid: None,
                cwd: None,
                image_sha256: None,
                contained: None,
            });
        }
        let first = src.take_degradation();
        assert_eq!(first.queue_evictions, 3);
        assert!(first.is_degraded());
        assert!(!src.take_degradation().is_degraded());
        let metrics = src.query_loss_metrics().expect("metrics");
        assert_eq!(metrics.degradation.queue_evictions, 3);
    }
}
