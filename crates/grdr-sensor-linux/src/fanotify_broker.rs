// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use crate::SensorError;
pub use crate::fanotify_sys::FanotifyBroker;
use crate::fs_safe::{verify_ancestor_chain_non_symlink, verify_non_symlink_dir};
use crate::limits::sensor_limit;

pub const FAN_EVENT_METADATA_LEN: usize = 24;
pub const FAN_ALLOW_MASK: u32 = 0x01;
pub const FAN_DENY_MASK: u32 = 0x02;
pub const FAN_OPEN_PERM_FLAG: u64 = 0x0001_0000;
pub const FAN_ACCESS_PERM_FLAG: u64 = 0x0002_0000;
pub const FAN_OPEN_EXEC_PERM_FLAG: u64 = 0x0004_0000;
pub const FAN_ANY_PERM_FLAG: u64 =
    FAN_OPEN_PERM_FLAG | FAN_ACCESS_PERM_FLAG | FAN_OPEN_EXEC_PERM_FLAG;

static ACTIVE_WATCHDOG_WORKERS: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FanotifyFailMode {
    Closed,
    Open,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FanotifyDecision {
    Allow,
    Deny,
    TimeoutFallback(FanotifyFailMode),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanotifyBrokerConfig {
    pub mark_paths: Vec<PathBuf>,
    pub hold_timeout_ms: u64,
    pub fail_mode: FanotifyFailMode,
    pub pre_content: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanotifyMetaEvent {
    pub mask: u64,
    pub fd: i32,
    pub pid: i32,
    pub path: Option<String>,
    pub has_perm_flag: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FanotifyBrokerStats {
    pub allowed: u64,
    pub denied: u64,
    pub timeouts: u64,
    pub parse_errors: u64,
    pub response_errors: u64,
}

struct WatchdogWorkerGuard;

impl Drop for WatchdogWorkerGuard {
    fn drop(&mut self) {
        ACTIVE_WATCHDOG_WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn max_fanotify_hold_timeout_ms() -> u64 {
    u64::from(sensor_limit(|limits| limits.fanotify_hold_max_ms))
}

fn max_watchdog_workers() -> usize {
    sensor_limit(|limits| limits.fanotify_worker_threads) as usize
}

impl Default for FanotifyBrokerConfig {
    fn default() -> Self {
        Self {
            mark_paths: Vec::new(),
            hold_timeout_ms: max_fanotify_hold_timeout_ms(),
            fail_mode: FanotifyFailMode::Closed,
            pre_content: false,
        }
    }
}

impl FanotifyDecision {
    pub const fn to_response_code(self) -> u32 {
        match self {
            Self::Allow | Self::TimeoutFallback(FanotifyFailMode::Open) => FAN_ALLOW_MASK,
            Self::Deny | Self::TimeoutFallback(FanotifyFailMode::Closed) => FAN_DENY_MASK,
        }
    }
}

impl FanotifyBrokerConfig {
    pub fn bounded_timeout_ms(&self) -> u64 {
        let cap = max_fanotify_hold_timeout_ms();
        if self.hold_timeout_ms == 0 {
            cap
        } else {
            self.hold_timeout_ms.min(cap)
        }
    }
}

pub fn validate_mark_path_non_symlink(path: &Path) -> Result<(), SensorError> {
    if !path.is_absolute() {
        return Err(SensorError::KernelProbe {
            path: path.display().to_string(),
            detail: "fanotify mark path must be absolute".into(),
        });
    }
    verify_ancestor_chain_non_symlink(path, true, "fanotify mark")?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = verify_non_symlink_dir(parent, "fanotify mark parent")?;
    }
    let meta = std::fs::symlink_metadata(path).map_err(|err| SensorError::KernelProbe {
        path: path.display().to_string(),
        detail: format!("stat fanotify mark path: {err}"),
    })?;
    if meta.file_type().is_symlink() {
        return Err(SensorError::KernelProbe {
            path: path.display().to_string(),
            detail: "fanotify mark path cannot be a symlink".into(),
        });
    }
    Ok(())
}

/// The events decoded before the buffer stopped parsing, and why it stopped if it did. Nothing is
/// closed here, so the caller owns every descriptor in `events` whatever the outcome.
pub fn scan_fanotify_metadata(buf: &[u8]) -> (Vec<FanotifyMetaEvent>, Option<SensorError>) {
    let mut events = Vec::new();
    let mut off = 0usize;
    while off < buf.len() {
        match parse_single_fanotify_event(buf, off) {
            Ok((ev, next_off)) => {
                events.push(ev);
                off = next_off;
            }
            Err(err) => return (events, Some(err)),
        }
    }
    (events, None)
}

pub fn parse_fanotify_metadata_batch(buf: &[u8]) -> Result<Vec<FanotifyMetaEvent>, SensorError> {
    match scan_fanotify_metadata(buf) {
        (events, None) => Ok(events),
        (events, Some(err)) => {
            crate::fanotify_sys::close_fanotify_events(&events);
            Err(err)
        }
    }
}

fn parse_single_fanotify_event(
    buf: &[u8],
    off: usize,
) -> Result<(FanotifyMetaEvent, usize), SensorError> {
    let rem = buf.len().saturating_sub(off);
    if rem < FAN_EVENT_METADATA_LEN {
        return Err(SensorError::KernelProbe {
            path: "fanotify".into(),
            detail: format!("truncated fanotify_event_metadata header ({rem} bytes)"),
        });
    }
    let event_len = usize::try_from(read_le_u32(buf, off)?).unwrap_or(0);
    if event_len < FAN_EVENT_METADATA_LEN || off.saturating_add(event_len) > buf.len() {
        return Err(SensorError::KernelProbe {
            path: "fanotify".into(),
            detail: format!("invalid fanotify event_len {event_len}"),
        });
    }
    let vers = *buf
        .get(off.saturating_add(4))
        .ok_or_else(|| SensorError::KernelProbe {
            path: "fanotify".into(),
            detail: "missing fanotify version".into(),
        })?;
    if vers != 3 {
        return Err(SensorError::KernelProbe {
            path: "fanotify".into(),
            detail: format!("unsupported fanotify metadata vers {vers}"),
        });
    }
    let mask = read_le_u64(buf, off.saturating_add(8))?;
    let fd = read_le_i32(buf, off.saturating_add(16))?;
    let pid = read_le_i32(buf, off.saturating_add(20))?;
    let has_perm_flag = (mask & FAN_ANY_PERM_FLAG) != 0;
    Ok((
        FanotifyMetaEvent {
            mask,
            fd,
            pid,
            path: None,
            has_perm_flag,
        },
        off.saturating_add(event_len),
    ))
}

/// Maps a decision answer to what the kernel is told: a missing answer fails by the fail mode.
pub fn decision_from_answer(
    answer: Option<bool>,
    fail_mode: FanotifyFailMode,
    stats: &mut FanotifyBrokerStats,
) -> FanotifyDecision {
    match answer {
        Some(true) => {
            stats.allowed = stats.allowed.saturating_add(1);
            FanotifyDecision::Allow
        }
        Some(false) => {
            stats.denied = stats.denied.saturating_add(1);
            FanotifyDecision::Deny
        }
        None => {
            stats.timeouts = stats.timeouts.saturating_add(1);
            FanotifyDecision::TimeoutFallback(fail_mode)
        }
    }
}

/// Runs one decision on its own thread, within the worker limit. `None` means no worker was free,
/// and the caller answers by the fail mode.
pub fn spawn_decision<F>(decide: F) -> Option<std::sync::mpsc::Receiver<Option<bool>>>
where
    F: FnOnce() -> Option<bool> + Send + 'static,
{
    if ACTIVE_WATCHDOG_WORKERS.fetch_add(1, Ordering::AcqRel) >= max_watchdog_workers() {
        ACTIVE_WATCHDOG_WORKERS.fetch_sub(1, Ordering::AcqRel);
        return None;
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let spawned = std::thread::Builder::new()
        .name("grdr-fan-decision".into())
        .spawn(move || {
            let _guard = WatchdogWorkerGuard;
            let _ = tx.send(decide());
        });
    if spawned.is_err() {
        ACTIVE_WATCHDOG_WORKERS.fetch_sub(1, Ordering::AcqRel);
        return None;
    }
    Some(rx)
}

pub fn evaluate_fanotify_with_watchdog<F>(
    event: &FanotifyMetaEvent,
    config: &FanotifyBrokerConfig,
    stats: &mut FanotifyBrokerStats,
    mut decide: F,
) -> FanotifyDecision
where
    F: FnMut(&FanotifyMetaEvent) -> Option<bool>,
{
    let start = Instant::now();
    let cap_ms = config.bounded_timeout_ms();
    let answer = decide(event);
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    if elapsed_ms >= cap_ms {
        stats.timeouts = stats.timeouts.saturating_add(1);
        return FanotifyDecision::TimeoutFallback(config.fail_mode);
    }
    decision_from_answer(answer, config.fail_mode, stats)
}

fn read_le_u32(src: &[u8], off: usize) -> Result<u32, SensorError> {
    let end = off.checked_add(4).ok_or_else(|| SensorError::KernelProbe {
        path: "fanotify".into(),
        detail: "u32 offset overflow".into(),
    })?;
    let slice = src.get(off..end).ok_or_else(|| SensorError::KernelProbe {
        path: "fanotify".into(),
        detail: "u32 out of bounds".into(),
    })?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(slice);
    Ok(u32::from_le_bytes(arr))
}

fn read_le_i32(src: &[u8], off: usize) -> Result<i32, SensorError> {
    read_le_u32(src, off).map(|u| i32::from_le_bytes(u.to_le_bytes()))
}

fn read_le_u64(src: &[u8], off: usize) -> Result<u64, SensorError> {
    let end = off.checked_add(8).ok_or_else(|| SensorError::KernelProbe {
        path: "fanotify".into(),
        detail: "u64 offset overflow".into(),
    })?;
    let slice = src.get(off..end).ok_or_else(|| SensorError::KernelProbe {
        path: "fanotify".into(),
        detail: "u64 out of bounds".into(),
    })?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(slice);
    Ok(u64::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fanotify_metadata_and_enforces_bounded_fail_closed_watchdog() {
        let mut raw = vec![0u8; FAN_EVENT_METADATA_LEN];
        raw[0..4].copy_from_slice(&24u32.to_le_bytes());
        raw[4] = 3;
        raw[8..16].copy_from_slice(&0x0002_0000u64.to_le_bytes());
        raw[16..20].copy_from_slice(&7i32.to_le_bytes());
        raw[20..24].copy_from_slice(&4242i32.to_le_bytes());

        let parsed = parse_fanotify_metadata_batch(&raw).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].fd, 7);
        assert_eq!(parsed[0].pid, 4242);
        assert!(parsed[0].has_perm_flag);

        let cfg = FanotifyBrokerConfig {
            mark_paths: vec![PathBuf::from("/workspace")],
            hold_timeout_ms: u64::MAX,
            fail_mode: FanotifyFailMode::Closed,
            pre_content: false,
        };
        assert_eq!(cfg.bounded_timeout_ms(), max_fanotify_hold_timeout_ms());

        let mut exec_raw = vec![0u8; FAN_EVENT_METADATA_LEN];
        exec_raw[0..4].copy_from_slice(&24u32.to_le_bytes());
        exec_raw[4] = 3;
        exec_raw[8..16].copy_from_slice(&FAN_OPEN_EXEC_PERM_FLAG.to_le_bytes());
        exec_raw[16..20].copy_from_slice(&8i32.to_le_bytes());
        exec_raw[20..24].copy_from_slice(&4243i32.to_le_bytes());
        let exec_parsed = parse_fanotify_metadata_batch(&exec_raw).unwrap();
        assert!(exec_parsed[0].has_perm_flag);

        let mut stats = FanotifyBrokerStats::default();
        let d_none = evaluate_fanotify_with_watchdog(&parsed[0], &cfg, &mut stats, |_| None);
        assert_eq!(
            d_none,
            FanotifyDecision::TimeoutFallback(FanotifyFailMode::Closed)
        );
        assert_eq!(d_none.to_response_code(), FAN_DENY_MASK);
        assert_eq!(stats.timeouts, 1);

        let d_allow = evaluate_fanotify_with_watchdog(&parsed[0], &cfg, &mut stats, |_| Some(true));
        assert_eq!(d_allow.to_response_code(), FAN_ALLOW_MASK);
        assert_eq!(stats.allowed, 1);
        assert!(validate_mark_path_non_symlink(Path::new("rel/workspace")).is_err());
    }
}
