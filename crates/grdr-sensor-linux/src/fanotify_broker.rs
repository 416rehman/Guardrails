// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::SensorError;
pub use crate::fanotify_sys::FanotifyBroker;
use crate::fs_safe::{
    embedded_limit_u64, verify_ancestor_chain_non_symlink, verify_non_symlink_dir,
};

pub const MAX_FANOTIFY_HOLD_TIMEOUT_MS: u64 = 30_000;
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
}

pub fn max_fanotify_hold_timeout_ms() -> u64 {
    embedded_limit_u64("endpoint.ipc", "command_hold_max_ms")
        .unwrap_or(MAX_FANOTIFY_HOLD_TIMEOUT_MS)
        .clamp(100, MAX_FANOTIFY_HOLD_TIMEOUT_MS)
}

fn max_watchdog_workers() -> usize {
    embedded_limit_u64("broker", "max_worker_threads")
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(8)
        .clamp(1, 32)
}

impl Default for FanotifyBrokerConfig {
    fn default() -> Self {
        Self {
            mark_paths: Vec::new(),
            hold_timeout_ms: MAX_FANOTIFY_HOLD_TIMEOUT_MS,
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

pub fn parse_fanotify_metadata_batch(buf: &[u8]) -> Result<Vec<FanotifyMetaEvent>, SensorError> {
    let mut events = Vec::new();
    let mut off = 0usize;
    while off < buf.len() {
        match parse_single_fanotify_event(buf, off) {
            Ok((ev, next_off)) => {
                events.push(ev);
                off = next_off;
            }
            Err(err) => {
                crate::fanotify_sys::close_fanotify_events(&events);
                return Err(err);
            }
        }
    }
    Ok(events)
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

pub fn evaluate_fanotify_bounded<F>(
    event: FanotifyMetaEvent,
    config: &FanotifyBrokerConfig,
    stats: &mut FanotifyBrokerStats,
    decide: F,
) -> FanotifyDecision
where
    F: FnOnce(&FanotifyMetaEvent) -> Option<bool> + Send + 'static,
{
    let cap_ms = config.bounded_timeout_ms();
    let max_workers = max_watchdog_workers();
    let prev = ACTIVE_WATCHDOG_WORKERS.fetch_add(1, Ordering::AcqRel);
    if prev >= max_workers {
        ACTIVE_WATCHDOG_WORKERS.fetch_sub(1, Ordering::AcqRel);
        stats.timeouts = stats.timeouts.saturating_add(1);
        return FanotifyDecision::TimeoutFallback(config.fail_mode);
    }
    let (tx, rx) = mpsc::sync_channel(1);
    let spawned = std::thread::Builder::new()
        .name("grdr-fan-watchdog".into())
        .spawn(move || {
            let answer = decide(&event);
            let _ = tx.send(answer);
            ACTIVE_WATCHDOG_WORKERS.fetch_sub(1, Ordering::AcqRel);
        });
    if spawned.is_err() {
        ACTIVE_WATCHDOG_WORKERS.fetch_sub(1, Ordering::AcqRel);
        stats.timeouts = stats.timeouts.saturating_add(1);
        return FanotifyDecision::TimeoutFallback(config.fail_mode);
    }
    match rx.recv_timeout(Duration::from_millis(cap_ms)) {
        Ok(Some(true)) => {
            stats.allowed = stats.allowed.saturating_add(1);
            FanotifyDecision::Allow
        }
        Ok(Some(false)) => {
            stats.denied = stats.denied.saturating_add(1);
            FanotifyDecision::Deny
        }
        Ok(None) | Err(_) => {
            stats.timeouts = stats.timeouts.saturating_add(1);
            FanotifyDecision::TimeoutFallback(config.fail_mode)
        }
    }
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
            FanotifyDecision::TimeoutFallback(config.fail_mode)
        }
    }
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
            hold_timeout_ms: 90_000,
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

        let fast_cfg = FanotifyBrokerConfig {
            hold_timeout_ms: 25,
            ..cfg
        };
        let hung = evaluate_fanotify_bounded(parsed[0].clone(), &fast_cfg, &mut stats, |_| {
            std::thread::sleep(Duration::from_millis(120));
            Some(true)
        });
        assert_eq!(
            hung,
            FanotifyDecision::TimeoutFallback(FanotifyFailMode::Closed)
        );
    }
}
