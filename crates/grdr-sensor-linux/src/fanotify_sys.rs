// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

#[cfg(target_os = "linux")]
use std::sync::Arc;
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

use crate::SensorError;
#[cfg(not(target_os = "linux"))]
use crate::fanotify_broker::FanotifyFailMode;
#[cfg(target_os = "linux")]
use crate::fanotify_broker::{
    FAN_DENY_MASK, evaluate_fanotify_bounded, parse_fanotify_metadata_batch,
};
use crate::fanotify_broker::{
    FanotifyBrokerConfig, FanotifyBrokerStats, FanotifyDecision, FanotifyMetaEvent,
    validate_mark_path_non_symlink,
};

#[cfg(target_os = "linux")]
pub struct FanotifyBroker {
    fan_fd: i32,
    config: FanotifyBrokerConfig,
    stats: FanotifyBrokerStats,
}

#[cfg(not(target_os = "linux"))]
pub struct FanotifyBroker {
    config: FanotifyBrokerConfig,
    stats: FanotifyBrokerStats,
}

#[cfg(target_os = "linux")]
impl FanotifyBroker {
    #[allow(
        unsafe_code,
        reason = "initialize fanotify descriptor and add O_PATH O_NOFOLLOW permission marks"
    )]
    pub fn open(config: FanotifyBrokerConfig) -> Result<Self, SensorError> {
        for path in &config.mark_paths {
            validate_mark_path_non_symlink(path)?;
        }
        let class_flag = if config.pre_content {
            libc::FAN_CLASS_PRE_CONTENT
        } else {
            libc::FAN_CLASS_CONTENT
        };
        let init_flags = class_flag | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
        let event_flags = libc::c_uint::try_from(libc::O_RDONLY | libc::O_CLOEXEC).unwrap_or(0);
        // SAFETY: fanotify_init takes integer bitmasks and returns an owned descriptor or -1.
        let fan_fd = unsafe { libc::fanotify_init(init_flags, event_flags) };
        if fan_fd < 0 {
            return Err(SensorError::KernelProbe {
                path: "fanotify_init".into(),
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        let mark_mask = libc::FAN_OPEN_PERM | libc::FAN_OPEN_EXEC_PERM;
        for path in &config.mark_paths {
            if let Err(err) = mark_path_fd_atomic(fan_fd, mark_mask, path) {
                // SAFETY: closes owned fan_fd on failure before returning.
                unsafe {
                    libc::close(fan_fd);
                }
                return Err(err);
            }
        }
        Ok(Self {
            fan_fd,
            config,
            stats: FanotifyBrokerStats::default(),
        })
    }

    pub const fn stats(&self) -> &FanotifyBrokerStats {
        &self.stats
    }

    pub const fn config(&self) -> &FanotifyBrokerConfig {
        &self.config
    }

    #[allow(
        unsafe_code,
        reason = "poll fanotify fd, inspect event metadata, write FAN_ALLOW/FAN_DENY, and close event fd"
    )]
    pub fn poll_and_respond<F>(&mut self, poll_ms: i32, decide: F) -> Result<usize, SensorError>
    where
        F: Fn(&FanotifyMetaEvent) -> Option<bool> + Send + Sync + 'static,
    {
        let mut pfd = libc::pollfd {
            fd: self.fan_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polls single initialized stack pollfd with explicit count 1.
        let ready = unsafe { libc::poll(&raw mut pfd, 1, poll_ms) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                return Ok(0);
            }
            return Err(SensorError::KernelProbe {
                path: "fanotify_poll".into(),
                detail: err.to_string(),
            });
        }
        if ready == 0 {
            return Ok(0);
        }
        let batch_deadline =
            Instant::now().checked_add(Duration::from_millis(self.config.bounded_timeout_ms()));
        let decide = Arc::new(decide);
        let mut handled = 0usize;
        for iter in 0..16 {
            if iter > 0 && !fd_readable_now(self.fan_fd) {
                break;
            }
            let Some(events) = self.read_event_batch()? else {
                break;
            };
            let batch_handled = self.respond_event_batch(events, batch_deadline, &decide)?;
            handled = handled.saturating_add(batch_handled);
        }
        Ok(handled)
    }

    #[allow(
        unsafe_code,
        reason = "non-blocking read of fanotify_event_metadata batch"
    )]
    fn read_event_batch(&self) -> Result<Option<Vec<FanotifyMetaEvent>>, SensorError> {
        let mut buf = [0u8; 4096];
        // SAFETY: reads up to 4096 bytes into initialized stack buffer from valid fan_fd.
        let n = unsafe { libc::read(self.fan_fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            if raw == libc::EAGAIN || raw == libc::EWOULDBLOCK || raw == libc::EINTR {
                return Ok(None);
            }
            return Err(SensorError::KernelProbe {
                path: "fanotify_read".into(),
                detail: err.to_string(),
            });
        }
        if n == 0 {
            return Ok(None);
        }
        let slice = buf.get(..usize::try_from(n).unwrap_or(0)).unwrap_or(&[]);
        parse_fanotify_metadata_batch(slice).map(Some)
    }

    #[allow(
        unsafe_code,
        reason = "write fanotify response and close every received event fd"
    )]
    fn respond_event_batch<F>(
        &mut self,
        mut events: Vec<FanotifyMetaEvent>,
        batch_deadline: Option<Instant>,
        decide: &Arc<F>,
    ) -> Result<usize, SensorError>
    where
        F: Fn(&FanotifyMetaEvent) -> Option<bool> + Send + Sync + 'static,
    {
        let mut handled = 0usize;
        let mut write_err: Option<std::io::Error> = None;
        for ev in &mut events {
            if ev.fd >= 0 {
                ev.path = std::fs::read_link(format!("/proc/self/fd/{}", ev.fd))
                    .ok()
                    .map(|p| p.display().to_string());
            }
            if ev.has_perm_flag && ev.fd >= 0 {
                let remaining_ms = batch_deadline
                    .and_then(|dl| dl.checked_duration_since(Instant::now()))
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(0))
                    .unwrap_or(0);
                let decision = if write_err.is_some() || remaining_ms == 0 {
                    self.stats.timeouts = self.stats.timeouts.saturating_add(1);
                    FanotifyDecision::TimeoutFallback(self.config.fail_mode)
                } else {
                    let event_cfg = FanotifyBrokerConfig {
                        hold_timeout_ms: remaining_ms.clamp(1, self.config.bounded_timeout_ms()),
                        ..self.config.clone()
                    };
                    let cb = Arc::clone(decide);
                    evaluate_fanotify_bounded(ev.clone(), &event_cfg, &mut self.stats, move |e| {
                        cb(e)
                    })
                };
                if write_fanotify_response(self.fan_fd, ev.fd, decision.to_response_code()) {
                    handled = handled.saturating_add(1);
                } else if write_err.is_none() {
                    write_err = Some(std::io::Error::last_os_error());
                }
            }
            if ev.fd >= 0 {
                // SAFETY: closes event fd received from fanotify read immediately after response.
                unsafe {
                    libc::close(ev.fd);
                }
            }
        }
        if let Some(err) = write_err {
            return Err(SensorError::KernelProbe {
                path: "fanotify_response".into(),
                detail: format!("write fanotify response failed: {err}"),
            });
        }
        Ok(handled)
    }
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "open O_PATH O_NOFOLLOW fd and pass directly to fanotify_mark"
)]
fn mark_path_fd_atomic(
    fan_fd: i32,
    mark_mask: u64,
    path: &std::path::Path,
) -> Result<(), SensorError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| SensorError::KernelProbe {
            path: path.display().to_string(),
            detail: "fanotify mark path contains NUL".into(),
        })?;
    // SAFETY: O_PATH | O_NOFOLLOW | O_CLOEXEC opens target inode without following final symlink.
    let obj_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if obj_fd < 0 {
        return Err(SensorError::KernelProbe {
            path: path.display().to_string(),
            detail: format!(
                "open fanotify mark target failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    // SAFETY: fan_fd and obj_fd are open descriptors; null pathname marks obj_fd object directly.
    let rc = unsafe {
        libc::fanotify_mark(
            fan_fd,
            libc::FAN_MARK_ADD,
            mark_mask as _,
            obj_fd,
            core::ptr::null(),
        )
    };
    // SAFETY: obj_fd is no longer needed once marked.
    unsafe {
        libc::close(obj_fd);
    }
    if rc != 0 {
        return Err(SensorError::KernelProbe {
            path: path.display().to_string(),
            detail: format!("fanotify_mark failed: {}", std::io::Error::last_os_error()),
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "close decoded fanotify descriptors on batch parse error"
)]
pub(crate) fn close_fanotify_events(events: &[FanotifyMetaEvent]) {
    for ev in events {
        if ev.fd >= 0 {
            // SAFETY: ev.fd came from fanotify read and is closed on error/cleanup.
            unsafe {
                libc::close(ev.fd);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn close_fanotify_events(_events: &[FanotifyMetaEvent]) {}

#[cfg(target_os = "linux")]
#[allow(unsafe_code, reason = "write fanotify_response struct to fan_fd")]
fn write_fanotify_response(fan_fd: i32, ev_fd: i32, response: u32) -> bool {
    let resp = libc::fanotify_response {
        fd: ev_fd,
        response,
    };
    // SAFETY: writes initialized POD fanotify_response struct back to valid fan_fd.
    unsafe {
        libc::write(
            fan_fd,
            (&raw const resp).cast(),
            core::mem::size_of::<libc::fanotify_response>(),
        ) >= 0
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code, reason = "non-blocking poll check before draining reads")]
fn fd_readable_now(fd: i32) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: polls initialized single stack pollfd with zero timeout.
    let ready = unsafe { libc::poll(&raw mut pfd, 1, 0) };
    ready > 0 && (pfd.revents & libc::POLLIN) != 0
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "drain all queued permission events fail-closed and close every fd on drop"
)]
fn drain_and_deny_pending_events(fan_fd: i32) {
    let mut buf = [0u8; 4096];
    let mut write_failed = false;
    for _ in 0..64 {
        if !fd_readable_now(fan_fd) {
            break;
        }
        // SAFETY: non-blocking read drains buffered permission events to deny before close.
        let n = unsafe { libc::read(fan_fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
        let slice = buf.get(..usize::try_from(n).unwrap_or(0)).unwrap_or(&[]);
        let Ok(events) = parse_fanotify_metadata_batch(slice) else {
            break;
        };
        for ev in events {
            if ev.has_perm_flag
                && ev.fd >= 0
                && !write_failed
                && !write_fanotify_response(fan_fd, ev.fd, FAN_DENY_MASK)
            {
                write_failed = true;
            }
            if ev.fd >= 0 {
                // SAFETY: always closes drained event descriptor even if write failed.
                unsafe {
                    libc::close(ev.fd);
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for FanotifyBroker {
    #[allow(
        unsafe_code,
        reason = "deny queued permission events fail-closed and close fanotify descriptor on drop"
    )]
    fn drop(&mut self) {
        if self.fan_fd >= 0 {
            drain_and_deny_pending_events(self.fan_fd);
            // SAFETY: self.fan_fd is owned by this FanotifyBroker.
            unsafe {
                libc::close(self.fan_fd);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl FanotifyBroker {
    pub fn open(config: FanotifyBrokerConfig) -> Result<Self, SensorError> {
        let _ = (
            FanotifyDecision::TimeoutFallback(FanotifyFailMode::Closed),
            Duration::from_millis(0),
            None::<FanotifyMetaEvent>,
        );
        for path in &config.mark_paths {
            validate_mark_path_non_symlink(path)?;
        }
        Err(SensorError::KernelProbe {
            path: "fanotify".into(),
            detail: "fanotify unavailable on non-Linux target".into(),
        })
    }

    pub const fn stats(&self) -> &FanotifyBrokerStats {
        &self.stats
    }

    pub const fn config(&self) -> &FanotifyBrokerConfig {
        &self.config
    }

    pub fn poll_and_respond<F>(&mut self, _poll_ms: i32, _decide: F) -> Result<usize, SensorError>
    where
        F: Fn(&FanotifyMetaEvent) -> Option<bool> + Send + Sync + 'static,
    {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn stalled_decide_in_fanotify_broker_fails_closed_within_bounded_timeout() {
        use super::*;
        use std::io::{Read, Write};
        use std::os::unix::io::IntoRawFd;
        use std::os::unix::net::UnixStream;

        let (mut peer, broker_sock) = UnixStream::pair().unwrap();
        let (ev_tx, ev_rx) = UnixStream::pair().unwrap();
        let mut raw_ev = [0u8; 24];
        raw_ev[0..4].copy_from_slice(&24u32.to_le_bytes());
        raw_ev[4] = 3;
        raw_ev[8..16].copy_from_slice(&0x0001_0000u64.to_le_bytes());
        let ev_fd = ev_rx.into_raw_fd();
        raw_ev[16..20].copy_from_slice(&ev_fd.to_le_bytes());
        raw_ev[20..24].copy_from_slice(&4242i32.to_le_bytes());
        peer.write_all(&raw_ev).unwrap();

        let mut broker = FanotifyBroker {
            fan_fd: broker_sock.into_raw_fd(),
            config: FanotifyBrokerConfig {
                mark_paths: Vec::new(),
                hold_timeout_ms: 25,
                fail_mode: crate::fanotify_broker::FanotifyFailMode::Closed,
                pre_content: false,
            },
            stats: FanotifyBrokerStats::default(),
        };
        let start = Instant::now();
        let handled = broker
            .poll_and_respond(50, |_| {
                std::thread::sleep(Duration::from_millis(250));
                Some(true)
            })
            .unwrap();
        assert!(start.elapsed() < Duration::from_millis(180));
        assert_eq!(handled, 1);
        assert_eq!(broker.stats().timeouts, 1);

        drop(broker);
        drop(ev_tx);
        let mut resp = [0u8; core::mem::size_of::<libc::fanotify_response>()];
        peer.read_exact(&mut resp).unwrap();
        let code = u32::from_le_bytes([resp[4], resp[5], resp[6], resp[7]]);
        assert_eq!(code, FAN_DENY_MASK);
    }
}
