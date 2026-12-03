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
use crate::fanotify_broker::{FAN_DENY_MASK, parse_fanotify_metadata_batch, spawn_decision};
use crate::fanotify_broker::{
    FanotifyBrokerConfig, FanotifyBrokerStats, FanotifyDecision, FanotifyMetaEvent,
    validate_mark_path_non_symlink,
};
#[cfg(target_os = "linux")]
use crate::fanotify_pending::{PendingEvents, respond};

#[cfg(target_os = "linux")]
pub struct FanotifyBroker {
    fan_fd: i32,
    config: FanotifyBrokerConfig,
    stats: FanotifyBrokerStats,
    pending: PendingEvents,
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
            pending: PendingEvents::default(),
        })
    }

    pub const fn stats(&self) -> &FanotifyBrokerStats {
        &self.stats
    }

    pub const fn config(&self) -> &FanotifyBrokerConfig {
        &self.config
    }

    /// Reads the queued permission events and answers them. An event outside a session is answered
    /// at once. A session event waits for `decide` on its own thread with its own deadline, so a
    /// slow decision holds only the open it belongs to.
    pub fn poll_and_respond<S, F>(
        &mut self,
        poll_ms: i32,
        in_session: S,
        decide: F,
    ) -> Result<usize, SensorError>
    where
        S: Fn(&FanotifyMetaEvent) -> bool,
        F: Fn(&FanotifyMetaEvent) -> Option<bool> + Send + Sync + 'static,
    {
        let wait_ms = if self.pending.is_empty() { poll_ms } else { 1 };
        let mut handled = 0usize;
        if poll_readable(self.fan_fd, wait_ms)? {
            let decide = Arc::new(decide);
            for iter in 0..16 {
                if iter > 0 && !fd_readable_now(self.fan_fd) {
                    break;
                }
                let Some(events) = self.read_event_batch()? else {
                    break;
                };
                handled = handled.saturating_add(self.admit_events(events, &in_session, &decide));
            }
        }
        Ok(handled.saturating_add(self.pending.resolve(
            self.fan_fd,
            self.config.fail_mode,
            &mut self.stats,
        )))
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

    fn admit_events<S, F>(
        &mut self,
        events: Vec<FanotifyMetaEvent>,
        in_session: &S,
        decide: &Arc<F>,
    ) -> usize
    where
        S: Fn(&FanotifyMetaEvent) -> bool,
        F: Fn(&FanotifyMetaEvent) -> Option<bool> + Send + Sync + 'static,
    {
        let mut answered_now = 0usize;
        let hold = Duration::from_millis(self.config.bounded_timeout_ms());
        for mut event in events {
            if event.fd < 0 {
                continue;
            }
            event.path = std::fs::read_link(format!("/proc/self/fd/{}", event.fd))
                .ok()
                .map(|path| path.display().to_string());
            if !event.has_perm_flag {
                close_event_fd(event.fd);
                continue;
            }
            if !in_session(&event) {
                respond(self.fan_fd, event.fd, FanotifyDecision::Allow);
                answered_now = answered_now.saturating_add(1);
                continue;
            }
            let callback = Arc::clone(decide);
            let fd = event.fd;
            match spawn_decision(move || callback(&event)) {
                Some(answer) => {
                    let deadline = Instant::now()
                        .checked_add(hold)
                        .unwrap_or_else(Instant::now);
                    self.pending.hold(fd, deadline, answer);
                }
                None => {
                    self.stats.timeouts = self.stats.timeouts.saturating_add(1);
                    respond(
                        self.fan_fd,
                        fd,
                        FanotifyDecision::TimeoutFallback(self.config.fail_mode),
                    );
                    answered_now = answered_now.saturating_add(1);
                }
            }
        }
        answered_now
    }
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "open the target O_NOFOLLOW and pass the descriptor directly to fanotify_mark"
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
    // SAFETY: O_NOFOLLOW opens the target inode without following a final symlink. fanotify_mark
    // rejects O_PATH descriptors with EBADF, so the open is O_RDONLY, and O_NONBLOCK keeps a FIFO
    // target from blocking the open.
    let obj_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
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
pub(crate) fn write_fanotify_response(fan_fd: i32, ev_fd: i32, response: u32) -> bool {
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
#[allow(
    unsafe_code,
    reason = "close an event descriptor the kernel handed to this process"
)]
pub(crate) fn close_event_fd(fd: i32) {
    if fd >= 0 {
        // SAFETY: `fd` came from a fanotify read and is closed exactly once, after its answer.
        unsafe {
            libc::close(fd);
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "poll the fanotify descriptor for readable events"
)]
fn poll_readable(fd: i32, timeout_ms: i32) -> Result<bool, SensorError> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: polls a single initialised stack pollfd with a count of one.
    let ready = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
    if ready < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(SensorError::KernelProbe {
            path: "fanotify_poll".into(),
            detail: err.to_string(),
        });
    }
    Ok(ready > 0)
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
            self.pending.fail_all(self.fan_fd, self.config.fail_mode);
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

    pub fn poll_and_respond<S, F>(
        &mut self,
        _poll_ms: i32,
        _in_session: S,
        _decide: F,
    ) -> Result<usize, SensorError>
    where
        S: Fn(&FanotifyMetaEvent) -> bool,
        F: Fn(&FanotifyMetaEvent) -> Option<bool> + Send + Sync + 'static,
    {
        Ok(0)
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::io::IntoRawFd;
    use std::os::unix::net::UnixStream;

    use super::*;
    use crate::fanotify_broker::{FAN_ALLOW_MASK, FanotifyFailMode};

    const PERM_OPEN: u64 = 0x0001_0000;

    fn event_bytes(event_fd: i32, pid: i32) -> [u8; 24] {
        let mut raw = [0u8; 24];
        raw[0..4].copy_from_slice(&24u32.to_le_bytes());
        raw[4] = 3;
        raw[8..16].copy_from_slice(&PERM_OPEN.to_le_bytes());
        raw[16..20].copy_from_slice(&event_fd.to_le_bytes());
        raw[20..24].copy_from_slice(&pid.to_le_bytes());
        raw
    }

    fn response_code(peer: &mut UnixStream) -> u32 {
        let mut resp = [0u8; core::mem::size_of::<libc::fanotify_response>()];
        peer.read_exact(&mut resp).unwrap();
        u32::from_le_bytes([resp[4], resp[5], resp[6], resp[7]])
    }

    fn broker_over(sock: UnixStream, hold_timeout_ms: u64) -> FanotifyBroker {
        FanotifyBroker {
            fan_fd: sock.into_raw_fd(),
            config: FanotifyBrokerConfig {
                mark_paths: Vec::new(),
                hold_timeout_ms,
                fail_mode: FanotifyFailMode::Closed,
                pre_content: false,
            },
            stats: FanotifyBrokerStats::default(),
            pending: PendingEvents::default(),
        }
    }

    #[test]
    fn a_stalled_session_decision_fails_closed_at_its_own_deadline() {
        let (mut peer, broker_sock) = UnixStream::pair().unwrap();
        let (ev_tx, ev_rx) = UnixStream::pair().unwrap();
        peer.write_all(&event_bytes(ev_rx.into_raw_fd(), 4242))
            .unwrap();
        let mut broker = broker_over(broker_sock, 25);
        let start = Instant::now();
        let mut handled = 0;
        while handled == 0 && start.elapsed() < Duration::from_millis(400) {
            handled += broker
                .poll_and_respond(
                    5,
                    |_| true,
                    |_| {
                        std::thread::sleep(Duration::from_millis(250));
                        Some(true)
                    },
                )
                .unwrap();
        }
        assert_eq!(handled, 1);
        assert!(start.elapsed() < Duration::from_millis(200));
        assert_eq!(broker.stats().timeouts, 1);
        assert_eq!(response_code(&mut peer), FAN_DENY_MASK);
        drop(broker);
        drop(ev_tx);
    }

    #[test]
    fn an_open_outside_a_session_is_allowed_without_waiting_for_a_held_one() {
        let (mut peer, broker_sock) = UnixStream::pair().unwrap();
        let (held_tx, held_rx) = UnixStream::pair().unwrap();
        let (free_tx, free_rx) = UnixStream::pair().unwrap();
        let mut both = Vec::new();
        both.extend_from_slice(&event_bytes(held_rx.into_raw_fd(), 100));
        both.extend_from_slice(&event_bytes(free_rx.into_raw_fd(), 200));
        peer.write_all(&both).unwrap();
        let mut broker = broker_over(broker_sock, 400);
        let start = Instant::now();
        let handled = broker
            .poll_and_respond(
                50,
                |event| event.pid == 100,
                |_| {
                    std::thread::sleep(Duration::from_millis(300));
                    Some(false)
                },
            )
            .unwrap();
        assert_eq!(
            handled, 1,
            "only the open outside the session is answered now"
        );
        assert!(start.elapsed() < Duration::from_millis(150));
        assert_eq!(response_code(&mut peer), FAN_ALLOW_MASK);
        drop(broker);
        drop((held_tx, free_tx));
    }
}
