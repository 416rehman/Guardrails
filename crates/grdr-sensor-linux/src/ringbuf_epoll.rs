// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use crate::SensorError;
#[cfg(target_os = "linux")]
use crate::bpf_loader::OwnedBpfFd;
use crate::ebpf_decoder::LinuxEventSource;

pub const BPF_RINGBUF_BUSY_BIT: u32 = 1 << 31;
pub const BPF_RINGBUF_DISCARD_BIT: u32 = 1 << 30;
pub const BPF_RINGBUF_META_HDR_LEN: usize = 8;

#[derive(Debug, Clone, Default)]
pub struct RingbufCursorState {
    pub consumer_pos: u64,
    pub dropped_corrupt: u64,
}

#[cfg(target_os = "linux")]
pub struct EpollRingbufSource {
    ring_fd: OwnedBpfFd,
    epoll_fd: OwnedBpfFd,
    consumer_ptr: *mut libc::c_void,
    producer_ptr: *mut libc::c_void,
    page_size: usize,
    ring_bytes: usize,
    consumer_pos: u64,
}

#[cfg(not(target_os = "linux"))]
pub struct EpollRingbufSource;

pub fn drain_ringbuf_records(
    data_buf: &[u8],
    producer_pos: u64,
    state: &mut RingbufCursorState,
    max_frames: usize,
) -> Result<Vec<Vec<u8>>, SensorError> {
    let ring_len = data_buf.len();
    if ring_len < 2 || !ring_len.is_power_of_two() {
        return Err(SensorError::RingbufDecode {
            detail: "ringbuf data_buf length must be a non-zero power of two".into(),
        });
    }
    let mask = ring_len.saturating_sub(1);
    let mut frames = Vec::new();
    while frames.len() < max_frames && state.consumer_pos < producer_pos {
        let head_off = usize::try_from(state.consumer_pos).unwrap_or(0) & mask;
        let hdr_len = read_ringbuf_u32_wrapped(data_buf, head_off, mask)?;
        if (hdr_len & BPF_RINGBUF_BUSY_BIT) != 0 {
            break;
        }
        let payload_len = usize::try_from(hdr_len & 0x3fff_ffff).unwrap_or(usize::MAX);
        let step = round_up_8(BPF_RINGBUF_META_HDR_LEN.saturating_add(payload_len));
        if step > ring_len || payload_len > ring_len {
            state.dropped_corrupt = state.dropped_corrupt.saturating_add(1);
            state.consumer_pos = producer_pos;
            return Err(SensorError::RingbufDecode {
                detail: format!("corrupt ringbuf record length {payload_len}"),
            });
        }
        if (hdr_len & BPF_RINGBUF_DISCARD_BIT) == 0 {
            let mut rec = Vec::with_capacity(payload_len);
            let payload_start = head_off.saturating_add(BPF_RINGBUF_META_HDR_LEN) & mask;
            for i in 0..payload_len {
                let idx = payload_start.saturating_add(i) & mask;
                let byte =
                    data_buf
                        .get(idx)
                        .copied()
                        .ok_or_else(|| SensorError::RingbufDecode {
                            detail: "ringbuf record out of range".into(),
                        })?;
                rec.push(byte);
            }
            frames.push(rec);
        }
        state.consumer_pos = state
            .consumer_pos
            .saturating_add(u64::try_from(step).unwrap_or(8));
    }
    Ok(frames)
}

#[cfg(target_os = "linux")]
impl EpollRingbufSource {
    pub const fn ring_fd(&self) -> &OwnedBpfFd {
        &self.ring_fd
    }

    #[allow(
        unsafe_code,
        reason = "create epoll watcher and mmap BPF ringbuf consumer/producer pages"
    )]
    pub fn from_ringbuf_fd(ring_fd: OwnedBpfFd, ring_bytes: usize) -> Result<Self, SensorError> {
        use core::sync::atomic::{AtomicU64, Ordering};
        if ring_bytes == 0 || !ring_bytes.is_power_of_two() {
            return Err(SensorError::RingbufDecode {
                detail: "ring_bytes must be a positive power of two".into(),
            });
        }
        // SAFETY: sysconf(_SC_PAGESIZE) takes a constant enum and returns page size.
        let raw_ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_size = usize::try_from(raw_ps).map_err(|_| SensorError::KernelProbe {
            path: "ringbuf".into(),
            detail: "invalid OS page size".into(),
        })?;
        if page_size == 0 || ring_bytes < page_size || !ring_bytes.is_multiple_of(page_size) {
            return Err(SensorError::RingbufDecode {
                detail: "ring_bytes must be a positive multiple of OS page size".into(),
            });
        }
        // SAFETY: epoll_create1(EPOLL_CLOEXEC) allocates a new epoll instance fd.
        let ep_raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        let epoll_fd = OwnedBpfFd::from_raw_fd(ep_raw)?;
        let mut ev = libc::epoll_event {
            events: u32::try_from(libc::EPOLLIN).unwrap_or(1),
            u64: u64::try_from(ring_fd.as_raw_fd()).unwrap_or(0),
        };
        // SAFETY: epoll_fd and ring_fd are valid owned fds; ev is initialized stack struct.
        let ctl_rc = unsafe {
            libc::epoll_ctl(
                epoll_fd.as_raw_fd(),
                libc::EPOLL_CTL_ADD,
                ring_fd.as_raw_fd(),
                &raw mut ev,
            )
        };
        if ctl_rc != 0 {
            return Err(SensorError::KernelProbe {
                path: "epoll_ctl".into(),
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        // SAFETY: maps consumer page (1 page at offset 0) of valid BPF_MAP_TYPE_RINGBUF fd.
        let consumer_ptr = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                page_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                ring_fd.as_raw_fd(),
                0,
            )
        };
        if consumer_ptr == libc::MAP_FAILED {
            return Err(SensorError::KernelProbe {
                path: "mmap-consumer".into(),
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        let prod_len = ring_bytes
            .checked_mul(2)
            .and_then(|doubled| page_size.checked_add(doubled))
            .ok_or_else(|| SensorError::KernelProbe {
                path: "mmap-producer".into(),
                detail: "ringbuf mmap size overflow".into(),
            })?;
        let prod_off = libc::off_t::try_from(page_size).map_err(|_| SensorError::KernelProbe {
            path: "mmap-producer".into(),
            detail: "page_size off_t overflow".into(),
        })?;
        // SAFETY: maps producer page + mirrored ring data pages at offset page_size.
        let producer_ptr = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                prod_len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                ring_fd.as_raw_fd(),
                prod_off,
            )
        };
        if producer_ptr == libc::MAP_FAILED {
            // SAFETY: consumer_ptr succeeded and is unmapped on failure path.
            unsafe {
                libc::munmap(consumer_ptr, page_size);
            }
            return Err(SensorError::KernelProbe {
                path: "mmap-producer".into(),
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        let cons_atomic = consumer_ptr.cast::<AtomicU64>();
        // SAFETY: consumer_ptr maps page 0 of BPF ringbuf with PROT_READ and page alignment.
        let consumer_pos = unsafe { (*cons_atomic).load(Ordering::Acquire) };
        Ok(Self {
            ring_fd,
            epoll_fd,
            consumer_ptr,
            producer_ptr,
            page_size,
            ring_bytes,
            consumer_pos,
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for EpollRingbufSource {
    #[allow(
        unsafe_code,
        reason = "unmap BPF ringbuf consumer and producer mmap regions on drop"
    )]
    fn drop(&mut self) {
        let prod_len = self
            .page_size
            .saturating_add(self.ring_bytes.saturating_mul(2));
        // SAFETY: pointers and lengths match the successful mmap calls in from_ringbuf_fd.
        unsafe {
            libc::munmap(self.producer_ptr, prod_len);
            libc::munmap(self.consumer_ptr, self.page_size);
        }
    }
}

#[cfg(target_os = "linux")]
impl LinuxEventSource for EpollRingbufSource {
    #[allow(
        unsafe_code,
        reason = "wait via epoll_wait and read/advance mmapped BPF ringbuf pages"
    )]
    fn poll_raw_frames(&mut self, max_frames: usize) -> Result<Vec<Vec<u8>>, SensorError> {
        use core::sync::atomic::{AtomicU64, Ordering};
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 4];
        let ep_fd = self.epoll_fd.as_raw_fd();
        let ev_ptr = events.as_mut_ptr();
        // SAFETY: ep_fd is valid owned epoll instance and ev_ptr points to 4 stack events.
        let ready = unsafe { libc::epoll_wait(ep_fd, ev_ptr, 4, 1) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                return Ok(Vec::new());
            }
            return Err(SensorError::KernelProbe {
                path: "epoll_wait".into(),
                detail: err.to_string(),
            });
        }
        let prod_atomic = self.producer_ptr.cast::<AtomicU64>();
        // SAFETY: producer_ptr points to mapped producer page aligned on page boundary.
        let producer_pos = unsafe { (*prod_atomic).load(Ordering::Acquire) };
        let data_ptr = self.producer_ptr.cast::<u8>().wrapping_add(self.page_size);
        // SAFETY: producer mapping reserves ring_bytes data region starting at page_size offset.
        let data_slice = unsafe { core::slice::from_raw_parts(data_ptr, self.ring_bytes) };
        let mut cur = RingbufCursorState {
            consumer_pos: self.consumer_pos,
            dropped_corrupt: 0,
        };
        let res = drain_ringbuf_records(data_slice, producer_pos, &mut cur, max_frames);
        self.consumer_pos = cur.consumer_pos;
        let cons_atomic = self.consumer_ptr.cast::<AtomicU64>();
        // SAFETY: consumer_ptr is mapped PROT_READ | PROT_WRITE on page boundary.
        unsafe {
            (*cons_atomic).store(self.consumer_pos, Ordering::Release);
        }
        res
    }
}

#[cfg(not(target_os = "linux"))]
impl LinuxEventSource for EpollRingbufSource {
    fn poll_raw_frames(&mut self, _max_frames: usize) -> Result<Vec<Vec<u8>>, SensorError> {
        Err(SensorError::KernelProbe {
            path: "epoll-ringbuf".into(),
            detail: "EpollRingbufSource unavailable on non-Linux target".into(),
        })
    }
}

fn read_ringbuf_u32_wrapped(buf: &[u8], off: usize, mask: usize) -> Result<u32, SensorError> {
    let mut bytes = [0u8; 4];
    for (idx, dst) in bytes.iter_mut().enumerate() {
        let pos = off.saturating_add(idx) & mask;
        *dst = buf
            .get(pos)
            .copied()
            .ok_or_else(|| SensorError::RingbufDecode {
                detail: "ringbuf header out of range".into(),
            })?;
    }
    Ok(u32::from_le_bytes(bytes))
}

const fn round_up_8(n: usize) -> usize {
    (n.saturating_add(7)) & !7usize
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_ring_rec(buf: &mut [u8], pos: usize, flags: u32, payload: &[u8]) -> usize {
        let mask = buf.len().saturating_sub(1);
        let len_word = flags | u32::try_from(payload.len()).unwrap();
        for (i, b) in len_word.to_le_bytes().iter().enumerate() {
            buf[pos.saturating_add(i) & mask] = *b;
        }
        for (i, b) in 0u32.to_le_bytes().iter().enumerate() {
            buf[pos.saturating_add(4).saturating_add(i) & mask] = *b;
        }
        for (i, b) in payload.iter().enumerate() {
            buf[pos.saturating_add(8).saturating_add(i) & mask] = *b;
        }
        pos.saturating_add(round_up_8(8usize.saturating_add(payload.len())))
    }

    #[test]
    fn drains_ringbuf_records_handling_discard_wrap_and_busy_bit() {
        let mut ring = vec![0u8; 128];
        let mut p = 0usize;
        p = push_ring_rec(&mut ring, p, BPF_RINGBUF_DISCARD_BIT, b"skip-me");
        p = push_ring_rec(&mut ring, p, 0, b"hello-frame");
        let p_after = push_ring_rec(&mut ring, p, 0, b"wrapped-frame-payload-0123456789");
        push_ring_rec(&mut ring, p_after, BPF_RINGBUF_BUSY_BIT, b"uncommitted");

        let producer_pos = u64::try_from(p_after.saturating_add(24)).unwrap();
        let mut state = RingbufCursorState::default();
        let out = drain_ringbuf_records(&ring, producer_pos, &mut state, 8).unwrap();
        assert_eq!(
            out,
            vec![
                b"hello-frame".to_vec(),
                b"wrapped-frame-payload-0123456789".to_vec()
            ]
        );
        assert_eq!(state.consumer_pos, u64::try_from(p_after).unwrap());
    }
}
