// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Bounded 4-byte LE protobuf `FrameStream` adapters enforcing cumulative frame deadlines
//! and watchdog-safe anonymous stdio pipes across Unix and Windows.

use std::io;
use std::time::{Duration, Instant};

use grdr_wire::frame::{IPC_FRAME_HEADER_LEN, IpcFrameError};
use grdr_wire::limits::embedded_limits;
use grdr_wire::peer_auth::FrameStream;

pub use crate::duplex_pipe::DuplexPipe;

const CHUNK_ALLOC_STEP: usize = 65_536;

pub type InheritedStdioPair = (
    DuplexPipe<io::PipeReader, io::PipeWriter>,
    (io::PipeReader, io::PipeWriter),
);

pub trait ProtoTransportIo {
    fn read_chunk_until(
        &mut self,
        buf: &mut [u8],
        deadline: Instant,
    ) -> Result<usize, IpcFrameError>;
    fn write_all_until(&mut self, buf: &[u8], deadline: Instant) -> Result<(), IpcFrameError>;
    fn read_timeout(&self) -> Duration;
    fn write_timeout(&self) -> Duration;
    fn set_timeouts(&mut self, read: Duration, write: Duration) -> Result<(), IpcFrameError>;
}

#[derive(Debug)]
pub struct ProtoIpcStream<S> {
    inner: S,
    read_timeout_override: Option<Duration>,
    write_timeout_override: Option<Duration>,
}

#[cfg(unix)]
impl ProtoTransportIo for crate::unix_domain::UnixDomainLink {
    fn read_chunk_until(
        &mut self,
        buf: &mut [u8],
        deadline: Instant,
    ) -> Result<usize, IpcFrameError> {
        self.read_chunk_cumulative(buf, deadline)
    }

    fn write_all_until(&mut self, buf: &[u8], deadline: Instant) -> Result<(), IpcFrameError> {
        self.write_all_cumulative_until(buf, deadline)
    }

    fn read_timeout(&self) -> Duration {
        self.read_deadline().as_duration()
    }

    fn write_timeout(&self) -> Duration {
        self.write_deadline().as_duration()
    }

    fn set_timeouts(&mut self, read: Duration, write: Duration) -> Result<(), IpcFrameError> {
        crate::transport::Link::set_deadlines(
            self,
            crate::transport::IpcDeadline::from_millis_capped(duration_ms_u64(read), 60_000),
            crate::transport::IpcDeadline::from_millis_capped(duration_ms_u64(write), 60_000),
        )
        .map_err(|err| IpcFrameError::Io {
            detail: err.to_string(),
        })
    }
}

#[cfg(windows)]
impl ProtoTransportIo for crate::windows_pipe::WindowsNamedPipeLink {
    fn read_chunk_until(
        &mut self,
        buf: &mut [u8],
        deadline: Instant,
    ) -> Result<usize, IpcFrameError> {
        self.read_chunk_with_deadline(buf, deadline)
    }

    fn write_all_until(&mut self, buf: &[u8], deadline: Instant) -> Result<(), IpcFrameError> {
        self.write_all_with_instant(buf, deadline)
    }

    fn read_timeout(&self) -> Duration {
        self.read_deadline().as_duration()
    }

    fn write_timeout(&self) -> Duration {
        self.write_deadline().as_duration()
    }

    fn set_timeouts(&mut self, read: Duration, write: Duration) -> Result<(), IpcFrameError> {
        crate::transport::Link::set_deadlines(
            self,
            crate::transport::IpcDeadline::from_millis_capped(duration_ms_u64(read), 60_000),
            crate::transport::IpcDeadline::from_millis_capped(duration_ms_u64(write), 60_000),
        )
        .map_err(|err| IpcFrameError::Io {
            detail: err.to_string(),
        })
    }
}

#[cfg(windows)]
impl ProtoTransportIo for crate::windows_pipe_server::WindowsServerPipeStream {
    fn read_chunk_until(
        &mut self,
        buf: &mut [u8],
        deadline: Instant,
    ) -> Result<usize, IpcFrameError> {
        self.link_mut().read_chunk_with_deadline(buf, deadline)
    }

    fn write_all_until(&mut self, buf: &[u8], deadline: Instant) -> Result<(), IpcFrameError> {
        self.link_mut().write_all_with_instant(buf, deadline)
    }

    fn read_timeout(&self) -> Duration {
        self.link().read_deadline().as_duration()
    }

    fn write_timeout(&self) -> Duration {
        self.link().write_deadline().as_duration()
    }

    fn set_timeouts(&mut self, read: Duration, write: Duration) -> Result<(), IpcFrameError> {
        crate::transport::Link::set_deadlines(
            self,
            crate::transport::IpcDeadline::from_millis_capped(duration_ms_u64(read), 60_000),
            crate::transport::IpcDeadline::from_millis_capped(duration_ms_u64(write), 60_000),
        )
        .map_err(|err| IpcFrameError::Io {
            detail: err.to_string(),
        })
    }
}

impl<S> ProtoIpcStream<S> {
    #[must_use]
    pub const fn new(inner: S) -> Self {
        Self {
            inner,
            read_timeout_override: None,
            write_timeout_override: None,
        }
    }

    #[must_use]
    pub const fn with_timeouts(inner: S, read: Duration, write: Duration) -> Self {
        Self {
            inner,
            read_timeout_override: Some(read),
            write_timeout_override: Some(write),
        }
    }

    pub fn set_timeouts(&mut self, read: Duration, write: Duration) -> Result<(), IpcFrameError>
    where
        S: ProtoTransportIo,
    {
        let r = read.max(Duration::from_millis(1));
        let w = write.max(Duration::from_millis(1));
        self.read_timeout_override = Some(r);
        self.write_timeout_override = Some(w);
        self.inner.set_timeouts(r, w)
    }

    #[must_use]
    pub const fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: ProtoTransportIo> FrameStream for ProtoIpcStream<S> {
    fn send_frame_bytes(&mut self, payload: &[u8]) -> Result<(), IpcFrameError> {
        if payload.is_empty() {
            return Err(IpcFrameError::ZeroLengthFrame);
        }
        let max_bytes = embedded_limits()?.max_frame_bytes;
        if payload.len() > max_bytes {
            return Err(IpcFrameError::FrameTooLarge {
                len: payload.len(),
                max: max_bytes,
            });
        }
        let len = u32::try_from(payload.len()).map_err(|_| IpcFrameError::FrameTooLarge {
            len: payload.len(),
            max: max_bytes,
        })?;
        let total_len = IPC_FRAME_HEADER_LEN.checked_add(payload.len()).ok_or(
            IpcFrameError::FrameTooLarge {
                len: payload.len(),
                max: max_bytes,
            },
        )?;
        let mut frame = Vec::with_capacity(total_len);
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(payload);

        let write_dur = self
            .write_timeout_override
            .unwrap_or_else(|| self.inner.write_timeout());
        let deadline = Instant::now()
            .checked_add(write_dur.max(Duration::from_millis(1)))
            .unwrap_or_else(Instant::now);
        self.inner.write_all_until(&frame, deadline)
    }

    fn recv_frame_bytes(&mut self, max_bytes: usize) -> Result<Vec<u8>, IpcFrameError> {
        if max_bytes == 0 {
            return Err(IpcFrameError::FrameTooLarge { len: 0, max: 0 });
        }
        let read_dur = self
            .read_timeout_override
            .unwrap_or_else(|| self.inner.read_timeout())
            .max(Duration::from_millis(1));
        let after_read_dur = || {
            Instant::now()
                .checked_add(read_dur)
                .unwrap_or_else(Instant::now)
        };
        // The first byte waits out the idle timeout; the rest of the frame gets its own full
        // timeout from the moment that byte arrives, so a late-starting frame is not cut short.
        let mut deadline = after_read_dur();

        let mut hdr = [0u8; IPC_FRAME_HEADER_LEN];
        let mut hdr_read = 0usize;
        while hdr_read < IPC_FRAME_HEADER_LEN {
            let Some(slot) = hdr.get_mut(hdr_read..) else {
                break;
            };
            let n = self.inner.read_chunk_until(slot, deadline).map_err(|err| {
                mid_frame_timeout(err, hdr_read > 0, hdr_read, IPC_FRAME_HEADER_LEN)
            })?;
            if n == 0 {
                if hdr_read == 0 {
                    return Err(IpcFrameError::EndOfStream);
                }
                return Err(IpcFrameError::TruncatedFrame {
                    expected: IPC_FRAME_HEADER_LEN,
                    available: hdr_read,
                });
            }
            if hdr_read == 0 {
                deadline = after_read_dur();
            }
            hdr_read = hdr_read.saturating_add(n);
        }

        let payload_len =
            usize::try_from(u32::from_le_bytes(hdr)).map_err(|_| IpcFrameError::FrameTooLarge {
                len: usize::MAX,
                max: max_bytes,
            })?;
        if payload_len == 0 {
            return Err(IpcFrameError::ZeroLengthFrame);
        }
        if payload_len > max_bytes {
            return Err(IpcFrameError::FrameTooLarge {
                len: payload_len,
                max: max_bytes,
            });
        }

        // Grow buffer incrementally so a 4-byte spoofed length cannot force immediate 1 MiB alloc.
        let mut out = Vec::with_capacity(payload_len.min(CHUNK_ALLOC_STEP));
        let mut scratch = vec![0u8; payload_len.min(CHUNK_ALLOC_STEP)];
        while out.len() < payload_len {
            let remaining = payload_len.saturating_sub(out.len());
            let want = remaining.min(scratch.len());
            let Some(chunk_buf) = scratch.get_mut(..want) else {
                break;
            };
            let n = self
                .inner
                .read_chunk_until(chunk_buf, deadline)
                .map_err(|err| mid_frame_timeout(err, true, out.len(), payload_len))?;
            if n == 0 {
                return Err(IpcFrameError::TruncatedFrame {
                    expected: payload_len,
                    available: out.len(),
                });
            }
            if let Some(filled) = scratch.get(..n) {
                out.extend_from_slice(filled);
            }
        }
        Ok(out)
    }
}

/// A read timeout is an idle timeout only when no byte of the frame was consumed. After the first
/// byte the stream position is lost, so the timeout becomes a fatal truncated frame.
fn mid_frame_timeout(
    err: IpcFrameError,
    frame_started: bool,
    available: usize,
    expected: usize,
) -> IpcFrameError {
    match err {
        IpcFrameError::TimedOut { .. } if frame_started => IpcFrameError::TruncatedFrame {
            expected,
            available,
        },
        other => other,
    }
}

fn duration_ms_u64(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
}

/// Creates OS anonymous pipes (`stdin`/`stdout`) for a supervised child without shared shell handles.
pub fn create_inherited_stdio_pair() -> io::Result<InheritedStdioPair> {
    let (to_child_r, parent_w) = io::pipe()?;
    let (parent_r, to_parent_w) = io::pipe()?;
    Ok((
        DuplexPipe::new(parent_r, parent_w),
        (to_child_r, to_parent_w),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scripted {
        steps: Vec<Result<Vec<u8>, IpcFrameError>>,
    }

    impl ProtoTransportIo for Scripted {
        fn read_chunk_until(
            &mut self,
            buf: &mut [u8],
            _deadline: Instant,
        ) -> Result<usize, IpcFrameError> {
            if self.steps.is_empty() {
                return Err(IpcFrameError::TimedOut { timeout_ms: 1 });
            }
            match self.steps.remove(0) {
                Ok(bytes) => {
                    let n = bytes.len().min(buf.len());
                    buf[..n].copy_from_slice(&bytes[..n]);
                    Ok(n)
                }
                Err(err) => Err(err),
            }
        }
        fn write_all_until(&mut self, _: &[u8], _: Instant) -> Result<(), IpcFrameError> {
            Ok(())
        }
        fn read_timeout(&self) -> Duration {
            Duration::from_millis(1)
        }
        fn write_timeout(&self) -> Duration {
            Duration::from_millis(1)
        }
        fn set_timeouts(&mut self, _: Duration, _: Duration) -> Result<(), IpcFrameError> {
            Ok(())
        }
    }

    fn recv(steps: Vec<Result<Vec<u8>, IpcFrameError>>) -> Result<Vec<u8>, IpcFrameError> {
        ProtoIpcStream::new(Scripted { steps }).recv_frame_bytes(1024)
    }

    fn timed_out() -> Result<Vec<u8>, IpcFrameError> {
        Err(IpcFrameError::TimedOut { timeout_ms: 1 })
    }

    /// Each read waits `delay` then returns its bytes, or times out when the deadline it was
    /// given has already passed, like the OS transports do.
    struct Paced {
        steps: Vec<(Duration, Vec<u8>)>,
        read_timeout: Duration,
    }

    impl ProtoTransportIo for Paced {
        fn read_chunk_until(
            &mut self,
            buf: &mut [u8],
            deadline: Instant,
        ) -> Result<usize, IpcFrameError> {
            if Instant::now() >= deadline || self.steps.is_empty() {
                return Err(IpcFrameError::TimedOut { timeout_ms: 1 });
            }
            let (delay, bytes) = self.steps.remove(0);
            std::thread::sleep(delay);
            let n = bytes.len().min(buf.len());
            buf[..n].copy_from_slice(&bytes[..n]);
            Ok(n)
        }
        fn write_all_until(&mut self, _: &[u8], _: Instant) -> Result<(), IpcFrameError> {
            Ok(())
        }
        fn read_timeout(&self) -> Duration {
            self.read_timeout
        }
        fn write_timeout(&self) -> Duration {
            self.read_timeout
        }
        fn set_timeouts(&mut self, _: Duration, _: Duration) -> Result<(), IpcFrameError> {
            Ok(())
        }
    }

    #[test]
    fn a_frame_starting_at_the_end_of_the_idle_wait_is_still_read_in_full() {
        let ms = Duration::from_millis;
        let steps = vec![
            (ms(380), vec![5, 0]),
            (ms(60), vec![0, 0]),
            (ms(0), vec![1, 2, 3, 4, 5]),
        ];
        let mut stream = ProtoIpcStream::new(Paced {
            steps,
            read_timeout: ms(400),
        });
        let frame = stream.recv_frame_bytes(1024).expect("the whole frame");
        assert_eq!(frame, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn a_frame_that_stalls_after_it_started_still_times_out() {
        let ms = Duration::from_millis;
        let mut stream = ProtoIpcStream::new(Paced {
            steps: vec![(ms(0), vec![5, 0, 0, 0]), (ms(150), vec![1, 2])],
            read_timeout: ms(100),
        });
        assert!(matches!(
            stream.recv_frame_bytes(1024),
            Err(IpcFrameError::TruncatedFrame { .. })
        ));
    }

    #[test]
    fn timeout_before_any_byte_stays_an_idle_timeout() {
        assert!(matches!(
            recv(vec![timed_out()]),
            Err(IpcFrameError::TimedOut { .. })
        ));
    }

    #[test]
    fn timeout_inside_the_header_is_a_truncated_frame() {
        let got = recv(vec![Ok(vec![5, 0]), timed_out()]);
        assert!(matches!(
            got,
            Err(IpcFrameError::TruncatedFrame {
                expected: IPC_FRAME_HEADER_LEN,
                available: 2
            })
        ));
    }

    #[test]
    fn timeout_inside_the_payload_is_a_truncated_frame() {
        let got = recv(vec![Ok(vec![5, 0, 0, 0]), Ok(vec![1, 2]), timed_out()]);
        assert!(matches!(
            got,
            Err(IpcFrameError::TruncatedFrame {
                expected: 5,
                available: 2
            })
        ));
        let none_yet = recv(vec![Ok(vec![5, 0, 0, 0]), timed_out()]);
        assert!(matches!(
            none_yet,
            Err(IpcFrameError::TruncatedFrame {
                expected: 5,
                available: 0
            })
        ));
    }
}
