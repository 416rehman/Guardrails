// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Deadline-bounded raw byte read/write helpers on `WindowsNamedPipeLink`.

use std::time::Instant;

use grdr_wire::frame::IpcFrameError;

use crate::IpcError;
use crate::windows_pipe::WindowsNamedPipeLink;

impl WindowsNamedPipeLink {
    pub fn write_all_raw_until(&self, buf: &[u8], deadline: Instant) -> Result<(), IpcError> {
        self.write_all_with_instant(buf, deadline)
            .map_err(map_pipe_frame_err)
    }

    pub fn read_exact_raw_until(&self, buf: &mut [u8], deadline: Instant) -> Result<(), IpcError> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let Some(chunk) = buf.get_mut(offset..) else {
                return Err(IpcError::Io("buffer offset out of bounds".to_owned()));
            };
            let n = self
                .read_chunk_with_deadline(chunk, deadline)
                .map_err(map_pipe_frame_err)?;
            if n == 0 {
                return Err(IpcError::Io("unexpected EOF on named pipe".to_owned()));
            }
            offset = offset.saturating_add(n);
        }
        Ok(())
    }
}

fn map_pipe_frame_err(err: IpcFrameError) -> IpcError {
    match err {
        IpcFrameError::TimedOut { timeout_ms } => IpcError::DeadlineExceeded { timeout_ms },
        other => IpcError::Io(other.to_string()),
    }
}
