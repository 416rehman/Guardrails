// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded subprocess execution with streaming field parsing and process-group termination.

use std::fs;
use std::io::{self, Read};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
const POLL_INTERVAL: Duration = Duration::from_millis(5);
const STREAM_CHUNK_BYTES: usize = 8_192;
pub(super) const MAX_STREAM_FIELD_BYTES: usize = 4_096;

pub(super) trait FieldSink: Send + 'static {
    type Output: Send + 'static;
    fn push_field(&mut self, field: &[u8]) -> bool;
    fn finish(self) -> Option<Self::Output>;
}

pub(super) struct StreamReader<S> {
    sink: S,
    pending: Vec<u8>,
    total_bytes: u64,
    max_bytes: u64,
    max_field_bytes: usize,
}

impl<S: FieldSink> StreamReader<S> {
    pub(super) fn new(sink: S, max_bytes: u64, max_field_bytes: usize) -> Self {
        Self {
            sink,
            pending: Vec::new(),
            total_bytes: 0,
            max_bytes,
            max_field_bytes,
        }
    }

    pub(super) fn push_chunk(&mut self, chunk: &[u8]) -> bool {
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        if self.total_bytes > self.max_bytes {
            return false;
        }
        let mut rest = chunk;
        while let Some(pos) = rest.iter().position(|&b| b == 0) {
            let Some(before) = rest.get(..pos) else {
                return false;
            };
            if self.pending.len().saturating_add(before.len()) > self.max_field_bytes {
                return false;
            }
            let ok = if self.pending.is_empty() {
                self.sink.push_field(before)
            } else {
                self.pending.extend_from_slice(before);
                let field = std::mem::take(&mut self.pending);
                self.sink.push_field(&field)
            };
            if !ok {
                return false;
            }
            rest = rest.get(pos.saturating_add(1)..).unwrap_or(&[]);
        }
        if !rest.is_empty() {
            if self.pending.len().saturating_add(rest.len()) > self.max_field_bytes {
                return false;
            }
            self.pending.extend_from_slice(rest);
        }
        true
    }

    pub(super) fn finish(mut self) -> Option<S::Output> {
        if !self.pending.is_empty() {
            let field = std::mem::take(&mut self.pending);
            if !self.sink.push_field(&field) {
                return None;
            }
        }
        self.sink.finish()
    }
}

pub(super) fn run_bounded_command<S: FieldSink>(
    mut cmd: Command,
    stdin_file: Option<fs::File>,
    sink: S,
    max_output_bytes: u64,
    timeout: Duration,
) -> Option<S::Output> {
    let deadline = Instant::now().checked_add(timeout)?;
    let stdin = match stdin_file {
        Some(file) => Stdio::from(file),
        None => Stdio::null(),
    };
    configure_process_group(&mut cmd);
    let mut child = cmd
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let parsed = read_stream_bounded(stdout, sink, max_output_bytes, MAX_STREAM_FIELD_BYTES);
        let _ = tx.send(parsed);
    });
    let output = match rx.recv_timeout(timeout) {
        Ok(Some(output)) => output,
        Ok(None) | Err(_) => {
            terminate_child(&mut child);
            return None;
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success().then_some(output),
            Ok(None) => {
                if Instant::now() >= deadline {
                    terminate_child(&mut child);
                    return None;
                }
                thread::sleep(POLL_INTERVAL);
            }
            Err(_) => {
                terminate_child(&mut child);
                return None;
            }
        }
    }
}

fn configure_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }
}

fn terminate_child(child: &mut Child) {
    let pid = child.id();
    #[cfg(windows)]
    {
        use std::path::PathBuf;

        use crate::fs_hardening::ensure_ancestors_safe;
        let taskkill = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .filter(|root| root.is_absolute())
            .map(|root| root.join("System32").join("taskkill.exe"))
            .filter(|path| ensure_ancestors_safe(path).is_ok())
            .and_then(|candidate| fs::canonicalize(candidate).ok());
        if let Some(exe) = taskkill {
            let _ = Command::new(exe)
                .env_clear()
                .args(["/F", "/T", "/PID", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(unix)]
    {
        let _ = Command::new("/bin/kill")
            .env_clear()
            .args(["-KILL", &format!("-{pid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn read_stream_bounded<R: Read, S: FieldSink>(
    mut reader: R,
    sink: S,
    max_output_bytes: u64,
    max_field_bytes: usize,
) -> Option<S::Output> {
    let mut stream = StreamReader::new(sink, max_output_bytes, max_field_bytes);
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return stream.finish(),
            Ok(n) => {
                let chunk = buf.get(..n)?;
                if !stream.push_chunk(chunk) {
                    drop(reader);
                    return None;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CountSink(usize);

    impl FieldSink for CountSink {
        type Output = usize;

        fn push_field(&mut self, _field: &[u8]) -> bool {
            self.0 = self.0.saturating_add(1);
            true
        }

        fn finish(self) -> Option<Self::Output> {
            Some(self.0)
        }
    }

    #[test]
    fn stream_reader_rejects_oversized_field_without_nul() {
        let mut reader = StreamReader::new(CountSink(0), 1_024, 16);
        assert!(!reader.push_chunk(&[b'a'; 17]));
    }
}
