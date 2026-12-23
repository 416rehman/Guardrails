// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Chrome/Firefox Native Messaging 4-byte LE framing and sandboxed `command-hook` executor.

use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
    verify_open_dir_trust, verify_open_file_trust,
};

pub use crate::provider_index::{
    MAX_COMMAND_HOOK_TIMEOUT_MS, MAX_PROVIDER_INDEX_BYTES, ProviderFailureMode,
    ProviderHookOutcome, ProviderIndexEntry, evaluate_command_hook_outcome, failure_mode_outcome,
    lookup_provider_index, parse_provider_index_entry, verify_signed_provider_index,
};
use crate::provider_proc::ContainedChild;
use grdr_hook_capture::HookCodecError;

pub const MAX_PROVIDER_STDOUT_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandHookOutput {
    pub provider_id: String,
    pub exit_code: i32,
    pub stdout_bounded: Vec<u8>,
    pub stdout_truncated: bool,
    pub timed_out: bool,
}

type BoundedStdout = Result<(Vec<u8>, bool), String>;

pub fn read_native_messaging_frame<R: Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, HookCodecError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| HookCodecError::MalformedJson {
            detail: format!("native messaging length prefix read error: {e}"),
        })?;
    let frame_len = u32::from_le_bytes(len_buf) as usize;
    if frame_len == 0 {
        return Err(HookCodecError::EmptyPayload);
    }
    if frame_len > max_bytes {
        return Err(HookCodecError::PayloadTooLarge { max: max_bytes });
    }
    let mut payload = vec![0u8; frame_len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| HookCodecError::MalformedJson {
            detail: format!("native messaging body read error: {e}"),
        })?;
    Ok(payload)
}

pub fn read_native_messaging_frame_bounded<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, HookCodecError> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let res = read_native_messaging_frame(&mut reader, max_bytes);
        if tx.send(res).is_err() {
            eprintln!("native messaging stdin read timed out before frame completed");
        }
    });
    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(_) => Err(HookCodecError::MalformedJson {
            detail: "native messaging stdin read timed out".to_string(),
        }),
    }
}

pub fn write_native_messaging_frame<W: Write>(writer: &mut W, body: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(body.len())
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "frame > 4 GiB"))?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(body)?;
    writer.flush()
}

/// Runs one re-hosted provider. Every wait, including the stdout and stdin drains, ends at
/// `entry.timeout_ms` after the call starts, so a descendant that inherits the pipes cannot stall
/// the caller; an overrun is reported as `timed_out` and the process tree is killed.
pub fn execute_command_hook(
    entry: &ProviderIndexEntry,
    stdin_payload: &[u8],
    protected: bool,
) -> Result<CommandHookOutput, String> {
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(
            entry.timeout_ms.clamp(1, MAX_COMMAND_HOOK_TIMEOUT_MS),
        ))
        .ok_or_else(|| "provider deadline overflow".to_string())?;
    execute_command_hook_until(entry, stdin_payload, protected, deadline)
}

/// Runs one re-hosted provider bounded by `min(now + entry.timeout_ms, hard_deadline)`.
pub fn execute_command_hook_until(
    entry: &ProviderIndexEntry,
    stdin_payload: &[u8],
    protected: bool,
    hard_deadline: Instant,
) -> Result<CommandHookOutput, String> {
    let entry_deadline = Instant::now()
        .checked_add(Duration::from_millis(
            entry.timeout_ms.clamp(1, MAX_COMMAND_HOOK_TIMEOUT_MS),
        ))
        .ok_or_else(|| "provider deadline overflow".to_string())?;
    let deadline = entry_deadline.min(hard_deadline);
    let canon_cmd = resolve_canonical_executable(Path::new(&entry.command), protected)?;
    if Instant::now() >= deadline {
        return Ok(timed_out_output(entry));
    }
    let mut cmd = Command::new(&canon_cmd);
    cmd.args(&entry.args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut proc = ContainedChild::spawn(&mut cmd).map_err(|e| {
        format!(
            "failed spawning re-hosted provider `{}`: {e}",
            entry.provider_id
        )
    })?;

    let stdout_rx = spawn_stdout_reader(proc.child_mut().stdout.take());
    let stdin_rx = spawn_stdin_writer(proc.child_mut().stdin.take(), stdin_payload.to_vec());

    let exit_code = loop {
        match proc.child_mut().try_wait() {
            Ok(Some(status)) => break Some(status.code().unwrap_or(1)),
            Ok(None) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break None;
                }
                std::thread::sleep(left.min(Duration::from_millis(5)));
            }
            Err(err) => {
                proc.terminate();
                return Err(format!(
                    "wait failed on provider `{}`: {err}",
                    entry.provider_id
                ));
            }
        }
    };

    let Some(exit_code) = exit_code else {
        proc.terminate();
        return Ok(timed_out_output(entry));
    };
    proc.end_descendants();
    let stdout = recv_before(&stdout_rx, deadline);
    log_stdin_result(recv_before(&stdin_rx, deadline), &entry.provider_id);
    match stdout {
        Some(Ok((stdout_bounded, stdout_truncated))) => Ok(CommandHookOutput {
            provider_id: entry.provider_id.clone(),
            exit_code,
            stdout_bounded,
            stdout_truncated,
            timed_out: false,
        }),
        Some(Err(err)) => Err(err),
        None => Ok(timed_out_output(entry)),
    }
}

fn timed_out_output(entry: &ProviderIndexEntry) -> CommandHookOutput {
    CommandHookOutput {
        provider_id: entry.provider_id.clone(),
        exit_code: if entry.is_fail_closed() { 2 } else { 0 },
        stdout_bounded: Vec::new(),
        stdout_truncated: false,
        timed_out: true,
    }
}

fn spawn_stdout_reader(stdout: Option<ChildStdout>) -> mpsc::Receiver<BoundedStdout> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result = match stdout {
            Some(out) => read_bounded_stdout(out),
            None => Ok((Vec::new(), false)),
        };
        if tx.send(result).is_err() {
            eprintln!("provider stdout reader result dropped after deadline");
        }
    });
    rx
}

fn read_bounded_stdout(out: ChildStdout) -> BoundedStdout {
    let mut buf = Vec::new();
    let cap = u64::try_from(MAX_PROVIDER_STDOUT_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    out.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| format!("stdout read error: {e}"))?;
    let truncated = buf.len() > MAX_PROVIDER_STDOUT_BYTES;
    if truncated {
        buf.truncate(MAX_PROVIDER_STDOUT_BYTES);
    }
    Ok((buf, truncated))
}

fn spawn_stdin_writer(
    stdin: Option<ChildStdin>,
    payload: Vec<u8>,
) -> mpsc::Receiver<std::io::Result<()>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result = match stdin {
            Some(mut child_stdin) => child_stdin
                .write_all(&payload)
                .and_then(|()| child_stdin.flush()),
            None => Ok(()),
        };
        if tx.send(result).is_err() {
            eprintln!("provider stdin writer result dropped after deadline");
        }
    });
    rx
}

fn recv_before<T>(rx: &mpsc::Receiver<T>, deadline: Instant) -> Option<T> {
    rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()
}

fn log_stdin_result(result: Option<std::io::Result<()>>, provider_id: &str) {
    match result {
        Some(Err(err)) if err.kind() != ErrorKind::BrokenPipe => {
            eprintln!("provider `{provider_id}` stdin write error: {err}");
        }
        Some(_) | None => {}
    }
}

fn resolve_canonical_executable(path: &Path, protected: bool) -> Result<PathBuf, String> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
    {
        return Err("provider command must be an absolute canonical path".to_string());
    }
    check_no_ancestor_symlinks(path).map_err(|e| e.to_string())?;
    if protected {
        verify_parent_dir_trust(path)?;
    }
    let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0)
        .map_err(|e| format!("provider command binary unsafe: {e}"))?;
    verify_open_file_trust(&file, protected)
        .map_err(|e| format!("provider command binary untrusted: {e}"))?;
    drop(file);
    std::fs::canonicalize(path).map_err(|e| format!("cannot canonicalize provider command: {e}"))
}

fn verify_parent_dir_trust(path: &Path) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "provider command has no parent directory".to_string())?;
    let dir =
        open_nofollow_dir(parent).map_err(|e| format!("provider command directory unsafe: {e}"))?;
    verify_open_dir_trust(&dir, parent, true)
        .map_err(|e| format!("provider command directory untrusted: {e}"))
}
