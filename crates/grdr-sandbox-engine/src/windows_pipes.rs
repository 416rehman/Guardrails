// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Overlapped-parent / synchronous-child stdio pipes for Win32 contained workers.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::process::{ChildStdin, ChildStdout};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    FALSE, GENERIC_READ, GENERIC_WRITE, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, TRUE,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, PIPE_ACCESS_INBOUND,
    PIPE_ACCESS_OUTBOUND,
};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};

use crate::SandboxError;
use crate::spawn::ContainedStdio;
use crate::windows_sys_rt::last_win32_error;

const PIPE_BUFFER_BYTES: u32 = 65_536;

pub(crate) struct PreparedPipes {
    pub(crate) parent_stdin: Option<ChildStdin>,
    pub(crate) parent_stdout: Option<ChildStdout>,
    pub(crate) child_owned: Vec<OwnedHandle>,
    pub(crate) handle_list: Vec<HANDLE>,
    pub(crate) stdio_raw: (HANDLE, HANDLE, HANDLE),
}

pub(crate) fn create_piped_stdio(stdio: ContainedStdio) -> Result<PreparedPipes, SandboxError> {
    if !stdio.stdin_piped() && !stdio.stdout_piped() && !stdio.stderr_inherit() {
        return Ok(PreparedPipes {
            parent_stdin: None,
            parent_stdout: None,
            child_owned: Vec::new(),
            handle_list: Vec::new(),
            stdio_raw: (null_mut(), null_mut(), null_mut()),
        });
    }

    let mut child_owned = Vec::new();
    let mut handle_list = Vec::new();

    let (parent_stdin, h_in) = if stdio.stdin_piped() {
        let (child_read, parent_write) = create_stdio_pipe(true)?;
        let raw = child_read.as_raw_handle() as HANDLE;
        handle_list.push(raw);
        child_owned.push(child_read);
        (Some(ChildStdin::from(parent_write)), raw)
    } else {
        let raw = push_nul_handle(false, &mut handle_list, &mut child_owned)?;
        (None, raw)
    };

    let (parent_stdout, h_out) = if stdio.stdout_piped() {
        let (parent_read, child_write) = create_stdio_pipe(false)?;
        let raw = child_write.as_raw_handle() as HANDLE;
        handle_list.push(raw);
        child_owned.push(child_write);
        (Some(ChildStdout::from(parent_read)), raw)
    } else {
        let raw = push_nul_handle(true, &mut handle_list, &mut child_owned)?;
        (None, raw)
    };

    let h_err = if stdio.stderr_inherit() {
        if let Some(inherited) = inheritable_stderr_handle() {
            if !handle_list.contains(&inherited) {
                handle_list.push(inherited);
            }
            inherited
        } else {
            push_nul_handle(true, &mut handle_list, &mut child_owned)?
        }
    } else {
        push_nul_handle(true, &mut handle_list, &mut child_owned)?
    };

    Ok(PreparedPipes {
        parent_stdin,
        parent_stdout,
        child_owned,
        handle_list,
        stdio_raw: (h_in, h_out, h_err),
    })
}

fn push_nul_handle(
    write_mode: bool,
    handle_list: &mut Vec<HANDLE>,
    child_owned: &mut Vec<OwnedHandle>,
) -> Result<HANDLE, SandboxError> {
    let nul = open_nul_handle(write_mode)?;
    let raw = nul.as_raw_handle() as HANDLE;
    handle_list.push(raw);
    child_owned.push(nul);
    Ok(raw)
}

/// A pipe name an unprivileged local user cannot guess and pre-create to block the launch.
fn stdio_pipe_name(child_reads: bool) -> Result<String, SandboxError> {
    let nonce = getrandom::u64()
        .map_err(|err| SandboxError::ContainmentSetup(format!("pipe name entropy: {err}")))?;
    let dir_tag = if child_reads { "in" } else { "out" };
    Ok(format!(
        r"\\.\pipe\grdr-sbx-{}-{nonce:016x}-{dir_tag}",
        std::process::id()
    ))
}

#[allow(
    unsafe_code,
    reason = "Creates overlapped parent / synchronous child Win32 pipe pair for std and tokio ChildStdio"
)]
fn create_stdio_pipe(child_reads: bool) -> Result<(OwnedHandle, OwnedHandle), SandboxError> {
    let pipe_name = stdio_pipe_name(child_reads)?;
    let pid = std::process::id();
    let pipe_wide: Vec<u16> = OsStr::new(&pipe_name).encode_wide().chain([0]).collect();

    // Default DACL is used because this crate has no `grdr-peer-os` or
    // `Win32_Security_Authorization` dependency; the 64-bit random pipe name,
    // `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and the same-PID
    // `GetNamedPipeClientProcessId` check below bound local racing.
    let mut sa_server = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: FALSE,
    };
    let open_mode = if child_reads {
        PIPE_ACCESS_OUTBOUND
    } else {
        PIPE_ACCESS_INBOUND
    } | FILE_FLAG_OVERLAPPED
        | FILE_FLAG_FIRST_PIPE_INSTANCE;
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    // SAFETY: `pipe_wide` is NUL-terminated UTF-16 and `sa_server` stays live through CreateNamedPipeW.
    let server_raw = unsafe {
        CreateNamedPipeW(
            pipe_wide.as_ptr(),
            open_mode,
            pipe_mode,
            1,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            &raw mut sa_server,
        )
    };
    if server_raw.is_null() || server_raw == INVALID_HANDLE_VALUE {
        return Err(SandboxError::ContainmentSetup(format!(
            "CreateNamedPipeW failed: win32 error {}",
            last_win32_error()
        )));
    }
    // SAFETY: validated non-null, non-INVALID_HANDLE_VALUE handle exclusively owned here.
    let server_owned = unsafe { OwnedHandle::from_raw_handle(server_raw as RawHandle) };

    let mut sa_client = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: TRUE,
    };
    let client_access = if child_reads {
        GENERIC_READ
    } else {
        GENERIC_WRITE | FILE_READ_ATTRIBUTES
    };
    // SAFETY: `pipe_wide` is NUL-terminated UTF-16 and `sa_client` stays live through CreateFileW.
    let client_raw = unsafe {
        CreateFileW(
            pipe_wide.as_ptr(),
            client_access,
            0,
            &raw mut sa_client,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if client_raw.is_null() || client_raw == INVALID_HANDLE_VALUE {
        return Err(SandboxError::ContainmentSetup(format!(
            "CreateFileW(pipe client) failed: win32 error {}",
            last_win32_error()
        )));
    }
    // SAFETY: validated non-null, non-INVALID_HANDLE_VALUE handle exclusively owned here.
    let client_owned = unsafe { OwnedHandle::from_raw_handle(client_raw as RawHandle) };

    let mut connected_pid: u32 = 0;
    // SAFETY: `server_owned` is a live named pipe handle and `connected_pid` is stack u32.
    let pid_ok = unsafe {
        GetNamedPipeClientProcessId(
            server_owned.as_raw_handle() as HANDLE,
            &raw mut connected_pid,
        )
    };
    if pid_ok == FALSE || connected_pid != pid {
        return Err(SandboxError::ContainmentSetup(format!(
            "stdio pipe peer PID mismatch (ok={pid_ok}, got={connected_pid}, expected={pid})"
        )));
    }

    if child_reads {
        Ok((client_owned, server_owned))
    } else {
        Ok((server_owned, client_owned))
    }
}

#[allow(
    unsafe_code,
    reason = "Opens inheritable NUL device handle for unused contained child stdio streams"
)]
fn open_nul_handle(write_mode: bool) -> Result<OwnedHandle, SandboxError> {
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: TRUE,
    };
    let wide: Vec<u16> = OsStr::new(r"\\.\NUL").encode_wide().chain([0]).collect();
    let access = if write_mode {
        GENERIC_WRITE
    } else {
        GENERIC_READ
    };
    // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` lives through CreateFileW.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &raw mut sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(SandboxError::ContainmentSetup(format!(
            "CreateFileW(\\\\.\\\\NUL) failed: win32 error {}",
            last_win32_error()
        )));
    }
    // SAFETY: validated non-null, non-INVALID_HANDLE_VALUE handle owned here.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) })
}

#[allow(
    unsafe_code,
    reason = "Checks whether parent STD_ERROR_HANDLE is an inheritable kernel handle"
)]
fn inheritable_stderr_handle() -> Option<HANDLE> {
    // SAFETY: GetStdHandle returns non-owning standard handle or INVALID_HANDLE_VALUE.
    let h = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut flags: u32 = 0;
    // SAFETY: `flags` is stack u32 and `h` is non-null.
    let ok = unsafe { GetHandleInformation(h, &raw mut flags) };
    (ok != FALSE && (flags & HANDLE_FLAG_INHERIT) != 0).then_some(h)
}

#[cfg(test)]
mod tests {
    use super::stdio_pipe_name;

    #[test]
    fn pipe_names_are_not_predictable_from_the_process_id() {
        let first = stdio_pipe_name(true).unwrap();
        let second = stdio_pipe_name(true).unwrap();
        assert_ne!(first, second);
        assert!(first.ends_with("-in") && stdio_pipe_name(false).unwrap().ends_with("-out"));
        assert!(!first.contains("-1-in"));
    }
}
