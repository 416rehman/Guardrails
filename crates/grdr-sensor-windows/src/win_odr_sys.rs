// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::ffi::c_void;
use std::fs::File;
use std::io::Read;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};

use windows_sys::Win32::Foundation::{
    FALSE, GetLastError, HANDLE, HANDLE_FLAG_INHERIT, STILL_ACTIVE, SetHandleInformation, TRUE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessW, DETACHED_PROCESS, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION,
    ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::containment::JobObjectPlan;
use crate::sensor_limits::windows_sensor_limits;
use crate::win_containment_sys::WinJobHandle;
use crate::win_odr::{OdrProbeOutcome, parse_odr_mcp_list_output};

static ODR_JOB_SEQ: AtomicU64 = AtomicU64::new(1);

struct OdrScopedAttrList(Vec<u64>);

impl Drop for OdrScopedAttrList {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            #[allow(
                unsafe_code,
                reason = "Delete initialized PROC_THREAD_ATTRIBUTE_LIST for odr.exe launch."
            )]
            // SAFETY: self.0 was initialized via InitializeProcThreadAttributeList.
            unsafe {
                DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast());
            }
        }
    }
}

pub(crate) fn locate_trusted_odr_binary() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(sys_root) = std::env::var("SystemRoot") {
        candidates.push(PathBuf::from(sys_root).join("System32").join("odr.exe"));
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        candidates.push(Path::new(&pf).join("WindowsApps").join("odr.exe"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn init_handle_list_attr(
    handle_list: &mut [HANDLE],
) -> Result<(OdrScopedAttrList, LPPROC_THREAD_ATTRIBUTE_LIST), String> {
    let mut size: usize = 0;
    #[allow(
        unsafe_code,
        reason = "Query PROC_THREAD_ATTRIBUTE_LIST size for one handle list entry."
    )]
    // SAFETY: Null pointer queries required byte size into stack variable size.
    unsafe {
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &raw mut size);
    }
    if size == 0 {
        return Err("InitializeProcThreadAttributeList returned zero size".to_string());
    }
    let mut buf = vec![0u64; size.div_ceil(size_of::<u64>()).max(1)];
    #[allow(
        unsafe_code,
        reason = "Initialize PROC_THREAD_ATTRIBUTE_LIST for odr.exe stdout handle list."
    )]
    // SAFETY: buf satisfies 8-byte alignment and byte length returned by prior query.
    let init_ok = unsafe {
        let list_buf = buf.as_mut_ptr().cast();
        InitializeProcThreadAttributeList(list_buf, 1, 0, &raw mut size)
    };
    if init_ok == FALSE {
        #[allow(unsafe_code, reason = "Read Win32 GetLastError after failed init.")]
        // SAFETY: Same-thread GetLastError after Win32 failure.
        let code = unsafe { GetLastError() };
        return Err(format!(
            "InitializeProcThreadAttributeList failed: win32 error {code}"
        ));
    }
    let mut guard = OdrScopedAttrList(buf);
    let list_ptr: LPPROC_THREAD_ATTRIBUTE_LIST = guard.0.as_mut_ptr().cast();
    #[allow(
        unsafe_code,
        reason = "Bind explicit single-handle inheritance list to odr.exe startup attributes."
    )]
    // SAFETY: handle_list remains live across CreateProcessW call.
    let upd_ok = unsafe {
        UpdateProcThreadAttribute(
            list_ptr,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            handle_list.as_mut_ptr().cast::<c_void>(),
            handle_list.len().saturating_mul(size_of::<HANDLE>()),
            null_mut(),
            null(),
        )
    };
    if upd_ok == FALSE {
        #[allow(
            unsafe_code,
            reason = "Read Win32 GetLastError after attribute update."
        )]
        // SAFETY: Same-thread GetLastError after Win32 failure.
        let code = unsafe { GetLastError() };
        return Err(format!(
            "UpdateProcThreadAttribute(HANDLE_LIST) failed: win32 error {code}"
        ));
    }
    Ok((guard, list_ptr))
}

fn create_odr_stdout_pipe() -> Result<(OwnedHandle, OwnedHandle), String> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: FALSE,
    };
    let mut read_raw: HANDLE = null_mut();
    let mut write_raw: HANDLE = null_mut();
    #[allow(
        unsafe_code,
        reason = "Create anonymous stdout pipe for odr.exe probe."
    )]
    // SAFETY: read_raw and write_raw point to stack HANDLE slots and sa is valid.
    let ok = unsafe { CreatePipe(&mut read_raw, &mut write_raw, &sa, 0) };
    if ok == FALSE || read_raw.is_null() || write_raw.is_null() {
        return Err("CreatePipe failed for odr.exe stdout capture".to_string());
    }
    #[allow(unsafe_code, reason = "Take ownership of stdout read pipe HANDLE.")]
    // SAFETY: CreatePipe succeeded with non-null read_raw handle.
    let read_owned = unsafe { OwnedHandle::from_raw_handle(read_raw as RawHandle) };
    #[allow(unsafe_code, reason = "Take ownership of stdout write pipe HANDLE.")]
    // SAFETY: CreatePipe succeeded with non-null write_raw handle.
    let write_owned = unsafe { OwnedHandle::from_raw_handle(write_raw as RawHandle) };
    #[allow(
        unsafe_code,
        reason = "Mark only the write end of odr.exe stdout pipe inheritable."
    )]
    // SAFETY: write_owned wraps a valid open pipe handle.
    let inherit_ok = unsafe {
        SetHandleInformation(
            write_owned.as_raw_handle() as HANDLE,
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    };
    if inherit_ok == FALSE {
        return Err("SetHandleInformation failed on odr.exe stdout write handle".to_string());
    }
    Ok((read_owned, write_owned))
}

pub(crate) fn run_odr_mcp_list(_path: &Path, path_str: &str) -> OdrProbeOutcome {
    let limits = match windows_sensor_limits() {
        Ok(limits) => limits,
        Err(err) => {
            return OdrProbeOutcome::Failed {
                reason: format!("odr.exe probe budgets unavailable: {err}"),
            };
        }
    };
    let (output_cap, timeout_ms) = (limits.odr_output_max_bytes, limits.odr_timeout_ms);
    let job_seq = ODR_JOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let job_plan = JobObjectPlan {
        job_name: format!("grdr-odr-{}-{}", std::process::id(), job_seq),
        no_breakaway: true,
        kill_on_close: true,
        active_process_limit: Some(8),
        memory_limit_bytes: 256 * 1024 * 1024,
    };
    let job = match WinJobHandle::from_plan(&job_plan) {
        Ok(j) => j,
        Err(err) => {
            return OdrProbeOutcome::Failed {
                reason: format!("odr.exe Job Object setup failed: {err}"),
            };
        }
    };

    let (read_pipe, write_pipe) = match create_odr_stdout_pipe() {
        Ok(pipes) => pipes,
        Err(reason) => return OdrProbeOutcome::Failed { reason },
    };

    let mut handle_list = [write_pipe.as_raw_handle() as HANDLE];
    let (_attr_guard, list_ptr) = match init_handle_list_attr(&mut handle_list) {
        Ok(pair) => pair,
        Err(reason) => return OdrProbeOutcome::Failed { reason },
    };

    let app_w: Vec<u16> = path_str.encode_utf16().chain(std::iter::once(0)).collect();
    let mut cmd_w: Vec<u16> = format!("\"{path_str}\" mcp list")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    #[allow(
        unsafe_code,
        reason = "Zero-initialize Win32 STARTUPINFOEXW for odr.exe."
    )]
    // SAFETY: STARTUPINFOEXW is a plain Win32 C struct.
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = null_mut();
    startup.StartupInfo.hStdOutput = write_pipe.as_raw_handle() as HANDLE;
    startup.StartupInfo.hStdError = null_mut();
    startup.lpAttributeList = list_ptr;

    #[allow(unsafe_code, reason = "Zero-initialize Win32 PROCESS_INFORMATION.")]
    // SAFETY: PROCESS_INFORMATION is a plain Win32 C struct.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    #[allow(
        unsafe_code,
        reason = "Spawn verified odr.exe suspended with strictly scoped stdout handle."
    )]
    // SAFETY: app_w and cmd_w are NUL-terminated UTF-16 and startup references live handle_list.
    let created = unsafe {
        CreateProcessW(
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            null(),
            null(),
            TRUE,
            CREATE_SUSPENDED | DETACHED_PROCESS | EXTENDED_STARTUPINFO_PRESENT,
            null(),
            null(),
            &startup.StartupInfo,
            &mut pi,
        )
    };
    if created == FALSE || pi.hProcess.is_null() || pi.hThread.is_null() {
        #[allow(unsafe_code, reason = "Read Win32 GetLastError after failed spawn.")]
        // SAFETY: Same-thread GetLastError after CreateProcessW failure.
        let code = unsafe { GetLastError() };
        return OdrProbeOutcome::Failed {
            reason: format!("CreateProcessW {path_str} mcp list failed: win32 error {code}"),
        };
    }

    #[allow(
        unsafe_code,
        reason = "Wrap odr.exe process HANDLE in RAII OwnedHandle."
    )]
    // SAFETY: CreateProcessW returned a valid non-null hProcess handle.
    let proc_handle = unsafe { OwnedHandle::from_raw_handle(pi.hProcess as RawHandle) };
    #[allow(
        unsafe_code,
        reason = "Wrap odr.exe primary thread HANDLE in RAII OwnedHandle."
    )]
    // SAFETY: CreateProcessW returned a valid non-null hThread handle.
    let thread_handle = unsafe { OwnedHandle::from_raw_handle(pi.hThread as RawHandle) };
    drop(write_pipe);

    if let Err(err) = job.assign_process_handle(proc_handle.as_raw_handle()) {
        #[allow(
            unsafe_code,
            reason = "Terminate suspended odr.exe on Job Object error."
        )]
        // SAFETY: proc_handle wraps a live process handle.
        unsafe {
            let _ = TerminateProcess(proc_handle.as_raw_handle() as HANDLE, 1);
        }
        return OdrProbeOutcome::Failed {
            reason: format!("odr.exe Job Object assignment failed: {err}"),
        };
    }

    #[allow(
        unsafe_code,
        reason = "Resume suspended odr.exe after Job Object confinement is active."
    )]
    // SAFETY: thread_handle wraps a live suspended primary thread handle.
    let prev_suspend = unsafe { ResumeThread(thread_handle.as_raw_handle() as HANDLE) };
    drop(thread_handle);
    if prev_suspend == u32::MAX {
        let _ = job.terminate(1);
        return OdrProbeOutcome::Failed {
            reason: "ResumeThread failed for suspended odr.exe".to_string(),
        };
    }

    let reader_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let cap = u64::try_from(output_cap).unwrap_or(u64::MAX);
        let mut reader = File::from(read_pipe);
        let _ = reader.by_ref().take(cap).read_to_end(&mut buf);
        buf
    });

    let proc_raw = proc_handle.as_raw_handle() as HANDLE;
    #[allow(
        unsafe_code,
        reason = "Wait with bounded timeout for confined odr.exe completion."
    )]
    // SAFETY: proc_raw is a live process handle owned by proc_handle.
    let wait_rc = unsafe { WaitForSingleObject(proc_raw, timeout_ms) };
    if wait_rc != WAIT_OBJECT_0 {
        let _ = job.terminate(1);
        #[allow(unsafe_code, reason = "Drain exit wait after odr.exe timeout kill.")]
        // SAFETY: proc_raw is a live process handle owned by proc_handle.
        unsafe {
            let _ = WaitForSingleObject(proc_raw, 1_000);
        }
        let _ = reader_handle.join();
        return OdrProbeOutcome::Failed {
            reason: format!("odr.exe mcp list timed out after {timeout_ms} ms"),
        };
    }

    let mut exit_code: u32 = STILL_ACTIVE as u32;
    #[allow(unsafe_code, reason = "Query exit code of finished odr.exe process.")]
    // SAFETY: proc_raw is an exited process handle and exit_code points to stack u32.
    let exit_ok = unsafe { GetExitCodeProcess(proc_raw, &mut exit_code) };
    let _ = job.terminate(0);
    let raw = reader_handle.join().unwrap_or_default();
    if exit_ok == FALSE || exit_code != 0 || exit_code == STILL_ACTIVE as u32 {
        return OdrProbeOutcome::Failed {
            reason: format!("odr.exe mcp list exited with non-zero code {exit_code}"),
        };
    }

    let text = String::from_utf8_lossy(&raw);
    OdrProbeOutcome::Probed {
        binary_path: path_str.to_string(),
        signed_trusted: true,
        servers: parse_odr_mcp_list_output(&text),
        egress_unconfined: true,
    }
}
